"""ServerRuntime：每个 S Node 进程一份的共享安全运行时（V9 核心约束）。

与 V8 的关键差异：
- V8 每个浏览器会话独立创建 SM9Engine/SimulatedBioTEE/KDC/Relay；
- V9 每个 S Node 容器只有一套进程级共享运行时，多用户/多会话在此之上
  以轻量 Session 状态实现隔离；敏感材料仍只存在于 SimulatedBioTEE
  子进程内存。

C 端（终端 + SDK）不接触任何安全核心：本模块由 S Node HTTP 层调用。
"""

import json
import base64
import secrets
import socket
import threading
import time
import uuid
from typing import Callable, Dict, List, Optional

import numpy as np

from core.common import rand_bytes, sm3
from core.authorization import verify_session_credential
from core.did import make_user_did
from core.kdc import KDC
from core.sm9_engine import SM9Engine
from core.st_ticket import netperm_defaults
from mcp.claims_checker import ClaimsChecker
from mcp.mcp_agent import MCPAgent
from mcp.mcp_protocol import result_ok
from mcp.mcp_server import MCPServer
from mcp.user_signer import BiometricUserSigner
from 组网.device import Device
from 组网.relay import Relay
from 组网.tunnel import Tunnel
from 生物.simulated_bio_tee import SimulatedBioTEE
from 认证.kerberos_enhanced import (AS, TGS, Service, KerberosClient,
                                      KerberosRealm)

from v9plat import config as cfg
from v9plat.bio_adapter import (BiometricAdapter, BiometricModeError,
                                  subject_seed, synthetic_embeddings)
from v9plat.errors import (ApiError, E_ADMISSION_REQUIRED, E_BIO_BLOCKED,
                             E_BIO_NOT_ENROLLED, E_BIO_PROBE_REQUIRED,
                             E_BIO_VERIFY_FAILED, E_BIOMETRIC_MODE_UNAVAILABLE,
                             E_GRANT_REQUIRED, E_GRANT_REVOKED,
                             E_INVALID_REQUEST, E_MCP_NOT_INITIALIZED,
                             E_NONCE_REPLAY, E_NOT_AUTHENTICATED,
                             E_SESSION_NOT_FOUND, E_TOOL_NOT_PERMITTED,
                             E_TOOL_UNKNOWN, E_TUNNEL_REQUIRED,
                             E_TUNNEL_EXPIRED, E_RESOURCE_UNKNOWN,
                             E_DATA_LEVEL_DENIED, E_DATA_TICKET_REQUIRED,
                             E_TASK_AUTH_REQUIRED,
                             E_PLANNER_UNAVAILABLE,
                             MCP_ERR_TO_ERROR, api_error)
from v9plat.metrics import REGISTRY
from v9plat.stores import BaseStore, MemoryStore
from v9plat.tools_registry import build_default_registry
from v9plat.data_policy import (build_default_catalog, normalize_level,
                                  requires_data_ticket, within_clearance,
                                  ResourcePolicy)
from v9plat.task_auth import (new_task_authorization, task_digest,
                               verify_task_authorization)
from v9plat.planner import PlannerAdapter, PlannerError

# 会话状态机（沿用 V8 口径的公开子集）
ST_NEW = "NEW"
ST_ENROLLED = "ENROLLED"
ST_BIO_AUTHENTICATED = "BIO_AUTHENTICATED"
ST_AGENT_REGISTERED = "AGENT_REGISTERED"
ST_ADMITTED = "SESSION_CREDENTIAL_ISSUED"
ST_CLOSED = "CLOSED"

_STATE_ORDER = {ST_NEW: 0, ST_ENROLLED: 1, ST_BIO_AUTHENTICATED: 2,
                ST_AGENT_REGISTERED: 3, ST_ADMITTED: 4}


class _AuditBridge:
    """把 V8 AuditLogger.log 接口桥接到 DB SM3 哈希链（scope=node）。"""

    def __init__(self, db, node_id: str):
        self.db = db
        self.node_id = node_id

    def log(self, action: str, result: str, principal: str = "",
            ticket_id: Optional[str] = None, **extra):
        try:
            self.db.audit_append(scope="node", event_type=str(action),
                                 result=str(result), node_id=self.node_id,
                                 ticket_id=ticket_id or "",
                                 detail={"principal": principal,
                                         **(extra.get("extra") or {})})
        except Exception:
            pass


class _LazyToolMap:
    """按需解析工具名 → 包装函数；支持运行期注册新工具。"""

    def __init__(self, runtime: "ServerRuntime"):
        self._rt = runtime

    def __contains__(self, name) -> bool:
        return self._rt.registry.get(name) is not None

    def __getitem__(self, name) -> Callable:
        return self._rt._tool_wrapper(name)

    def get(self, name, default=None):
        if name in self:
            return self[name]
        return default


class Session:
    """单会话非敏感运行态。敏感材料一律不在本对象。"""

    def __init__(self, session_id: str, user_id: str, user_did: str,
                 fixture_subject_id: str, owner_node: str, trace_id: str,
                 human_clearance: str = "general"):
        self.session_id = session_id
        self.user_id = user_id
        self.user_did = user_did
        self.fixture_subject_id = fixture_subject_id
        self.owner_node = owner_node
        self.trace_id = trace_id
        self.human_clearance = normalize_level(human_clearance)
        self.state = ST_NEW
        self.created_at = time.time()
        self.expires_at = time.time() + cfg.SESSION_TOKEN_TTL
        self.token = ""
        self.device: Optional[Device] = None
        self.agent_did = ""
        self.admission_id = ""
        self.vaddr = ""
        self.session_credential: Optional[dict] = None
        self.tunnel: Optional[dict] = None
        self.parent_ticket_id = ""
        self.grant: Optional[dict] = None      # {grant_id, tools, expires_at, revoked}
        self.task_authorizations: Dict[str, dict] = {}
        self.active_task_auth_id = ""
        self.mcp_initialized = False
        self.last_probe: Optional[np.ndarray] = None   # image 模式签名探针缓存（内存）
        self.kerberos_client = None
        self.tgt_ticket_id = ""
        self.identity_ticket_id = ""
        self.lock = threading.RLock()

    @property
    def rank(self) -> int:
        return _STATE_ORDER.get(self.state, -1)


class ServerRuntime:
    """共享安全核心 + 多会话隔离。每 S Node 进程实例化一次。"""

    def __init__(self, node_id: str = "", store: Optional[BaseStore] = None,
                 db=None, biometric_mode: str = ""):
        self.node_id = node_id or cfg.NODE_ID or socket.gethostname()
        self.store = store or MemoryStore()
        self.db = db
        self.started_at = time.time()
        self.audit_bridge = _AuditBridge(db, self.node_id) if db is not None \
            else None
        audit = self.audit_bridge          # V8 组件接受的 logger 接口

        # ---- 共享安全核心（进程内唯一）----
        self.sm9 = SM9Engine()
        self.tee = SimulatedBioTEE(self.sm9)
        self.kerberos_realm = KerberosRealm(audit_logger=audit)
        self.kerberos_realm.register_service(cfg.KERBEROS_IDENTITY_SERVICE)
        self.kerberos_as = AS(self.kerberos_realm, self.tee)
        self.kerberos_tgs = TGS(self.kerberos_realm)
        self.kerberos_identity_service = Service(
            self.kerberos_realm, cfg.KERBEROS_IDENTITY_SERVICE)
        self.kdc = KDC(self.sm9, audit_logger=audit)
        self.relay = Relay(self.sm9, self.kdc,
                           relay_id=f"relay-{self.node_id[:12]}",
                           audit_logger=audit,
                           credential_ttl=cfg.SESSION_CREDENTIAL_TTL)
        # warrant（代理委托书）必须覆盖会话准入凭证的完整生命周期，否则长会话
        # 在 warrant 过期后 verify_session_credential 会被连累判失效。
        self.relay.setup_proxy(exp=time.time() + cfg.PROXY_WARRANT_TTL)
        self.registry = build_default_registry()
        self.resource_catalog = build_default_catalog()
        self.planner = PlannerAdapter(cfg.LLM_MODE, cfg.LLM_ENDPOINT,
                                      cfg.LLM_API_KEY, cfg.LLM_MODEL)
        self.registry.register(
            "node.info",
            lambda args, ctx: {"ok": True, "node_id": ctx.get("node_id", ""),
                               "simulated": True},
            "返回当前 S Node 标识")
        self.mcp = MCPServer(
            self.sm9, self.kdc.st, cfg.SERVICE_ID, kdc=self.kdc,
            claims_checker=ClaimsChecker(),       # 权限完全由 grant claims 驱动
            audit_logger=audit,
            tools=_LazyToolMap(self))
        if cfg.REQUIRE_REAL_CRYPTO and not self.sm9.is_real_gmalg():
            raise RuntimeError("REQUIRE_REAL_CRYPTO=1 but gmalg SM9 is unavailable")
        self.bio = BiometricAdapter(biometric_mode or
                                    (__import__("os").environ.get(
                                        "BIOMETRIC_MODE", "simulated")))
        self.sessions: Dict[str, Session] = {}
        self._mcp_ctx = threading.local()
        # 安全核心串行锁：SM9/gmalg 与 TEE Pipe 均非线程安全承诺，统一串行化
        self._sec_lock = threading.RLock()

        REGISTRY.gauge("v9_sessions_active", 0,
                       "active sessions on node")

    # ------------------------------------------------------------------
    # 工具包装
    # ------------------------------------------------------------------
    def _tool_wrapper(self, name: str) -> Callable:
        def fn(args: dict) -> dict:
            ctx = getattr(self._mcp_ctx, "ctx", {}) or {}
            return self.registry.get(name)(args, ctx)
        return fn

    def register_tool(self, name: str, fn: Callable, description: str = "",
                      input_schema: Optional[dict] = None,
                      data_level: str = "general",
                      actions: Optional[List[str]] = None,
                      default_resource: str = ""):
        resource_id = default_resource or f"tool:{name}"
        self.registry.register(name, fn, description, input_schema,
                               data_level=data_level, actions=actions,
                               default_resource=resource_id)
        if self.resource_catalog.get(resource_id) is None:
            self.resource_catalog.register(ResourcePolicy(
                resource_id, data_level, (name,), tuple(actions or ["read"])))

    # ------------------------------------------------------------------
    # 内部工具
    # ------------------------------------------------------------------
    def _session(self, session_id: str) -> Session:
        s = self.sessions.get(session_id)
        if s is None:
            raise api_error(E_SESSION_NOT_FOUND)
        if s.expires_at < time.time() or s.state == ST_CLOSED:
            self.sessions.pop(session_id, None)
            raise api_error(E_SESSION_NOT_FOUND, "session expired")
        return s

    def _require_auth(self, s: Session) -> None:
        if s.rank < _STATE_ORDER[ST_AGENT_REGISTERED] and \
                s.state != ST_BIO_AUTHENTICATED:
            raise api_error(E_NOT_AUTHENTICATED)

    def _netperm(self) -> dict:
        p = netperm_defaults()
        p["services"] = [cfg.SERVICE_ID, cfg.RELAY_SERVICE]
        p["bandwidth_mbps"] = 10.0
        return p

    def _audit(self, scope: str, event_type: str, result: str,
               s: Optional[Session] = None, ticket_id: str = "",
               detail: Optional[dict] = None) -> str:
        """写审计哈希链并返回 trace 关联的 scope 名。"""
        if self.db is None:
            return scope
        self.db.audit_append(scope=scope, event_type=event_type, result=result,
                             ticket_id=ticket_id,
                             trace_id=s.trace_id if s else "",
                             session_id=s.session_id if s else "",
                             node_id=self.node_id, detail=detail or {})
        return scope

    def _probe_provider(self, s: Session) -> Callable:
        """MCP 生物门控用户签名的探针提供者。"""
        def provide():
            if s.last_probe is not None:
                return s.last_probe
            return self.bio.sign_probe_simulated(s.fixture_subject_id)
        return provide

    # ------------------------------------------------------------------
    # 会话生命周期
    # ------------------------------------------------------------------
    def _clearance_for(self, user_id: str, user_did: str) -> str:
        """只从服务端策略读取人员等级，客户端输入不能提升权限。"""
        try:
            policy = json.loads(cfg.HUMAN_CLEARANCE_POLICY_JSON or "{}")
        except (TypeError, ValueError):
            policy = {}
        value = policy.get(user_did, policy.get(user_id, "general")) \
            if isinstance(policy, dict) else "general"
        try:
            return normalize_level(value)
        except ValueError:
            return "general"

    def create_session(self, user_id: str, fixture_subject_id: str = "") -> dict:
        uid = (user_id or "").strip()
        if not uid or len(uid) > 64 or not all(c.isalnum() or c in "-_."
                                               for c in uid):
            raise api_error(E_INVALID_REQUEST, "invalid user_id")
        sid = f"s-{secrets.token_hex(16)}"
        trace_id = f"t-{secrets.token_hex(8)}"
        fid = fixture_subject_id or uid
        user_did = make_user_did(uid)
        s = Session(sid, uid, user_did, fid, self.node_id, trace_id,
                    human_clearance=self._clearance_for(uid, user_did))
        self.sessions[sid] = s
        self.store.owner_set(sid, self.node_id, cfg.SESSION_TOKEN_TTL * 2)
        REGISTRY.counter("v9_sessions_created_total", "sessions created")
        self._session_gauge()
        self._audit(f"session:{sid}", "session.create", "success", s=s,
                    detail={"user_did": s.user_did})
        return {"ok": True, "session_id": sid, "trace_id": trace_id,
                "state": s.state, "owner_node": self.node_id}

    def _session_gauge(self):
        n = sum(1 for x in self.sessions.values() if x.state != ST_CLOSED)
        REGISTRY.gauge("v9_sessions_active", n,
                       "active sessions on node")

    def session_info(self, session_id: str) -> dict:
        s = self._session(session_id)
        with s.lock:
            info = {
                "ok": True,
                "session_id": s.session_id,
                "trace_id": s.trace_id,
                "state": s.state,
                "user_did": s.user_did,
                "human_clearance": s.human_clearance,
                "tgt_ticket_id": s.tgt_ticket_id or None,
                "identity_ticket_id": s.identity_ticket_id or None,
                "agent_did": s.agent_did or None,
                "admission_id": s.admission_id or None,
                "vaddr": s.vaddr or None,
                "parent_ticket_id": s.parent_ticket_id or None,
                "tunnel_id": (s.tunnel or {}).get("tunnel_id"),
                "grant_id": (s.grant or {}).get("grant_id"),
                "task_auth_id": s.active_task_auth_id or None,
                "grant_tools": (s.grant or {}).get("tools"),
                "mcp_initialized": s.mcp_initialized,
                "biometric_mode": self.bio.mode,
                "owner_node": s.owner_node,
                "created_at": s.created_at,
                "expires_at": s.expires_at,
                "simulated_components": [
                    "SimulatedBioTEE (interface-level, not hardware)",
                    "Direction-2 session credential handoff",
                    "MCP JSON-RPC tools/call (in-process)",
                    "Simulated P2P admission (not real NAT traversal)",
                ],
            }
        return info

    # ------------------------------------------------------------------
    # 方向一：生物注册 / 认证
    # ------------------------------------------------------------------
    def enroll(self, session_id: str, images_b64: Optional[List[str]] = None,
               fixture_subject_id: str = "") -> dict:
        s = self._session(session_id)
        fid = fixture_subject_id or s.fixture_subject_id
        t0 = time.time()
        try:
            if self.bio.mode == "image":
                if not images_b64:
                    raise api_error(E_BIO_PROBE_REQUIRED,
                                    "image mode requires enrollment images")
                embs = self.bio.embeddings_from_images(images_b64,
                                                       min_images=3)
            else:
                embs = self.bio.enrollment_embeddings_simulated(fid)
        except BiometricModeError as e:
            raise api_error(E_BIOMETRIC_MODE_UNAVAILABLE, str(e)) from e
        reg_ts = time.time()
        reg_msg = json.dumps({"user_id": s.user_id, "did": s.user_did,
                              "ts": reg_ts}, sort_keys=True).encode()
        with self._sec_lock:
            r = self.tee.enroll(s.user_did, embs, reg_msg)
            # register 内部经 verifier.verify 访问 TEE 子进程 pipe，必须与
            # enroll 在同一把 _sec_lock 内串行化，否则并发 bootstrap 会交错
            # pipe 流导致 UnpicklingError/EOFError。
            reg_ok = self.kerberos_as.register(
                s.user_did, s.user_id, r["registration_signature"],
                reg_ts) if r.get("ok") else False
        del embs                               # 特征用后即弃
        if not r.get("ok"):
            REGISTRY.counter("v9_bio_enroll_failed_total",
                             "bio enroll failures")
            raise api_error(E_BIO_NOT_ENROLLED, "enrollment rejected")
        if not reg_ok:
            raise api_error(E_BIO_NOT_ENROLLED,
                            "Kerberos identity registration rejected")
        s.fixture_subject_id = fid
        if s.rank < _STATE_ORDER[ST_ENROLLED]:
            s.state = ST_ENROLLED
        ms = round((time.time() - t0) * 1000.0, 2)
        REGISTRY.counter("v9_bio_enroll_success_total",
                         "bio enroll successes")
        self._audit(f"session:{s.session_id}", "biometric.enroll", "success",
                    s=s, detail={"mode": self.bio.mode, "ms": ms})
        if self.db is not None:
            self.db.upsert_user(s.user_did, s.user_id)
        return {"ok": True, "state": s.state, "mode": self.bio.mode,
                "kerberos_registered": True,
                "embedding_dimension": 512,
                "selected_stable_bits": 256,
                "enroll_ms": ms, "simulated": True}

    def verify_biometric(self, session_id: str,
                         images_b64: Optional[List[str]] = None,
                         fixture_subject_id: str = "",
                         wrong_probe: bool = False,
                         challenge: Optional[bytes] = None) -> dict:
        s = self._session(session_id)
        fid = fixture_subject_id or s.fixture_subject_id
        if self.bio.mode == "image":
            if not images_b64:
                raise api_error(E_BIO_PROBE_REQUIRED,
                                "image mode requires a probe image")
            try:
                probe = self.bio.probe_from_image(images_b64)
            except BiometricModeError as e:
                raise api_error(E_BIOMETRIC_MODE_UNAVAILABLE, str(e)) from e
        else:
            seed = subject_seed(fid)
            # capture7 仅用于负向测试（不同 capture 同身份仍可恢复，
            # 用错误身份种子构造不可恢复探针）
            probe = self.bio.auth_probe_simulated(fid) if not wrong_probe \
                else synthetic_embeddings(seed + 1, capture=5)[0]
        nonce = bytes(challenge) if challenge is not None \
            else rand_bytes(32, "as_nonce")
        ts = time.time()
        import base64 as _b64
        context = json.dumps({"did": s.user_did, "ts": ts,
                              "nonce": _b64.b64encode(nonce).decode("ascii")},
                             sort_keys=True).encode()
        t0 = time.time()
        with self._sec_lock:
            auth = self.tee.authenticate_and_sign(
                s.user_did, probe, context, nonce, ts, purpose="kerberos_as")
        ms = round((time.time() - t0) * 1000.0, 2)
        if not auth.get("ok"):
            err = auth.get("error", "")
            REGISTRY.counter("v9_bio_verify_failed_total",
                             "bio verify failures")
            self._audit(f"session:{s.session_id}", "auth.verify",
                        f"failed:{err}", s=s)
            if err == "blocked":
                raise api_error(E_BIO_BLOCKED)
            raise api_error(E_BIO_VERIFY_FAILED)
        as_t0 = time.perf_counter()
        with self._sec_lock:
            as_result = self.kerberos_as.authenticate(
                s.user_did, nonce, ts, auth["evidence"])
        as_ms = round((time.perf_counter() - as_t0) * 1000.0, 2)
        if not as_result.get("ok"):
            self._audit(f"session:{s.session_id}", "kerberos.as",
                        f"failed:{as_result.get('error', '')}", s=s)
            raise api_error(E_NOT_AUTHENTICATED,
                            f"Kerberos AS rejected: {as_result.get('error')}")
        krb_client = KerberosClient(s.user_did, self.tee)
        krb_client.store_tgt(as_result["tgt"])
        tgs_req = krb_client.build_tgs_req(
            cfg.KERBEROS_IDENTITY_SERVICE, time.time())
        tgs_t0 = time.perf_counter()
        with self._sec_lock:
            tgs_result = self.kerberos_tgs.grant_service_ticket(
                tgs_req["encrypted_tgt"], tgs_req["authenticator"],
                tgs_req["nonce"])
        tgs_ms = round((time.perf_counter() - tgs_t0) * 1000.0, 2)
        if not tgs_result.get("ok"):
            raise api_error(E_NOT_AUTHENTICATED,
                            f"Kerberos TGS rejected: {tgs_result.get('error')}")
        ap_t0 = time.perf_counter()
        ap_result = self.kerberos_identity_service.verify_ticket(
            tgs_result["st"], cfg.KERBEROS_IDENTITY_SERVICE)
        ap_ms = round((time.perf_counter() - ap_t0) * 1000.0, 2)
        if not ap_result.get("ok"):
            raise api_error(E_NOT_AUTHENTICATED,
                            f"Kerberos AP rejected: {ap_result.get('error')}")
        krb_client.store_st(tgs_result["st"])
        s.kerberos_client = krb_client
        s.tgt_ticket_id = as_result["tgt"]["ticket_id"]
        s.identity_ticket_id = tgs_result["st"]["ticket_id"]
        # image 模式缓存探针供后续 MCP 用户签名（仅内存、会话生命周期）
        if self.bio.mode == "image":
            s.last_probe = probe
        tgt_ticket_id = s.identity_ticket_id
        ctx = self.kdc.auth_context.issue(s.user_did, tgt_ticket_id,
                                          auth["evidence"]["evidence_id"])
        if not self.kdc.register_user_context(ctx):
            raise api_error(E_BIO_VERIFY_FAILED, "context handoff failed")
        s.state = ST_BIO_AUTHENTICATED
        token = secrets.token_urlsafe(32)
        s.token = token
        s.expires_at = time.time() + cfg.SESSION_TOKEN_TTL
        self.store.token_put(token, s.session_id, cfg.SESSION_TOKEN_TTL)
        REGISTRY.counter("v9_bio_verify_success_total",
                         "bio verify successes")
        self._audit(f"session:{s.session_id}", "auth.verify", "success", s=s,
                    ticket_id=tgt_ticket_id, detail={"mode": self.bio.mode,
                                                     "ms": ms})
        return {"ok": True, "state": s.state, "session_token": token,
                "token_type": "Bearer", "expires_in": int(cfg.SESSION_TOKEN_TTL),
                "biometric_gate_passed": True,
                "kerberos": {"tgt_ticket_id": s.tgt_ticket_id,
                             "identity_ticket_id": s.identity_ticket_id,
                             "integrity": "SM4-CBC+HMAC-SM3",
                             "as_ms": as_ms, "tgs_ms": tgs_ms,
                             "ap_ms": ap_ms},
                "authenticate_ms": ms, "simulated": True}

    def logout(self, session_id: str) -> dict:
        s = self.sessions.pop(session_id, None)
        if s is None:
            raise api_error(E_SESSION_NOT_FOUND)
        if s.token:
            self.store.token_delete(s.token)
        s.state = ST_CLOSED
        self._audit(f"session:{session_id}", "auth.logout", "success", s=s)
        self._session_gauge()
        return {"ok": True, "state": ST_CLOSED}

    # ------------------------------------------------------------------
    # 设备身份（方向二前置）
    # ------------------------------------------------------------------
    def register_device(self, session_id: str, label: str = "",
                        device_hint: str = "") -> dict:
        s = self._session(session_id)
        if s.state != ST_BIO_AUTHENTICATED and s.state != ST_AGENT_REGISTERED:
            raise api_error(E_NOT_AUTHENTICATED, "biometric verification first")
        with s.lock:
            if s.device is not None:
                return {"ok": True, "agent_did": s.agent_did,
                        "already_registered": True}
            device_id = device_hint or f"dev-{uuid.uuid4().hex[:16]}"
            dev = Device(device_id, s.user_did, self.sm9)
            with self._sec_lock:
                if not dev.enroll(self.kdc):
                    raise api_error(E_NOT_AUTHENTICATED,
                                    "device binding rejected")
                dev.obtain_authorization(self.kdc, self._netperm(),
                                         ttl=cfg.AUTH_TTL)
            s.device = dev
            s.agent_did = dev.did
            s.state = ST_AGENT_REGISTERED
        if self.db is not None:
            self.db.upsert_device(s.agent_did, s.user_did,
                                  label or device_id)
        self._audit(f"session:{s.session_id}", "device.register", "success",
                    s=s, detail={"agent_did": s.agent_did})
        return {"ok": True, "agent_did": s.agent_did, "device_id": device_id}

    def get_device(self, agent_did: str) -> dict:
        rec = self.db.get_device(agent_did) if self.db else None
        owner = self.kdc.owner_of(agent_did)
        enrolled = self.kdc.is_device_enrolled(agent_did)
        if rec is None and owner is None:
            raise api_error(("NOT_FOUND", "device not found", 404, False))
        return {"ok": True, "agent_did": agent_did, "bound_user_did": owner,
                "enrolled": enrolled, "label": (rec or {}).get("label", ""),
                "created_at": (rec or {}).get("created_at"),
                "revoked_at": (rec or {}).get("revoked_at")}

    # ------------------------------------------------------------------
    # P2P/ST 准入（模拟，S 端封装）
    # ------------------------------------------------------------------
    def request_admission(self, session_id: str) -> dict:
        s = self._session(session_id)
        if s.device is None:
            raise api_error(E_NOT_AUTHENTICATED, "register device first")
        with self._sec_lock:
            if s.admission_id and s.session_credential is not None and \
                    s.rank >= _STATE_ORDER[ST_ADMITTED]:
                return self._admission_result(s, cached=True)
            r1 = self.relay.begin_admission(s.device.admission_round1(),
                                            cfg.RELAY_SERVICE)
            if not r1.get("ok"):
                REGISTRY.counter("v9_admission_rejected_total",
                                 "admissions rejected")
                raise api_error(E_ADMISSION_REQUIRED,
                                r1.get("error", "admission_rejected"))
            r2 = s.device.admission_round2(r1["challenge_id"], r1["challenge"],
                                           r1["request_digest"])
            fin = self.relay.finish_admission(r1["challenge_id"],
                                              r1["challenge"], r2["sig"],
                                              r2["nonce"], r2["ts"],
                                              cfg.RELAY_SERVICE)
            if not fin.get("ok"):
                REGISTRY.counter("v9_admission_rejected_total",
                                 "admissions rejected")
                raise api_error(E_ADMISSION_REQUIRED,
                                fin.get("error", "admission_rejected"))
            verified = self.relay.verify_credential(fin["credential"])
        s.session_credential = fin["credential"]
        s.parent_ticket_id = fin["credential"]["parent_ticket_id"]
        s.vaddr = fin["vaddr"]
        s.admission_id = r1["challenge_id"]
        s.state = ST_ADMITTED
        REGISTRY.counter("v9_admission_issued_total",
                         "admissions issued")
        exp = float(s.session_credential.get("exp", time.time() + 1800))
        if self.db is not None:
            self.db.insert_ticket(s.parent_ticket_id, s.session_id,
                                  kind="session_credential", pair_id="",
                                  parent_ticket_id="", expires_at=exp,
                                  status="issued")
        self._audit(f"ticket:{s.parent_ticket_id}", "network.admission",
                    "success", s=s, ticket_id=s.parent_ticket_id,
                    detail={"vaddr": s.vaddr, "verified": bool(verified)})
        return self._admission_result(s)

    def _admission_result(self, s: Session, cached: bool = False) -> dict:
        return {"ok": True, "admission_id": s.admission_id,
                "vaddr": s.vaddr,
                "parent_ticket_id": s.parent_ticket_id,
                "state": s.state,
                "transport": "simulated-p2p-overlay (not real NAT traversal)",
                "cached": cached}

    # ------------------------------------------------------------------
    # P2P安全隧道：准入后执行SM9密钥协商并由SM4/HMAC-SM3保护帧
    # ------------------------------------------------------------------
    def request_tunnel(self, session_id: str) -> dict:
        s = self._session(session_id)
        if s.session_credential is None or not s.admission_id:
            raise api_error(E_ADMISSION_REQUIRED)
        if not verify_session_credential(
                self.sm9, s.session_credential,
                trusted_kdc_did=self.kdc.kdc_did):
            raise api_error(E_ADMISSION_REQUIRED,
                            "session admission credential invalid")
        if s.tunnel and s.tunnel.get("active"):
            return self._tunnel_result(s, cached=True)

        peer_did = self.relay.relay_did
        initiator = Tunnel(self.sm9, s.agent_did, peer_did)
        responder = Tunnel(self.sm9, peer_did, s.agent_did)
        t0 = time.perf_counter()
        with self._sec_lock:
            state, r_init = initiator.handshake_initiator()
            r_resp, key_responder = responder.handshake_responder(r_init)
            key_initiator = initiator.handshake_finish(state, r_resp)
        if key_initiator != key_responder:
            raise api_error(E_TUNNEL_REQUIRED, "SM9 key confirmation failed")
        tunnel_id = f"tun-{secrets.token_hex(12)}"
        exp = min(float(s.session_credential.get("exp", time.time())),
                  time.time() + cfg.TICKET_TTL)
        s.tunnel = {
            "tunnel_id": tunnel_id,
            "peer_did": peer_did,
            "active": True,
            "created_at": time.time(),
            "expires_at": exp,
            "key_fingerprint": sm3(key_initiator).hex()[:24],
            "initiator": initiator,
            "responder": responder,
            "next_seq": 1,
            "handshake_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        self._audit(f"tunnel:{tunnel_id}", "network.tunnel.establish",
                    "success", s=s, ticket_id=s.parent_ticket_id,
                    detail={"peer_did": peer_did,
                            "handshake_ms": s.tunnel["handshake_ms"],
                            "cipher": "SM9-KEX+SM4-CBC+HMAC-SM3"})
        return self._tunnel_result(s)

    def _active_tunnel(self, s: Session) -> dict:
        tunnel = s.tunnel
        if not tunnel or not tunnel.get("active"):
            raise api_error(E_TUNNEL_REQUIRED)
        if time.time() > float(tunnel.get("expires_at", 0)):
            tunnel["active"] = False
            raise api_error(E_TUNNEL_EXPIRED)
        if not verify_session_credential(
                self.sm9, s.session_credential,
                trusted_kdc_did=self.kdc.kdc_did):
            tunnel["active"] = False
            raise api_error(E_TUNNEL_EXPIRED,
                            "parent admission credential expired")
        return tunnel

    def _tunnel_result(self, s: Session, cached: bool = False) -> dict:
        t = self._active_tunnel(s)
        return {"ok": True, "tunnel_id": t["tunnel_id"],
                "peer_did": t["peer_did"], "active": True,
                "expires_at": t["expires_at"],
                "key_fingerprint": t["key_fingerprint"],
                "key_confirmation": True,
                "cipher_suite": "SM9-KEX+SM4-CBC+HMAC-SM3",
                "transport": "simulated-p2p-overlay",
                "handshake_ms": t["handshake_ms"], "cached": cached}

    def tunnel_frame(self, session_id: str, payload: bytes,
                     dst_vaddr: str = "10.200.0.254") -> dict:
        s = self._session(session_id)
        t = self._active_tunnel(s)
        if not isinstance(payload, (bytes, bytearray)) or len(payload) > 65536:
            raise api_error(E_INVALID_REQUEST,
                            "payload must be bytes and no larger than 64 KiB")
        seq = int(t["next_seq"])
        t0 = time.perf_counter()
        frame = t["initiator"].frame_encrypt(bytes(payload), dst_vaddr, seq)
        recv_addr, plain, recv_seq = t["responder"].frame_decrypt(frame)
        t["next_seq"] = seq + 1
        ms = round((time.perf_counter() - t0) * 1000.0, 3)
        ok_ = plain == bytes(payload) and recv_seq == seq
        self._audit(f"tunnel:{t['tunnel_id']}", "network.frame",
                    "success" if ok_ else "failed", s=s,
                    detail={"seq": seq, "plain_bytes": len(payload),
                            "frame_bytes": len(frame), "elapsed_ms": ms})
        return {"ok": ok_, "tunnel_id": t["tunnel_id"], "seq": seq,
                "dst_vaddr": recv_addr, "plain_bytes": len(payload),
                "frame_bytes": len(frame), "payload_digest": sm3(plain).hex(),
                "elapsed_ms": ms}

    def close_tunnel(self, session_id: str, tunnel_id: str) -> dict:
        s = self._session(session_id)
        t = self._active_tunnel(s)
        if t["tunnel_id"] != tunnel_id:
            raise api_error(("NOT_FOUND", "tunnel not found", 404, False))
        t["active"] = False
        self._audit(f"tunnel:{tunnel_id}", "network.tunnel.close",
                    "success", s=s)
        return {"ok": True, "tunnel_id": tunnel_id, "active": False}

    # ------------------------------------------------------------------
    # MCP grant（双票据授权链的持久授权记录）
    # ------------------------------------------------------------------
    def create_task_authorization(self, session_id: str, purpose: str,
                                  tools: Optional[List[str]] = None,
                                  resources: Optional[List[str]] = None,
                                  actions: Optional[List[str]] = None,
                                  max_data_level: str = "",
                                  ttl: Optional[float] = None,
                                  task_id: str = "") -> dict:
        """由生物门控人员私钥签发Human→Agent任务授权。"""
        s = self._session(session_id)
        self._active_tunnel(s)
        ttl = float(ttl) if ttl is not None else cfg.TASK_AUTH_TTL
        if not s.agent_did:
            raise api_error(E_NOT_AUTHENTICATED, "agent registration required")
        req_tools = list(dict.fromkeys(tools or
                                       ["system.status", "protected.echo"]))
        unknown = [t for t in req_tools if self.registry.get(t) is None]
        if unknown:
            raise api_error(E_TOOL_UNKNOWN, f"unknown tools: {unknown}")
        req_resources = list(dict.fromkeys(resources or [
            self.registry.meta(t)["x-default-resource"] for t in req_tools]))
        policies = []
        for rid in req_resources:
            policy = self.resource_catalog.get(rid)
            if policy is None:
                raise api_error(E_RESOURCE_UNKNOWN, details={"resource_id": rid})
            policies.append(policy)
        requested_level = normalize_level(max_data_level or max(
            (p.level for p in policies),
            key=lambda x: ("general", "important", "core").index(x)))
        if not within_clearance(requested_level, s.human_clearance):
            raise api_error(E_DATA_LEVEL_DENIED,
                            details={"requested": requested_level,
                                     "clearance": s.human_clearance})
        for p in policies:
            if not within_clearance(p.level, requested_level):
                raise api_error(E_DATA_LEVEL_DENIED,
                                details={"resource_id": p.resource_id,
                                         "resource_level": p.level,
                                         "task_max": requested_level})
            if not set(p.tools).intersection(req_tools):
                raise api_error(E_TOOL_NOT_PERMITTED,
                                "resource has no permitted tool in task")
        auth = new_task_authorization(
            s.user_did, s.agent_did, purpose, req_tools,
            actions or ["read"], req_resources, requested_level,
            ttl=max(1.0, min(float(ttl), cfg.TICKET_TTL)), task_id=task_id)
        probe = self._probe_provider(s)()
        with self._sec_lock:
            signed = self.tee.sign_digest_after_rep(
                s.user_did, probe, task_digest(auth))
        if not signed.get("ok"):
            raise api_error(E_TASK_AUTH_REQUIRED,
                            "biometric-gated human signature failed")
        auth["human_signature"] = signed["signature"].hex()
        if not verify_task_authorization(self.sm9, auth, s.user_did,
                                         s.agent_did):
            raise api_error(E_TASK_AUTH_REQUIRED,
                            "task authorization signature invalid")
        s.task_authorizations[auth["task_auth_id"]] = auth
        s.active_task_auth_id = auth["task_auth_id"]
        self._audit(f"task:{auth['task_id']}", "task.authorize", "success",
                    s=s, detail={
                        "task_auth_id": auth["task_auth_id"],
                        "human_did": s.user_did, "agent_did": s.agent_did,
                        "tools": req_tools, "resources": req_resources,
                        "max_data_level": requested_level})
        return {"ok": True, **auth}

    def _active_task_auth(self, s: Session, task_auth_id: str = "") -> dict:
        aid = task_auth_id or s.active_task_auth_id
        auth = s.task_authorizations.get(aid)
        if auth is None or not verify_task_authorization(
                self.sm9, auth, s.user_did, s.agent_did):
            raise api_error(E_TASK_AUTH_REQUIRED)
        return auth

    def plan_task(self, session_id: str, task_auth_id: str,
                  task_text: str, replay_candidate: Optional[dict] = None
                  ) -> dict:
        """LLM只提出候选调用；可信策略独立给出允许/拒绝决定。"""
        s = self._session(session_id)
        self._active_tunnel(s)
        auth = self._active_task_auth(s, task_auth_id)
        catalog = []
        for name in auth["tools"]:
            meta = self.registry.meta(name)
            if meta:
                catalog.append({
                    "name": meta["name"],
                    "description": meta.get("description", ""),
                    "inputSchema": meta.get("inputSchema", {}),
                    "resource_id": meta.get("x-default-resource", ""),
                })
        try:
            planned = self.planner.plan(task_text, catalog,
                                        replay_candidate=replay_candidate)
        except PlannerError as e:
            raise api_error(E_PLANNER_UNAVAILABLE, str(e)) from e
        c = planned["candidate"]
        resource = self.resource_catalog.get(c["resource_id"])
        reasons = []
        if c["tool"] not in auth["tools"]:
            reasons.append("tool_out_of_task")
        if c["action"] not in auth["actions"]:
            reasons.append("action_out_of_task")
        if c["resource_id"] not in auth["resources"]:
            reasons.append("resource_out_of_task")
        if resource is None:
            reasons.append("resource_unknown")
        elif c["tool"] not in resource.tools:
            reasons.append("tool_resource_mismatch")
        elif not within_clearance(resource.level, auth["max_data_level"]) or \
                not within_clearance(resource.level, s.human_clearance):
            reasons.append("data_level_denied")
        allowed = not reasons
        decision = "allow" if allowed else "deny"
        self._audit(f"task:{auth['task_id']}", "agent.plan", decision,
                    s=s, detail={
                        "task_auth_id": auth["task_auth_id"],
                        "llm_mode": planned["llm_mode"],
                        "model": planned["model"],
                        "prompt_hash": planned["prompt_hash"],
                        "output_hash": planned["output_hash"],
                        "candidate_tool": c["tool"],
                        "candidate_resource": c["resource_id"],
                        "reasons": reasons,
                        "planning_ms": planned["planning_ms"]})
        return {"ok": True, **planned, "policy_decision": decision,
                "allowed": allowed, "reasons": reasons,
                "task_id": auth["task_id"],
                "task_auth_id": auth["task_auth_id"]}

    def request_grant(self, session_id: str,
                      tools: Optional[List[str]] = None,
                      ttl: float = 0.0,
        task_auth_id: str = "") -> dict:
        s = self._session(session_id)
        if s.session_credential is None or not s.admission_id:
            raise api_error(E_ADMISSION_REQUIRED,
                            "network admission required before mcp grant")
        self._active_tunnel(s)
        auth = self._active_task_auth(s, task_auth_id)
        req_tools = [t for t in (tools or []) if t] or list(auth["tools"])
        unknown = [t for t in req_tools if t not in self.registry.names()]
        if unknown:
            raise api_error(E_TOOL_UNKNOWN, f"unknown tools: {unknown}",
                            details={"tools": unknown})
        if not set(req_tools).issubset(set(auth["tools"])):
            raise api_error(E_TOOL_NOT_PERMITTED,
                            "grant tools exceed human task authorization")
        claims = {
            "tools": req_tools, "actions": list(auth["actions"]),
            "resources": list(auth["resources"]),
            "max_data_level": auth["max_data_level"],
            "task_id": auth["task_id"],
            "task_auth_id": auth["task_auth_id"],
            "human_did": s.user_did, "agent_did": s.agent_did,
        }
        # 试签发验证整条授权链可用（票据即弃，不进入重放缓存）
        with self._sec_lock:
            access = self.kdc.issue_mcp_access(
                s.agent_did, s.user_did, s.session_credential, cfg.SERVICE_ID,
                self._netperm(), claims, require_data_ticket=False)
        if access is None:
            raise api_error(E_GRANT_REQUIRED, "dual st issuance denied")
        cred_exp = float(s.session_credential.get("exp", 0))
        expires_at = min(cred_exp, float(auth["expires_at"]),
                         time.time() + (ttl or cfg.TICKET_TTL)) \
            if cred_exp else time.time() + (ttl or cfg.TICKET_TTL)
        grant_id = f"g-{uuid.uuid4().hex[:20]}"
        s.grant = {"grant_id": grant_id, "tools": req_tools,
                   "actions": list(auth["actions"]),
                   "resources": list(auth["resources"]),
                   "max_data_level": auth["max_data_level"],
                   "task_id": auth["task_id"],
                   "task_auth_id": auth["task_auth_id"],
                   "expires_at": expires_at, "revoked": False}
        if self.db is not None:
            self.db.insert_grant(grant_id, s.session_id, claims, expires_at)
        self._audit(f"grant:{grant_id}", "mcp.grant", "success", s=s,
                    detail={"tools": req_tools,
                            "task_auth_id": auth["task_auth_id"],
                            "resources": auth["resources"],
                            "max_data_level": auth["max_data_level"],
                            "expires_at": expires_at})
        return {"ok": True, "grant_id": grant_id, "tools": req_tools,
                "actions": list(auth["actions"]),
                "resources": list(auth["resources"]),
                "max_data_level": auth["max_data_level"],
                "task_id": auth["task_id"],
                "task_auth_id": auth["task_auth_id"],
                "service": cfg.SERVICE_ID,
                "expires_at": expires_at}

    def get_grant(self, grant_id: str) -> dict:
        rec = self.db.get_grant(grant_id) if self.db else None
        for s in self.sessions.values():
            g = s.grant
            if g and g["grant_id"] == grant_id:
                return {"ok": True, "grant_id": grant_id,
                        "session_id": s.session_id, "tools": g["tools"],
                        "actions": g.get("actions", ["read"]),
                        "resources": g.get("resources", []),
                        "max_data_level": g.get("max_data_level", "general"),
                        "task_id": g.get("task_id", ""),
                        "task_auth_id": g.get("task_auth_id", ""),
                        "expires_at": g["expires_at"],
                        "revoked": bool(g["revoked"] or
                                        (rec or {}).get("revoked_at"))}
        if rec is None:
            raise api_error(("NOT_FOUND", "grant not found", 404, False))
        return {"ok": True, "grant_id": grant_id,
                "session_id": rec["session_id"],
                "claims_tools": rec["claims"].get("tools"),
                "expires_at": rec["expires_at"],
                "revoked": bool(rec["revoked_at"])}

    def revoke_grant(self, session_id: str, grant_id: str) -> dict:
        s = self._session(session_id)
        g = s.grant
        if not g or g["grant_id"] != grant_id:
            rec = self.db.get_grant(grant_id) if self.db else None
            if rec is None or rec["session_id"] != s.session_id:
                raise api_error(("NOT_FOUND", "grant not found", 404, False))
        if g:
            g["revoked"] = True
        if self.db is not None:
            self.db.revoke_grant(grant_id)
        self._audit(f"grant:{grant_id}", "mcp.grant.revoke", "success", s=s)
        return {"ok": True, "grant_id": grant_id, "revoked": True}

    def _active_grant(self, s: Session) -> dict:
        g = s.grant
        if not g:
            raise api_error(E_GRANT_REQUIRED)
        if g["revoked"]:
            raise api_error(E_GRANT_REVOKED)
        if g["expires_at"] < time.time():
            raise api_error(E_GRANT_REQUIRED, "grant expired")
        return g

    # ------------------------------------------------------------------
    # MCP JSON-RPC 入口（POST /mcp/v1 由 HTTP 层转到这里）
    # ------------------------------------------------------------------
    def mcp_handle(self, session_id: str, msg: dict) -> dict:
        s = self._session(session_id)
        method = msg.get("method", "")
        rpc_id = msg.get("id")

        if method == "initialize":
            s.mcp_initialized = True
            self._audit(f"session:{s.session_id}", "mcp.initialize",
                        "success", s=s)
            return {"jsonrpc": "2.0", "id": rpc_id,
                    "result": {"protocolVersion": cfg.MCP_PROTOCOL_VERSION,
                               "capabilities": {"tools": {"listChanged": True}},
                               "serverInfo": {
                                   "name": "sm9kerberos-v9-snode",
                                   "version": "9.0.0"},
                               "instructions":
                                   "All tool calls pass dual-ST four-step "
                                   "verification on the S side."}}

        if method == "notifications/initialized":
            s.mcp_initialized = True
            return {"jsonrpc": "2.0", "result": {"ok": True}, "id": None}

        if method == "tools/list":
            if not s.mcp_initialized:
                raise api_error(E_MCP_NOT_INITIALIZED)
            g = self._active_grant(s)
            metas = self.registry.list_meta(allowed=g["tools"])
            return {"jsonrpc": "2.0", "id": rpc_id,
                    "result": {"tools": metas}}

        if method == "tools/call":
            return self._mcp_tools_call(s, msg)

        raise api_error(E_INVALID_REQUEST, f"unknown method: {method}")

    def _mcp_tools_call(self, s: Session, msg: dict) -> dict:
        if not s.mcp_initialized:
            raise api_error(E_MCP_NOT_INITIALIZED)
        self._active_tunnel(s)
        params = msg.get("params") or {}
        name = params.get("name", "")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise api_error(E_INVALID_REQUEST, "arguments must be object")
        rpc_id = msg.get("id")
        trace_id = getattr(self._mcp_ctx, "trace_id", "") or \
            f"t-{secrets.token_hex(8)}"

        # JSON-RPC 层请求幂等/重放防线（同一会话同 req_id 只允许一次）
        if rpc_id is not None:
            rid_key = f"{rpc_id}"
            if not self.store.nonce_use(f"{s.session_id}:req", rid_key,
                                        cfg.NONCE_TTL):
                raise api_error(E_NONCE_REPLAY,
                                "duplicate jsonrpc request id")

        g = self._active_grant(s)
        task_auth = self._active_task_auth(s, g.get("task_auth_id", ""))
        if name not in self.registry.names():
            REGISTRY.counter("v9_mcp_unknown_tool_total",
                             "unknown tool calls")
            raise api_error(E_TOOL_UNKNOWN, details={"tool": name})
        if name not in g["tools"]:
            REGISTRY.counter("v9_mcp_perm_denied_total",
                             "permission denials")
            raise api_error(E_TOOL_NOT_PERMITTED, details={"tool": name})

        tool_meta = self.registry.meta(name) or {}
        resource_id = str(arguments.get("resource_id") or
                          tool_meta.get("x-default-resource", ""))
        resource = self.resource_catalog.get(resource_id)
        if resource is None:
            raise api_error(E_RESOURCE_UNKNOWN,
                            details={"resource_id": resource_id})
        if name not in resource.tools or resource_id not in g.get("resources", []):
            raise api_error(E_TOOL_NOT_PERMITTED,
                            "tool/resource outside delegated task",
                            details={"tool": name, "resource_id": resource_id})
        data_level = resource.level
        if not within_clearance(data_level, s.human_clearance) or \
                not within_clearance(data_level, g.get("max_data_level",
                                                       "general")):
            raise api_error(E_DATA_LEVEL_DENIED,
                            details={"resource_id": resource_id,
                                     "data_level": data_level,
                                     "clearance": s.human_clearance})
        if resource_id not in task_auth.get("resources", []) or \
                name not in task_auth.get("tools", []):
            raise api_error(E_TASK_AUTH_REQUIRED,
                            "call exceeds signed human task authorization")

        # image 模式：tools/call 必须携带新鲜生物探针
        probe_imgs = params.get("_probe_images_b64")
        if self.bio.mode == "image":
            if not probe_imgs:
                raise api_error(E_BIO_PROBE_REQUIRED)
            try:
                s.last_probe = self.bio.probe_from_image(probe_imgs[:1])
            except BiometricModeError as e:
                raise api_error(E_BIOMETRIC_MODE_UNAVAILABLE, str(e)) from e

        args_digest = sm3(json.dumps(arguments, ensure_ascii=False,
                                     sort_keys=True,
                                     separators=(",", ":")).encode()).hex()
        call_claims = {
            "tools": [name], "actions": ["read"],
            "resources": [resource_id], "data_level": data_level,
            "task_id": task_auth["task_id"],
            "task_auth_id": task_auth["task_auth_id"],
            "grant_id": g["grant_id"], "args_digest": args_digest,
        }
        cmd = {"tool": name, "action": "read", "args": arguments,
               "resource_id": resource_id, "data_level": data_level,
               "task_id": task_auth["task_id"],
               "task_auth_id": task_auth["task_auth_id"],
               "grant_id": g["grant_id"], "args_digest": args_digest}
        t0 = time.perf_counter()
        try:
            agent = MCPAgent(s.device.device_id, s.user_id, self.sm9,
                             self.kdc, user_did=s.user_did,
                             user_signer=BiometricUserSigner(
                                 self.tee, s.user_did,
                                 self._probe_provider(s)))
            with self._sec_lock:
                agent.obtain_tickets(
                    cfg.SERVICE_ID, self._netperm(), call_claims,
                    s.session_credential,
                    require_data_ticket=requires_data_ticket(data_level))
                msg_req, headers = agent.build_request(
                    cmd, ctx={"session": s.session_id,
                              "task_auth_id": task_auth["task_auth_id"],
                              "task_signature": task_auth["human_signature"],
                              "grant_id": g["grant_id"],
                              "tunnel_id": s.tunnel["tunnel_id"]})
                self._mcp_ctx.ctx = {
                    "node_id": self.node_id, "session_id": s.session_id,
                    "pair_id": agent.st_net.get("pair_id", ""),
                    "now": time.time(), "db": self.db,
                    "trace_id": trace_id}
                resp = self.mcp.handle_call(
                    msg_req, headers,
                    expected_policy={"data_level": data_level,
                                     "claims": call_claims})
        except RuntimeError as e:
            # obtain_tickets 拒绝（agent 未注册 / 绑定错 / 准入凭证失效）
            # 属于可预期的授权链失败，转结构化错误而非 500。
            raise api_error(E_ADMISSION_REQUIRED, str(e)) from e
        finally:
            self._mcp_ctx.ctx = None
        ms = round((time.perf_counter() - t0) * 1000.0, 2)

        if "error" in resp:
            err = resp["error"]
            spec = MCP_ERR_TO_ERROR.get(err.get("message", ""), None) or \
                ("INTERNAL_ERROR", "mcp verification failed", 500, True)
            stage = err.get("stage", "")
            code = spec[0]
            if stage in ("st_net", "st_data") and \
                    err.get("message") == "replay_detected":
                code = "NONCE_REPLAY"
            elif stage == "st_data" and \
                    err.get("message") == "data_ticket_required":
                code = E_DATA_TICKET_REQUIRED[0]
            elif stage in ("st_net", "st_data"):
                code = "TICKET_EXPIRED"
            elif stage == "perm":
                code = "TOOL_NOT_PERMITTED"
            elif stage == "binding":
                code = "TICKET_BINDING_MISMATCH"
            elif stage == "chain":
                code = "SIGNATURE_CHAIN_INVALID"
            REGISTRY.counter("v9_mcp_calls_rejected_total",
                             "mcp calls rejected")
            self._audit(f"session:{s.session_id}", "mcp.call",
                        f"rejected:{err.get('message')}", s=s)
            raise api_error((code, err.get("message", "rejected"), 403, False),
                            stage=stage)

        st_net_id = agent.st_net["ticket_id"]
        st_data_id = agent.st_data["ticket_id"] if agent.st_data else ""
        pair_id = agent.st_net.get("pair_id", "")
        REGISTRY.counter("v9_mcp_calls_ok_total", "successful mcp calls")
        REGISTRY.observe("v9_mcp_latency_seconds", ms / 1000.0,
                         "mcp call latency")
        if self.db is not None:
            now = time.time()
            self.db.insert_ticket(st_net_id, s.session_id,
                                  kind="st_net", pair_id=pair_id,
                                  parent_ticket_id=s.parent_ticket_id,
                                  expires_at=now + cfg.TICKET_TTL,
                                  status="consumed")
            if st_data_id:
                self.db.insert_ticket(st_data_id, s.session_id, kind="st_data",
                                      pair_id=pair_id,
                                      parent_ticket_id=s.parent_ticket_id,
                                      expires_at=now + cfg.TICKET_TTL,
                                      status="consumed")
            audit_ticket_id = st_data_id or st_net_id
            self._audit(f"ticket:{audit_ticket_id}", "mcp.call", "success",
                        s=s, ticket_id=audit_ticket_id,
                        detail={"tool": name, "resource_id": resource_id,
                                "data_level": data_level,
                                "task_id": task_auth["task_id"],
                                "task_auth_id": task_auth["task_auth_id"],
                                "grant_id": g["grant_id"],
                                "tunnel_id": s.tunnel["tunnel_id"],
                                "network_ticket_id": st_net_id,
                                "data_ticket_id": st_data_id or None,
                                "pair_id": pair_id, "ms": ms})
        result = resp.get("result", {})
        result["meta"] = {
            "request_id": rpc_id,
            "trace_id": trace_id,
            "ticket_id": st_data_id or st_net_id,
            "network_ticket_id": st_net_id,
            "data_ticket_id": st_data_id or None,
            "pair_id": pair_id,
            "task_id": task_auth["task_id"],
            "task_auth_id": task_auth["task_auth_id"],
            "grant_id": g["grant_id"],
            "resource_id": resource_id,
            "data_level": data_level,
            "tunnel_id": s.tunnel["tunnel_id"],
            "audit_chain_scope": f"ticket:{st_data_id or st_net_id}",
            "owner_node": self.node_id,
            "elapsed_ms": ms,
        }
        return result_ok(rpc_id, result)

    # ------------------------------------------------------------------
    # 高层编排
    # ------------------------------------------------------------------
    def bootstrap(self, session_id: str, images_b64=None,
                  fixture_subject_id: str = "", tools=None) -> dict:
        steps = []
        r = self.enroll(session_id, images_b64=images_b64,
                        fixture_subject_id=fixture_subject_id)
        steps.append({"step": "biometric.enroll", "ok": True,
                      "state": r["state"]})
        r = self.verify_biometric(session_id, images_b64=images_b64,
                                  fixture_subject_id=fixture_subject_id)
        token = r.pop("session_token", "")
        steps.append({"step": "auth.verify", "ok": True, "state": r["state"]})
        r = self.register_device(session_id)
        steps.append({"step": "devices.register", "ok": True,
                      "agent_did": r["agent_did"]})
        r = self.request_admission(session_id)
        steps.append({"step": "network.admission", "ok": True,
                      "admission_id": r["admission_id"]})
        r = self.request_tunnel(session_id)
        steps.append({"step": "network.tunnel", "ok": True,
                      "tunnel_id": r["tunnel_id"]})
        task = self.create_task_authorization(
            session_id, purpose="bootstrap delegated MCP task",
            tools=tools or ["system.status", "protected.echo"])
        steps.append({"step": "task.authorize", "ok": True,
                      "task_auth_id": task["task_auth_id"]})
        r = self.request_grant(session_id, tools=tools,
                               task_auth_id=task["task_auth_id"])
        steps.append({"step": "mcp.grant", "ok": True,
                      "grant_id": r["grant_id"]})
        info = self.session_info(session_id)
        return {"ok": True, "steps": steps, "session_token": token,
                "token_type": "Bearer",
                "expires_in": int(cfg.SESSION_TOKEN_TTL),
                "summary": {k: info[k] for k in
                            ("session_id", "trace_id", "user_did",
                             "agent_did", "admission_id", "vaddr",
                             "parent_ticket_id", "tunnel_id", "task_auth_id",
                             "grant_id", "grant_tools",
                             "owner_node")}}

    # ------------------------------------------------------------------
    # 审计查询
    # ------------------------------------------------------------------
    def audit_events(self, session_id: str = "", ticket_id: str = "",
                     limit: int = 200) -> list:
        if self.db is None:
            return []
        return self.db.audit_query(session_id=session_id, ticket_id=ticket_id,
                                   limit=min(max(limit, 1), 500))

    def audit_chain(self, ticket_id: str) -> dict:
        if self.db is None:
            raise api_error(("NOT_FOUND", "audit unavailable", 404, False))
        scope = f"ticket:{ticket_id}"
        events = [e for e in self.db.audit_query(limit=100000)
                  if e["scope"] == scope or e["ticket_id"] == ticket_id]
        v = self.db.audit_verify_chain(scope)
        return {"ok": True, "ticket_id": ticket_id, "events": events,
                "chain": v}

    # ------------------------------------------------------------------
    # 节点状态
    # ------------------------------------------------------------------
    def health(self) -> dict:
        return {"ok": True, "status": "healthy", "node_id": self.node_id}

    def ready(self) -> dict:
        tee_alive = self.tee._proc.is_alive()
        return {"ok": tee_alive, "status": "ready" if tee_alive else "tee_down",
                "node_id": self.node_id,
                "store": type(self.store).__name__,
                "db": "postgres" if getattr(self, "_pg", False) else
                      ("sqlite/memory" if self.db else "none")}

    def shutdown(self):
        self.tee.stop()

    # 指标快照推送（心跳线程调用）
    def metrics_snapshot(self) -> dict:
        snap = REGISTRY.snapshot()
        snap["_extra"] = {"sessions": len(self.sessions),
                          "uptime_s": round(time.time() - self.started_at, 1)}
        return snap
