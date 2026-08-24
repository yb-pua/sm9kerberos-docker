"""ServerRuntime：每个 S Node 进程一份的共享安全运行时（V9 核心约束）。

与 V8 的关键差异：
- V8 每个浏览器会话独立创建 SM9Engine/SimulatedBioTEE/KDC/Relay；
- V9 每个 S Node 容器只有一套进程级共享运行时，多用户/多会话在此之上
  以轻量 Session 状态实现隔离；敏感材料仍只存在于 SimulatedBioTEE
  子进程内存。

C 端（终端 + SDK）不接触任何安全核心：本模块由 S Node HTTP 层调用。
"""

import json
import secrets
import socket
import threading
import time
import uuid
from typing import Callable, Dict, List, Optional

import numpy as np

from core.common import rand_bytes, sm3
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
from 生物.simulated_bio_tee import SimulatedBioTEE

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
                             E_TOOL_UNKNOWN, MCP_ERR_TO_ERROR, api_error)
from v9plat.metrics import REGISTRY
from v9plat.stores import BaseStore, MemoryStore
from v9plat.tools_registry import build_default_registry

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
            ticket_id: Optional[str] = None):
        try:
            self.db.audit_append(scope="node", event_type=str(action),
                                 result=str(result), node_id=self.node_id,
                                 ticket_id=ticket_id or "",
                                 detail={"principal": principal})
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
                 fixture_subject_id: str, owner_node: str, trace_id: str):
        self.session_id = session_id
        self.user_id = user_id
        self.user_did = user_did
        self.fixture_subject_id = fixture_subject_id
        self.owner_node = owner_node
        self.trace_id = trace_id
        self.state = ST_NEW
        self.created_at = time.time()
        self.expires_at = time.time() + cfg.SESSION_TOKEN_TTL
        self.token = ""
        self.device: Optional[Device] = None
        self.agent_did = ""
        self.admission_id = ""
        self.vaddr = ""
        self.session_credential: Optional[dict] = None
        self.parent_ticket_id = ""
        self.grant: Optional[dict] = None      # {grant_id, tools, expires_at, revoked}
        self.mcp_initialized = False
        self.last_probe: Optional[np.ndarray] = None   # image 模式签名探针缓存（内存）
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
        self.kdc = KDC(self.sm9, audit_logger=audit)
        self.relay = Relay(self.sm9, self.kdc,
                           relay_id=f"relay-{self.node_id[:12]}",
                           audit_logger=audit,
                           credential_ttl=cfg.SESSION_CREDENTIAL_TTL)
        self.relay.setup_proxy()
        self.registry = build_default_registry()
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
                      input_schema: Optional[dict] = None):
        self.registry.register(name, fn, description, input_schema)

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
    def create_session(self, user_id: str, fixture_subject_id: str = "") -> dict:
        uid = (user_id or "").strip()
        if not uid or len(uid) > 64 or not all(c.isalnum() or c in "-_."
                                               for c in uid):
            raise api_error(E_INVALID_REQUEST, "invalid user_id")
        sid = f"s-{secrets.token_hex(16)}"
        trace_id = f"t-{secrets.token_hex(8)}"
        fid = fixture_subject_id or uid
        s = Session(sid, uid, make_user_did(uid), fid, self.node_id, trace_id)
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
                "agent_did": s.agent_did or None,
                "admission_id": s.admission_id or None,
                "vaddr": s.vaddr or None,
                "parent_ticket_id": s.parent_ticket_id or None,
                "grant_id": (s.grant or {}).get("grant_id"),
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
        reg_msg = f"reg:{s.user_did}".encode()
        with self._sec_lock:
            r = self.tee.enroll(s.user_did, embs, reg_msg)
        del embs                               # 特征用后即弃
        if not r.get("ok"):
            REGISTRY.counter("v9_bio_enroll_failed_total",
                             "bio enroll failures")
            raise api_error(E_BIO_NOT_ENROLLED, "enrollment rejected")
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
                "embedding_dimension": 512,
                "selected_stable_bits": 256,
                "enroll_ms": ms, "simulated": True}

    def verify_biometric(self, session_id: str,
                         images_b64: Optional[List[str]] = None,
                         fixture_subject_id: str = "",
                         wrong_probe: bool = False) -> dict:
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
        nonce = rand_bytes(16, "as_nonce")
        ts = time.time()
        context = json.dumps({"did": s.user_did, "ts": ts,
                              "nonce": nonce.hex()}, sort_keys=True).encode()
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
        # image 模式缓存探针供后续 MCP 用户签名（仅内存、会话生命周期）
        if self.bio.mode == "image":
            s.last_probe = probe
        tgt_ticket_id = nonce.hex()[:16]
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
    # MCP grant（双票据授权链的持久授权记录）
    # ------------------------------------------------------------------
    def request_grant(self, session_id: str,
                      tools: Optional[List[str]] = None,
                      ttl: float = 0.0) -> dict:
        s = self._session(session_id)
        if s.session_credential is None or \
                s.rank < _STATE_ORDER[ST_ADMITTED]:
            raise api_error(E_ADMISSION_REQUIRED,
                            "network admission required before mcp grant")
        req_tools = [t for t in (tools or []) if t] or self.registry.names()
        unknown = [t for t in req_tools if t not in self.registry.names()]
        if unknown:
            raise api_error(E_TOOL_UNKNOWN, f"unknown tools: {unknown}",
                            details={"tools": unknown})
        claims = {"tools": req_tools, "actions": ["read"]}
        # 试签发验证整条授权链可用（票据即弃，不进入重放缓存）
        with self._sec_lock:
            access = self.kdc.issue_dual_access(
                s.agent_did, s.user_did, s.session_credential, cfg.SERVICE_ID,
                self._netperm(), claims)
        if access is None:
            raise api_error(E_GRANT_REQUIRED, "dual st issuance denied")
        cred_exp = float(s.session_credential.get("exp", 0))
        expires_at = min(cred_exp, time.time() + (ttl or cfg.TICKET_TTL)) \
            if cred_exp else time.time() + (ttl or cfg.TICKET_TTL)
        grant_id = f"g-{uuid.uuid4().hex[:20]}"
        s.grant = {"grant_id": grant_id, "tools": req_tools,
                   "expires_at": expires_at, "revoked": False}
        if self.db is not None:
            self.db.insert_grant(grant_id, s.session_id, claims, expires_at)
        self._audit(f"grant:{grant_id}", "mcp.grant", "success", s=s,
                    detail={"tools": req_tools, "expires_at": expires_at})
        return {"ok": True, "grant_id": grant_id, "tools": req_tools,
                "actions": ["read"], "service": cfg.SERVICE_ID,
                "expires_at": expires_at}

    def get_grant(self, grant_id: str) -> dict:
        rec = self.db.get_grant(grant_id) if self.db else None
        for s in self.sessions.values():
            g = s.grant
            if g and g["grant_id"] == grant_id:
                return {"ok": True, "grant_id": grant_id,
                        "session_id": s.session_id, "tools": g["tools"],
                        "actions": ["read"],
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
        if name not in self.registry.names():
            REGISTRY.counter("v9_mcp_unknown_tool_total",
                             "unknown tool calls")
            raise api_error(E_TOOL_UNKNOWN, details={"tool": name})
        if name not in g["tools"]:
            REGISTRY.counter("v9_mcp_perm_denied_total",
                             "permission denials")
            raise api_error(E_TOOL_NOT_PERMITTED, details={"tool": name})

        # image 模式：tools/call 必须携带新鲜生物探针
        probe_imgs = params.get("_probe_images_b64")
        if self.bio.mode == "image":
            if not probe_imgs:
                raise api_error(E_BIO_PROBE_REQUIRED)
            try:
                s.last_probe = self.bio.probe_from_image(probe_imgs[:1])
            except BiometricModeError as e:
                raise api_error(E_BIOMETRIC_MODE_UNAVAILABLE, str(e)) from e

        cmd = {"tool": name, "action": "read", "args": arguments}
        t0 = time.perf_counter()
        try:
            agent = MCPAgent(s.device.device_id, s.user_id, self.sm9,
                             self.kdc, user_did=s.user_did,
                             user_signer=BiometricUserSigner(
                                 self.tee, s.user_did,
                                 self._probe_provider(s)))
            with self._sec_lock:
                agent.obtain_tickets(cfg.SERVICE_ID, self._netperm(),
                                     {"tools": g["tools"], "actions": ["read"]},
                                     s.session_credential)
                msg_req, headers = agent.build_request(cmd)
                self._mcp_ctx.ctx = {
                    "node_id": self.node_id, "session_id": s.session_id,
                    "pair_id": agent.st_net.get("pair_id", ""),
                    "now": time.time(), "db": self.db,
                    "trace_id": trace_id}
                resp = self.mcp.handle_call(msg_req, headers)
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

        st_data_id = agent.st_data["ticket_id"]
        pair_id = agent.st_net.get("pair_id", "")
        REGISTRY.counter("v9_mcp_calls_ok_total", "successful mcp calls")
        REGISTRY.observe("v9_mcp_latency_seconds", ms / 1000.0,
                         "mcp call latency")
        if self.db is not None:
            now = time.time()
            self.db.insert_ticket(agent.st_net["ticket_id"], s.session_id,
                                  kind="st_net", pair_id=pair_id,
                                  parent_ticket_id=s.parent_ticket_id,
                                  expires_at=now + cfg.TICKET_TTL,
                                  status="consumed")
            self.db.insert_ticket(st_data_id, s.session_id, kind="st_data",
                                  pair_id=pair_id,
                                  parent_ticket_id=s.parent_ticket_id,
                                  expires_at=now + cfg.TICKET_TTL,
                                  status="consumed")
            self._audit(f"ticket:{st_data_id}", "mcp.call", "success", s=s,
                        ticket_id=st_data_id,
                        detail={"tool": name, "pair_id": pair_id, "ms": ms})
        result = resp.get("result", {})
        result["meta"] = {
            "request_id": rpc_id,
            "trace_id": trace_id,
            "ticket_id": st_data_id,
            "pair_id": pair_id,
            "audit_chain_scope": f"ticket:{st_data_id}",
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
        r = self.request_grant(session_id, tools=tools)
        steps.append({"step": "mcp.grant", "ok": True,
                      "grant_id": r["grant_id"]})
        info = self.session_info(session_id)
        return {"ok": True, "steps": steps, "session_token": token,
                "token_type": "Bearer",
                "expires_in": int(cfg.SESSION_TOKEN_TTL),
                "summary": {k: info[k] for k in
                            ("session_id", "trace_id", "user_did",
                             "agent_did", "admission_id", "vaddr",
                             "parent_ticket_id", "grant_id", "grant_tools",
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
