"""S Node HTTP 应用：把 ServerRuntime 暴露为 /api/v1 REST + /mcp/v1。

单 S 直连模式（无 Gateway）与经 Gateway 转发模式使用同一套路由；
S Node 仅在内部网络暴露，公网入口是 Gateway。
"""

import time

from v9plat import config as cfg
from v9plat.api import App, Request, ok
from v9plat.errors import (E_CHALLENGE_INVALID, E_INVALID_REQUEST,
                             E_NOT_AUTHENTICATED, E_SESSION_NOT_FOUND,
                             api_error)
from v9plat.metrics import REGISTRY
from v9plat.runtime import ServerRuntime


def _images_from(body: dict) -> list:
    imgs = body.get("images_b64") or []
    if not isinstance(imgs, list) or len(imgs) > 5:
        raise api_error(E_INVALID_REQUEST,
                        "images_b64 must be a list of 1..5 base64 images")
    return imgs


def build_snode_app(rt: ServerRuntime) -> App:
    app = App("s-node")

    def rate_ok(ip: str) -> bool:
        return rt.store.rate_hit(f"ip:{ip}", cfg.RATE_LIMIT_WINDOW,
                                 cfg.RATE_LIMIT_MAX)
    app.rate_limiter = rate_ok

    # ------------------------------------------------------------------
    # 会话解析：Bearer token 优先，其次 X-Session-ID
    # ------------------------------------------------------------------
    def resolve(req: Request, required: bool = True,
                authenticated: bool = False):
        sid = ""
        if req.bearer_token:
            # 携带 Bearer 时必须有效——禁止静默回退到裸 session id
            sid = rt.store.token_get(req.bearer_token) or ""
            if not sid:
                raise api_error(E_NOT_AUTHENTICATED,
                                "invalid or expired bearer token")
            if req.session_id and req.session_id != sid:
                raise api_error(E_NOT_AUTHENTICATED,
                                "bearer token/session mismatch")
        if not sid and authenticated:
            raise api_error(E_NOT_AUTHENTICATED,
                            "Bearer token required for this operation")
        if not sid and req.session_id:
            sid = req.session_id
        if not sid:
            if required:
                raise api_error(E_SESSION_NOT_FOUND, "missing session id")
            return None
        s = rt.sessions.get(sid)
        if s is None or s.expires_at < time.time():
            if required:
                raise api_error(E_SESSION_NOT_FOUND)
            return None
        req.trace_session = s
        return s

    def idem_wrap(key: str, fn):
        """Idempotency-Key 结果缓存（仅成功响应缓存）。"""
        if not key:
            return fn()
        cached = rt.store.idem_get(key)
        if cached is not None:
            import json as _j
            return _j.loads(cached)
        out = fn()
        if isinstance(out, dict) and out.get("ok"):
            import json as _j
            rt.store.idem_put(key, _j.dumps(out), cfg.IDEMPOTENCY_TTL)
        return out

    # ------------------------------------------------------------------
    # 系统
    # ------------------------------------------------------------------
    @app.get("/healthz")
    def healthz(req):
        return ok(status="healthy", node_id=rt.node_id)

    @app.get("/readyz")
    def readyz(req):
        return rt.ready()

    @app.get("/metrics")
    def metrics(req):
        from v9plat.api import TextResponse
        return TextResponse(REGISTRY.render())

    @app.get("/api/v1/system/capabilities")
    def capabilities(req):
        return ok(node_id=rt.node_id, api_version=cfg.API_VERSION,
                  mcp_protocol_version=cfg.MCP_PROTOCOL_VERSION,
                  service_id=cfg.SERVICE_ID,
                  biometric=rt.bio.capabilities(),
                  simulated_components=[
                      "SimulatedBioTEE (interface-level)",
                      "simulated P2P admission",
                      "MCP dual-ST authorization chain"])

    @app.get("/api/v1/system/topology")
    def topology(req):
        nodes = rt.store.nodes()
        return ok(mode="single-direct" if len(nodes) <= 1 else "multi-node",
                  gateway=None, nodes=list(nodes.values()))

    @app.get("/api/v1/system/nodes")
    def nodes(req):
        return ok(nodes=list(rt.store.nodes().values()))

    @app.get("/api/v1/system/metrics-summary")
    def metrics_summary(req):
        snap = rt.metrics_snapshot()
        snap["http"] = {"requests": REGISTRY.snapshot()["counters"].get(
            "v9_http_requests_total", 0)}
        return ok(metrics=snap)

    # ------------------------------------------------------------------
    # 会话 / 认证 / 生物门控
    # ------------------------------------------------------------------
    @app.post("/api/v1/sessions")       # 辅助接口（SDK createSession）
    def create_session(req):
        b = req.json()
        return ok(**{k: v for k, v in rt.create_session(
            b.get("user_id", ""), b.get("fixture_subject_id", "")).items()})

    @app.post("/api/v1/auth/challenges")
    def auth_challenges(req):
        b = req.json()
        s = resolve(req)
        import secrets as _secrets
        cid = f"c-{_secrets.token_hex(16)}"
        nonce = _secrets.token_bytes(32)
        rt.store.challenge_put(cid, {"session_id": s.session_id,
                                     "nonce": nonce.hex()},
                               cfg.CHALLENGE_TTL)
        return ok(challenge_id=cid, session_id=s.session_id,
                  challenge=nonce.hex(),
                  expires_in=int(cfg.CHALLENGE_TTL))

    @app.post("/api/v1/biometric/enroll")
    def biometric_enroll(req):
        b = req.json()
        s = resolve(req)
        r = rt.enroll(s.session_id, images_b64=_images_from(b),
                      fixture_subject_id=b.get("fixture_subject_id", ""))
        return ok(**r)

    @app.post("/api/v1/auth/verify")
    def auth_verify(req):
        b = req.json()
        s = resolve(req)
        chal = b.get("challenge_id", "")
        if chal:
            data = rt.store.challenge_take(chal)
            if data is None:
                raise api_error(E_CHALLENGE_INVALID)
            if data.get("session_id") != s.session_id:
                raise api_error(E_CHALLENGE_INVALID,
                                "challenge bound to another session")
            challenge = bytes.fromhex(data["nonce"])
        else:
            challenge = None
        r = rt.verify_biometric(s.session_id, images_b64=_images_from(b),
                                fixture_subject_id=b.get(
                                    "fixture_subject_id", ""),
                                challenge=challenge)
        return ok(**r)

    @app.post("/api/v1/auth/logout")
    def auth_logout(req):
        s = resolve(req, authenticated=True)
        return ok(**rt.logout(s.session_id))

    @app.get("/api/v1/auth/sessions/{session_id}")
    def auth_session(req):
        s = resolve(req, authenticated=True)
        if s.session_id != req.params["session_id"]:
            raise api_error(E_SESSION_NOT_FOUND)
        info = rt.session_info(s.session_id)
        return ok(**info)

    # ------------------------------------------------------------------
    # 设备身份
    # ------------------------------------------------------------------
    @app.post("/api/v1/devices/register")
    def devices_register(req):
        b = req.json()
        s = resolve(req, authenticated=True)

        def run():
            return rt.register_device(s.session_id, label=b.get("label", ""),
                                      device_hint=b.get("device_hint", ""))
        return ok(**idem_wrap(req.idempotency_key, run))

    @app.get("/api/v1/devices/{agent_did}")
    def devices_get(req):
        resolve(req, authenticated=True)
        return ok(**rt.get_device(req.params["agent_did"]))

    # ------------------------------------------------------------------
    # P2P/ST 准入（模拟）
    # ------------------------------------------------------------------
    @app.post("/api/v1/network/admissions")
    def admissions_create(req):
        s = resolve(req, authenticated=True)

        def run():
            return rt.request_admission(s.session_id)
        return ok(**idem_wrap(req.idempotency_key, run))

    @app.get("/api/v1/network/admissions/{admission_id}")
    def admissions_get(req):
        s = resolve(req, authenticated=True)
        if s.admission_id != req.params["admission_id"]:
            raise api_error(("NOT_FOUND", "admission not found", 404, False))
        return ok(admission_id=s.admission_id, vaddr=s.vaddr,
                  parent_ticket_id=s.parent_ticket_id,
                  transport="simulated-p2p-overlay (not real NAT traversal)")

    @app.get("/api/v1/network/topology")
    def network_topology(req):
        s = resolve(req, authenticated=True)
        return ok(transport="simulated-p2p-overlay (not real NAT traversal)",
                  relay=f"relay-{rt.node_id[:12]}",
                  self_vaddr=s.vaddr if s else None,
                  admission_id=s.admission_id if s else None)

    @app.post("/api/v1/network/tunnels")
    def tunnels_create(req):
        s = resolve(req, authenticated=True)
        return ok(**idem_wrap(req.idempotency_key,
                              lambda: rt.request_tunnel(s.session_id)))

    @app.get("/api/v1/network/tunnels/{tunnel_id}")
    def tunnels_get(req):
        s = resolve(req, authenticated=True)
        out = rt._tunnel_result(s)
        if out["tunnel_id"] != req.params["tunnel_id"]:
            raise api_error(("NOT_FOUND", "tunnel not found", 404, False))
        return ok(**out)

    @app.post("/api/v1/network/tunnels/{tunnel_id}/frames")
    def tunnel_frames(req):
        import base64 as _b64
        s = resolve(req, authenticated=True)
        if not s.tunnel or s.tunnel.get("tunnel_id") != req.params["tunnel_id"]:
            raise api_error(("NOT_FOUND", "tunnel not found", 404, False))
        b = req.json()
        try:
            payload = _b64.b64decode(b["payload_b64"], validate=True)
        except Exception as e:
            raise api_error(E_INVALID_REQUEST, "invalid payload_b64") from e
        return ok(**rt.tunnel_frame(s.session_id, payload,
                                    b.get("dst_vaddr", "10.200.0.254")))

    @app.post("/api/v1/network/tunnels/{tunnel_id}/close")
    def tunnels_close(req):
        s = resolve(req, authenticated=True)
        return ok(**rt.close_tunnel(s.session_id, req.params["tunnel_id"]))

    # ------------------------------------------------------------------
    # Human→Agent任务授权与资源目录
    # ------------------------------------------------------------------
    @app.get("/api/v1/resources")
    def resources_list(req):
        resolve(req, authenticated=True)
        return ok(resources=rt.resource_catalog.list())

    @app.post("/api/v1/tasks/authorizations")
    def task_authorizations(req):
        b = req.json()
        s = resolve(req, authenticated=True)
        return ok(**rt.create_task_authorization(
            s.session_id, purpose=b.get("purpose", ""),
            tools=b.get("tools"), resources=b.get("resources"),
            actions=b.get("actions"),
            max_data_level=b.get("max_data_level", ""),
            ttl=float(b.get("ttl") or 600), task_id=b.get("task_id", "")))

    @app.get("/api/v1/tasks/authorizations/{task_auth_id}")
    def task_authorizations_get(req):
        s = resolve(req, authenticated=True)
        auth = s.task_authorizations.get(req.params["task_auth_id"])
        if auth is None:
            raise api_error(("NOT_FOUND", "task authorization not found",
                             404, False))
        return ok(**auth)

    @app.post("/api/v1/tasks/authorizations/{task_auth_id}/plan")
    def task_plan(req):
        b = req.json()
        s = resolve(req, authenticated=True)
        return ok(**rt.plan_task(
            s.session_id, req.params["task_auth_id"],
            b.get("task_text", ""),
            replay_candidate=b.get("replay_candidate")))

    # ------------------------------------------------------------------
    # MCP 授权
    # ------------------------------------------------------------------
    @app.post("/api/v1/mcp/grants")
    def mcp_grants(req):
        b = req.json()
        s = resolve(req, authenticated=True)

        def run():
            return rt.request_grant(s.session_id, tools=b.get("tools"),
                                    ttl=float(b.get("ttl") or 0),
                                    task_auth_id=b.get("task_auth_id", ""))
        return ok(**idem_wrap(req.idempotency_key, run))

    @app.get("/api/v1/mcp/grants/{grant_id}")
    def mcp_grants_get(req):
        s = resolve(req, authenticated=True)
        grant = rt.get_grant(req.params["grant_id"])
        if grant.get("session_id") != s.session_id:
            raise api_error(("NOT_FOUND", "grant not found", 404, False))
        return ok(**grant)

    @app.post("/api/v1/mcp/grants/{grant_id}/revoke")
    def mcp_grants_revoke(req):
        s = resolve(req, authenticated=True)
        return ok(**rt.revoke_grant(s.session_id, req.params["grant_id"]))

    # ------------------------------------------------------------------
    # 审计
    # ------------------------------------------------------------------
    @app.get("/api/v1/audit/events")
    def audit_events(req):
        s = resolve(req, authenticated=True)
        limit = int(req.query.get("limit", "200"))
        requested_sid = req.query.get("session_id", "")
        if requested_sid and requested_sid != s.session_id:
            raise api_error(("NOT_FOUND", "audit events not found", 404, False))
        events = rt.audit_events(
            session_id=s.session_id,
            ticket_id=req.query.get("ticket_id", ""), limit=limit)
        return ok(events=events, count=len(events))

    @app.get("/api/v1/audit/chains/{ticket_id}")
    def audit_chain(req):
        s = resolve(req, authenticated=True)
        out = rt.audit_chain(req.params["ticket_id"])
        # 只拒绝「明确属于其他会话」的事件；系统级事件(session_id 为空，如
        # MCP 服务端经 _AuditBridge 记录的票据关联审计)不构成跨会话泄露。
        if out.get("events") and any(
                e.get("session_id") and e.get("session_id") != s.session_id
                for e in out["events"]):
            raise api_error(("NOT_FOUND", "audit chain not found", 404, False))
        return ok(**out)

    # ------------------------------------------------------------------
    # 高层编排
    # ------------------------------------------------------------------
    @app.post("/api/v1/flows/bootstrap")
    def flows_bootstrap(req):
        if not cfg.DEMO_BOOTSTRAP_ENABLED:
            raise api_error(E_NOT_AUTHENTICATED,
                            "demo bootstrap disabled; use stepwise APIs")
        b = req.json()

        def run():
            if b.get("session_id"):
                sid = b["session_id"]
            else:
                sid = rt.create_session(b.get("user_id", "user"),
                                        b.get("fixture_subject_id", "")
                                        )["session_id"]
            out = rt.bootstrap(sid, images_b64=b.get("images_b64"),
                               fixture_subject_id=b.get(
                                   "fixture_subject_id", ""),
                               tools=b.get("tools"))
            out["session_id"] = sid
            return out
        return ok(**idem_wrap(req.idempotency_key, run))

    # ------------------------------------------------------------------
    # MCP JSON-RPC 入口
    # ------------------------------------------------------------------
    @app.post("/mcp/v1")
    def mcp_v1(req):
        s = resolve(req, authenticated=True)
        msg = req.json()
        if msg.get("jsonrpc") != "2.0":
            raise api_error(E_INVALID_REQUEST, "jsonrpc must be '2.0'")
        resp = rt.mcp_handle(s.session_id, msg)
        result = resp.get("result") if isinstance(resp, dict) else None
        if isinstance(result, dict):
            meta = result.setdefault("meta", {})
            meta.setdefault("trace_id", req.trace_id)
        return resp

    return app
