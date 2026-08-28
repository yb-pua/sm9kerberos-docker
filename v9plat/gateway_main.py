"""Gateway 进程入口：python -m v9plat.gateway_main

唯一公网业务入口：
- 新会话请求按 round-robin 分配到健康 S Node；
- 已有会话请求经 session_id → owner_node 映射路由到 owner；
- owner 不可用时返回 SESSION_OWNER_UNAVAILABLE（不伪造无状态迁移），
  客户端重新认证即可分配到健康节点；
- /api/v1/system/* 由 Gateway 直接聚合共享存储数据。

Gateway 必须与全部 S Node 共享同一 REDIS_URL（节点表/owner 表/令牌表）。
多节点模式下建议同时配置 PostgreSQL（审计与元数据跨节点共享）。
"""

import http.client
import json
import os
import signal
import sys
import threading
import urllib.error
import urllib.request

from v9plat import config as cfg
from v9plat.api import App, Response, TextResponse, ok, serve
from v9plat.errors import (E_NODE_UNAVAILABLE,
                             E_SESSION_OWNER_UNAVAILABLE, api_error)
from v9plat.metrics import REGISTRY
from v9plat.sanitize import setup_logging
from v9plat.stores import BaseStore, open_store

# 透传到上游的请求头（trace/会话/幂等贯通）
_HOP_HEADERS = ("content-type", "authorization", "x-session-id",
                "x-request-id", "x-trace-id", "idempotency-key")


class Router:
    """owner routing + round-robin 新会话分配（纯逻辑，可单测）。"""

    def __init__(self, store: BaseStore):
        self.store = store

    def healthy(self) -> dict:
        """心跳有效且标记健康的节点 {node_id: info}。"""
        return {nid: info for nid, info in self.store.nodes().items()
                if info.get("health") == "healthy" and info.get("addr")}

    def pick(self) -> dict:
        """为新会话选择节点：round-robin 于健康节点集合。"""
        healthy = self.healthy()
        if not healthy:
            raise api_error(E_NODE_UNAVAILABLE)
        ids = sorted(healthy)
        return healthy[ids[self.store.rr_next() % len(ids)]]

    def locate(self, session_id: str) -> dict:
        """定位会话 owner；不可用即明确报错，绝不伪造迁移。"""
        nid = self.store.owner_get(session_id)
        info = self.store.nodes().get(nid or "") if nid else None
        if not nid or not info or not info.get("addr"):
            raise api_error(E_SESSION_OWNER_UNAVAILABLE)
        # 命中续期：长会话期间 owner 映射不因 TTL 过期而丢失
        self.store.owner_set(session_id, nid, cfg.SESSION_TOKEN_TTL * 2)
        return info


def http_forward(addr: str, req, timeout: float):
    """转发请求到 S Node，返回 (status, payload_dict)。连接失败抛 OSError 系异常。

    connect 与 read 分离超时：同网桥正常节点 connect <10ms，而死容器 IP 会
    ARP 黑洞使 connect 挂到内核 syn_retries 耗尽（~127s），远超客户端耐心；
    故 connect 用短超时 GW_CONNECT_TIMEOUT 快速失败，读阶段切换为完整
    timeout（tools/call 服务端安全锁排队可达数十秒）。
    """
    host, _, port_s = addr.rpartition(":")
    conn = http.client.HTTPConnection(host, int(port_s),
                                      timeout=cfg.GW_CONNECT_TIMEOUT)
    headers = {h: req.headers.get(h) for h in _HOP_HEADERS
               if req.headers.get(h)}
    try:
        conn.connect()                    # 短超时：不可达节点快速失败
        conn.sock.settimeout(timeout)     # 读阶段恢复完整上游超时
        # 转发原始目标（含 query string），否则上游过滤参数丢失
        target = getattr(req, "raw_path", "") or req.path
        conn.request(req.method, target,
                     body=req.body if req.body is not None else None,
                     headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
    except urllib.error.HTTPError as e:   # http.client 不抛 HTTPError，保留兜底
        raw = e.read()
        status = e.code
    finally:
        conn.close()
    try:
        payload = json.loads(raw) if raw else {"ok": True}
    except ValueError:
        payload = {"ok": False, "error": {
            "code": "BAD_GATEWAY", "message": "upstream non-json",
            "stage": "gateway", "trace_id":
                req.headers.get("x-request-id", ""),
            "retryable": True, "details": {}}}
    return status, payload


def build_gateway_app(store: BaseStore, forward=http_forward) -> App:
    router = Router(store)
    app = App("gateway")

    def rate_ok(ip: str) -> bool:
        return store.rate_hit(f"gw:{ip}", cfg.RATE_LIMIT_WINDOW,
                              cfg.RATE_LIMIT_MAX)
    app.rate_limiter = rate_ok

    def do_forward(req, node_info: dict, owner_semantics: bool):
        """owner_semantics=True 时上游不可达报 SESSION_OWNER_UNAVAILABLE。"""
        try:
            status, payload = forward(node_info["addr"], req,
                                      cfg.GW_UPSTREAM_TIMEOUT)
        except Exception:
            if owner_semantics:
                raise api_error(E_SESSION_OWNER_UNAVAILABLE,
                                "owner s-node unreachable")
            raise api_error(E_NODE_UNAVAILABLE)
        return Response(payload, status)

    def resolve_sid(req) -> str:
        sid = ""
        if req.bearer_token:
            sid = store.token_get(req.bearer_token) or ""
        if not sid:
            sid = req.session_id
        if not sid:
            # GET 场景会话标识可经 query 传递（如 audit/events?session_id=）
            sid = (req.query.get("session_id") or "") if req.query else ""
        if not sid and req.method == "POST" and req.body:
            sid = str(req.json().get("session_id") or "")
        return sid

    def proxy(req):
        """通用转发：有会话 → owner（owner 语义）；无会话 → RR 健康节点。"""
        sid = req.params.get("session_id", "") or resolve_sid(req)
        if sid:
            node = router.locate(sid)
            return do_forward(req, node, owner_semantics=True)
        node = router.pick()
        # 新建会话接口成功后由 S Node 自行写入 owner 表，无需 Gateway 补写
        return do_forward(req, node, owner_semantics=False)

    # ---- Gateway 本地端点 -------------------------------------------------
    @app.get("/healthz")
    def healthz(req):
        return ok(status="healthy", component="gateway")

    @app.get("/readyz")
    def readyz(req):
        if not store.ping():
            return Response({"ok": False, "status": "shared store down"},
                            503)
        return ok(status="ready", component="gateway",
                  healthy_nodes=len(router.healthy()))

    @app.get("/metrics")
    def metrics(req):
        return TextResponse(REGISTRY.render())

    @app.get("/openapi.json")
    def openapi(req):
        from v9plat.openapi import OPENAPI_SPEC
        return OPENAPI_SPEC

    @app.get("/docs")
    def docs(req):
        from v9plat.openapi import DOCS_HTML
        return TextResponse(DOCS_HTML, content_type="text/html")

    # ---- 系统聚合（直接读共享存储） ---------------------------------------
    @app.get("/api/v1/system/topology")
    def topology(req):
        nodes = store.nodes()
        mode = ("multi-node" if len(nodes) > 1
                else ("single-node" if nodes else "no-node"))
        return ok(mode=mode,
                  gateway={"component": "gateway",
                           "entry": f"0.0.0.0:{cfg.GW_PORT}"},
                  nodes=list(nodes.values()))

    @app.get("/api/v1/system/nodes")
    def nodes_ep(req):
        return ok(nodes=list(store.nodes().values()))

    @app.get("/api/v1/system/metrics-summary")
    def metrics_summary(req):
        return ok(metrics=store.metrics_all())

    @app.get("/api/v1/system/capabilities")
    def capabilities(req):
        return do_forward(req, router.pick(), owner_semantics=False)

    # ---- 业务转发（REST + MCP JSON-RPC） ----------------------------------
    app.post("/api/v1/sessions")(proxy)
    app.post("/api/v1/auth/challenges")(proxy)
    app.post("/api/v1/auth/verify")(proxy)
    app.post("/api/v1/auth/logout")(proxy)
    app.get("/api/v1/auth/sessions/{session_id}")(proxy)
    app.post("/api/v1/biometric/enroll")(proxy)
    app.post("/api/v1/devices/register")(proxy)
    app.get("/api/v1/devices/{agent_did}")(proxy)
    app.post("/api/v1/network/admissions")(proxy)
    app.get("/api/v1/network/admissions/{admission_id}")(proxy)
    app.get("/api/v1/network/topology")(proxy)
    app.post("/api/v1/network/tunnels")(proxy)
    app.get("/api/v1/network/tunnels/{tunnel_id}")(proxy)
    app.post("/api/v1/network/tunnels/{tunnel_id}/frames")(proxy)
    app.post("/api/v1/network/tunnels/{tunnel_id}/close")(proxy)
    app.get("/api/v1/resources")(proxy)
    app.post("/api/v1/tasks/authorizations")(proxy)
    app.get("/api/v1/tasks/authorizations/{task_auth_id}")(proxy)
    app.post("/api/v1/tasks/authorizations/{task_auth_id}/plan")(proxy)
    app.post("/api/v1/mcp/grants")(proxy)
    app.get("/api/v1/mcp/grants/{grant_id}")(proxy)
    app.post("/api/v1/mcp/grants/{grant_id}/revoke")(proxy)
    app.get("/api/v1/audit/events")(proxy)
    app.get("/api/v1/audit/chains/{ticket_id}")(proxy)
    app.post("/api/v1/flows/bootstrap")(proxy)
    app.post("/mcp/v1")(proxy)

    return app


def main() -> int:
    log = setup_logging(cfg.LOG_LEVEL)
    host = os.environ.get("GW_HOST", "0.0.0.0")

    store = open_store(cfg.REDIS_URL)
    if cfg.REDIS_URL and not store.ping():
        log.error("redis unavailable at %s; gateway requires the shared "
                  "store for routing", cfg.REDIS_URL)
        return 2
    if not cfg.REDIS_URL:
        log.warning("REDIS_URL empty: gateway falls back to in-memory "
                    "store (single-process dev mode only)")

    app = build_gateway_app(store)
    srv = serve(app, host, cfg.GW_PORT)
    log.info("gateway listening on %s:%d (store=%s)",
             host, cfg.GW_PORT, type(store).__name__)

    def _shutdown(*_a):
        srv.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    threading.Event().wait()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
