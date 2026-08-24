"""Gateway 路由语义单元测试。

覆盖：round-robin 分配、owner 粘滞路由、owner 死亡 →
SESSION_OWNER_UNAVAILABLE、system 聚合端点、body.session_id 路由。
"""

import json

import pytest

from v9plat.api import Request
from v9plat.errors import ApiError
from v9plat.gateway_main import Router, build_gateway_app
from v9plat.stores import MemoryStore


def _node(nid, port, health="healthy"):
    return {"node_id": nid, "hostname": f"h-{nid}",
            "addr": f"127.0.0.1:{port}", "health": health}


ADDR2NID = {"127.0.0.1:9001": "nA", "127.0.0.1:9002": "nB",
            "127.0.0.1:9003": "nC"}


# ---------------------------------------------------------------------------
# Router 纯逻辑
# ---------------------------------------------------------------------------
class TestRouter:
    def test_pick_round_robin_distributes(self):
        s = MemoryStore()
        for p, n in ((9001, "nA"), (9002, "nB"), (9003, "nC")):
            s.node_register(n, _node(n, p), ttl=60)
        picked = [Router(s).pick()["hostname"] for _ in range(9)]
        assert set(picked) == {"h-nA", "h-nB", "h-nC"}
        assert all(picked.count(h) == 3
                   for h in ("h-nA", "h-nB", "h-nC"))

    def test_pick_skips_unhealthy(self):
        s = MemoryStore()
        s.node_register("nA", _node("nA", 9001, health="stopping"), ttl=60)
        s.node_register("nB", _node("nB", 9002), ttl=60)
        r = Router(s)
        assert {r.pick()["node_id"] for _ in range(6)} == {"nB"}

    def test_pick_no_node_raises(self):
        with pytest.raises(ApiError) as ei:
            Router(MemoryStore()).pick()
        assert ei.value.code == "NODE_UNAVAILABLE"
        assert ei.value.retryable and ei.value.status == 503

    def test_locate_owner(self):
        s = MemoryStore()
        s.node_register("nA", _node("nA", 9001), ttl=60)
        s.owner_set("s1", "nA", 60)
        assert Router(s).locate("s1")["node_id"] == "nA"

    def test_locate_renews_ttl(self):
        s = MemoryStore()
        s.node_register("nA", _node("nA", 9001), ttl=60)
        s.owner_set("s1", "nA", 60)
        Router(s).locate("s1")
        assert s.owner_get("s1") == "nA"

    def test_locate_owner_dead_raises_unavailable(self):
        s = MemoryStore()          # owner 映射存在但节点心跳已过期
        s.owner_set("s1", "nX", 60)
        with pytest.raises(ApiError) as ei:
            Router(s).locate("s1")
        assert ei.value.code == "SESSION_OWNER_UNAVAILABLE"
        assert ei.value.status == 503 and ei.value.retryable


# ---------------------------------------------------------------------------
# App 路由决策（注入 fake forward）
# ---------------------------------------------------------------------------
@pytest.fixture()
def gw():
    store = MemoryStore()
    for p, n in ((9001, "nA"), (9002, "nB")):
        store.node_register(n, _node(n, p), ttl=60)
    state = {"calls": [], "next": 0}

    def fake_forward(addr, req, timeout):
        state["calls"].append(
            (addr, req.method,
             getattr(req, "raw_path", None) or req.path))
        if req.path == "/api/v1/sessions":
            state["next"] += 1
            sid = f"s-{state['next']}"
            # 模拟 S Node create_session 自写 owner 表
            store.owner_set(sid, ADDR2NID[addr], 600)
            return 200, {"ok": True, "session_id": sid,
                         "owner_node": ADDR2NID[addr]}
        return 200, {"ok": True, "served_by_addr": addr}

    app = build_gateway_app(store, forward=fake_forward)
    return store, app, state


def _req(method, path, headers=None, obj=None):
    body = json.dumps(obj).encode() if obj is not None else b""
    return Request(method, path, headers or {}, body)


class TestGatewayApp:
    def test_new_sessions_spread_across_nodes(self, gw):
        store, app, state = gw
        out = [app.dispatch(_req(
            "POST", "/api/v1/sessions", {}, {"user_id": "u"}))
            for _ in range(2)]
        nodes = {o.obj["owner_node"] for o in out}
        assert nodes == {"nA", "nB"}
        sids = [o.obj["session_id"] for o in out]
        assert store.owner_get(sids[0]) != store.owner_get(sids[1])

    def test_session_sticks_to_owner(self, gw):
        store, app, state = gw
        sid = app.dispatch(_req("POST", "/api/v1/sessions", {},
                                {"user_id": "u"})).obj["session_id"]
        nid = store.owner_get(sid)
        token = "tok-1"
        store.token_put(token, sid, 600)
        seen = set()
        for _ in range(4):
            resp = app.dispatch(_req(
                "POST", "/mcp/v1",
                {"authorization": f"Bearer {token}"}, {"jsonrpc": "2.0"}))
            seen.add(resp.obj["served_by_addr"])
        owner_addr = [a for a, n in ADDR2NID.items() if n == nid][0]
        assert seen == {owner_addr}

    def test_x_session_id_header_routing(self, gw):
        store, app, state = gw
        sid = app.dispatch(_req("POST", "/api/v1/sessions", {},
                                {})).obj["session_id"]
        nid = store.owner_get(sid)
        resp = app.dispatch(_req("POST", "/api/v1/auth/challenges",
                                 {"x-session-id": sid}, {}))
        expect = "127.0.0.1:9001" if nid == "nA" else "127.0.0.1:9002"
        assert resp.obj["served_by_addr"] == expect

    def test_bootstrap_body_session_id_routes_owner(self, gw):
        store, app, state = gw
        sid = app.dispatch(_req("POST", "/api/v1/sessions", {},
                                {})).obj["session_id"]
        nid = store.owner_get(sid)
        resp = app.dispatch(_req("POST", "/api/v1/flows/bootstrap", {},
                                 {"session_id": sid}))
        expect = "127.0.0.1:9001" if nid == "nA" else "127.0.0.1:9002"
        assert resp.obj["served_by_addr"] == expect

    def test_owner_down_returns_unavailable(self, gw):
        store, app, state = gw
        store.owner_set("s-dead", "nGone", 600)
        with pytest.raises(ApiError) as ei:
            app.dispatch(_req("POST", "/mcp/v1",
                              {"x-session-id": "s-dead"},
                              {"jsonrpc": "2.0"}))
        assert ei.value.code == "SESSION_OWNER_UNAVAILABLE"

    def test_unknown_session_without_mapping(self, gw):
        store, app, state = gw
        with pytest.raises(ApiError) as ei:
            app.dispatch(_req("POST", "/mcp/v1",
                              {"x-session-id": "nope"}, {}))
        assert ei.value.code == "SESSION_OWNER_UNAVAILABLE"

    def test_system_nodes_aggregated_locally(self, gw):
        store, app, state = gw
        before = len(state["calls"])
        resp = app.dispatch(_req("GET", "/api/v1/system/nodes"))
        assert len(resp.obj["nodes"]) == 2
        assert len(state["calls"]) == before      # 未发生上游转发

    def test_metrics_summary_from_shared_store(self, gw):
        store, app, state = gw
        store.metrics_push("nA", {"sessions": 3}, 60)
        resp = app.dispatch(_req("GET", "/api/v1/system/metrics-summary"))
        assert resp.obj["metrics"]["nA"]["sessions"] == 3

    def test_topology_mode_multi_node(self, gw):
        store, app, state = gw
        resp = app.dispatch(_req("GET", "/api/v1/system/topology"))
        assert resp.obj["mode"] == "multi-node"
        assert resp.obj["gateway"]["component"] == "gateway"

    def test_readyz_counts_healthy(self, gw):
        store, app, state = gw
        resp = app.dispatch(_req("GET", "/readyz"))
        assert resp.obj["ok"] and resp.obj["healthy_nodes"] == 2

    def test_get_query_string_routes_owner_and_forwards(self, gw):
        """带 query 的 GET：路由匹配不被 query 破坏、按 query.session_id 落
        owner、上游收到完整原始目标（回归：曾因 regex 全串匹配 404）。"""
        store, app, state = gw
        sid = app.dispatch(_req("POST", "/api/v1/sessions", {},
                                {})).obj["session_id"]
        nid = store.owner_get(sid)
        before = len(state["calls"])
        resp = app.dispatch(_req(
            "GET",
            f"/api/v1/audit/events?limit=5&session_id={sid}"))
        expect = "127.0.0.1:9001" if nid == "nA" else "127.0.0.1:9002"
        assert resp.obj["served_by_addr"] == expect
        addr, method, target = state["calls"][-1]
        assert method == "GET" and len(state["calls"]) == before + 1
        assert target == f"/api/v1/audit/events?limit=5&session_id={sid}"

    def test_request_splits_path_and_query(self):
        r = _req("GET", "/api/v1/audit/events?limit=5&session_id=s-9")
        assert r.path == "/api/v1/audit/events"
        assert r.raw_path == \
            "/api/v1/audit/events?limit=5&session_id=s-9"
        assert r.query == {"limit": "5", "session_id": "s-9"}
