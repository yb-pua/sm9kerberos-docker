"""阶段1基础测试：共享 ServerRuntime 全流程（enroll→verify→device→admission→grant→MCP）。"""

import pytest


@pytest.fixture()
def flow(runtime):
    """完成五步流程的会话，返回 (runtime, session_id)。"""
    r = runtime.create_session("alice", "alice")
    sid = r["session_id"]
    runtime.enroll(sid)
    v = runtime.verify_biometric(sid)
    runtime.register_device(sid)
    runtime.request_admission(sid)
    runtime.request_tunnel(sid)
    task = runtime.create_task_authorization(
        sid, "unit-test delegated task",
        tools=["system.status", "protected.echo"])
    runtime.request_grant(sid, task_auth_id=task["task_auth_id"])
    return runtime, sid, v["session_token"]


class TestFullFlow:
    def test_create_session(self, runtime):
        r = runtime.create_session("user-1", "user-1")
        assert r["ok"] is True
        assert r["state"] == "NEW"
        assert r["owner_node"] == "node-test"
        # 敏感材料不出现
        body = str(r)
        for kw in ("key_hash", "sigma", "bio_key", "master_key"):
            assert kw not in body

    def test_invalid_user_id_rejected(self, runtime):
        from v9plat.errors import ApiError
        with pytest.raises(ApiError) as ei:
            runtime.create_session("../etc/passwd")
        assert ei.value.code == "INVALID_REQUEST"

    def test_enroll_verify(self, flow):
        rt, sid, token = flow
        info = rt.session_info(sid)
        assert info["state"] == "SESSION_CREDENTIAL_ISSUED"
        assert len(token) >= 32

    def test_mcp_initialize_and_tools_list(self, flow):
        rt, sid, _ = flow
        init = rt.mcp_handle(sid, {"jsonrpc": "2.0", "id": "i1",
                                   "method": "initialize"})
        assert init["result"]["serverInfo"]["name"] == "sm9kerberos-v9-snode"
        lst = rt.mcp_handle(sid, {"jsonrpc": "2.0", "id": "i2",
                                  "method": "tools/list"})
        names = [t["name"] for t in lst["result"]["tools"]]
        assert {"system.status", "protected.echo"} <= set(names)
        assert "audit.query_self" not in names

    def test_mcp_tools_call_success(self, flow):
        rt, sid, _ = flow
        rt.mcp_handle(sid, {"jsonrpc": "2.0", "id": "i1",
                            "method": "initialize"})
        resp = rt.mcp_handle(sid, {
            "jsonrpc": "2.0", "id": "c1", "method": "tools/call",
            "params": {"name": "protected.echo",
                       "arguments": {"payload": "hello-v9"}}})
        assert resp["result"]["echo"]["payload"] == "hello-v9"
        meta = resp["result"]["meta"]
        assert meta["request_id"] == "c1"
        assert meta["owner_node"] == "node-test"
        assert meta["ticket_id"].startswith("st-") or meta["ticket_id"]
        assert meta["pair_id"]

    def test_audit_chain_complete(self, rt_with_db):
        rt, sid = rt_with_db, None
        r = rt.create_session("bob", "bob")
        sid = r["session_id"]
        out = rt.bootstrap(sid)
        assert out["ok"] is True
        assert len(out["steps"]) == 7
        rt.mcp_handle(sid, {"jsonrpc": "2.0", "id": "x1",
                            "method": "initialize"})
        resp = rt.mcp_handle(sid, {
            "jsonrpc": "2.0", "id": "x2", "method": "tools/call",
            "params": {"name": "system.status", "arguments": {}}})
        scope = resp["result"]["meta"]["audit_chain_scope"]
        tid = resp["result"]["meta"]["ticket_id"]
        chain = rt.audit_chain(tid)
        assert chain["chain"]["intact"] is True
        assert chain["chain"]["length"] >= 1
        events = rt.audit_events(session_id=sid)
        types = {e["event_type"] for e in events}
        assert {"biometric.enroll", "auth.verify", "device.register",
                "network.admission", "network.tunnel.establish",
                "task.authorize", "mcp.call"} <= types

    def test_bootstrap_one_shot(self, runtime):
        r = runtime.create_session("carol", "carol")
        out = runtime.bootstrap(r["session_id"])
        assert out["summary"]["grant_id"].startswith("g-")
        assert out["summary"]["vaddr"]
        assert "session_token" in out


class TestIsolation:
    def test_two_sessions_isolated(self, runtime):
        a = runtime.create_session("ua", "ua")
        b = runtime.create_session("ub", "ub")
        ia = runtime.session_info(a["session_id"])
        ib = runtime.session_info(b["session_id"])
        assert ia["user_did"] != ib["user_did"]
        # 会话 A 的材料对 B 不可见
        assert ia["parent_ticket_id"] is None
        assert ia["grant_id"] is None

    def test_cross_session_grant_denied(self, runtime):
        a = runtime.create_session("da", "da")["session_id"]
        b = runtime.create_session("db", "db")["session_id"]
        runtime.bootstrap(a)
        ga = runtime.session_info(a)["grant_id"]
        # B 未做任何步骤，不能使用 A 的 grant（B 无 admission）
        from v9plat.errors import ApiError
        with pytest.raises(ApiError) as ei:
            runtime.request_grant(b)
        assert ei.value.code == "ADMISSION_REQUIRED"
        assert ga.startswith("g-")


class TestNegative:
    def test_rpc_id_replay(self, flow):
        rt, sid, _ = flow
        rt.mcp_handle(sid, {"jsonrpc": "2.0", "id": "r1",
                            "method": "initialize"})
        msg = {"jsonrpc": "2.0", "id": "r9", "method": "tools/call",
               "params": {"name": "system.status", "arguments": {}}}
        ok1 = rt.mcp_handle(sid, dict(msg))
        assert ok1["result"]["meta"]["request_id"] == "r9"
        from v9plat.errors import ApiError
        with pytest.raises(ApiError) as ei:
            rt.mcp_handle(sid, dict(msg))
        assert ei.value.code == "NONCE_REPLAY"

    def test_unknown_tool(self, flow):
        rt, sid, _ = flow
        rt.mcp_handle(sid, {"jsonrpc": "2.0", "id": "u0",
                            "method": "initialize"})
        from v9plat.errors import ApiError
        with pytest.raises(ApiError) as ei:
            rt.mcp_handle(sid, {
                "jsonrpc": "2.0", "id": "u1", "method": "tools/call",
                "params": {"name": "evil.tool", "arguments": {}}})
        assert ei.value.code == "TOOL_UNKNOWN"

    def test_tool_not_in_grant(self, flow):
        rt, sid, _ = flow
        rt.mcp_handle(sid, {"jsonrpc": "2.0", "id": "p0",
                            "method": "initialize"})
        # 收窄 grant 到只允许 system.status
        rt.request_grant(sid, tools=["system.status"])
        from v9plat.errors import ApiError
        with pytest.raises(ApiError) as ei:
            rt.mcp_handle(sid, {
                "jsonrpc": "2.0", "id": "p1", "method": "tools/call",
                "params": {"name": "protected.echo", "arguments": {}}})
        assert ei.value.code == "TOOL_NOT_PERMITTED"

    def test_wrong_probe_bio_failed(self, runtime):
        r = runtime.create_session("wp", "wp")
        sid = r["session_id"]
        runtime.enroll(sid)
        from v9plat.errors import ApiError
        with pytest.raises(ApiError) as ei:
            runtime.verify_biometric(sid, wrong_probe=True)
        assert ei.value.code in ("BIO_VERIFY_FAILED",)

    def test_verify_without_enroll(self, runtime):
        r = runtime.create_session("ne", "ne")
        from v9plat.errors import ApiError
        with pytest.raises(ApiError) as ei:
            runtime.verify_biometric(r["session_id"])
        assert ei.value.code in ("BIO_VERIFY_FAILED", "BIO_NOT_ENROLLED")

    def test_admission_requires_device(self, runtime):
        r = runtime.create_session("nd", "nd")
        runtime.enroll(r["session_id"])
        runtime.verify_biometric(r["session_id"])
        from v9plat.errors import ApiError
        with pytest.raises(ApiError) as ei:
            runtime.request_admission(r["session_id"])
        assert ei.value.code == "NOT_AUTHENTICATED"

    def test_grant_revoked(self, flow):
        rt, sid, _ = flow
        gid = rt.session_info(sid)["grant_id"]
        rt.mcp_handle(sid, {"jsonrpc": "2.0", "id": "g0",
                            "method": "initialize"})
        rt.revoke_grant(sid, gid)
        from v9plat.errors import ApiError
        with pytest.raises(ApiError) as ei:
            rt.mcp_handle(sid, {"jsonrpc": "2.0", "id": "g1",
                                "method": "tools/list"})
        assert ei.value.code == "GRANT_REVOKED"

    def test_logout_kills_token(self, runtime):
        r = runtime.create_session("lo", "lo")
        sid = r["session_id"]
        runtime.bootstrap(sid)
        rt_out = runtime.logout(sid)
        assert rt_out["state"] == "CLOSED"
        from v9plat.errors import ApiError
        with pytest.raises(ApiError) as ei:
            runtime.session_info(sid)
        assert ei.value.code == "SESSION_NOT_FOUND"


class TestRuntimeTools:
    def test_register_extension_tool(self, flow):
        rt, sid, _ = flow
        rt.register_tool(
            "custom.hello",
            lambda args, ctx: {"ok": True, "hello": args.get("who", "?"),
                               "node": ctx.get("node_id", "")},
            "extension tool demo")
        task = rt.create_task_authorization(
            sid, "custom extension task", tools=["custom.hello"])
        rt.request_grant(sid, tools=["custom.hello"],
                         task_auth_id=task["task_auth_id"])
        rt.mcp_handle(sid, {"jsonrpc": "2.0", "id": "e0",
                            "method": "initialize"})
        resp = rt.mcp_handle(sid, {
            "jsonrpc": "2.0", "id": "e1", "method": "tools/call",
            "params": {"name": "custom.hello",
                       "arguments": {"who": "v10"}}})
        assert resp["result"]["hello"] == "v10"
