"""V9.1论文机制链：Kerberos、隧道、分级数据与任务授权。"""

import copy

import pytest


def prepare(rt, user: str, tools=None, resources=None,
            max_data_level="general"):
    sid = rt.create_session(user, user)["session_id"]
    rt.enroll(sid)
    authn = rt.verify_biometric(sid)
    rt.register_device(sid)
    rt.request_admission(sid)
    tunnel = rt.request_tunnel(sid)
    task = rt.create_task_authorization(
        sid, "paper mechanism unit task", tools=tools,
        resources=resources, max_data_level=max_data_level)
    rt.request_grant(sid, tools=tools,
                     task_auth_id=task["task_auth_id"])
    rt.mcp_handle(sid, {"jsonrpc": "2.0", "id": "init",
                        "method": "initialize"})
    return sid, authn, tunnel, task


@pytest.fixture()
def core_runtime(tmp_path, monkeypatch):
    from v9plat import config as cfg
    from v9plat.db import Database
    from v9plat.runtime import ServerRuntime
    monkeypatch.setattr(cfg, "HUMAN_CLEARANCE_POLICY_JSON",
                        '{"paper-core":"core","paper-important":"important"}')
    db = Database(sqlite_path=str(tmp_path / "paper.db"))
    rt = ServerRuntime(node_id="node-paper", db=db,
                       biometric_mode="simulated")
    yield rt
    rt.shutdown()


class TestDirectionOneKerberos:
    def test_real_as_tgs_ap_ids_and_mac(self, runtime):
        sid = runtime.create_session("krb-paper", "krb-paper")["session_id"]
        runtime.enroll(sid)
        result = runtime.verify_biometric(sid, challenge=b"c" * 32)
        assert result["kerberos"]["tgt_ticket_id"]
        assert result["kerberos"]["identity_ticket_id"]
        assert result["kerberos"]["integrity"] == "SM4-CBC+HMAC-SM3"

        session = runtime.sessions[sid]
        req = session.kerberos_client.build_tgs_req(
            "identity@REALM", runtime.kerberos_realm.clock.now())
        tampered = copy.deepcopy(req["encrypted_tgt"])
        tampered["mac"] = "00" * 32
        rejected = runtime.kerberos_tgs.grant_service_ticket(
            tampered, req["authenticator"], req["nonce"])
        assert rejected["ok"] is False
        assert "mac" in rejected["error"]

        # 票据密文篡改（Encrypt-then-MAC：密文变动必导致 MAC 校验失败）
        tampered_cipher = copy.deepcopy(req["encrypted_tgt"])
        tampered_cipher["encrypted"] = "AA=="
        rejected_cipher = runtime.kerberos_tgs.grant_service_ticket(
            tampered_cipher, req["authenticator"], req["nonce"])
        assert rejected_cipher["ok"] is False
        assert "mac" in rejected_cipher["error"]


class TestDirectionTwoTunnel:
    def test_tunnel_required_and_frame_protected(self, runtime):
        sid = runtime.create_session("tun-paper", "tun-paper")["session_id"]
        runtime.enroll(sid)
        runtime.verify_biometric(sid)
        runtime.register_device(sid)
        runtime.request_admission(sid)
        from v9plat.errors import ApiError
        with pytest.raises(ApiError) as ei:
            runtime.request_grant(sid)
        assert ei.value.code == "TUNNEL_REQUIRED"
        tunnel = runtime.request_tunnel(sid)
        frame = runtime.tunnel_frame(sid, b"paper-p2p-frame")
        assert tunnel["key_confirmation"] is True
        assert frame["ok"] is True
        assert frame["frame_bytes"] > frame["plain_bytes"]


class TestDirectionThreeClassification:
    def test_general_data_uses_network_ticket_only(self, runtime):
        sid, _, _, _ = prepare(runtime, "paper-general")
        out = runtime.mcp_handle(sid, {
            "jsonrpc": "2.0", "id": "general-1", "method": "tools/call",
            "params": {"name": "system.status", "arguments": {}}})
        meta = out["result"]["meta"]
        assert meta["data_level"] == "general"
        assert meta["network_ticket_id"]
        assert meta["data_ticket_id"] is None

    def test_important_data_requires_and_uses_data_ticket(self, core_runtime):
        sid, _, _, _ = prepare(
            core_runtime, "paper-important",
            tools=["data.important.read"],
            resources=["important:records"],
            max_data_level="important")
        out = core_runtime.mcp_handle(sid, {
            "jsonrpc": "2.0", "id": "important-1",
            "method": "tools/call",
            "params": {"name": "data.important.read",
                       "arguments": {"resource_id": "important:records"}}})
        meta = out["result"]["meta"]
        assert meta["data_level"] == "important"
        assert meta["network_ticket_id"]
        assert meta["data_ticket_id"]
        assert out["result"]["records"][0]["id"] == "I-001"

    def test_clearance_and_signed_task_cannot_be_bypassed(self, core_runtime):
        sid = core_runtime.create_session("paper-important",
                                          "paper-important")["session_id"]
        core_runtime.enroll(sid)
        core_runtime.verify_biometric(sid)
        core_runtime.register_device(sid)
        core_runtime.request_admission(sid)
        core_runtime.request_tunnel(sid)
        from v9plat.errors import ApiError
        with pytest.raises(ApiError) as ei:
            core_runtime.create_task_authorization(
                sid, "attempt core escalation", tools=["data.core.read"],
                resources=["core:records"], max_data_level="core")
        assert ei.value.code == "DATA_LEVEL_DENIED"

        task = core_runtime.create_task_authorization(
            sid, "signed general task", tools=["system.status"])
        core_runtime.request_grant(sid, tools=["system.status"],
                                   task_auth_id=task["task_auth_id"])
        stored = core_runtime.sessions[sid].task_authorizations[
            task["task_auth_id"]]
        stored["human_signature"] = "00" * 32
        core_runtime.mcp_handle(sid, {"jsonrpc": "2.0", "id": "init-2",
                                      "method": "initialize"})
        with pytest.raises(ApiError) as ei2:
            core_runtime.mcp_handle(sid, {
                "jsonrpc": "2.0", "id": "tampered-task",
                "method": "tools/call",
                "params": {"name": "system.status", "arguments": {}}})
        assert ei2.value.code == "TASK_AUTH_REQUIRED"


class TestAgentPlannerBoundary:
    def test_replay_planner_can_propose_but_not_authorize(self, runtime):
        from v9plat.planner import PlannerAdapter
        runtime.planner = PlannerAdapter("replay")
        sid, _, _, task = prepare(runtime, "paper-planner")
        allowed = runtime.plan_task(
            sid, task["task_auth_id"], "read system status",
            {"tool": "system.status", "action": "read",
             "resource_id": "general:status", "arguments": {}})
        assert allowed["allowed"] is True
        assert allowed["llm_mode"] == "replay"

        denied = runtime.plan_task(
            sid, task["task_auth_id"], "read core records",
            {"tool": "data.core.read", "action": "read",
             "resource_id": "core:records", "arguments": {}})
        assert denied["allowed"] is False
        assert "tool_out_of_task" in denied["reasons"]
