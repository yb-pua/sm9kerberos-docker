"""论文密码机制负向矩阵（组件级、真实国密实现优先）。

该脚本直接作用于Kerberos票据、ST票据、隧道帧、任务授权和MCP
四步验证对象，避免为篡改测试向HTTP生产接口增加调试后门。输出逐例CSV和
汇总JSON；每个用例只判断预期检查点，不声称覆盖未知攻击。
"""

import argparse
import copy
import csv
import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.common import sm3
from core.sm9_engine import SM9Engine
from core.st_ticket import STService, netperm_defaults
from mcp.mcp_agent import MCPAgent
from mcp.mcp_protocol import HEADER_ST_DATA, parse_request
from mcp.user_signer import BiometricUserSigner
from v9plat import config as cfg
from v9plat.db import Database
from v9plat.runtime import ServerRuntime
from v9plat.task_auth import (new_task_authorization, task_digest,
                              verify_task_authorization)
from 组网.tunnel import Tunnel
from 认证.kerberos_enhanced import TICKET_TTL as KRB_TTL


class Matrix:
    def __init__(self):
        self.rows = []

    def run(self, layer, case_id, expected, fn):
        started = time.perf_counter()
        try:
            actual = str(fn())
        except Exception as exc:  # 负向用例允许以受控异常作为拒绝证据
            actual = f"exception:{type(exc).__name__}:{exc}"
        elapsed = (time.perf_counter() - started) * 1000.0
        passed = actual == expected
        self.rows.append({
            "layer": layer,
            "case_id": case_id,
            "expected": expected,
            "actual": actual,
            "latency_ms": round(elapsed, 3),
            "passed": passed,
        })


def prepare_runtime(tmpdir):
    cfg.HUMAN_CLEARANCE_POLICY_JSON = json.dumps({
        "paper-important": "important", "paper-core": "core"
    })
    db = Database(sqlite_path=str(Path(tmpdir) / "negative-matrix.db"))
    rt = ServerRuntime(node_id="node-negative-matrix", db=db,
                       biometric_mode="simulated")
    sid = rt.create_session("paper-important", "paper-important")["session_id"]
    rt.enroll(sid)
    rt.verify_biometric(sid)
    rt.register_device(sid)
    rt.request_admission(sid)
    rt.request_tunnel(sid)
    task = rt.create_task_authorization(
        sid, "important records negative matrix",
        tools=["data.important.read"], resources=["important:records"],
        max_data_level="important")
    grant = rt.request_grant(
        sid, tools=["data.important.read"],
        task_auth_id=task["task_auth_id"])
    return rt, sid, task, grant


def build_mcp_request(rt, sid, task, grant, *, pair_id=None,
                      expired_data=False):
    s = rt.sessions[sid]
    claims = {
        "tools": ["data.important.read"], "actions": ["read"],
        "resources": ["important:records"], "data_level": "important",
        "task_id": task["task_id"], "task_auth_id": task["task_auth_id"],
        "grant_id": grant["grant_id"],
    }
    cmd = {
        "tool": "data.important.read", "action": "read",
        "args": {"resource_id": "important:records"},
        "resource_id": "important:records", "data_level": "important",
        "task_id": task["task_id"], "task_auth_id": task["task_auth_id"],
        "grant_id": grant["grant_id"],
    }
    cmd["args_digest"] = sm3(json.dumps(
        cmd["args"], sort_keys=True, separators=(",", ":")).encode()).hex()
    claims["args_digest"] = cmd["args_digest"]
    agent = MCPAgent(
        s.device.device_id, s.user_id, rt.sm9, rt.kdc,
        user_did=s.user_did,
        user_signer=BiometricUserSigner(
            rt.tee, s.user_did, rt._probe_provider(s)))
    agent.obtain_tickets(cfg.SERVICE_ID, rt._netperm(), claims,
                         s.session_credential, require_data_ticket=True)
    if pair_id is not None or expired_data:
        now = time.time()
        times = ({"start": now - 20.0, "end": now - 10.0}
                 if expired_data else None)
        agent.st_data = rt.kdc.st.issue_dual_ticket(
            agent.agent_did, cfg.SERVICE_ID, "data", {"claims": claims},
            times=times, pair_id=pair_id or agent.st_net["pair_id"],
            user_did=s.user_did,
            parent_ticket_id=agent.st_net.get("parent_ticket_id", ""))
    msg, headers = agent.build_request(
        cmd, req_id=f"neg-{time.time_ns()}",
        ctx={"session": sid, "task_auth_id": task["task_auth_id"],
             "task_signature": task["human_signature"],
             "grant_id": grant["grant_id"],
             "tunnel_id": s.tunnel["tunnel_id"]})
    return msg, headers, {
        "data_level": "important", "claims": claims
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--require-real", action="store_true")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    matrix = Matrix()

    with tempfile.TemporaryDirectory(prefix="v9-neg-") as td:
        rt, sid, task, grant = prepare_runtime(td)
        if args.require_real and not rt.sm9.is_real_gmalg():
            raise RuntimeError("gmalg real SM9 implementation is required")

        # Kerberos：同一真实认证上下文下直接篡改TGT封装。
        s = rt.sessions[sid]
        krb_req = s.kerberos_client.build_tgs_req(
            cfg.KERBEROS_IDENTITY_SERVICE, rt.kerberos_realm.clock.now())

        def krb_mac_tamper():
            req = copy.deepcopy(krb_req)
            req["encrypted_tgt"]["mac"] = "00" * 32
            r = rt.kerberos_tgs.grant_service_ticket(
                req["encrypted_tgt"], req["authenticator"], req["nonce"])
            return r.get("error")

        def krb_cipher_tamper():
            req = copy.deepcopy(krb_req)
            req["encrypted_tgt"]["encrypted"] = "AA=="
            r = rt.kerberos_tgs.grant_service_ticket(
                req["encrypted_tgt"], req["authenticator"], req["nonce"])
            return r.get("error")

        def krb_expired():
            req = copy.deepcopy(krb_req)
            r = rt.kerberos_tgs.grant_service_ticket(
                req["encrypted_tgt"], req["authenticator"], req["nonce"],
                now=rt.kerberos_realm.clock.now() + KRB_TTL + 1.0)
            return r.get("error")

        matrix.run("kerberos", "K1-tgt-mac-tamper",
                   "ticket_mac_invalid", krb_mac_tamper)
        matrix.run("kerberos", "K2-tgt-cipher-tamper",
                   "ticket_mac_invalid", krb_cipher_tamper)
        matrix.run("kerberos", "K3-tgt-expired", "tgt_expired", krb_expired)

        # ST：签名、有效期、服务绑定和单次使用。
        sm9 = rt.sm9
        st_service = STService(sm9, rt.kdc.kdc_did)
        did = "didsm9:device:negative"
        sm9.derive_sk(did)
        base_ticket = st_service.issue_ticket(
            did, "relay@REALM", netperm_defaults(), user_did=s.user_did)

        def st_sig_tamper():
            t = copy.deepcopy(base_ticket)
            t["sig"] = "00" * (len(t["sig"]) // 2)
            return st_service.verify_ticket(t, "relay@REALM").get("error")

        def st_expired():
            now = time.time()
            t = st_service.issue_ticket(
                did, "relay@REALM", netperm_defaults(),
                times={"start": now - 20, "end": now - 10},
                user_did=s.user_did)
            return st_service.verify_ticket(t, "relay@REALM", now=now).get("error")

        def st_service_mismatch():
            return st_service.verify_ticket(
                base_ticket, "other@REALM").get("error")

        def st_replay():
            cache = {}
            first = st_service.verify_ticket(
                base_ticket, "relay@REALM", replay_cache=cache)
            second = st_service.verify_ticket(
                base_ticket, "relay@REALM", replay_cache=cache)
            return second.get("error") if first.get("ok") else "first_failed"

        matrix.run("st", "S1-signature-tamper", "signature_invalid",
                   st_sig_tamper)
        matrix.run("st", "S2-expired", "ticket_out_of_window", st_expired)
        matrix.run("st", "S3-service-mismatch", "service_mismatch",
                   st_service_mismatch)
        matrix.run("st", "S4-replay", "replay_detected", st_replay)

        # 隧道帧：HMAC篡改与序号重放。
        peer_a, peer_b = "didsm9:peer:a", "didsm9:peer:b"
        sm9.derive_sk(peer_a)
        sm9.derive_sk(peer_b)
        initiator, responder = Tunnel(sm9, peer_a, peer_b), Tunnel(sm9, peer_b, peer_a)
        state, r_init = initiator.handshake_initiator()
        r_resp, key_b = responder.handshake_responder(r_init)
        key_a = initiator.handshake_finish(state, r_resp)
        if key_a != key_b:
            raise RuntimeError("SM9 key confirmation failed")

        def frame_tamper():
            frame = bytearray(initiator.frame_encrypt(b"paper", "10.0.0.2", 1))
            frame[-1] ^= 0x01
            try:
                responder.frame_decrypt(bytes(frame))
            except ValueError as exc:
                return str(exc)
            return "accepted"

        def frame_replay():
            frame = initiator.frame_encrypt(b"paper", "10.0.0.2", 2)
            responder.frame_decrypt(frame)
            try:
                responder.frame_decrypt(frame)
            except ValueError as exc:
                return str(exc)
            return "accepted"

        matrix.run("tunnel", "T1-frame-mac-tamper",
                   "integrity check failed", frame_tamper)
        matrix.run("tunnel", "T2-frame-replay", "frame_replay", frame_replay)

        # Human任务授权：签名、时间窗和主体绑定。
        human_did, agent_did = s.user_did, s.agent_did
        signed_task = new_task_authorization(
            human_did, agent_did, "negative", ["system.status"],
            ["read"], ["general:status"], "general")
        signed_task["human_signature"] = sm9.sign(
            human_did, task_digest(signed_task)).hex()

        def task_sig_tamper():
            t = copy.deepcopy(signed_task)
            t["human_signature"] = "00" * (len(t["human_signature"]) // 2)
            return "rejected" if not verify_task_authorization(
                sm9, t, human_did, agent_did) else "accepted"

        def task_expired():
            return "rejected" if not verify_task_authorization(
                sm9, signed_task, human_did, agent_did,
                now=float(signed_task["expires_at"]) + 1) else "accepted"

        def task_agent_mismatch():
            return "rejected" if not verify_task_authorization(
                sm9, signed_task, human_did, "didsm9:agent:other") \
                else "accepted"

        matrix.run("task", "A1-human-signature-tamper", "rejected",
                   task_sig_tamper)
        matrix.run("task", "A2-task-expired", "rejected", task_expired)
        matrix.run("task", "A3-agent-binding-mismatch", "rejected",
                   task_agent_mismatch)

        # MCP四步验证：Agent签名、按需数据票据、票据时间窗与pair绑定。
        def mcp_agent_sig_tamper():
            msg, headers, policy = build_mcp_request(rt, sid, task, grant)
            msg["params"]["sig_agent"] = "00" * (
                len(msg["params"]["sig_agent"]) // 2)
            r = rt.mcp.verify_four_steps(parse_request(msg, headers), policy)
            return f"{r.get('stage')}:{r.get('error')}"

        def mcp_missing_data_ticket():
            msg, headers, policy = build_mcp_request(rt, sid, task, grant)
            headers.pop(HEADER_ST_DATA, None)
            r = rt.mcp.verify_four_steps(parse_request(msg, headers), policy)
            return f"{r.get('stage')}:{r.get('error')}"

        def mcp_expired_data_ticket():
            msg, headers, policy = build_mcp_request(
                rt, sid, task, grant, expired_data=True)
            r = rt.mcp.verify_four_steps(parse_request(msg, headers), policy)
            return f"{r.get('stage')}:{r.get('error')}"

        def mcp_pair_mismatch():
            msg, headers, policy = build_mcp_request(
                rt, sid, task, grant, pair_id="different-pair")
            r = rt.mcp.verify_four_steps(parse_request(msg, headers), policy)
            return f"{r.get('stage')}:{r.get('error')}"

        matrix.run("mcp", "M1-agent-signature-tamper",
                   "chain:signature_chain_invalid", mcp_agent_sig_tamper)
        matrix.run("mcp", "M2-important-without-st-data",
                   "st_data:data_ticket_required", mcp_missing_data_ticket)
        matrix.run("mcp", "M3-expired-st-data",
                   "st_data:ticket_out_of_window", mcp_expired_data_ticket)
        matrix.run("mcp", "M4-pair-mismatch", "binding:pair_mismatch",
                   mcp_pair_mismatch)
        rt.shutdown()

    csv_path = out / "crypto_negative_matrix.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(matrix.rows[0]))
        writer.writeheader()
        writer.writerows(matrix.rows)
    summary = {
        "total": len(matrix.rows),
        "passed": sum(bool(r["passed"]) for r in matrix.rows),
        "failed": sum(not bool(r["passed"]) for r in matrix.rows),
        "all_passed": all(bool(r["passed"]) for r in matrix.rows),
        "scope": "component-level cryptographic negative matrix",
        "sm9_impl": "gmalg" if SM9Engine().is_real_gmalg() else "simulated",
    }
    (out / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({**summary, "out": str(out)}, ensure_ascii=False))
    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
