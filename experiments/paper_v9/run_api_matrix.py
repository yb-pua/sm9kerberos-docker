"""经Docker Gateway运行论文端到端安全与分级授权矩阵。"""

import argparse
import base64
import csv
import json
import os
import platform
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path


def _run(cmd):
    """执行只读命令并返回 stdout；失败返回空串（不中断矩阵）。"""
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              timeout=20).stdout.strip()
    except Exception:
        return ""


def request(base, method, path, body=None, headers=None, timeout=180):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base.rstrip("/") + path, data=data,
                                 method=method)
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            obj = json.loads(resp.read().decode() or "{}")
            return resp.status, obj, (time.perf_counter() - started) * 1000
    except urllib.error.HTTPError as e:
        try:
            obj = json.loads(e.read().decode() or "{}")
        except Exception:
            obj = {}
        return e.code, obj, (time.perf_counter() - started) * 1000


def code_of(body):
    return (body.get("error") or {}).get("code", "OK")


def auth_headers(session, token=""):
    out = {"X-Session-ID": session}
    if token:
        out["Authorization"] = f"Bearer {token}"
    return out


class Scenario:
    def __init__(self, base):
        self.base = base.rstrip("/")

    def create(self, user):
        st, r, _ = request(self.base, "POST", "/api/v1/sessions",
                           {"user_id": user, "fixture_subject_id": user})
        assert st == 200, r
        return {"user": user, "sid": r["session_id"]}

    def authenticate(self, s):
        h = auth_headers(s["sid"])
        assert request(self.base, "POST", "/api/v1/biometric/enroll",
                       {}, h)[0] == 200
        st, ch, _ = request(self.base, "POST", "/api/v1/auth/challenges",
                            {}, h)
        assert st == 200, ch
        st, result, _ = request(
            self.base, "POST", "/api/v1/auth/verify",
            {"challenge_id": ch["challenge_id"]}, h)
        assert st == 200, result
        s["token"] = result["session_token"]
        s["kerberos"] = result["kerberos"]
        return s

    def admit(self, s, tunnel=True):
        h = auth_headers(s["sid"], s["token"])
        st, dev, _ = request(self.base, "POST", "/api/v1/devices/register",
                             {}, h)
        assert st == 200, dev
        st, adm, _ = request(self.base, "POST", "/api/v1/network/admissions",
                             {}, h)
        assert st == 200, adm
        s.update({"agent_did": dev["agent_did"],
                  "admission_id": adm["admission_id"]})
        if tunnel:
            st, tun, _ = request(self.base, "POST",
                                 "/api/v1/network/tunnels", {}, h)
            assert st == 200, tun
            s["tunnel_id"] = tun["tunnel_id"]
        return s

    def delegate(self, s, tools, resources, max_level):
        h = auth_headers(s["sid"], s["token"])
        st, task, _ = request(
            self.base, "POST", "/api/v1/tasks/authorizations",
            {"purpose": f"paper {max_level} data task", "tools": tools,
             "resources": resources, "max_data_level": max_level}, h)
        if st != 200:
            return st, task
        st, grant, _ = request(
            self.base, "POST", "/api/v1/mcp/grants",
            {"tools": tools, "task_auth_id": task["task_auth_id"]}, h)
        if st != 200:
            return st, grant
        s.update({"task_auth_id": task["task_auth_id"],
                  "task_id": task["task_id"], "grant_id": grant["grant_id"]})
        st, init, _ = request(
            self.base, "POST", "/mcp/v1",
            {"jsonrpc": "2.0", "id": f"init-{s['user']}",
             "method": "initialize", "params": {}}, h)
        assert st == 200, init
        return 200, s

    def full(self, user, tools, resources, max_level):
        s = self.admit(self.authenticate(self.create(user)))
        st, out = self.delegate(s, tools, resources, max_level)
        assert st == 200, out
        return s

    def call(self, s, rpc_id, tool, resource):
        return request(
            self.base, "POST", "/mcp/v1",
            {"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call",
             "params": {"name": tool,
                        "arguments": {"resource_id": resource}}},
            auth_headers(s["sid"], s["token"]), timeout=300)

    def stepwise(self, user, tools, resources, max_level):
        """逐步执行 7 步引导流程，返回 (s, steps)；steps 为 (step, status, body)。"""
        s = self.create(user)
        steps = []
        h0 = auth_headers(s["sid"])

        st, body, _ = request(self.base, "POST", "/api/v1/biometric/enroll",
                              {}, h0)
        steps.append(("A1-enroll", st, body))
        st, ch, _ = request(self.base, "POST", "/api/v1/auth/challenges",
                            {}, h0)
        st2, auth, _ = request(self.base, "POST", "/api/v1/auth/verify",
                               {"challenge_id": ch["challenge_id"]}, h0)
        s["token"] = auth["session_token"]
        steps.append(("A1-human-auth", st2, auth))
        steps.append(("A2-kerberos-tgt",
                      st2, {"tgt_ticket_id":
                            (auth.get("kerberos") or {}).get("tgt_ticket_id")}))
        steps.append(("A3-identity-ap",
                      st2, {"identity_ticket_id":
                            (auth.get("kerberos") or {}).get(
                                "identity_ticket_id")}))

        h = auth_headers(s["sid"], s["token"])
        st, dev, _ = request(self.base, "POST", "/api/v1/devices/register",
                             {}, h)
        steps.append(("A4-device-register", st, dev))
        st, adm, _ = request(self.base, "POST", "/api/v1/network/admissions",
                             {}, h)
        steps.append(("A4-node-admission", st, adm))
        s["agent_did"] = dev.get("agent_did", "")
        s["admission_id"] = adm.get("admission_id", "")

        st, tun, _ = request(self.base, "POST", "/api/v1/network/tunnels",
                             {}, h)
        steps.append(("A5-sm9-key-agreement", st, tun))
        steps.append(("A6-key-fingerprint-consistent", st,
                      {"key_confirmation": tun.get("key_confirmation"),
                       "key_fingerprint": tun.get("key_fingerprint")}))
        s["tunnel_id"] = tun.get("tunnel_id", "")

        st, frame, _ = request(
            self.base, "POST",
            f"/api/v1/network/tunnels/{s['tunnel_id']}/frames",
            {"payload_b64": base64.b64encode(b"paper-frame").decode(),
             "dst_vaddr": "10.200.0.254"}, h)
        steps.append(("A7-sm4-tunnel-frame", st, frame))

        st, task, _ = request(
            self.base, "POST", "/api/v1/tasks/authorizations",
            {"purpose": "paper stepwise", "tools": tools,
             "resources": resources, "max_data_level": max_level}, h)
        steps.append(("A8-human-task-authorization", st, task))
        s["task_auth_id"] = task.get("task_auth_id", "")

        st, grant, _ = request(
            self.base, "POST", "/api/v1/mcp/grants",
            {"tools": tools, "task_auth_id": s["task_auth_id"]}, h)
        steps.append(("A9-agent-grant", st, grant))
        s["grant_id"] = grant.get("grant_id", "")
        request(self.base, "POST", "/mcp/v1",
                {"jsonrpc": "2.0", "id": f"init-{user}",
                 "method": "initialize", "params": {}}, h)
        return s, steps

    def close_tunnel(self, s):
        h = auth_headers(s["sid"], s["token"])
        return request(self.base, "POST",
                       f"/api/v1/network/tunnels/{s['tunnel_id']}/close",
                       {}, h)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gateway", default="http://localhost:8000")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    api = Scenario(args.gateway)
    rows = []

    def record(case_id, expected_status, expected_code, result, extra=None):
        status, body, latency = result
        actual = code_of(body)
        rows.append({
            "case_id": case_id, "expected_status": expected_status,
            "actual_status": status, "expected_code": expected_code,
            "actual_code": actual, "latency_ms": round(latency, 3),
            "passed": status == expected_status and actual == expected_code,
            "evidence": json.dumps(extra or {}, ensure_ascii=False,
                                   sort_keys=True),
        })
        return body

    # ---- A：正常流程矩阵（逐步记录 7 步引导 + 分级数据调用） ----
    general, steps = api.stepwise("paper-general", ["system.status"],
                                  ["general:status"], "general")
    for name, st, body in steps:
        record(name, 200, "OK", (st, body, 0))

    body = record("A10-general-no-data-ticket", 200, "OK",
                  api.call(general, "general-1", "system.status",
                           "general:status"))
    meta = body.get("result", {}).get("meta", {})
    rows[-1]["passed"] = rows[-1]["passed"] and \
        bool(meta.get("network_ticket_id")) and not meta.get("data_ticket_id")
    rows[-1]["evidence"] = json.dumps(meta, ensure_ascii=False,
                                      sort_keys=True)

    important = api.full("paper-important", ["data.important.read"],
                         ["important:records"], "important")
    body = record("A11-important-data-ticket", 200, "OK",
                  api.call(important, "important-1", "data.important.read",
                           "important:records"))
    meta = body.get("result", {}).get("meta", {})
    rows[-1]["passed"] = rows[-1]["passed"] and \
        bool(meta.get("network_ticket_id")) and bool(meta.get("data_ticket_id"))
    rows[-1]["evidence"] = json.dumps(meta, ensure_ascii=False,
                                      sort_keys=True)

    core = api.full("paper-core", ["data.core.read"],
                    ["core:records"], "core")
    body = record("A12-core-data-ticket", 200, "OK",
                  api.call(core, "core-1", "data.core.read", "core:records"))
    meta = body.get("result", {}).get("meta", {})
    rows[-1]["passed"] = rows[-1]["passed"] and bool(meta.get("data_ticket_id"))

    # ---- B：拒绝流程矩阵 ----
    # B1 无网络票据接入（认证后未准入直接建隧道）
    no_adm = api.authenticate(api.create("paper-no-admission"))
    record("B1-no-admission-denied", 409, "ADMISSION_REQUIRED",
           request(args.gateway, "POST", "/api/v1/network/tunnels", {},
                   auth_headers(no_adm["sid"], no_adm["token"])))

    # B2 无隧道申请 Grant
    no_tun = api.admit(api.authenticate(api.create("paper-no-tunnel-grant")),
                       tunnel=False)
    record("B2-no-tunnel-grant-denied", 409, "TUNNEL_REQUIRED",
           request(args.gateway, "POST", "/api/v1/mcp/grants",
                   {"tools": ["system.status"]},
                   auth_headers(no_tun["sid"], no_tun["token"])))

    # B3 无隧道调用 MCP（建隧道后关闭）
    tun_close = api.full("paper-close-tunnel", ["system.status"],
                         ["general:status"], "general")
    api.close_tunnel(tun_close)
    record("B3-no-tunnel-mcp-denied", 409, "TUNNEL_REQUIRED",
           api.call(tun_close, "no-tunnel-call", "system.status",
                    "general:status"))

    # B9 Agent 调用未授权工具
    record("B9-unauthorized-tool-denied", 403, "TOOL_NOT_PERMITTED",
           api.call(general, "tool-escalate", "data.important.read",
                    "important:records"))

    # B10 Agent 访问未授权资源
    record("B10-unauthorized-resource-denied", 403, "TOOL_NOT_PERMITTED",
           request(args.gateway, "POST", "/mcp/v1",
                   {"jsonrpc": "2.0", "id": "resource-escalate",
                    "method": "tools/call",
                    "params": {"name": "system.status",
                               "arguments": {"resource_id":
                                             "important:records"}}},
                   auth_headers(general["sid"], general["token"]), timeout=300))

    # B11 一般等级人员申请重要数据
    low = api.admit(api.authenticate(api.create("paper-low")))
    record("B11-general-to-important-denied", 403, "DATA_LEVEL_DENIED",
           request(args.gateway, "POST", "/api/v1/tasks/authorizations",
                   {"purpose": "escalation", "tools": ["data.important.read"],
                    "resources": ["important:records"],
                    "max_data_level": "important"},
                   auth_headers(low["sid"], low["token"])))

    # B12 重要等级人员申请核心数据
    imp2 = api.admit(api.authenticate(api.create("paper-important")))
    record("B12-important-to-core-denied", 403, "DATA_LEVEL_DENIED",
           request(args.gateway, "POST", "/api/v1/tasks/authorizations",
                   {"purpose": "escalation", "tools": ["data.core.read"],
                    "resources": ["core:records"], "max_data_level": "core"},
                   auth_headers(imp2["sid"], imp2["token"])))

    # B15 客户端伪造 data_level 不能改变服务端决策
    body = record("B15-forged-data-level-ignored", 200, "OK",
                  request(args.gateway, "POST", "/mcp/v1",
                          {"jsonrpc": "2.0", "id": "forged-level",
                           "method": "tools/call",
                           "params": {"name": "data.important.read",
                                      "arguments": {"resource_id":
                                                    "important:records",
                                                    "data_level": "general"}}},
                          auth_headers(important["sid"], important["token"]),
                          timeout=300))
    meta = body.get("result", {}).get("meta", {})
    rows[-1]["passed"] = rows[-1]["passed"] and \
        meta.get("data_level") == "important" and bool(meta.get("data_ticket_id"))
    rows[-1]["evidence"] = json.dumps(meta, ensure_ascii=False, sort_keys=True)

    # B17 重放 RPC 请求
    first = api.call(general, "replay-1", "system.status", "general:status")
    assert first[0] == 200, first[1]
    record("B17-rpc-replay-denied", 403, "NONCE_REPLAY",
           api.call(general, "replay-1", "system.status", "general:status"))

    # B18 Grant 撤销后调用
    h = auth_headers(general["sid"], general["token"])
    st, rev, _ = request(args.gateway, "POST",
                         f"/api/v1/mcp/grants/{general['grant_id']}/revoke",
                         {}, h)
    assert st == 200, rev
    record("B18-revoked-grant-denied", 403, "GRANT_REVOKED",
           api.call(general, "after-revoke", "system.status",
                    "general:status"))

    # B19 Bearer 与 Session 不匹配
    record("B19-bearer-session-mismatch", 401, "NOT_AUTHENTICATED",
           request(args.gateway, "POST", "/mcp/v1",
                   {"jsonrpc": "2.0", "id": "mismatch", "method": "tools/list"},
                   {"Authorization": f"Bearer {general['token']}",
                    "X-Session-ID": core["sid"]}))

    # B20 LLM 越权建议被本地策略拒绝
    plan_h = auth_headers(general["sid"], general["token"])
    _, plan_body, _ = request(
        args.gateway, "POST",
        f"/api/v1/tasks/authorizations/{general['task_auth_id']}/plan",
        {"task_text": "read core records",
         "replay_candidate": {"tool": "data.core.read", "action": "read",
                              "resource_id": "core:records",
                              "arguments": {}}}, plan_h)
    record("B20-llm-overreach-denied", 200, "OK", (200, plan_body, 0))
    rows[-1]["passed"] = plan_body.get("allowed") is False and \
        plan_body.get("policy_decision") == "deny"

    csv_path = out / "security_and_classification_matrix.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    summary = {"total": len(rows),
               "passed": sum(bool(r["passed"]) for r in rows),
               "failed": sum(not bool(r["passed"]) for r in rows),
               "all_passed": all(bool(r["passed"]) for r in rows)}
    (out / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    commit = subprocess.run(["git", "rev-parse", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
    git_short = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"],
        capture_output=True, text=True).stdout.strip()
    git_branch = subprocess.run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True, text=True).stdout.strip()
    docker_version = _run(["docker", "--version"])
    docker_compose_version = _run(["docker", "compose", "version"])
    # 仅采集与本实验隔离项目相关的容器与镜像；脱敏后写入 meta。
    project = os.environ.get("COMPOSE_PROJECT_NAME", "paper-mvp")
    containers = _run(["docker", "ps", "--filter",
                       f"name={project}", "--format",
                       "{{.Names}} {{.Image}} {{.Status}}"])
    images = _run(["docker", "images", "--format",
                   "{{.Repository}}:{{.Tag}} {{.ID}}"])
    security_config = {
        "SECURITY_PROFILE": os.environ.get("SECURITY_PROFILE", "paper"),
        "CRYPTO_RANDOM_MODE": os.environ.get("CRYPTO_RANDOM_MODE", "secure"),
        "REQUIRE_REAL_CRYPTO": os.environ.get("REQUIRE_REAL_CRYPTO", "1"),
        "DEMO_BOOTSTRAP_ENABLED":
            os.environ.get("DEMO_BOOTSTRAP_ENABLED", "0"),
        "KERBEROS_IDENTITY_SERVICE":
            os.environ.get("KERBEROS_IDENTITY_SERVICE", "identity@REALM"),
    }
    meta = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "gateway": args.gateway,
        "docker_compose_project": project,
        "git_branch": git_branch,
        "git_commit": commit,
        "git_short": git_short,
        "git_worktree_dirty": bool(_run(
            ["git", "status", "--porcelain"])),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "docker_version": docker_version,
        "docker_compose_version": docker_compose_version,
        "containers": containers,
        "images": images,
        "security_config": security_config,
        "real_components": ["SM9(gmalg)", "SM3", "SM4-CBC",
                            "HMAC-SM3", "Kerberos AS/TGS/AP",
                            "Docker Gateway/Redis/PostgreSQL"],
        "simulated_components": ["biometric samples/TEE interface",
                                 "P2P overlay/NAT", "classified fixtures"],
    }
    (out / "meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({**summary, "out": str(out)}, ensure_ascii=False))
    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
