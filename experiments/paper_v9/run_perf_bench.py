"""论文性能数据采集：经 Docker Gateway 采集各安全阶段耗时。

每组指标：预热若干次后正式重复 30 次，统计
count/mean/median/std/p95/min/max。结果输出 CSV + summary.json，
不保存任何密钥或完整票据材料。

用法：
  python experiments/paper_v9/run_perf_bench.py \
      --gateway http://localhost:8000 --out <dir>
"""

import argparse
import csv
import json
import statistics
import time
import urllib.error
import urllib.request
from pathlib import Path


def request(base, method, path, body=None, headers=None, timeout=300):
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


def ah(sid, token=""):
    out = {"X-Session-ID": sid}
    if token:
        out["Authorization"] = f"Bearer {token}"
    return out


def summarize(name, values_ms, note=""):
    if not values_ms:
        return {"metric": name, "count": 0, "note": note}
    v = sorted(values_ms)
    return {
        "metric": name,
        "count": len(v),
        "mean": round(statistics.mean(v), 3),
        "median": round(statistics.median(v), 3),
        "stdev": round(statistics.pstdev(v), 3),
        "p95": round(v[int(len(v) * 0.95) - 1] if len(v) >= 20 else v[-1], 3),
        "min": round(min(v), 3),
        "max": round(max(v), 3),
        "note": note,
    }


def new_session(base, user):
    st, r, _ = request(base, "POST", "/api/v1/sessions",
                       {"user_id": user, "fixture_subject_id": user})
    assert st == 200, r
    return r["session_id"]


def auth(base, user):
    """一次完整认证，返回 (耗时字段dict, token)。"""
    sid = new_session(base, user)
    h = ah(sid)
    request(base, "POST", "/api/v1/biometric/enroll", {}, h)
    st, ch, _ = request(base, "POST", "/api/v1/auth/challenges", {}, h)
    st, r, ms = request(base, "POST", "/api/v1/auth/verify",
                        {"challenge_id": ch["challenge_id"]}, h)
    assert st == 200, r
    kerberos = r.get("kerberos", {})
    return {
        "authenticate_ms": r.get("authenticate_ms", ms),
        "as_ms": kerberos.get("as_ms", 0.0),
        "tgs_ms": kerberos.get("tgs_ms", 0.0),
        "ap_ms": kerberos.get("ap_ms", 0.0),
    }, r["session_token"], sid


def admit_and_tunnel(base, sid, token):
    h = ah(sid, token)
    st, dev, _ = request(base, "POST", "/api/v1/devices/register", {}, h)
    st, adm, _ = request(base, "POST", "/api/v1/network/admissions", {}, h)
    st, tun, _ = request(base, "POST", "/api/v1/network/tunnels", {}, h)
    assert st == 200, tun
    return dev, adm, tun


def delegate(base, sid, token, tools, resources, max_level):
    h = ah(sid, token)
    st, task, _ = request(
        base, "POST", "/api/v1/tasks/authorizations",
        {"purpose": "perf", "tools": tools, "resources": resources,
         "max_data_level": max_level}, h)
    assert st == 200, task
    st, grant, _ = request(
        base, "POST", "/api/v1/mcp/grants",
        {"tools": tools, "task_auth_id": task["task_auth_id"]}, h)
    assert st == 200, grant
    request(base, "POST", "/mcp/v1",
            {"jsonrpc": "2.0", "id": "perf-init", "method": "initialize",
             "params": {}}, h)
    return task, grant


def mcp_call(base, sid, token, rpc_id, tool, resource):
    st, r, ms = request(
        base, "POST", "/mcp/v1",
        {"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call",
         "params": {"name": tool, "arguments": {"resource_id": resource}}},
        ah(sid, token), timeout=300)
    assert st == 200, r
    return r["result"]["meta"].get("elapsed_ms", ms)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gateway", default="http://localhost:8000")
    ap.add_argument("--out", required=True)
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--repeat", type=int, default=30)
    args = ap.parse_args()
    base = args.gateway
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    metrics = []
    raw_rows = []

    def add_metric(name, values_ms, note=""):
        values = [float(v) for v in values_ms]
        metrics.append(summarize(name, values, note))
        for idx, value in enumerate(values, 1):
            raw_rows.append({"metric": name, "iteration": idx,
                             "value_ms": round(value, 6), "note": note})

    def collect(name, fn, note=""):
        for _ in range(args.warmup):
            try:
                fn()
            except Exception:
                pass
        vals = []
        for _ in range(args.repeat):
            try:
                vals.append(fn())
            except Exception:
                pass
        add_metric(name, vals, note)

    # C1-C5：生物验证 / SM9签名 / AS / TGS / AP（一次认证内部分阶段）
    auth_samples = {"authenticate": [], "as": [], "tgs": [], "ap": []}
    for _ in range(args.warmup):
        auth(base, "perf-warmup")
    for _ in range(args.repeat):
        d, _, _ = auth(base, "perf-auth")
        auth_samples["authenticate"].append(d["authenticate_ms"])
        auth_samples["as"].append(d["as_ms"])
        auth_samples["tgs"].append(d["tgs_ms"])
        auth_samples["ap"].append(d["ap_ms"])
    add_metric("C1-biometric-and-sm9-sign", auth_samples["authenticate"],
               "生物门控+SM9签名+证明生成（authenticate_ms）")
    add_metric("C3-kerberos-as", auth_samples["as"], "AS 阶段签发 TGT")
    add_metric("C4-kerberos-tgs", auth_samples["tgs"],
               "TGS 阶段签发身份服务票据")
    add_metric("C5-kerberos-ap", auth_samples["ap"],
               "AP 阶段身份服务票据验证")

    # C6：ST_net 签发与节点准入。使用 HTTP 端到端时延，避免将节点准入
    # 混入隧道建立时间；每次均创建新的已认证会话。
    admission_ms = []
    for _ in range(args.repeat):
        _, token, sid = auth(base, "perf-admission")
        h = ah(sid, token)
        request(base, "POST", "/api/v1/devices/register", {}, h)
        st, adm, wall_ms = request(
            base, "POST", "/api/v1/network/admissions", {}, h)
        assert st == 200, adm
        admission_ms.append(wall_ms)
    add_metric("C6-network-ticket-admission", admission_ms,
               "ST_net签发、验证与节点准入HTTP端到端耗时")

    # C7/C8：SM9 密钥协商 / 隧道建立（每次新建会话串行计时 handshake_ms）
    kex_ms, tunnel_wall_ms = [], []
    for _ in range(args.repeat):
        sid = new_session(base, "perf-tun")
        h = ah(sid)
        request(base, "POST", "/api/v1/biometric/enroll", {}, h)
        st, ch, _ = request(base, "POST", "/api/v1/auth/challenges", {}, h)
        st, r, _ = request(base, "POST", "/api/v1/auth/verify",
                           {"challenge_id": ch["challenge_id"]}, h)
        token = r["session_token"]
        h = ah(sid, token)
        request(base, "POST", "/api/v1/devices/register", {}, h)
        request(base, "POST", "/api/v1/network/admissions", {}, h)
        st, tun, wall_ms = request(
            base, "POST", "/api/v1/network/tunnels", {}, h)
        assert st == 200, tun
        kex_ms.append(tun.get("handshake_ms", 0.0))
        tunnel_wall_ms.append(wall_ms)
    add_metric("C7-sm9-key-agreement", kex_ms,
               "SM9密钥协商服务端计时（handshake_ms）")
    add_metric("C8-tunnel-establish", tunnel_wall_ms,
               "隧道创建请求HTTP端到端耗时（含协商、确认与响应）")

    # C9：SM4 隧道帧加解密
    sid = new_session(base, "perf-frame")
    h = ah(sid)
    request(base, "POST", "/api/v1/biometric/enroll", {}, h)
    st, ch, _ = request(base, "POST", "/api/v1/auth/challenges", {}, h)
    st, r, _ = request(base, "POST", "/api/v1/auth/verify",
                       {"challenge_id": ch["challenge_id"]}, h)
    token = r["session_token"]
    h = ah(sid, token)
    request(base, "POST", "/api/v1/devices/register", {}, h)
    request(base, "POST", "/api/v1/network/admissions", {}, h)
    st, tun, _ = request(base, "POST", "/api/v1/network/tunnels", {}, h)
    tid = tun["tunnel_id"]
    import base64 as b64
    frame_ms = []
    for i in range(args.repeat):
        st, fr, ms = request(
            base, "POST", f"/api/v1/network/tunnels/{tid}/frames",
            {"payload_b64": b64.b64encode(b"perf-frame").decode(),
             "dst_vaddr": "10.200.0.254"}, h)
        assert st == 200, fr
        frame_ms.append(fr.get("elapsed_ms", ms))
    add_metric("C9-sm4-tunnel-frame", frame_ms,
               "SM4-CBC+HMAC-SM3隧道帧加解密往返")

    # C10/C11/C12/C13：任务授权 / 一般/重要/核心数据授权与调用
    def build(user, tools, resources, level):
        sid = new_session(base, user)
        h = ah(sid)
        request(base, "POST", "/api/v1/biometric/enroll", {}, h)
        st, ch, _ = request(base, "POST", "/api/v1/auth/challenges", {}, h)
        st, r, _ = request(base, "POST", "/api/v1/auth/verify",
                           {"challenge_id": ch["challenge_id"]}, h)
        token = r["session_token"]
        dev, adm, tun = admit_and_tunnel(base, sid, token)
        return sid, token, tun

    # C10 任务授权签名+验证
    sid, token, tun = build("perf-task", ["system.status"],
                            ["general:status"], "general")
    h = ah(sid, token)
    task_ms = []
    for _ in range(args.warmup):
        request(base, "POST", "/api/v1/tasks/authorizations",
                {"purpose": "p", "tools": ["system.status"],
                 "resources": ["general:status"]}, h)
    for _ in range(args.repeat):
        st, task, ms = request(
            base, "POST", "/api/v1/tasks/authorizations",
            {"purpose": "p", "tools": ["system.status"],
             "resources": ["general:status"], "max_data_level": "general"}, h)
        assert st == 200, task
        task_ms.append(ms)
    add_metric("C10-human-task-authorization", task_ms,
               "Human任务授权SM9签名+验签")

    # C11/C12/C13：分级数据授权与调用（等级由服务端 policy 决定，用户须在
    # HUMAN_CLEARANCE_POLICY_JSON 中配置对应等级）
    level_samples = {}
    for level, tool, res, user in (("general", "system.status",
                                    "general:status", "perf-general"),
                                   ("important", "data.important.read",
                                    "important:records", "paper-important"),
                                   ("core", "data.core.read",
                                    "core:records", "paper-core")):
        sid, token, tun = build(user, [tool], [res], level)
        h = ah(sid, token)
        task, grant = delegate(base, sid, token, [tool], [res], level)
        call_ms = []
        for i in range(args.repeat):
            call_ms.append(mcp_call(base, sid, token, f"{level}-{i}",
                                    tool, res))
        label = {"general": "C11", "important": "C12", "core": "C13"}[level]
        level_samples[level] = call_ms
        add_metric(f"{label}-{level}-data-call", call_ms,
                   f"{level}数据授权+调用（含票据签发）")

    # C14：按相同重复序号计算 important - general 的配对差值，保留差值分布，
    # 不用“均值相减后方差置零”的伪统计。
    paired_overhead = [imp - gen for gen, imp in zip(
        level_samples.get("general", []),
        level_samples.get("important", []))]
    add_metric("C14-data-ticket-overhead", paired_overhead,
               "同序号important调用相对general调用的配对时延差")

    # C15：LLM 规划耗时 + 本地策略验证耗时（replay 模式）
    sid, token, tun = build("perf-plan", ["system.status"],
                            ["general:status"], "general")
    h = ah(sid, token)
    task, grant = delegate(base, sid, token, ["system.status"],
                           ["general:status"], "general")
    plan_ms = []
    for _ in range(args.warmup):
        request(base, "POST",
                f"/api/v1/tasks/authorizations/{task['task_auth_id']}/plan",
                {"task_text": "status",
                 "replay_candidate": {"tool": "system.status", "action": "read",
                                      "resource_id": "general:status",
                                      "arguments": {}}}, h)
    for _ in range(args.repeat):
        st, pl, ms = request(
            base, "POST",
            f"/api/v1/tasks/authorizations/{task['task_auth_id']}/plan",
            {"task_text": "status",
             "replay_candidate": {"tool": "system.status", "action": "read",
                                  "resource_id": "general:status",
                                  "arguments": {}}}, h)
        assert st == 200, pl
        plan_ms.append(pl.get("planning_ms", ms))
    add_metric("C15-replay-plan-policy", plan_ms,
               "确定性候选计划解析与本地策略裁决（replay，非真实LLM推理）")

    # C16：成功请求与拒绝请求延迟对比
    sid, token, tun = build("perf-latency", ["system.status"],
                            ["general:status"], "general")
    h = ah(sid, token)
    task, grant = delegate(base, sid, token, ["system.status"],
                           ["general:status"], "general")
    ok_ms, deny_ms = [], []
    for i in range(args.repeat):
        ok_ms.append(mcp_call(base, sid, token, f"ok-{i}", "system.status",
                              "general:status"))
    # 拒绝请求（越权工具）：计时到 403
    for i in range(args.repeat):
        st, r, ms = request(
            base, "POST", "/mcp/v1",
            {"jsonrpc": "2.0", "id": f"deny-{i}", "method": "tools/call",
             "params": {"name": "data.important.read",
                        "arguments": {"resource_id": "important:records"}}},
            h, timeout=300)
        assert st == 403, r
        deny_ms.append(ms)
    add_metric("C16-success-latency", ok_ms, "成功tools/call")
    add_metric("C16-denied-latency", deny_ms, "拒绝tools/call（越权403）")

    # 输出
    csv_path = out / "perf_metrics.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["metric", "count", "mean", "median",
                                          "stdev", "p95", "min", "max", "note"])
        w.writeheader()
        w.writerows(metrics)
    raw_path = out / "perf_raw_samples.csv"
    with raw_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["metric", "iteration",
                                          "value_ms", "note"])
        w.writeheader()
        w.writerows(raw_rows)
    (out / "perf_summary.json").write_text(
        json.dumps({"metrics": metrics,
                    "warmup": args.warmup, "repeat": args.repeat,
                    "gateway": base}, ensure_ascii=False, indent=2),
        encoding="utf-8")
    print(json.dumps({"metrics": len(metrics), "out": str(out)},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
