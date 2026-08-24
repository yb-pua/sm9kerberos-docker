"""V9 并发压测：≥100 会话 / ≥1000 次 MCP 调用，输出 p50/p95/p99/QPS。

用法：
    python tests/load/load_test.py --gateway http://localhost:8000 \
        --sessions 100 --calls 1000 --concurrency 20 --out load_1s.json

阶段：
  A 并发创建会话（POST /api/v1/sessions）
  B 并发 bootstrap（生物+设备+准入+ST+grant 全链）
  C 并发 MCP tools/call protected.echo（双票据四步验证全链）
统计各阶段延迟分位数与 QPS；错误计数非零则退出码 1。
仅用 stdlib，可在任何装了 Python 的机器上对网关压测。
"""

import argparse
import json
import statistics
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

REQ_HEADERS = {"Content-Type": "application/json"}
TIMEOUT = 60  # 由 --timeout 覆盖；bootstrap/四步验证单次可达数秒


def req(gw, method, path, body=None, headers=None, timeout=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(gw + path, data=data, method=method)
    for k, v in {**REQ_HEADERS, **(headers or {})}.items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=timeout or TIMEOUT) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode() or "{}")
        except json.JSONDecodeError:
            return e.code, {}
    except Exception as e:  # 连接层失败也计为错误样本
        return 0, {"_exc": str(e)}


def pct(sorted_lat, q):
    if not sorted_lat:
        return 0.0
    idx = min(len(sorted_lat) - 1, max(0, round(q / 100 * len(sorted_lat)) - 1))
    return sorted_lat[idx]


def summarize(lat_s, wall_s, errors):
    lat = sorted(lat_s)
    n = len(lat)
    return {
        "n": n,
        "errors": errors,
        "p50_ms": round(pct(lat, 50) * 1000, 1),
        "p95_ms": round(pct(lat, 95) * 1000, 1),
        "p99_ms": round(pct(lat, 99) * 1000, 1),
        "mean_ms": round(statistics.fmean(lat) * 1000, 1) if lat else 0,
        "max_ms": round(lat[-1] * 1000, 1) if lat else 0,
        "qps": round(n / wall_s, 1) if wall_s > 0 else 0.0,
        "wall_s": round(wall_s, 2),
    }


def run_phase(fn, jobs, concurrency):
    """并发执行 fn(i)；fn 返回 (ok, latency_s, reason)。"""
    lat, errs = [], {}
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        for ok_, ms, why_ in ex.map(fn, range(jobs)):
            if ok_:
                lat.append(ms)
            else:
                errs[why_] = errs.get(why_, 0) + 1
    out = summarize(lat, time.perf_counter() - t0, sum(errs.values()))
    if errs:
        out["error_kinds"] = errs
    return out


def why(st, r):
    """失败原因归类：连接层超时 vs HTTP 状态码。"""
    return "timeout/connect" if st == 0 else f"http_{st}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gateway", default="http://localhost:8000")
    ap.add_argument("--sessions", type=int, default=100)
    ap.add_argument("--calls", type=int, default=1000)
    ap.add_argument("--concurrency", type=int, default=4,
                    help="并发度；SM9 纯 Python 四步验证单次数秒，"
                         "过高会因安全锁串行化而超时")
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    gw = a.gateway.rstrip("/")
    global TIMEOUT
    TIMEOUT = a.timeout

    st, rz = req(gw, "GET", "/readyz")
    assert st == 200 and rz.get("healthy_nodes", 0) >= 1, f"gateway not ready: {rz}"
    n_nodes = rz["healthy_nodes"]

    # 会话状态预分配
    sess = [None] * a.sessions

    def phase_create(i):
        t0 = time.perf_counter()
        st, r = req(gw, "POST", "/api/v1/sessions",
                    {"user_id": f"load-{i}", "fixture_subject_id": f"load-{i}"})
        ok_ = st == 200 and r.get("ok")
        if ok_:
            sess[i] = {"sid": r["session_id"]}
        return ok_, time.perf_counter() - t0, why(st, r)

    def phase_bootstrap(i):
        s = sess[i]
        t0 = time.perf_counter()
        st, b = req(gw, "POST", "/api/v1/flows/bootstrap",
                    {"user_id": f"load-{i}", "session_id": s["sid"],
                     "fixture_subject_id": f"load-{i}"},
                    headers={"X-Session-ID": s["sid"]})
        ok_ = st == 200 and b.get("ok")
        if ok_:
            s["token"] = b["session_token"]
        return ok_, time.perf_counter() - t0, why(st, b)

    call_state = {"k": 0}

    def make_call(i):
        s = sess[i % a.sessions]
        rid = 100000 + i
        t0 = time.perf_counter()
        st, r = req(gw, "POST", "/mcp/v1",
                    {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                     "params": {"name": "protected.echo",
                                "arguments": {"message": f"m{i}"}}},
                    headers={"Authorization": f"Bearer {s.get('token', '')}",
                             "X-Session-ID": s["sid"]})
        ok_ = st == 200 and isinstance(r.get("result"), dict) \
            and "meta" in r["result"]
        return bool(ok_), time.perf_counter() - t0, why(st, r)

    p1 = run_phase(phase_create, a.sessions, a.concurrency)
    p2 = run_phase(phase_bootstrap, a.sessions, a.concurrency)

    # MCP 前置 initialize（每会话一次，串行足够快且不参与计时）
    for s in sess:
        if not s.get("token"):
            continue
        req(gw, "POST", "/mcp/v1",
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            headers={"Authorization": f"Bearer {s['token']}",
                     "X-Session-ID": s["sid"]})
        req(gw, "POST", "/mcp/v1",
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers={"Authorization": f"Bearer {s['token']}",
                     "X-Session-ID": s["sid"]})

    p3 = run_phase(make_call, a.calls, a.concurrency)

    result = {
        "gateway": gw,
        "healthy_nodes": n_nodes,
        "config": {"sessions": a.sessions, "calls": a.calls,
                   "concurrency": a.concurrency},
        "phase_A_session_create": p1,
        "phase_B_bootstrap_fullchain": p2,
        "phase_C_mcp_tools_call_dual_ticket": p3,
        "pass": p1["errors"] == 0 and p2["errors"] == 0 and p3["errors"] == 0,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    text = json.dumps(result, ensure_ascii=False, indent=2)
    print(text)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
