"""收集验证产物：环境信息 / 拓扑快照 / 冒烟链 / 审计样本。

用法：python scripts/collect_artifacts.py --out-dir artifacts/v9_validation/<ts>
依赖一个正在运行的栈（V9_GATEWAY_URL，默认 http://localhost:8000）。
"""

import argparse
import json
import os
import platform as pyplatform
import sys
import time
import urllib.error
import urllib.request

GW = os.environ.get("V9_GATEWAY_URL", "http://localhost:8000")


def get(path, headers=None):
    req = urllib.request.Request(GW + path)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode() or "{}")


def post(path, body, headers=None):
    req = urllib.request.Request(GW + path,
                                 data=json.dumps(body).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return {"_status": e.code, "_body": e.read().decode()[:300]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args()
    os.makedirs(a.out_dir, exist_ok=True)

    def dump(name, obj):
        p = os.path.join(a.out_dir, name)
        with open(p, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)
        print(f"wrote {name}")

    # 02 环境信息
    import subprocess
    def sh(*cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=30).stdout.strip()
        except Exception as e:
            return str(e)
    dump("02_env_info.json", {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "python": sys.version.split()[0],
        "os": f"{pyplatform.system()} {pyplatform.release()}",
        "gateway": GW,
        "docker_version": sh("docker", "version", "--format",
                             "{{.Server.Version}}"),
        "compose_version": sh("docker", "compose", "version", "--short"),
        "git_head": sh("git", "rev-parse", "--short", "HEAD"),
        "image_v9_platform": sh("docker", "image", "inspect", "v9-platform",
                                "--format", "{{.Id}} {{.Created}}")[:120],
        "image_v9_reference_client": sh(
            "docker", "image", "inspect", "v9-reference-client",
            "--format", "{{.Id}} {{.Created}}")[:120],
    })

    # 09 拓扑快照
    readyz = get("/readyz")
    nodes = get("/api/v1/system/nodes")
    topo = get("/api/v1/system/topology")
    caps = get("/api/v1/system/capabilities")
    dump("09_topology_snapshot.json", {
        "readyz": readyz,
        "capabilities": caps,
        "topology": topo,
        "nodes": [{"node_id": n["node_id"], "addr": n["addr"],
                   "health": n["health"], "mode": n.get("biometric_mode"),
                   "capabilities": n.get("capabilities")}
                  for n in nodes.get("nodes", [])],
    })

    # 10 审计链样本（跑一次全链，取 3 张票据的链）
    samples = []
    for i in range(3):
        st_body = {"user_id": f"audit-sample-{i}",
                   "fixture_subject_id": f"audit-sample-{i}"}
        s = post("/api/v1/sessions", st_body)
        sid = s["session_id"]
        b = post("/api/v1/flows/bootstrap",
                 {**st_body, "session_id": sid},
                 headers={"X-Session-ID": sid})
        tok = b["session_token"]
        h = {"Authorization": f"Bearer {tok}", "X-Session-ID": sid}
        post("/mcp/v1", {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                         "params": {}}, headers=h)
        post("/mcp/v1", {"jsonrpc": "2.0",
                         "method": "notifications/initialized"}, headers=h)
        call = post("/mcp/v1", {"jsonrpc": "2.0", "id": 2,
                                "method": "tools/call",
                                "params": {"name": "protected.echo",
                                           "arguments": {"message": "a"}}},
                    headers=h)
        tid = (call.get("result", {}).get("meta", {}) or {}).get("ticket_id")
        chain = get(f"/api/v1/audit/chains/{tid}", headers=h) if tid else {}
        evs = get("/api/v1/audit/events?limit=5&session_id=" + sid,
                  headers=h)
        samples.append({
            "session_id": sid, "ticket_id": tid,
            "owner_node": (call.get("result", {}).get("meta", {})
                           or {}).get("owner_node"),
            "chain_intact": chain.get("chain", {}).get("intact"),
            "chain_len": chain.get("chain", {}).get("length"),
            "recent_events": [
                {"scope": e.get("scope"), "action": e.get("action"),
                 "result": e.get("result")} for e in evs.get("events", [])][:5],
        })
    dump("10_audit_samples.json", {
        "note": "每会话 tools/call 后取审计链；intact 必须全部为 true",
        "all_intact": all(x["chain_intact"] is True for x in samples),
        "samples": samples,
    })


if __name__ == "__main__":
    main()
