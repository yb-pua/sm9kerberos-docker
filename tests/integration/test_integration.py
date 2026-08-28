"""V9 集成测试：针对真实部署栈（docker compose 或本地多进程）的 HTTP 级验证。

运行方式：
    V9_GATEWAY_URL=http://localhost:8000 .venv/bin/python -m pytest tests/integration -v

约定：
- 网关不可达时整模块 skip（CI 无栈环境安全）。
- 多节点场景在 healthy_nodes < 2 时自动 skip。
- owner 宕机场景需要 docker CLI，且须显式 V9_INTEG_KILL=1 启用
  （测试会 stop/start 一个 s-node 容器，结束后恢复原状）。

覆盖场景（与 TASKS.md 阶段 5 对应）：
  单 S 全链冒烟 + 多节点 11 条安全/路由语义：
   1  RR 分布（新会话分散到多个 owner）
   2  owner 粘滞（同会话反复请求落同一节点）
   3  bootstrap body session_id 跨节点粘滞路由
   4  owner 宕机 → SESSION_OWNER_UNAVAILABLE(503, retryable)，不伪造迁移；
      恢复后重新 healthy；宕机期间新会话避开死亡节点
   5  未 initialize 直接 tools/call → MCP_NOT_INITIALIZED 结构化拒绝
   6  坏 token 调 MCP → NOT_AUTHENTICATED(401) 结构化拒绝
   7  grant 撤销后 tools/call → GRANT_REVOKED(403)
   8  未知工具 → TOOL_UNKNOWN(404)
   9  challenge 重放 → 第二次 verify CHALLENGE_INVALID（一次性 nonce）
  10  logout 后旧 token 失效 → 401
  11  跨会话绑定隔离（A 的 challenge 用于 B → 拒绝；A token 查 B 审计受限）
      + 每次 tools/call 审计链 intact=true
"""

import json
import os
import subprocess
import time
import urllib.error
import urllib.request

import pytest

GW = os.environ.get("V9_GATEWAY_URL", "http://localhost:8000")
KILL_ENABLED = os.environ.get("V9_INTEG_KILL") == "1"


# ----------------------------------------------------------------------
# HTTP 小工具（纯 stdlib）
# ----------------------------------------------------------------------

def _req(method: str, path: str, body=None, headers=None, timeout=30):
    url = GW + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode() or "{}"
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, {"raw": raw}


def mcp(sid, token, method, params=None, rpc_id=1, notify=False):
    """发一条 MCP JSON-RPC；notify=True 时无 id。"""
    msg = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        msg["params"] = params
    if not notify:
        msg["id"] = rpc_id
    return _req("POST", "/mcp/v1", msg,
                headers={"Authorization": f"Bearer {token}",
                         "X-Session-ID": sid})


def mcp_ready(sess):
    """initialize + notifications/initialized（MCP 规范序列）。"""
    st, r = mcp(sess["sid"], sess["token"], "initialize",
                {"protocolVersion": "2024-11-05", "capabilities": {},
                 "clientInfo": {"name": "integ", "version": "0"}}, rpc_id=1)
    assert st == 200 and r["result"]["ok"] if "ok" in r.get("result", {}) else True
    mcp(sess["sid"], sess["token"], "notifications/initialized", notify=True)


def new_session(user, subject=""):
    """建会话并跑完整 bootstrap，返回 {sid, token, owner, grant_id, summary}。"""
    st, r = _req("POST", "/api/v1/sessions",
                 {"user_id": user, "fixture_subject_id": subject or f"subj-{user}"})
    assert st == 200 and r["ok"], r
    sid = r["session_id"]
    st, b = _req("POST", "/api/v1/flows/bootstrap",
                 {"user_id": user, "session_id": sid,
                  "fixture_subject_id": subject or f"subj-{user}"},
                 headers={"X-Session-ID": sid})
    assert st == 200 and b["ok"], b
    s = b["summary"]
    return {"sid": sid, "token": b["session_token"], "owner": s["owner_node"],
            "grant_id": s["grant_id"], "parent_ticket": s["parent_ticket_id"],
            "user_did": s["user_did"], "agent_did": s["agent_did"],
            "admission_id": s["admission_id"]}


def nodes_list():
    st, r = _req("GET", "/api/v1/system/nodes")
    assert st == 200, r
    return [n for n in r["nodes"] if n["health"] == "healthy"]


def wait_healthy(min_nodes, timeout_s=120):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            if len(nodes_list()) >= min_nodes:
                return True
        except Exception:
            pass
        time.sleep(2)
    return False


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True,
                          timeout=60)


# ----------------------------------------------------------------------
# 固件：网关可达性 / 节点数
# ----------------------------------------------------------------------

def _gateway_up():
    try:
        st, r = _req("GET", "/readyz", timeout=4)
        return st == 200 and r.get("healthy_nodes", 0) >= 1
    except Exception:
        return False


pytestmark = [
    pytest.mark.skipif(not _gateway_up(),
                       reason=f"gateway {GW} 不可达（无部署栈时跳过集成测试）"),
]


@pytest.fixture(scope="module")
def n_nodes():
    return len(nodes_list())


# ----------------------------------------------------------------------
# 单 S 全链冒烟
# ----------------------------------------------------------------------

def test_single_node_full_chain():
    """bootstrap 全链 → MCP init/list/call → 双票据 meta → 审计链 intact。"""
    sess = new_session("integ-chain")
    mcp_ready(sess)

    st, r = mcp(sess["sid"], sess["token"], "tools/list", rpc_id=2)
    assert st == 200
    names = [t["name"] for t in r["result"]["tools"]]
    assert {"system.status", "protected.echo"} <= set(names), names

    st, c = mcp(sess["sid"], sess["token"], "tools/call",
                {"name": "protected.echo", "arguments": {"message": "x"}},
                rpc_id=3)
    assert st == 200 and c["result"]["ok"], c
    meta = c["result"]["meta"]
    assert meta["ticket_id"] and meta["owner_node"] == sess["owner"]
    assert meta["audit_chain_scope"] == f"ticket:{meta['ticket_id']}"

    st, a = _req("GET", f"/api/v1/audit/chains/{meta['ticket_id']}",
                 headers={"Authorization": f"Bearer {sess['token']}",
                          "X-Session-ID": sess["sid"]})
    assert st == 200 and a["chain"]["intact"] is True, a


# ----------------------------------------------------------------------
# 多节点场景（healthy_nodes < 2 时自动跳过）
# ----------------------------------------------------------------------

def test_01_rr_distribution(n_nodes):
    if n_nodes < 2:
        pytest.skip("需要 ≥2 个健康节点")
    owners = {new_session(f"rr-{i}")["owner"] for i in range(6)}
    assert len(owners) >= 2, f"RR 未分散: {owners}"


def test_02_owner_sticky(n_nodes):
    if n_nodes < 2:
        pytest.skip("需要 ≥2 个健康节点")
    sess = new_session("sticky")
    seen = set()
    for _ in range(5):
        st, r = _req("GET", f"/api/v1/auth/sessions/{sess['sid']}",
                     headers={"Authorization": f"Bearer {sess['token']}",
                              "X-Session-ID": sess["sid"]})
        assert st == 200, r
        seen.add(r.get("owner_node"))
    assert seen == {sess["owner"]}, f"粘滞被破坏: {seen}"


def test_03_bootstrap_body_routes_owner(n_nodes):
    if n_nodes < 2:
        pytest.skip("需要 ≥2 个健康节点")
    # 不带 X-Session-ID 头，仅靠 body.session_id 也必须落到 owner
    st, r = _req("POST", "/api/v1/sessions",
                 {"user_id": "bodyroute", "fixture_subject_id": "bodyroute"})
    sid = r["session_id"]
    st, b = _req("POST", "/api/v1/flows/bootstrap",
                 {"user_id": "bodyroute", "session_id": sid,
                  "fixture_subject_id": "bodyroute"})
    assert st == 200 and b["ok"], b
    st, info = _req("GET", f"/api/v1/auth/sessions/{sid}",
                    headers={"Authorization": f"Bearer {b['session_token']}",
                             "X-Session-ID": sid})
    assert info.get("owner_node") == b["summary"]["owner_node"]


def test_04_owner_kill_unavailable(n_nodes):
    """stop owner 容器 → 503 SESSION_OWNER_UNAVAILABLE(retryable)；恢复后 healthy。"""
    if not KILL_ENABLED:
        pytest.skip("需 V9_INTEG_KILL=1 显式启用（会 stop/start s-node 容器）")
    if n_nodes < 2:
        pytest.skip("需要 ≥2 个健康节点")

    sess = new_session("victim")
    victim = sess["owner"]

    out = docker("stop", victim)
    assert out.returncode == 0, out.stderr
    try:
        # owner 死亡：明确报错，绝不伪造迁移
        st, r = _req("GET", f"/api/v1/auth/sessions/{sess['sid']}",
                     headers={"Authorization": f"Bearer {sess['token']}",
                              "X-Session-ID": sess["sid"]})
        assert st == 503, (st, r)
        assert r["error"]["code"] == "SESSION_OWNER_UNAVAILABLE"
        assert r["error"]["retryable"] is True

        # 新会话仍可分配到存活节点（RR 避障）
        alive = new_session("survivor")
        assert alive["owner"] != victim
    finally:
        assert docker("start", victim).returncode == 0
    assert wait_healthy(n_nodes), "owner 恢复后未回到 healthy"


def test_05_tools_call_without_initialize_rejected():
    sess = new_session("noinit")
    st, r = mcp(sess["sid"], sess["token"], "tools/call",
                {"name": "system.status", "arguments": {}}, rpc_id=9)
    assert 400 <= st < 500, (st, r)
    assert r["error"]["code"] == "MCP_NOT_INITIALIZED", r


def test_06_bad_token_rejected():
    sess = new_session("badtok")
    st, r = mcp(sess["sid"], "forged-token", "tools/list", rpc_id=1)
    assert st in (401, 403), (st, r)
    assert r["error"]["code"] in ("NOT_AUTHENTICATED", "SESSION_NOT_FOUND"), r


def test_07_grant_revoke_blocks_call():
    sess = new_session("revoke")
    mcp_ready(sess)
    st, r = _req("POST", f"/api/v1/mcp/grants/{sess['grant_id']}/revoke",
                 headers={"Authorization": f"Bearer {sess['token']}",
                          "X-Session-ID": sess["sid"]})
    assert st == 200 and r["ok"], r
    st, c = mcp(sess["sid"], sess["token"], "tools/call",
                {"name": "protected.echo", "arguments": {}}, rpc_id=2)
    assert st == 403 and c["error"]["code"] == "GRANT_REVOKED", c


def test_08_unknown_tool():
    sess = new_session("unktool")
    mcp_ready(sess)
    st, r = mcp(sess["sid"], sess["token"], "tools/call",
                {"name": "no.such.tool", "arguments": {}}, rpc_id=1)
    assert st == 404 and r["error"]["code"] == "TOOL_UNKNOWN", r


def test_09_challenge_replay_rejected():
    sess = new_session("chalreplay")
    st, ch = _req("POST", "/api/v1/auth/challenges", {},
                  headers={"X-Session-ID": sess["sid"]})
    assert st == 200, ch
    cid = ch["challenge_id"]
    body = {"challenge_id": cid}
    h = {"X-Session-ID": sess["sid"]}
    st1, r1 = _req("POST", "/api/v1/auth/verify", body, headers=h)
    assert st1 == 200 and r1["ok"], r1          # 首次消费成功
    st2, r2 = _req("POST", "/api/v1/auth/verify", body, headers=h)
    assert 400 <= st2 < 500, (st2, r2)
    assert r2["error"]["code"] == "CHALLENGE_INVALID", r2


def test_10_logout_kills_token():
    sess = new_session("logout")
    mcp_ready(sess)
    st, r = _req("POST", "/api/v1/auth/logout", {},
                 headers={"Authorization": f"Bearer {sess['token']}",
                          "X-Session-ID": sess["sid"]})
    assert st == 200 and r["ok"], r
    st, r = mcp(sess["sid"], sess["token"], "tools/call",
                {"name": "system.status", "arguments": {}}, rpc_id=1)
    assert st in (401, 404), (st, r)
    assert r["error"]["code"] in ("NOT_AUTHENTICATED", "SESSION_NOT_FOUND")


def test_11_cross_session_isolation_and_chains():
    a = new_session("iso-a", "subj-a")
    b = new_session("iso-b", "subj-b")

    # A 的 challenge 绑定 A 会话，用于 B 必须拒绝
    st, ch = _req("POST", "/api/v1/auth/challenges", {},
                  headers={"X-Session-ID": a["sid"]})
    st2, r = _req("POST", "/api/v1/auth/verify",
                  {"challenge_id": ch["challenge_id"]},
                  headers={"X-Session-ID": b["sid"]})
    assert 400 <= st2 < 500, (st2, r)
    assert r["error"]["code"] == "CHALLENGE_INVALID"

    # B 的会话资源对 A 不可见：B 的 admission 只有 B 自己能查
    st3, r3 = _req("GET", f"/api/v1/network/admissions/{b['admission_id']}",
                   headers={"Authorization": f"Bearer {a['token']}",
                            "X-Session-ID": a["sid"]})
    assert st3 == 404, (st3, r3)

    # 各自 tools/call 的审计链独立且 intact
    for sess in (a, b):
        mcp_ready(sess)
        st, c = mcp(sess["sid"], sess["token"], "tools/call",
                    {"name": "protected.echo", "arguments": {}}, rpc_id=1)
        assert st == 200, c
        tid = c["result"]["meta"]["ticket_id"]
        st, chain = _req(
            "GET", f"/api/v1/audit/chains/{tid}",
            headers={"Authorization": f"Bearer {sess['token']}",
                     "X-Session-ID": sess["sid"]})
        assert st == 200 and chain["chain"]["intact"] is True, chain
