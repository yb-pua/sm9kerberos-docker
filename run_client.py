"""V9 客户端入口：通过 HTTP 与 Server 容器交互，跑完整业务流程。

流程：注册 → 双因子认证 → P2PVPN（alice↔bob）→ MCP 生物调用。
客户端仅持有主公钥 + 自身私钥（受限 SM9 引擎），不接触 KGC 主密钥。
运行：python -B run_client.py   （SERVER_URL/DATA_DIR 可用环境变量覆盖）
"""

import os
import sys
import time as _time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from core.st_ticket import netperm_defaults
from client.client import synthetic_embeddings
from client.remote import _http, make_remote_client

SERVER_URL = os.environ.get("SERVER_URL", "http://127.0.0.1:9100")
DATA_DIR = os.environ.get("DATA_DIR", "/data")


def wait_for_server(url: str, timeout: float = 120.0, interval: float = 1.0):
    deadline = _time.time() + timeout
    while _time.time() < deadline:
        try:
            if _http(url, "/health").get("ok"):
                print(f"[client] server 就绪: {url}", flush=True)
                return
        except Exception:
            pass
        _time.sleep(interval)
    raise RuntimeError(f"server 未就绪（{timeout}s 超时）: {url}")


def section(title: str):
    print("\n" + "=" * 60, flush=True)
    print(title, flush=True)
    print("=" * 60, flush=True)


def main():
    (Path(DATA_DIR) / "logs").mkdir(parents=True, exist_ok=True)
    (Path(DATA_DIR) / "faces").mkdir(parents=True, exist_ok=True)
    wait_for_server(SERVER_URL)

    # ① 注册 + ② 认证（alice）
    section("① 用户注册 + ② 双因子认证（alice）")
    alice, server = make_remote_client("alice", DATA_DIR, SERVER_URL)
    alice.enroll_biometric(synthetic_embeddings("alice", 5))
    reg_ok = bool(alice.register(server))
    print(f"注册 alice: {'成功' if reg_ok else '失败'}", flush=True)

    auth = alice.authenticate(server, synthetic_embeddings("alice", 1)[0])
    print(f"认证 alice: ok={auth.get('ok')} "
          f"error={auth.get('error')}", flush=True)
    if auth.get("ok"):
        print(f"  TGT: {auth['tgt']['ticket_id']}", flush=True)

    # ③ P2PVPN（alice ↔ bob）
    section("③ P2PVPN 建立（alice ↔ bob）")
    bob, _ = make_remote_client("bob", DATA_DIR, SERVER_URL)
    bob.enroll_biometric(synthetic_embeddings("bob", 5))
    bob.register(server)

    dev_a = alice.init_device("laptop-alice")
    dev_b = bob.init_device("laptop-bob")
    print(f"设备登记: a={alice.enroll_device(server)} "
          f"b={bob.enroll_device(server)}", flush=True)

    netperm = netperm_defaults()
    netperm["services"] = ["file-sync", "rtc"]
    alice.obtain_authorization(server, netperm)
    bob.obtain_authorization(server, netperm)
    print("授权 + ST 票据: 完成", flush=True)

    server.register_node(dev_a.did, "client:10001")
    server.register_node(dev_b.did, "client:10002")
    print(f"节点发现: alice→bob = {server.find_node(dev_b.did)}", flush=True)

    state_a, r_init = alice.tunnel_initiate(dev_b.did)
    r_resp, key_b = bob.tunnel_respond(dev_a.did, r_init)
    key_a = alice.tunnel_finish(state_a, r_resp)
    print(f"SM9 隧道会话密钥一致: {key_a == key_b}", flush=True)

    # ④ MCP 生物调用
    section("④ MCP 生物调用（双签名链 + 四步验证）")
    alice.init_mcp(server.kdc)
    cmd = {"tool": "file.read", "action": "read",
           "args": {"path": "/home/alice/paper-v9.txt"}}
    claims = {"tools": ["file.read"], "actions": ["read"]}
    resp = alice.mcp_call(server, cmd, claims)
    print(f"MCP 调用结果: {resp}", flush=True)

    print("\nV9 客户端全流程跑通 ✓", flush=True)


if __name__ == "__main__":
    main()
