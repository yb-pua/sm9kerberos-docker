"""V8 端到端跑通型系统主入口（CS 模型）。

单进程演示完整链路（真实部署时 Server 与 Client 可拆分为两个进程/主机）：
    ① 用户注册（人脸 → 生物密钥 → SM9 签名登记）
    ② 用户认证（双因子：SM9 验签 + 生物 bio_key 校验 → Kerberos TGT）
    ③ P2PVPN 建立（节点发现 + 授权 + SM9 密钥协商隧道）
    ④ MCP 生物调用（双签名链 + 四步验证）

人脸数据：默认合成 embedding 跑通；加 --camera 用笔记本摄像头采集真实人脸。
"""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from core.sm9_engine import SM9Engine
from core.st_ticket import netperm_defaults
from 生物.fuzzy_extractor import FuzzyExtractor
from server.server import Server
from client.client import Client, synthetic_embeddings


def section(title: str):
    print("\n" + "=" * 60)
    print(title)
    print("=" * 60, flush=True)


def main():
    use_camera = "--camera" in sys.argv
    data_dir = Path(__file__).resolve().parent / "数据"

    # ------------------------------------------------------------------
    section("V8 系统初始化（CS：Server + Client 共享 KGC）")
    # ------------------------------------------------------------------
    sm9 = SM9Engine()                      # KGC 主密钥（模拟可信第三方 TEE）
    fe = FuzzyExtractor()                  # 生物模糊提取器（RS(255,191,t=32)）
    server = Server(sm9, str(data_dir))
    print(f"服务端就绪：KDC={server.kdc.kdc_did}  服务={server.service_id}")
    print(f"审计日志：{server.log_path()}")

    # ------------------------------------------------------------------
    section("① 用户注册：alice 人脸登记 → 生物密钥 → SM9 签名登记")
    # ------------------------------------------------------------------
    alice = Client("alice", sm9, fe, str(data_dir))
    if use_camera:
        paths = alice.camera.capture("alice", n_images=5)
        from 生物.face_embedder import FaceEmbedder
        emb = FaceEmbedder(backend="insightface")
        enroll_embs = [emb.extract(str(p)) for p in paths]
        enroll_embs = [e for e in enroll_embs if e is not None]
        if len(enroll_embs) < 2:
            print("[warn] 摄像头/模型不可用，回退合成 embedding")
            enroll_embs = synthetic_embeddings("alice", 5)
    else:
        enroll_embs = synthetic_embeddings("alice", 5)
        print("（默认）合成 embedding ×5 模拟登记人脸")

    bio_key, sigma = alice.enroll_biometric(enroll_embs)
    ok = alice.register(server)
    print(f"bio_key={bio_key.hex()[:16]}…  key_hash={alice.key_hash.hex()[:16]}…")
    print(f"AS 登记（SM9 签名 + 生物 key_hash）: {'成功' if ok else '失败'}")

    # ------------------------------------------------------------------
    section("② 用户认证：probe 人脸 → 恢复 bio_key → Kerberos 双因子")
    # ------------------------------------------------------------------
    probe_emb = (alice.camera.capture_frame() if use_camera
                 else synthetic_embeddings("alice", 1)[0])
    auth = alice.authenticate(server, probe_emb)
    print(f"双因子认证（SM9 验签 + SM3(bio_key)==key_hash）: {auth.get('ok')}")
    if auth.get("ok"):
        print(f"TGT 已签发：{auth['tgt']['ticket_id']}  类型={auth['tgt']['ticket_type']}")

    # ------------------------------------------------------------------
    section("③ P2PVPN 建立：alice 与 bob 双设备 发现→授权→SM9 隧道")
    # ------------------------------------------------------------------
    bob = Client("bob", sm9, fe, str(data_dir))
    bob.enroll_biometric(synthetic_embeddings("bob", 5))
    bob.register(server)

    dev_a = alice.init_device("laptop-alice")
    dev_b = bob.init_device("laptop-bob")
    print(f"设备登记: a={alice.enroll_device(server)} b={bob.enroll_device(server)}")

    netperm = netperm_defaults()
    netperm["services"] = ["file-sync", "rtc"]
    alice.obtain_authorization(server, netperm)
    bob.obtain_authorization(server, netperm)
    print("授权 + ST 票据: 完成")

    server.register_node(dev_a.did, "127.0.0.1:10001")
    server.register_node(dev_b.did, "127.0.0.1:10002")
    print(f"节点发现: alice→bob = {server.find_node(dev_b.did)}")

    # SM9 密钥协商隧道
    state_a, r_init = alice.tunnel_initiate(dev_b.did)
    r_resp, key_b = bob.tunnel_respond(dev_a.did, r_init)
    key_a = alice.tunnel_finish(state_a, r_resp)
    print(f"SM9 隧道会话密钥: a={key_a.hex()[:16]}… b={key_b.hex()[:16]}… 一致={key_a == key_b}")

    # ------------------------------------------------------------------
    section("④ MCP 生物调用：双签名链 + 四步验证")
    # ------------------------------------------------------------------
    alice.init_mcp(server.kdc)
    cmd = {"tool": "file.read", "action": "read",
           "args": {"path": "/home/alice/paper-v8.txt"}}
    claims = {"tools": ["file.read"], "actions": ["read"]}
    resp = alice.mcp_call(server, cmd, claims)
    print(f"MCP 调用结果: {resp}")

    # ------------------------------------------------------------------
    section("⑤ 审计日志与产物")
    # ------------------------------------------------------------------
    print(f"服务端审计日志: {server.log_path()}")
    for r in server.audit.entries():
        print("  ", r["action"], "|", r["result"], "|", r["principal"])
    print(f"人脸照片目录: {data_dir / 'faces'}（摄像头采集时写入）")
    print("\nV8 端到端跑通 ✓")


if __name__ == "__main__":
    main()
