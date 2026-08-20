"""V8 客户端（CS 模型 Client 侧）。

用户设备：生物密钥（人脸 → 模糊提取器）+ Kerberos 认证 + 组网 + MCP 调用。
预留摄像头采集（生物/camera.py），无摄像头时可用合成 embedding 跑通全链路。
"""

import json
import sys
import time
from pathlib import Path
from typing import List, Optional, Tuple

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.common import rand_bytes, sm3
from core.did import make_device_did, make_user_did
from core.sm9_engine import SM9Engine
from 生物.camera import FaceCamera
from 生物.fuzzy_extractor import FuzzyExtractor
from 生物.preprocessing import quantize_to_bits
from 生物.stable_bits import majority_vote, select_stable
from 认证.kerberos_enhanced import KerberosClient
from 组网.device import Device
from mcp.mcp_agent import MCPAgent


def _pack(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True).encode("utf-8")


def synthetic_embeddings(person: str, n: int, dim: int = 512,
                         seed: int = 20260817) -> List[np.ndarray]:
    """生成同人合成 embedding（跑通用 fallback，身份相关 + 噪声）。"""
    person_seed = int.from_bytes(sm3(person.encode())[:4], "big")
    base_rng = np.random.RandomState((seed ^ person_seed) & 0xFFFFFFFF)
    base = base_rng.randn(dim).astype(np.float32)
    base /= np.linalg.norm(base) + 1e-12
    out = []
    for i in range(n):
        rng = np.random.RandomState((seed ^ person_seed ^ (i + 1)) & 0xFFFFFFFF)
        noise = rng.randn(dim).astype(np.float32) * 0.08
        v = base + noise
        out.append(v / (np.linalg.norm(v) + 1e-12))
    return out


def enroll_biometric(fe: FuzzyExtractor,
                     embeddings: List[np.ndarray]) -> Tuple[bytes, dict, np.ndarray]:
    """n 张 embedding → 投票稳定位 → Gen → (bio_key, sigma, mask)。"""
    bit_matrix = np.stack([quantize_to_bits(np.asarray(e, np.float64), 0.0)
                           for e in embeddings])
    voted, stability = majority_vote(bit_matrix)
    W, mask = select_stable(voted, stability, threshold=0.8, num_bits=fe.num_bits)
    bio_key, sigma = fe.gen(W, mask)
    return bio_key, sigma, mask


def recover_biometric(fe: FuzzyExtractor, probe_emb: np.ndarray,
                      sigma: dict, mask: np.ndarray,
                      key_hash: bytes) -> Optional[bytes]:
    """单张 embedding → Rep → 恢复 bio_key。"""
    pb = quantize_to_bits(np.asarray(probe_emb, np.float64), 0.0)[mask == 1]
    return fe.rep(pb, sigma, key_hash=key_hash)


class Client:
    """用户设备客户端。"""

    def __init__(self, user_id: str, sm9: SM9Engine, fe: FuzzyExtractor,
                 data_dir: str):
        self.user_id = user_id
        self.sm9 = sm9
        self.fe = fe
        self.data_dir = Path(data_dir)
        self.user_did = make_user_did(user_id)
        self.sm9.derive_sk(self.user_did)

        # 生物密钥状态
        self.bio_key: Optional[bytes] = None
        self.sigma: Optional[dict] = None
        self.mask: Optional[np.ndarray] = None
        self.key_hash: Optional[bytes] = None

        # 摄像头（预留）
        self.camera = FaceCamera(str(self.data_dir / "faces"))

        # Kerberos / 设备 / MCP（按流程惰性创建）
        self.krb: Optional[KerberosClient] = None
        self.device: Optional[Device] = None
        self.mcp_agent: Optional[MCPAgent] = None

    # ------------------------------------------------------------------
    # ① 注册：生物登记 → bio_key + key_hash
    # ------------------------------------------------------------------
    def enroll_biometric(self, embeddings: List[np.ndarray]) -> Tuple[bytes, dict]:
        self.bio_key, self.sigma, self.mask = enroll_biometric(self.fe, embeddings)
        self.key_hash = self.fe.key_hash(self.bio_key)
        return self.bio_key, self.sigma

    def register(self, server) -> bool:
        """AS 登记：SM9 签名 (user_id || did || ts) + key_hash。"""
        ts = time.time()
        message = _pack({"user_id": self.user_id, "did": self.user_did, "ts": ts})
        reg_signature = self.sm9.sign(self.user_did, message)
        return server.register_user(self.user_did, self.user_id,
                                    self.key_hash, reg_signature, ts)

    # ------------------------------------------------------------------
    # ② 认证：probe → 恢复 bio_key → Kerberos AS-REQ（双因子）→ TGT
    # ------------------------------------------------------------------
    def authenticate(self, server, probe_emb: np.ndarray) -> dict:
        recovered = recover_biometric(self.fe, probe_emb, self.sigma,
                                      self.mask, self.key_hash)
        if recovered is None:
            return {"ok": False, "error": "bio_recover_failed"}
        self.krb = KerberosClient(self.user_did, recovered, self.sm9)
        req = self.krb.build_as_req(time.time())
        result = server.authenticate(req["did"], recovered, req["nonce"],
                                     req["ts"], req["signature"])
        if result.get("ok"):
            self.krb.store_tgt(result["tgt"])
        return result

    # ------------------------------------------------------------------
    # ③ 组网（P2PVPN 建立）
    # ------------------------------------------------------------------
    def init_device(self, device_id: str) -> Device:
        self.device = Device(device_id, self.user_did, self.sm9)
        return self.device

    def enroll_device(self, server) -> bool:
        return self.device.enroll(server.kdc)

    def obtain_authorization(self, server, netperm: dict) -> dict:
        return self.device.obtain_authorization(server.kdc, netperm)

    def tunnel_initiate(self, peer_did: str):
        return self.device.negotiate_tunnel(peer_did)

    def tunnel_respond(self, peer_did: str, r_init: bytes):
        return self.device.respond_tunnel(peer_did, r_init)

    def tunnel_finish(self, state, r_resp: bytes) -> bytes:
        return self.device.finish_tunnel(state, r_resp)

    # ------------------------------------------------------------------
    # ④ MCP 生物（双签名链 + 四步验证）
    # ------------------------------------------------------------------
    def init_mcp(self, kdc) -> MCPAgent:
        self.mcp_agent = MCPAgent(self.user_id, self.user_id, self.sm9, kdc,
                                  user_did=self.user_did)
        self.mcp_agent.register()
        return self.mcp_agent

    def mcp_call(self, server, cmd: dict, claims: dict) -> dict:
        netperm = {"services": [server.service_id]}
        self.mcp_agent.obtain_tickets(server.service_id, netperm, claims)
        msg, headers = self.mcp_agent.build_request(cmd)
        return server.mcp_handle(msg, headers)
