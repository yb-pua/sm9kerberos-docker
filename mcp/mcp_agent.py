"""
MCP Agent（方向三）：环境标识锚点 + 双 DID + 双签名链 + 双 ST 请求构造。

- Agent 设备 DID = make_device_did(env_id, owner_user_id)
- 用户生物 DID = make_user_did(owner_user_id)
- 双签名链（先设备后用户）：
    σ_agent = Sign(设备sk, SM3(Cmd‖ts‖req_id‖双票ID‖双DID))
    σ_user  = 生物门控签名（TEE 内 Rep 成功后签名，普通 Agent 不持用户私钥）
"""

import json
import time
from typing import Dict, Optional, Tuple

from core.common import rand_bytes, sm3
from core.did import make_device_did, make_user_did
from mcp.mcp_protocol import build_tools_call, inject_tickets

REQ_ID_BYTES = 8


def env_id(env_type: str, seed: int = 20260817) -> str:
    """4 类环境唯一标识模拟生成（标注"环境标识模拟"）。"""
    import hashlib
    raw = hashlib.sha256(f"{env_type}:{seed}".encode()).hexdigest()
    if env_type == "docker":
        return raw[:64]
    if env_type == "linux":
        return raw[:32]
    if env_type == "windows":
        return raw[:36].upper()
    if env_type == "vmware":
        return f"{raw[:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:32]}"
    raise ValueError(f"unknown env_type: {env_type}")


class MCPAgent:
    """MCP 客户端代理：持 agent DID，用户签名经生物门控 TEE。"""

    def __init__(self, env_id: str, owner_user_id: str, sm9,
                 kdc, user_did: Optional[str] = None,
                 user_signer=None):
        self.env_id = env_id
        self.owner_user_id = owner_user_id
        self.sm9 = sm9
        self.kdc = kdc
        self.user_did = user_did or make_user_did(owner_user_id)
        # agent DID 绑定 user_did（与方向二 Device 一致，避免 laptop/agent DID 割裂）
        self.agent_did = make_device_did(env_id, self.user_did)
        # 只派生 agent 私钥；用户私钥不出 TEE
        self.sm9.derive_sk(self.agent_did)
        self._user_signer = user_signer
        self.st_net = None
        self.st_data = None

    # ------------------------------------------------------------------
    def register(self) -> bool:
        """KDC 登记（设备绑定用户）。"""
        return self.kdc.register_device(self.agent_did, self.user_did)

    def obtain_tickets(self, service: str, netperm: dict,
                       claims: dict, session_credential: dict,
                       require_data_ticket: bool = True
                       ) -> Tuple[dict, Optional[dict]]:
        """申请网络ST，并由服务端可信策略决定是否追加数据ST。"""
        access = self.kdc.issue_mcp_access(
            self.agent_did, self.user_did, session_credential, service,
            netperm, claims, require_data_ticket=require_data_ticket)
        if access is None:
            raise RuntimeError("issue_dual_access denied: unregistered agent / "
                               "unbound user / invalid session credential")
        self.st_net = access["st_net"]
        self.st_data = access["st_data"]
        return self.st_net, self.st_data

    # ------------------------------------------------------------------
    def _sign_user(self, digest: bytes) -> bytes:
        if self._user_signer is None:
            raise RuntimeError("user signer not configured (biometric gating required)")
        return self._user_signer.sign(digest)

    def sign_chain(self, cmd: dict, ts: float, req_id: str,
                   ctx: dict) -> Tuple[bytes, bytes]:
        """双签名链：先设备后用户。
        σ_agent = Sign(设备sk, SM3(Cmd‖ts‖req_id‖st_net_id‖st_data_id‖agent_did‖user_did))
        σ_user  = 生物门控签名(SM3(Cmd‖σ_agent‖ctx))。"""
        cmd_b = json.dumps(cmd, sort_keys=True).encode()
        st_net_id = (self.st_net or {}).get("ticket_id", "")
        st_data_id = (self.st_data or {}).get("ticket_id", "")
        m1 = sm3(cmd_b + int(ts).to_bytes(8, "big") + req_id.encode()
                 + st_net_id.encode() + st_data_id.encode()
                 + self.agent_did.encode() + self.user_did.encode())
        sig_agent = self.sm9.sign(self.agent_did, m1)
        m2 = sm3(cmd_b + sig_agent + json.dumps(ctx, sort_keys=True).encode())
        sig_user = self._sign_user(m2)
        return sig_agent, sig_user

    def build_request(self, cmd: dict, ts: Optional[float] = None,
                      req_id: Optional[str] = None,
                      ctx: Optional[dict] = None) -> Tuple[dict, Dict[str, str]]:
        """构造 MCP 请求（报文 + 双 ST 头部）。"""
        ts = ts if ts is not None else time.time()
        req_id = req_id or rand_bytes(REQ_ID_BYTES, f"req_{self.agent_did}").hex()
        ctx = ctx or {"session": self.env_id[:12]}
        sig_agent, sig_user = self.sign_chain(cmd, ts, req_id, ctx)
        msg = build_tools_call(req_id, cmd.get("tool", ""),
                               cmd.get("args", {}),
                               extra={
                                   "cmd": cmd,
                                   "ts": ts,
                                   "ctx": ctx,
                                   "sig_agent": sig_agent.hex(),
                                   "sig_user": sig_user.hex(),
                                   "agent_did": self.agent_did,
                                   "user_did": self.user_did,
                               })
        return msg, inject_tickets(msg, self.st_data, self.st_net)
