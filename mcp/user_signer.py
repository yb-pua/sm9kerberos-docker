"""MCP 用户签名适配器：生物门控（TEE 内 Rep 成功后签名）。

普通 MCPAgent 不持有、不派生用户 SM9 私钥；用户签名只能经 SimulatedBioTEE
在生物 Rep 成功后产生。
"""


class BiometricUserSigner:
    """生物门控用户签名器。

    probe_provider 为 callable() -> embedding：
      - 摄像头模式：每次签名前新拍一帧（内存处理，不落盘）。
      - 稳定演示模式：返回合成 probe（同样走 Rep + 签名，标记 simulated）。
    """

    def __init__(self, tee, user_did: str, probe_provider):
        self.tee = tee
        self.user_did = user_did
        self._probe_provider = probe_provider

    def sign(self, digest: bytes) -> bytes:
        """Rep 成功后签名指定 digest；失败抛异常（不产生用户签名）。"""
        probe = self._probe_provider()
        r = self.tee.sign_digest_after_rep(self.user_did, probe, digest)
        if not r.get("ok"):
            raise RuntimeError(f"biometric user sign failed: {r.get('error')}")
        return r["signature"]
