"""V8 服务端（CS 模型 Server 侧）。

统一认证面 = KDC（SM9 密钥分发）+ Kerberos AS/TGS（双因子认证）。
另含：ST 票据服务、节点发现、MCP 网关（四步验证）。

说明：真实部署时 KGC 主密钥仅存服务端；本跑通版由 run_demo.py 在同一进程
创建 SM9Engine 并共享给 Server/Client，避免跨进程密钥同步的复杂度。
"""

import sys
from pathlib import Path
from typing import Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

from core.audit_logger import AuditLogger
from core.kdc import KDC
from core.sm9_engine import SM9Engine
from core.st_ticket import STService
from 认证.kerberos_enhanced import AS, TGS, KerberosRealm
from 组网.discovery import DiscoveryService
from mcp.claims_checker import ClaimsChecker
from mcp.mcp_server import MCPServer


class Server:
    """统一服务端：认证 + 密钥分发 + 发现 + MCP 网关。"""

    def __init__(self, sm9: SM9Engine, data_dir: str,
                 service_id: str = "v8-service"):
        self.sm9 = sm9
        self.data_dir = Path(data_dir)
        self.service_id = service_id

        # 审计日志（服务端）
        self.audit = AuditLogger(
            str(self.data_dir / "logs" / "server_audit.jsonl"))

        # KDC（统一认证面：SM9 密钥分发 + 设备/用户登记）
        self.kdc = KDC(sm9, audit_logger=self.audit)
        self.st: STService = self.kdc.st

        # Kerberos 域 + AS + TGS（双因子：SM9 签名 + 生物 bio_key）
        self.realm = KerberosRealm(audit_logger=self.audit)
        self.realm.register_service(service_id)
        self.as_ = AS(self.realm, sm9)
        self.tgs = TGS(self.realm)

        # 节点发现
        self.discovery = DiscoveryService(relay_dids=[])

        # MCP 网关（四步验证 + 工具执行）
        self.mcp = MCPServer(
            sm9, self.st, service_id,
            claims_checker=ClaimsChecker(tools=["file.read"], actions=["read"]),
            audit_logger=self.audit,
            tools={"file.read": lambda a: {"ok": 1, "path": a.get("path", "")}},
        )

    # ------------------------------------------------------------------
    # 统一认证面
    # ------------------------------------------------------------------
    def register_user(self, did: str, user_id: str, key_hash: bytes,
                      reg_signature: bytes, reg_ts: float) -> bool:
        """用户注册（Kerberos AS 登记：SM9 签名 + 时间戳窗口 + 存 key_hash）。"""
        ok = self.as_.register(did, user_id, key_hash, reg_signature, reg_ts)
        if ok:
            self.kdc.register_user(did, authenticated=True)
        return ok

    def authenticate(self, did: str, bio_key: bytes, nonce: bytes,
                     ts: float, sm9_signature: bytes) -> dict:
        """用户认证（双因子：SM9 验签 + SM3(bio_key)==key_hash）→ TGT。"""
        return self.as_.authenticate(did, bio_key, nonce, ts, sm9_signature)

    def grant_ticket(self, encrypted_tgt: str, authenticator: dict,
                     nonce: bytes) -> dict:
        """TGS-REQ：验 TGT → 签发服务票据 ST。"""
        return self.tgs.grant_service_ticket(encrypted_tgt, authenticator, nonce)

    # ------------------------------------------------------------------
    # 节点发现 / MCP
    # ------------------------------------------------------------------
    def register_node(self, did: str, addr: str) -> dict:
        return self.discovery.register_device(did, addr)

    def find_node(self, did: str) -> Optional[str]:
        return self.discovery.find_node(did)

    def mcp_handle(self, msg: dict, headers: Dict[str, str]) -> dict:
        return self.mcp.handle_call(msg, headers)

    # ------------------------------------------------------------------
    def log_path(self) -> Path:
        return self.audit.path
