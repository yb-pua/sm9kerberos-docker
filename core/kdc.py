"""
KDC（统一层，方向二 + 方向三合并）：
  - 用户认证上下文（UserAuthContext，方向一认证结果模拟交接）
  - 设备登记（须绑定已认证用户）
  - 原子设备接入 issue_device_access（单 ST，P2P 准入）
  - 原子双 ST 签发 issue_dual_access（双 ST，MCP）
  - 授权 / 代理委托
"""

from typing import Callable, Dict, List, Optional

from core.audit_logger import AuditLogger
from core.auth_context import UserAuthContextService, new_evidence_id
from core.authorization import (issue_auth, proxy_delegate,
                                verify_session_credential)
from core.binding_table import BindingTable
from core.common import rand_bytes
from core.did import make_device_did
from core.st_ticket import STService, TICKET_TTL


class KDC:
    """KDC 单实例（模拟 TEE 外接 SM9 引擎，主密钥不进日志）。"""

    def __init__(self, sm9_engine, audit_logger: Optional[AuditLogger] = None,
                 now_fn: Optional[Callable[[], float]] = None):
        self.sm9 = sm9_engine
        self.kdc_did = make_device_did("kdc", "realm")
        self.sm9.derive_sk(self.kdc_did)
        self.audit = audit_logger
        self.st = STService(sm9_engine, self.kdc_did, audit_logger=audit_logger,
                            now_fn=now_fn)
        self.binding = BindingTable()
        self.devices: Dict[str, dict] = {}          # device_did -> {owner, addr, enrolled_at}
        self.users: Dict[str, Optional[dict]] = {}  # user_did -> UserAuthContext
        self.auth_context = UserAuthContextService(sm9_engine, self.kdc_did,
                                                   now_fn=now_fn)
        self._warrants: List[dict] = []

    # ------------------------------------------------------------------
    # 用户认证上下文（方向一认证结果模拟交接）
    # ------------------------------------------------------------------
    def register_user(self, user_bio_did: str, authenticated: bool = True) -> None:
        """兼容旧接口：authenticated=True 时模拟签发一个 UserAuthContext。

        新代码应优先使用 register_user_context() 传入方向一的真实签名上下文。
        """
        if authenticated:
            self.users[user_bio_did] = self.auth_context.issue(
                user_bio_did, "simulated-source-ticket", new_evidence_id())
        else:
            self.users[user_bio_did] = None

    def register_user_context(self, context: dict) -> bool:
        """验证并保存完整 UserAuthContext（替代布尔占位）。"""
        r = self.auth_context.verify(context)
        if not r["ok"]:
            if self.audit is not None:
                self.audit.log("user_context", "rejected",
                               context.get("user_did", ""))
            return False
        self.users[context["user_did"]] = context
        if self.audit is not None:
            self.audit.log("user_context", "success", context["user_did"])
        return True

    def is_user_authenticated(self, user_did: str) -> bool:
        ctx = self.users.get(user_did)
        if not isinstance(ctx, dict):
            return False
        return self.auth_context.verify(ctx)["ok"]

    # ------------------------------------------------------------------
    # 设备登记（联动校验：设备须关联已认证用户）
    # ------------------------------------------------------------------
    def register_device(self, device_did: str, owner_user_did: str,
                        addr: str = "") -> bool:
        if not self.is_user_authenticated(owner_user_did):
            if self.audit is not None:
                self.audit.log("device_register", "rejected_unbound_user",
                               device_did)
            return False
        self.binding.bind(owner_user_did, device_did)
        self.devices[device_did] = {"owner": owner_user_did, "addr": addr,
                                    "enrolled_at": self.st.now()}
        if self.audit is not None:
            self.audit.log("device_register", "success", device_did)
        return True

    def is_device_enrolled(self, device_did: str) -> bool:
        return device_did in self.devices

    def owner_of(self, device_did: str) -> Optional[str]:
        return self.binding.owner_of(device_did)

    # ------------------------------------------------------------------
    # 原子设备接入：一次签发绑定 user/device 的 auth + 单 ST（方向二）
    # ------------------------------------------------------------------
    def issue_device_access(self, device_did: str, service: str, netperm: dict,
                            caddr: str = "",
                            ttl: float = TICKET_TTL) -> Optional[dict]:
        """签发前检查：device 已登记 + user 有效 + owner 一致 → 签发 auth + ST。"""
        if device_did not in self.devices:
            return None
        owner = self.binding.owner_of(device_did)
        if owner is None or not self.is_user_authenticated(owner):
            return None
        ctx = self.users[owner]
        parent = ctx.get("source_ticket_id", "") if isinstance(ctx, dict) else ""
        auth_id = rand_bytes(16, "auth_id").hex()
        auth = issue_auth(self.sm9, self.kdc_did, device_did, netperm,
                          exp=self.st.now() + ttl, now_fn=self.st.now,
                          auth_id=auth_id, parent_auth_ticket_id=parent,
                          user_did=owner)
        st = self.st.issue_ticket(device_did, service, netperm, caddr=caddr,
                                  ttl=ttl, auth_id=auth_id,
                                  parent_auth_ticket_id=parent, user_did=owner)
        return {"auth": auth, "st": st}

    # ------------------------------------------------------------------
    # 原子双 ST 签发（方向三）：验登记 + 绑定 + 上游会话凭证
    # ------------------------------------------------------------------
    def issue_dual_access(self, agent_did: str, user_did: str,
                          session_credential: dict, service: str,
                          netperm: dict, claims: dict, caddr: str = "",
                          ttl: float = TICKET_TTL) -> Optional[dict]:
        """原子签发 ST_net + ST_data（MCP 安全路径）。

        签发前检查：agent 已登记；agent 绑定用户 == user_did；
        方向二会话凭证可信且未过期；会话凭证 device_did/user_did 与本次一致。
        """
        return self.issue_mcp_access(
            agent_did, user_did, session_credential, service, netperm,
            claims, caddr=caddr, ttl=ttl, require_data_ticket=True)

    def issue_mcp_access(self, agent_did: str, user_did: str,
                         session_credential: dict, service: str,
                         netperm: dict, claims: dict, caddr: str = "",
                         ttl: float = TICKET_TTL,
                         require_data_ticket: bool = True) -> Optional[dict]:
        """按数据等级签发MCP访问票据。

        ST_net 始终存在；只有重要或核心数据访问才追加 ST_data。
        两张票存在时仍由 pair_id 和 parent_ticket_id 原子绑定。
        """
        if agent_did not in self.devices:
            return None
        owner = self.binding.owner_of(agent_did)
        if owner is None or owner != user_did:
            return None
        if not isinstance(session_credential, dict):
            return None
        if not verify_session_credential(self.sm9, session_credential,
                                         trusted_kdc_did=self.kdc_did,
                                         now_fn=self.st.now):
            return None
        if session_credential.get("device_did") != agent_did:
            return None
        if session_credential.get("user_did") != user_did:
            return None
        pair_id = rand_bytes(16, "pair_id").hex()
        parent_ticket_id = session_credential.get("parent_ticket_id", "")
        st_net = self.st.issue_dual_ticket(
            agent_did, service, "net", netperm, caddr=caddr, ttl=ttl,
            pair_id=pair_id, user_did=user_did, parent_ticket_id=parent_ticket_id)
        st_data = None
        if require_data_ticket:
            st_data = self.st.issue_dual_ticket(
                agent_did, service, "data", {"claims": claims}, caddr=caddr,
                ttl=ttl, pair_id=pair_id, user_did=user_did,
                parent_ticket_id=parent_ticket_id)
        return {"st_net": st_net, "st_data": st_data}

    # ------------------------------------------------------------------
    # 授权 / 票据 / 代理委托
    # ------------------------------------------------------------------
    def issue_auth(self, did_dev: str, policy: dict, exp: float,
                   auth_id: Optional[str] = None,
                   parent_auth_ticket_id: str = "",
                   user_did: str = "") -> dict:
        return issue_auth(self.sm9, self.kdc_did, did_dev, policy, exp,
                          now_fn=self.st.now, auth_id=auth_id,
                          parent_auth_ticket_id=parent_auth_ticket_id,
                          user_did=user_did)

    def issue_ticket(self, principal: str, service: str, netperm: dict,
                     caddr: str = "", ttl: float = TICKET_TTL,
                     auth_id: str = "", parent_auth_ticket_id: str = "",
                     user_did: str = "") -> dict:
        return self.st.issue_ticket(principal, service, netperm, caddr=caddr,
                                    ttl=ttl, auth_id=auth_id,
                                    parent_auth_ticket_id=parent_auth_ticket_id,
                                    user_did=user_did)

    def issue_dual_ticket(self, principal: str, service: str, st_kind: str,
                          perm: dict, caddr: str = "",
                          times=None, ttl: float = TICKET_TTL) -> dict:
        """低层双 ST 签发原语（仅测试构造票据用，非安全路径）。"""
        return self.st.issue_dual_ticket(principal, service, st_kind, perm,
                                         caddr=caddr, times=times, ttl=ttl)

    def delegate_proxy(self, relay_did: str, scope: Optional[list] = None,
                       exp: Optional[float] = None) -> dict:
        warrant = proxy_delegate(self.sm9, self.kdc_did, relay_did,
                                 scope=scope, exp=exp, now_fn=self.st.now)
        self._warrants.append(warrant)
        return warrant

    def warrants(self) -> List[dict]:
        return list(self._warrants)
