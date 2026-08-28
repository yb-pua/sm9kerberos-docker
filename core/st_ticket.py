"""
ST 票据（统一层，方向二 + 方向三合并）：
  - 单 ST（issue_ticket/verify_ticket）：P2P 准入（方向二），绑定 auth/user/device。
  - 双 ST（issue_dual_ticket/verify_st）：MCP（方向三），绑定 pair/user/agent/parent。

字段：{Realm, Principal=DID_dev, SName, NetPerm/Perm, Times, CAddr, Sig, ticket_id}。
时间戳窗口 30min；载荷格式 JSON；单次使用重放缓存。
"""

import json
import os
import time
from typing import Callable, Dict, Optional

from core.common import rand_bytes, sm3

REALM = "REALM"
# 默认 30 分钟；长时压测可经环境变量调大（安全语义不变，仅延长有效期）
TICKET_TTL = float(os.environ.get("TICKET_TTL", "1800"))
MAX_SKEW = 1800.0


def _pack(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True).encode("utf-8")


def new_ticket_id() -> str:
    return rand_bytes(16, "st_ticket_id").hex()


def netperm_defaults() -> dict:
    """NetPerm 默认结构：{services: [...], bandwidth_mbps: float, time_slots: [...], region: str}。"""
    return {"services": [], "bandwidth_mbps": 0.0, "time_slots": [], "region": "lan"}


class TicketError(Exception):
    pass


class STService:
    """票据服务（KDC 侧）：签发/验证单 ST 与双 ST。"""

    def __init__(self, sm9_engine, kdc_did: str, audit_logger=None,
                 now_fn: Optional[Callable[[], float]] = None):
        self.sm9 = sm9_engine
        self.kdc_did = kdc_did
        self.audit = audit_logger
        self._now_fn = now_fn or time.time

    def now(self) -> float:
        return self._now_fn()

    # ------------------------------------------------------------------
    # 单 ST（方向二：P2P 准入）
    # ------------------------------------------------------------------
    def issue_ticket(self, principal: str, service: str, netperm: dict,
                     caddr: str = "", times: Optional[dict] = None,
                     ttl: float = TICKET_TTL, auth_id: str = "",
                     parent_auth_ticket_id: str = "",
                     user_did: str = "") -> dict:
        """签发单 ST：绑定 auth_id/parent_auth_ticket_id/user_did。principal 即 device_did。"""
        import copy
        netperm = copy.deepcopy(netperm)
        now = self.now()
        times = times or {"start": now, "end": now + ttl}
        ticket_id = new_ticket_id()
        payload = {
            "realm": REALM,
            "ticket_id": ticket_id,
            "auth_id": auth_id,
            "parent_auth_ticket_id": parent_auth_ticket_id,
            "user_did": user_did,
            "device_did": principal,
            "principal": principal,
            "sname": service,
            "netperm": netperm,
            "times": {"start": float(times["start"]), "end": float(times["end"])},
            "caddr": caddr,
            "issued_time": now,
        }
        sig = self.sm9.sign(self.kdc_did, _pack(payload))
        ticket = dict(payload)
        ticket["sig"] = sig.hex()
        return ticket

    def issue_dual_ticket(self, principal: str, service: str, st_kind: str,
                          perm: dict, caddr: str = "",
                          times: Optional[dict] = None,
                          ttl: float = TICKET_TTL,
                          pair_id: str = "", user_did: str = "",
                          parent_ticket_id: str = "") -> dict:
        """签发双 ST（方向三）：st_kind="net"→perm=NetPerm；st_kind="data"→perm=claims。

        pair_id/user_did/parent_ticket_id 由 KDC 原子签发时注入，两张票共同
        绑定同一次签发关系与方向二会话凭证的审计链（parent_ticket_id）。
        """
        import copy
        perm = copy.deepcopy(perm)
        now = self.now()
        times = times or {"start": now, "end": now + ttl}
        ticket_id = new_ticket_id()
        payload = {
            "realm": REALM,
            "principal": principal,
            "agent_did": principal,
            "pair_id": pair_id,
            "user_did": user_did,
            "parent_ticket_id": parent_ticket_id,
            "sname": service,
            "st_kind": st_kind,
            "perm": perm,
            "times": {"start": float(times["start"]), "end": float(times["end"])},
            "caddr": caddr,
            "ticket_id": ticket_id,
            "issued_time": now,
        }
        sig = self.sm9.sign(self.kdc_did, _pack(payload))
        ticket = dict(payload)
        ticket["sig"] = sig.hex()
        return ticket

    # ------------------------------------------------------------------
    # 验证
    # ------------------------------------------------------------------
    def verify_ticket(self, ticket: dict, service: str,
                      claims_checker: Optional[Callable[[dict], bool]] = None,
                      now: Optional[float] = None,
                      replay_cache: Optional[Dict[str, float]] = None) -> dict:
        """验单 ST：签名 → 时效 → SName → 单次使用 → claims_checker。"""
        now = now if now is not None else self.now()
        payload = {k: v for k, v in ticket.items() if k != "sig"}
        try:
            sig = bytes.fromhex(ticket["sig"])
        except (KeyError, ValueError):
            return {"ok": False, "error": "invalid_signature"}
        if not self.sm9.verify(self.kdc_did, _pack(payload), sig):
            return {"ok": False, "error": "signature_invalid"}
        if float(ticket["times"]["start"]) - MAX_SKEW > now or \
                now > float(ticket["times"]["end"]):
            return {"ok": False, "error": "ticket_out_of_window"}
        if ticket["sname"] != service:
            return {"ok": False, "error": "service_mismatch"}
        tid = ticket["ticket_id"]
        if replay_cache is not None:
            if tid in replay_cache and now - replay_cache[tid] < TICKET_TTL:
                return {"ok": False, "error": "replay_detected"}
            replay_cache[tid] = now
        claims = {
            "client_did": ticket["principal"],
            "device_did": ticket.get("device_did", ticket["principal"]),
            "user_did": ticket.get("user_did", ""),
            "auth_id": ticket.get("auth_id", ""),
            "parent_auth_ticket_id": ticket.get("parent_auth_ticket_id", ""),
            "ticket_id": tid,
            "service_id": ticket["sname"],
            "netperm": ticket["netperm"],
            "issued_time": float(ticket["issued_time"]),
            "validity": float(ticket["times"]["end"]) - float(ticket["times"]["start"]),
        }
        if claims_checker is not None and not claims_checker(claims):
            return {"ok": False, "error": "claims_rejected"}
        if self.audit is not None:
            self.audit.log("st_verify", "success", ticket["principal"], ticket_id=tid)
        return {"ok": True, "ticket": payload, "claims": claims}

    def verify_st(self, ticket: dict, service: str,
                  expected_perm: Optional[dict] = None,
                  st_kind: Optional[str] = None,
                  claims_checker: Optional[Callable[[dict], bool]] = None,
                  now: Optional[float] = None,
                  replay_cache: Optional[Dict[str, float]] = None) -> dict:
        """验双 ST：签名 → 时效 → SName → st_kind → 单次使用 → expected_perm → claims。"""
        now = now if now is not None else self.now()
        payload = {k: v for k, v in ticket.items() if k != "sig"}
        try:
            sig = bytes.fromhex(ticket["sig"])
        except (KeyError, ValueError):
            return {"ok": False, "error": "invalid_signature"}
        if not self.sm9.verify(self.kdc_did, _pack(payload), sig):
            return {"ok": False, "error": "signature_invalid"}
        if float(ticket["times"]["start"]) - MAX_SKEW > now or \
                now > float(ticket["times"]["end"]):
            return {"ok": False, "error": "ticket_out_of_window"}
        if ticket["sname"] != service:
            return {"ok": False, "error": "service_mismatch"}
        if st_kind is not None and ticket["st_kind"] != st_kind:
            return {"ok": False, "error": "st_kind_mismatch"}
        if ticket.get("agent_did", ticket["principal"]) != ticket["principal"]:
            return {"ok": False, "error": "did_mismatch"}
        tid = ticket["ticket_id"]
        if replay_cache is not None:
            if tid in replay_cache and now - replay_cache[tid] < TICKET_TTL:
                return {"ok": False, "error": "replay_detected"}
            replay_cache[tid] = now
        if expected_perm is not None:
            perm = ticket.get("perm", {})
            for k, v in expected_perm.items():
                if perm.get(k) != v:
                    return {"ok": False, "error": "perm_out_of_scope"}
        claims = {
            "client_did": ticket["principal"],
            "agent_did": ticket.get("agent_did", ticket["principal"]),
            "user_did": ticket.get("user_did", ""),
            "pair_id": ticket.get("pair_id", ""),
            "parent_ticket_id": ticket.get("parent_ticket_id", ""),
            "ticket_id": tid,
            "service_id": ticket["sname"],
            "st_kind": ticket["st_kind"],
            "perm": ticket["perm"],
            "issued_time": float(ticket["issued_time"]),
            "validity": float(ticket["times"]["end"]) - float(ticket["times"]["start"]),
        }
        if claims_checker is not None and not claims_checker(claims):
            return {"ok": False, "error": "claims_rejected"}
        if self.audit is not None:
            self.audit.log("st_verify", "success", ticket["principal"], ticket_id=tid)
        return {"ok": True, "ticket": payload, "claims": claims}


def make_st_replay_cache() -> Dict[str, float]:
    """ST 单次使用缓存（重放第二次拒绝；TTL 与票有效期一致）。"""
    return {}


def st_fingerprint(ticket: dict) -> bytes:
    """票据指纹（SM3），用于路由/日志关联（不含签名）。"""
    payload = {k: v for k, v in ticket.items() if k != "sig"}
    return sm3(_pack(payload))
