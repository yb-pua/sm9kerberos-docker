"""
Kerberos 增强认证（方向一）：
    注册：用户以 SM9 签名 (ID || DID || ts) 完成登记（σ + key_hash 在 TEE 内）。
    AS-REQ：SM9 前置验签 + 生物 Rep 恢复 bio_key + 时间戳窗口 + 重放防护。
    TGT/TGS/ST：票据载荷 SM4-CBC 加密；字段含 ticket_id。

生物门控签名由 SimulatedBioTEE 完成；AS 仅通过 verifier 公开验签，
不持有、不保存 sigma/mask/key_hash/BioKey/私钥。
"""

import base64
import hmac as _hmac
import json
import os
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from core.common import (hmac_sm3, rand_bytes, sm3, sm4_cbc_decrypt,
                         sm4_cbc_encrypt)
from core.audit_logger import AuditLogger
from 生物.simulated_bio_tee import AUTH_METHOD, SCHEMA_VERSION

# 默认 30 分钟；长时压测可经环境变量调大（安全语义不变，仅延长有效期）
TICKET_TTL = float(os.environ.get("TICKET_TTL", "1800"))
MAX_SKEW = 1800.0
REALM = "REALM"
AS_PURPOSE = "kerberos_as"


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s)


def _pack(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True).encode("utf-8")


def _unpack(data: bytes) -> dict:
    return json.loads(data.decode("utf-8"))


def _ticket_aad(envelope: dict) -> bytes:
    return _pack({k: envelope[k] for k in
                  ("ticket_id", "ticket_type", "service_id")})


def _seal_ticket(ticket: "Ticket", key: bytes) -> dict:
    """Encrypt-then-MAC：SM4-CBC保密，HMAC-SM3保护完整性。"""
    encrypted = sm4_cbc_encrypt(_pack(ticket.to_dict()), key)
    envelope = {
        "ticket_id": ticket.ticket_id,
        "ticket_type": ticket.ticket_type,
        "service_id": ticket.service_id,
        "encrypted": _b64e(encrypted),
        "issued_time": ticket.issued_time,
        "validity_period": ticket.validity_period,
        "integrity": "HMAC-SM3",
    }
    mac_key = sm3(key + b"kerberos-ticket-mac")
    envelope["mac"] = hmac_sm3(
        mac_key, _ticket_aad(envelope) + encrypted).hex()
    # 仅供同进程Kerberos客户端构造Authenticator；HTTP/API层不得序列化该字段。
    envelope["session_key"] = ticket.session_key
    return envelope


def _open_ticket(envelope: dict, key: bytes) -> "Ticket":
    if not isinstance(envelope, dict):
        raise TicketError("ticket_envelope_required")
    try:
        encrypted = _b64d(envelope["encrypted"])
        supplied = bytes.fromhex(envelope["mac"])
    except (KeyError, ValueError, TypeError) as e:
        raise TicketError("ticket_mac_missing") from e
    mac_key = sm3(key + b"kerberos-ticket-mac")
    expected = hmac_sm3(mac_key, _ticket_aad(envelope) + encrypted)
    if not _hmac.compare_digest(expected, supplied):
        raise TicketError("ticket_mac_invalid")
    ticket = Ticket.from_dict(_unpack(sm4_cbc_decrypt(encrypted, key)))
    if ticket.ticket_id != envelope.get("ticket_id") or \
            ticket.ticket_type != envelope.get("ticket_type") or \
            ticket.service_id != envelope.get("service_id"):
        raise TicketError("ticket_envelope_mismatch")
    return ticket


class TicketError(Exception):
    pass


@dataclass
class Ticket:
    ticket_id: str
    client_did: str
    service_id: str
    session_key: bytes
    issued_time: float
    validity_period: float
    ticket_type: str = "tgt"
    flags: Dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "ticket_id": self.ticket_id,
            "client_did": self.client_did,
            "service_id": self.service_id,
            "session_key": _b64e(self.session_key),
            "issued_time": self.issued_time,
            "validity_period": self.validity_period,
            "ticket_type": self.ticket_type,
            "flags": self.flags,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Ticket":
        return cls(
            ticket_id=d["ticket_id"],
            client_did=d["client_did"],
            service_id=d["service_id"],
            session_key=_b64d(d["session_key"]),
            issued_time=float(d["issued_time"]),
            validity_period=float(d["validity_period"]),
            ticket_type=d.get("ticket_type", "tgt"),
            flags=d.get("flags", {}),
        )

    def is_valid(self, now: float) -> bool:
        return now < self.issued_time + self.validity_period


class _Clock:
    def __init__(self, now_fn: Optional[Callable[[], float]] = None):
        self._now_fn = now_fn or time.time

    def now(self) -> float:
        return self._now_fn()


def new_ticket_id() -> str:
    return rand_bytes(16, "ticket_id").hex()


class KerberosRealm:
    def __init__(self, audit_logger: Optional[AuditLogger] = None,
                 now_fn: Optional[Callable[[], float]] = None):
        self.clock = _Clock(now_fn)
        self.audit_logger = audit_logger
        self.tgs_key = rand_bytes(32, "realm_tgs_key")
        self.service_keys: Dict[str, bytes] = {}

    def register_service(self, service_id: str) -> bytes:
        key = rand_bytes(32, f"svc_key_{service_id}")
        self.service_keys[service_id] = key
        return key

    def audit(self, action: str, result: str, principal: str,
              ticket_id: Optional[str] = None, extra: Optional[dict] = None):
        if self.audit_logger is not None:
            self.audit_logger.log(action, result, principal, ticket_id,
                                  ts=self.clock.now(), extra=extra)


class AS:
    """认证服务：登记 + AS-REQ（证明 + SM9 前置验签）。"""

    def __init__(self, realm: KerberosRealm, verifier, tgs_id: str = "tgs@REALM"):
        self.realm = realm
        self.verifier = verifier
        self.tgs_id = tgs_id
        self.registrations: Dict[str, dict] = {}
        self.used_nonces: Dict[str, float] = {}

    def register(self, did: str, user_id: str,
                 reg_signature: bytes, reg_ts: float, now: Optional[float] = None) -> bool:
        now = now if now is not None else self.realm.clock.now()
        if abs(now - reg_ts) > MAX_SKEW:
            self.realm.audit("register", "rejected_ts", did)
            return False
        message = _pack({"user_id": user_id, "did": did, "ts": reg_ts})
        if not self.verifier.verify(did, message, reg_signature):
            self.realm.audit("register", "rejected_sig", did)
            return False
        self.registrations[did] = {"user_id": user_id, "reg_ts": reg_ts}
        self.realm.audit("register", "success", did)
        return True

    def is_registered(self, did: str) -> bool:
        return did in self.registrations

    def authenticate(self, did: str, nonce: bytes, ts: float,
                     evidence: dict, now: Optional[float] = None) -> dict:
        now = now if now is not None else self.realm.clock.now()
        reg = self.registrations.get(did)
        if reg is None:
            self.realm.audit("as_req", "rejected_unknown", did)
            return {"ok": False, "error": "unknown_did"}
        if abs(now - ts) > MAX_SKEW:
            self.realm.audit("as_req", "rejected_ts", did)
            return {"ok": False, "error": "timestamp_out_of_window"}
        context = _pack({"did": did, "ts": ts, "nonce": _b64e(nonce)})
        context_digest = sm3(context).hex()
        nonce_key = f"{did}:{_b64e(nonce)}"
        if nonce_key in self.used_nonces and now - self.used_nonces[nonce_key] < MAX_SKEW:
            self.realm.audit("as_req", "rejected_replay", did)
            return {"ok": False, "error": "replay_detected"}
        if not isinstance(evidence, dict) or evidence.get("purpose") != AS_PURPOSE:
            self.realm.audit("as_req", "rejected_purpose", did)
            return {"ok": False, "error": "purpose_mismatch"}
        if not self._evidence_valid(evidence, did, nonce, ts, context_digest):
            self.realm.audit("as_req", "rejected_attestation", did)
            return {"ok": False, "error": "attestation_invalid"}
        payload = _pack({"did": did, "ts": ts, "nonce": _b64e(nonce),
                         "purpose": evidence["purpose"],
                         "context_digest": context_digest})
        signature = _b64d(evidence["signature"])
        if not self.verifier.verify(did, payload, signature):
            self.realm.audit("as_req", "rejected_sig", did)
            return {"ok": False, "error": "sm9_signature_invalid"}
        self.used_nonces[nonce_key] = now
        tgt = self._issue_ticket(
            did, self.tgs_id, now,
            flags={"auth_method": evidence.get("auth_method", AUTH_METHOD),
                   "evidence_id": evidence.get("evidence_id"),
                   "measurement": (evidence.get("attestation") or {}).get("measurement")})
        self.realm.audit("as_req", "success", did, ticket_id=tgt["ticket_id"])
        return {"ok": True, "tgt": tgt, "session_key": tgt["session_key"]}

    def _evidence_valid(self, evidence: dict, did: str, nonce: bytes,
                        ts: float, context_digest: str) -> bool:
        if not isinstance(evidence, dict):
            return False
        if evidence.get("schema_version") != SCHEMA_VERSION:
            return False
        if evidence.get("auth_method") != AUTH_METHOD:
            return False
        if evidence.get("user_did") != did:
            return False
        if evidence.get("nonce") != _b64e(nonce):
            return False
        if evidence.get("issued_at") != ts:
            return False
        if evidence.get("context_digest") != context_digest:
            return False
        if not self.verifier.verify_attestation(evidence):
            return False
        return True

    def _issue_ticket(self, client_did: str, service_id: str, now: float,
                      flags: Optional[dict] = None) -> dict:
        f = {"realm": REALM, "auth_method": AUTH_METHOD}
        if flags:
            f.update(flags)
        ticket = Ticket(
            ticket_id=new_ticket_id(),
            client_did=client_did,
            service_id=service_id,
            session_key=rand_bytes(32, f"sk_{client_did}_{service_id}"),
            issued_time=now,
            validity_period=TICKET_TTL,
            ticket_type="tgt" if service_id.startswith("tgs") else "service",
            flags=f,
        )
        return self._seal(ticket)

    def _seal(self, ticket: Ticket) -> dict:
        key = self.realm.tgs_key if ticket.ticket_type == "tgt" \
            else self.realm.service_keys[ticket.service_id]
        return _seal_ticket(ticket, key)


class TGS:
    def __init__(self, realm: KerberosRealm):
        self.realm = realm
        self.used_auths: Dict[str, float] = {}

    def grant_service_ticket(self, encrypted_tgt, authenticator: dict,
                             nonce: bytes, now: Optional[float] = None) -> dict:
        now = now if now is not None else self.realm.clock.now()
        try:
            tgt = _open_ticket(encrypted_tgt, self.realm.tgs_key)
        except Exception as e:
            self.realm.audit("tgs_req", "rejected_tgt", "-", extra={"error": "tgt_decrypt"})
            return {"ok": False, "error": str(e) or "invalid_tgt"}
        if not tgt.is_valid(now):
            return {"ok": False, "error": "tgt_expired"}
        try:
            auth_cipher = _b64d(authenticator["encrypted"])
            supplied = bytes.fromhex(authenticator["mac"])
            mac_key = sm3(tgt.session_key + b"kerberos-authenticator-mac")
            expected = hmac_sm3(mac_key, auth_cipher)
            if not _hmac.compare_digest(expected, supplied):
                raise TicketError("authenticator_mac_invalid")
            auth_inner = _unpack(sm4_cbc_decrypt(auth_cipher,
                                                 tgt.session_key))
        except Exception:
            return {"ok": False, "error": "invalid_authenticator"}
        if auth_inner.get("client_did") != tgt.client_did:
            return {"ok": False, "error": "authenticator_did_mismatch"}
        if abs(now - float(auth_inner.get("ts", authenticator["ts"]))) > MAX_SKEW:
            return {"ok": False, "error": "authenticator_ts_out_of_window"}
        auth_key = f"{tgt.client_did}:{tgt.ticket_id}:{authenticator['nonce']}"
        if auth_key in self.used_auths and now - self.used_auths[auth_key] < MAX_SKEW:
            return {"ok": False, "error": "replay_detected"}
        self.used_auths[auth_key] = now
        service_id = authenticator.get("service_id")
        if service_id not in self.realm.service_keys:
            return {"ok": False, "error": "unknown_service"}
        st = self._issue_st(tgt, service_id, now)
        self.realm.audit("tgs_req", "success", tgt.client_did, ticket_id=st["ticket_id"])
        return {"ok": True, "st": st, "session_key": st["session_key"]}

    def _issue_st(self, tgt: Ticket, service_id: str, now: float) -> dict:
        ticket = Ticket(
            ticket_id=new_ticket_id(),
            client_did=tgt.client_did,
            service_id=service_id,
            session_key=rand_bytes(32, f"sk_{tgt.client_did}_{service_id}_st"),
            issued_time=now,
            validity_period=TICKET_TTL,
            ticket_type="service",
            flags={"realm": REALM, "auth_method": tgt.flags.get("auth_method", "sm9_bio")},
        )
        key = self.realm.service_keys[service_id]
        return _seal_ticket(ticket, key)


class Service:
    def __init__(self, realm: KerberosRealm, service_id: str):
        self.realm = realm
        self.service_id = service_id
        self.used_auths: Dict[str, float] = {}

    def verify_ticket(self, encrypted_st, expected_service: str,
                      claims_checker: Optional[Callable[[dict], bool]] = None,
                      now: Optional[float] = None) -> dict:
        now = now if now is not None else self.realm.clock.now()
        try:
            st = _open_ticket(encrypted_st,
                              self.realm.service_keys[expected_service])
        except Exception as e:
            return {"ok": False, "error": str(e) or "invalid_st"}
        if st.ticket_type != "service":
            return {"ok": False, "error": "not_service_ticket"}
        if st.service_id != expected_service:
            return {"ok": False, "error": "service_mismatch"}
        if not st.is_valid(now):
            return {"ok": False, "error": "st_expired"}
        if claims_checker is not None:
            claims = {"client_did": st.client_did, "ticket_id": st.ticket_id,
                      "service_id": st.service_id, "issued_time": st.issued_time}
            if not claims_checker(claims):
                return {"ok": False, "error": "claims_rejected"}
        return {"ok": True, "ticket": st, "claims": {
            "client_did": st.client_did, "ticket_id": st.ticket_id,
            "service_id": st.service_id, "session_key": st.session_key,
            "issued_time": st.issued_time, "validity": st.validity_period,
        }}


class KerberosClient:
    """客户端：构造 AS-REQ（经生物门控 TEE 签名）、TGS-REQ、AP-REQ。"""

    def __init__(self, did: str, tee):
        self.did = did
        self.tee = tee
        self.tgt: Optional[dict] = None
        self.tgt_session_key: Optional[bytes] = None
        self.service_tickets: Dict[str, dict] = {}

    def build_as_req(self, now: float, probe_embedding,
                     purpose: str = "kerberos_as") -> dict:
        nonce = rand_bytes(16, f"as_nonce_{self.did}")
        ts = now
        context = _pack({"did": self.did, "ts": ts, "nonce": _b64e(nonce)})
        auth = self.tee.authenticate_and_sign(self.did, probe_embedding,
                                              context, nonce, ts, purpose=purpose)
        return {"did": self.did, "ts": ts, "nonce": nonce,
                "evidence": auth["evidence"]}

    def build_tgs_req(self, service_id: str, now: float) -> dict:
        if self.tgt is None:
            raise TicketError("no_tgt")
        nonce = rand_bytes(16, f"tgs_nonce_{self.did}")
        auth = _pack({"client_did": self.did, "ts": now, "nonce": _b64e(nonce),
                      "service_id": service_id})
        auth_cipher = sm4_cbc_encrypt(auth, self.tgt_session_key)
        auth_mac = hmac_sm3(
            sm3(self.tgt_session_key + b"kerberos-authenticator-mac"),
            auth_cipher).hex()
        return {"encrypted_tgt": self.tgt,
                "authenticator": {"ts": now, "nonce": _b64e(nonce), "service_id": service_id,
                                  "encrypted": _b64e(auth_cipher),
                                  "mac": auth_mac},
                "nonce": nonce}

    def store_tgt(self, tgt: dict) -> None:
        self.tgt = tgt
        self.tgt_session_key = tgt["session_key"]

    def store_st(self, st: dict) -> None:
        self.service_tickets[st["service_id"]] = st

    def clear_tickets(self) -> None:
        self.tgt = None
        self.tgt_session_key = None
        self.service_tickets.clear()

    def ticket_ids(self) -> List[str]:
        ids = []
        if self.tgt is not None:
            ids.append(self.tgt["ticket_id"])
        ids.extend(st["ticket_id"] for st in self.service_tickets.values())
        return ids
