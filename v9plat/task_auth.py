"""Human → Agent 任务授权对象及SM9签名验证。"""

import json
import time
import uuid
from typing import Optional

from core.common import sm3
from v9plat.data_policy import normalize_level


SCHEMA_VERSION = "task-authorization-v1"


def canonical_payload(obj: dict) -> bytes:
    payload = {k: v for k, v in obj.items() if k != "human_signature"}
    return json.dumps(payload, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def task_digest(obj: dict) -> bytes:
    return sm3(canonical_payload(obj))


def new_task_authorization(human_did: str, agent_did: str, purpose: str,
                           tools: list, actions: list, resources: list,
                           max_data_level: str, ttl: float = 600.0,
                           task_id: str = "", now: Optional[float] = None) -> dict:
    now = float(now if now is not None else time.time())
    return {
        "schema_version": SCHEMA_VERSION,
        "task_auth_id": f"ta-{uuid.uuid4().hex[:20]}",
        "task_id": task_id or f"task-{uuid.uuid4().hex[:20]}",
        "human_did": human_did,
        "agent_did": agent_did,
        "purpose": str(purpose or "delegated tool task")[:256],
        "tools": sorted(set(tools)),
        "actions": sorted(set(actions or ["read"])),
        "resources": sorted(set(resources)),
        "max_data_level": normalize_level(max_data_level),
        "not_before": now,
        "expires_at": now + float(ttl),
    }


def verify_task_authorization(sm9, auth: dict, expected_human: str,
                              expected_agent: str,
                              now: Optional[float] = None) -> bool:
    if not isinstance(auth, dict) or auth.get("schema_version") != SCHEMA_VERSION:
        return False
    if auth.get("human_did") != expected_human or \
            auth.get("agent_did") != expected_agent:
        return False
    now = float(now if now is not None else time.time())
    if now < float(auth.get("not_before", 0)) or \
            now > float(auth.get("expires_at", 0)):
        return False
    try:
        normalize_level(auth.get("max_data_level", ""))
        sig = bytes.fromhex(auth["human_signature"])
    except (KeyError, ValueError, TypeError):
        return False
    return bool(sm9.verify(expected_human, task_digest(auth), sig))
