"""V9 客户端 RPC 层：把对 Server/KDC 的进程内对象调用转换为 HTTP 请求。

- 通用 codec：bytes 用 {"$b": hex} 标记，dict/list 递归，其余原样。
- RemoteServer / RemoteKDC：与 Server / KDC 公开方法同签名的代理。
- make_remote_client：从 KGC 服务端拉取主公钥 + 构造受限 SM9 引擎。
"""

import base64
import json
import sys
from pathlib import Path
from urllib import request as urllib_request
from urllib import error as urllib_error

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.rpc_codec import decode_arg, encode_arg


def _http(base_url: str, path: str, payload: dict = None,
          timeout: float = 120.0) -> dict:
    """统一 HTTP 调用（GET/POST），返回解析后的 JSON。"""
    url = base_url.rstrip("/") + path
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib_request.Request(url, data=data, headers=headers)
    try:
        with urllib_request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib_error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")
        raise RuntimeError(f"HTTP {e.code} {path}: {detail}") from e


def _rpc(base_url: str, method: str, *args) -> object:
    resp = _http(base_url, "/rpc", {"method": method,
                                    "args": [encode_arg(a) for a in args]})
    if not resp.get("ok"):
        raise RuntimeError(f"rpc {method}: {resp.get('error')}")
    return decode_arg(resp.get("result"))


# ---------------------------------------------------------------------------
# 远程代理
# ---------------------------------------------------------------------------


class RemoteKDC:
    """KDC 远程代理：与 core.kdc.KDC 公开方法同签名。"""

    def __init__(self, base_url: str):
        self._base = base_url

    def register_device(self, device_did: str, owner_user_did: str,
                        addr: str = "") -> bool:
        return _rpc(self._base, "kdc.register_device", device_did,
                    owner_user_did, addr)

    def register_user(self, user_bio_did: str, authenticated: bool = True):
        return _rpc(self._base, "kdc.register_user", user_bio_did, authenticated)

    def issue_auth(self, did_dev: str, policy: dict, exp: float) -> dict:
        return _rpc(self._base, "kdc.issue_auth", did_dev, policy, exp)

    def issue_ticket(self, principal: str, service: str, netperm: dict,
                     caddr: str = "", ttl: float = 1800.0) -> dict:
        return _rpc(self._base, "kdc.issue_ticket", principal, service, netperm,
                    caddr, ttl)

    def issue_dual_ticket(self, principal: str, service: str, st_kind: str,
                          perm: dict, caddr: str = "", times: dict = None,
                          ttl: float = 1800.0) -> dict:
        return _rpc(self._base, "kdc.issue_dual_ticket", principal, service,
                    st_kind, perm, caddr, times, ttl)


class RemoteServer:
    """Server 远程代理：与 server.server.Server 公开方法同签名。"""

    def __init__(self, base_url: str):
        self._base = base_url
        self.kdc = RemoteKDC(base_url)
        self.service_id = _rpc(base_url, "server.service_id")

    def register_user(self, did: str, user_id: str, key_hash: bytes,
                      reg_signature: bytes, reg_ts: float) -> bool:
        return _rpc(self._base, "server.register_user", did, user_id, key_hash,
                    reg_signature, reg_ts)

    def authenticate(self, did: str, bio_key: bytes, nonce: bytes,
                     ts: float, sm9_signature: bytes) -> dict:
        return _rpc(self._base, "server.authenticate", did, bio_key, nonce, ts,
                    sm9_signature)

    def register_node(self, did: str, addr: str) -> dict:
        return _rpc(self._base, "server.register_node", did, addr)

    def find_node(self, did: str):
        return _rpc(self._base, "server.find_node", did)

    def mcp_handle(self, msg: dict, headers: dict) -> dict:
        return _rpc(self._base, "server.mcp_handle", msg, headers)


# ---------------------------------------------------------------------------
# 客户端受限引擎组装
# ---------------------------------------------------------------------------


def fetch_public_params(base_url: str) -> dict:
    return _http(base_url, "/sm9/public")


def fetch_keys(base_url: str, dids: list) -> dict:
    return _http(base_url, "/sm9/derive_keys", {"dids": list(dids)})


def make_remote_client(user_id: str, data_dir: str, server_url: str):
    """构造远程客户端：受限 SM9 引擎 + RemoteServer 代理 + Client 实例。"""
    from core.sm9_engine import SM9ClientEngine
    from 生物.fuzzy_extractor import FuzzyExtractor
    from client.client import Client

    params = fetch_public_params(server_url)
    remote = RemoteServer(server_url)

    def remote_derive(did: str):
        keys = fetch_keys(server_url, [did])
        k = keys[did]
        return (base64.b64decode(k["sk_s"]),
                base64.b64decode(k["sk_e"]))

    sm9 = SM9ClientEngine(
        mpk_s=base64.b64decode(params["mpk_s"]) if params.get("mpk_s") else None,
        mpk_e=base64.b64decode(params["mpk_e"]) if params.get("mpk_e") else None,
        master_key=base64.b64decode(params["master_key"])
        if params.get("master_key") else None,
        remote_derive=remote_derive,
    )
    fe = FuzzyExtractor()
    client = Client(user_id, sm9, fe, data_dir)
    return client, remote
