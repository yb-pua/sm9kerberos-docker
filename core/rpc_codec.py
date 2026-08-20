"""RPC 通用序列化（server / client 共用）。

bytes 用 {"$b": hex} 标记，dict/list 递归，其余（int/float/str/bool/None）原样。
"""


def encode_arg(o):
    if isinstance(o, bytes):
        return {"$b": o.hex()}
    if isinstance(o, dict):
        return {k: encode_arg(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [encode_arg(x) for x in o]
    return o


def decode_arg(o):
    if isinstance(o, dict):
        if set(o.keys()) == {"$b"}:
            return bytes.fromhex(o["$b"])
        return {k: decode_arg(v) for k, v in o.items()}
    if isinstance(o, list):
        return [decode_arg(x) for x in o]
    return o
