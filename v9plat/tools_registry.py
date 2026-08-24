"""MCP 工具注册表：工具实现与路由解耦，可注册扩展。

内置 3 个安全模拟工具：
- system.status        节点状态（非敏感）
- protected.echo       回显参数（验证链路）
- audit.query_self     查询当前会话自己的审计事件

新增工具通过 register() 注入，不硬编码进路由。
"""

from typing import Callable, Dict, List, Optional


class ToolRegistry:
    def __init__(self):
        self._tools: Dict[str, Callable] = {}
        self._meta: Dict[str, dict] = {}

    def register(self, name: str, fn: Callable, description: str = "",
                 input_schema: Optional[dict] = None):
        """注册工具。fn(args: dict, ctx: dict) -> dict；ctx 含 session 摘要。"""
        self._tools[name] = fn
        self._meta[name] = {"name": name, "description": description,
                            "inputSchema": input_schema or {"type": "object"}}

    def names(self) -> List[str]:
        return list(self._tools.keys())

    def get(self, name: str) -> Optional[Callable]:
        return self._tools.get(name)

    def list_meta(self, allowed: Optional[List[str]] = None) -> List[dict]:
        """tools/list 输出；allowed 非空时只列出授权范围内的工具。"""
        if allowed is None:
            metas = list(self._meta.values())
        else:
            metas = [self._meta[n] for n in allowed
                     if n in self._meta]
        return [dict(m) for m in metas]


def _system_status(args: dict, ctx: dict) -> dict:
    return {
        "ok": True,
        "node_id": ctx.get("node_id", ""),
        "session_id": ctx.get("session_id", ""),
        "time": ctx.get("now", 0),
        "simulated": True,
    }


def _protected_echo(args: dict, ctx: dict) -> dict:
    return {
        "ok": True,
        "echo": args,
        "pair_id": ctx.get("pair_id", ""),
        "note": "protected tool; call passed full four-step verification",
    }


def _audit_query_self(args: dict, ctx: dict) -> dict:
    db = ctx.get("db")
    session_id = ctx.get("session_id", "")
    limit = int(args.get("limit", 50))
    events = db.audit_query(session_id=session_id, limit=min(max(limit, 1), 200)) \
        if db is not None else []
    return {"ok": True, "session_id": session_id, "events": events}


def build_default_registry() -> ToolRegistry:
    reg = ToolRegistry()
    reg.register("system.status", _system_status,
                 "返回当前节点与会话的非敏感状态")
    reg.register("protected.echo", _protected_echo,
                 "回显调用参数，用于验证 MCP 安全链路")
    reg.register("audit.query_self", _audit_query_self,
                 "查询当前会话自身的审计事件")
    return reg
