"""论文方向三的数据分级与最小授权策略。

分级只描述授权强度，不假定数据必须部署在不同物理数据库：
一般数据走网络票据和任务授权；重要、核心数据追加单次数据票据。
"""

from dataclasses import dataclass
from typing import Dict, Iterable, Optional


GENERAL = "general"
IMPORTANT = "important"
CORE = "core"
LEVELS = (GENERAL, IMPORTANT, CORE)
LEVEL_RANK = {name: idx for idx, name in enumerate(LEVELS)}


def normalize_level(value: str) -> str:
    level = str(value or GENERAL).strip().lower()
    if level not in LEVEL_RANK:
        raise ValueError(f"unknown data level: {value}")
    return level


def within_clearance(requested: str, clearance: str) -> bool:
    return LEVEL_RANK[normalize_level(requested)] <= \
        LEVEL_RANK[normalize_level(clearance)]


def requires_data_ticket(level: str) -> bool:
    return normalize_level(level) in (IMPORTANT, CORE)


@dataclass(frozen=True)
class ResourcePolicy:
    resource_id: str
    level: str
    tools: tuple
    actions: tuple = ("read",)

    def to_dict(self) -> dict:
        return {
            "resource_id": self.resource_id,
            "data_level": normalize_level(self.level),
            "tools": list(self.tools),
            "actions": list(self.actions),
            "requires_data_ticket": requires_data_ticket(self.level),
        }


class ResourceCatalog:
    """小型策略目录；真实数据存储与安全判定保持解耦。"""

    def __init__(self, policies: Optional[Iterable[ResourcePolicy]] = None):
        self._items: Dict[str, ResourcePolicy] = {}
        for p in policies or ():
            self.register(p)

    def register(self, policy: ResourcePolicy) -> None:
        level = normalize_level(policy.level)
        self._items[policy.resource_id] = ResourcePolicy(
            policy.resource_id, level, tuple(policy.tools), tuple(policy.actions))

    def get(self, resource_id: str) -> Optional[ResourcePolicy]:
        return self._items.get(resource_id)

    def require(self, resource_id: str) -> ResourcePolicy:
        item = self.get(resource_id)
        if item is None:
            raise KeyError(resource_id)
        return item

    def list(self) -> list:
        return [p.to_dict() for p in self._items.values()]


def build_default_catalog() -> ResourceCatalog:
    return ResourceCatalog([
        ResourcePolicy("general:status", GENERAL,
                       ("system.status", "protected.echo", "node.info")),
        ResourcePolicy("important:records", IMPORTANT,
                       ("data.important.read",)),
        ResourcePolicy("core:records", CORE, ("data.core.read",)),
        ResourcePolicy("audit:self", IMPORTANT, ("audit.query_self",)),
    ])
