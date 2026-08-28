"""V9 运行配置（环境变量驱动；全部为非敏感部署参数）。"""

import os


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


NODE_ID = os.environ.get("NODE_ID") or ""          # 空则用 hostname
NODE_HOST = os.environ.get("NODE_HOST", "0.0.0.0")
NODE_PORT = _int("NODE_PORT", 9100)
GW_PORT = _int("GW_PORT", 8000)

REDIS_URL = os.environ.get("REDIS_URL", "")        # 空 → 进程内 Memory 存储
PG_DSN = os.environ.get("PG_DSN", "")              # 空 → SQLite 回退（DATA_DIR）

DATA_DIR = os.environ.get("DATA_DIR", "/data")
SERVICE_ID = os.environ.get("SERVICE_ID", "v9-mcp@realm")
RELAY_SERVICE = os.environ.get("RELAY_SERVICE", "relay@realm")
KERBEROS_IDENTITY_SERVICE = os.environ.get("KERBEROS_IDENTITY_SERVICE",
                                           "identity@REALM")

TICKET_TTL = _float("TICKET_TTL", 1800.0)
AUTH_TTL = _float("AUTH_TTL", 1800.0)              # 设备授权 ST 有效期
SESSION_CREDENTIAL_TTL = _float("SESSION_CREDENTIAL_TTL", 1800.0)
TASK_AUTH_TTL = _float("TASK_AUTH_TTL", 600.0)     # Human 任务授权默认有效期
# KDC→Relay 代理委托书（warrant）有效期。warrant 是 Relay 签发会话准入凭证的
# 授权根，必须 ≥ SESSION_CREDENTIAL_TTL，否则长会话凭证会被已过期 warrant 连累判失效。
PROXY_WARRANT_TTL = _float("PROXY_WARRANT_TTL", 3600.0)
CHALLENGE_TTL = _float("CHALLENGE_TTL", 120.0)
NONCE_TTL = _float("NONCE_TTL", 600.0)
IDEMPOTENCY_TTL = _float("IDEMPOTENCY_TTL", 600.0)
RATE_LIMIT_WINDOW = _float("RATE_LIMIT_WINDOW", 10.0)
RATE_LIMIT_MAX = _int("RATE_LIMIT_MAX", 200)
HEARTBEAT_INTERVAL = _float("HEARTBEAT_INTERVAL", 5.0)
HEARTBEAT_TTL = _float("HEARTBEAT_TTL", 15.0)
SESSION_TOKEN_TTL = _float("SESSION_TOKEN_TTL", 3600.0)
GW_UPSTREAM_TIMEOUT = _float("GW_UPSTREAM_TIMEOUT", 30.0)
GW_CONNECT_TIMEOUT = _float("GW_CONNECT_TIMEOUT", 5.0)  # 上游 TCP connect 超时（死节点快速失败）

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")
MCP_PROTOCOL_VERSION = "2024-11-05"
API_VERSION = "v1"

# 论文验证配置：密码学随机量与可复现实验抽样必须分离。生产/论文容器
# 使用 secure；单元测试可显式设 deterministic 以复现实验向量。
SECURITY_PROFILE = os.environ.get("SECURITY_PROFILE", "paper").lower()
CRYPTO_RANDOM_MODE = os.environ.get("CRYPTO_RANDOM_MODE", "secure").lower()
EXPERIMENT_SEED = _int("EXPERIMENT_SEED", 20260817)
REQUIRE_REAL_CRYPTO = os.environ.get("REQUIRE_REAL_CRYPTO", "0") == "1"
DEMO_BOOTSTRAP_ENABLED = os.environ.get("DEMO_BOOTSTRAP_ENABLED", "0") == "1"
# 服务端可信策略：JSON 对象，键为 user_id 或 user_did，值为
# general/important/core。客户端不能在创建会话时声明自身等级。
HUMAN_CLEARANCE_POLICY_JSON = os.environ.get("HUMAN_CLEARANCE_POLICY_JSON", "{}")
LLM_MODE = os.environ.get("LLM_MODE", "disabled")
LLM_ENDPOINT = os.environ.get("LLM_ENDPOINT", "")
LLM_API_KEY = os.environ.get("LLM_API_KEY", "")
LLM_MODEL = os.environ.get("LLM_MODEL", "")
