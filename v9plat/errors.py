"""统一 API 错误模型：稳定错误码 + 结构化 JSON 输出。

所有越权、过期、重放、绑定不一致必须返回稳定错误码；
details 只允许非敏感内容（输出前经 sanitize.scrub）。
"""

from typing import Optional


class ApiError(Exception):
    def __init__(self, code: str, message: str, status: int,
                 retryable: bool = False, stage: str = "",
                 details: Optional[dict] = None):
        self.code = code
        self.message = message
        self.status = status
        self.retryable = retryable
        self.stage = stage
        self.details = details or {}
        super().__init__(f"{code}: {message}")

    def to_json(self, trace_id: str = "") -> dict:
        return {
            "ok": False,
            "error": {
                "code": self.code,
                "message": self.message,
                "stage": self.stage,
                "trace_id": trace_id,
                "retryable": self.retryable,
                "details": self.details,
            },
        }


def api_error(spec: tuple, message: str = "", stage: str = "",
              details: Optional[dict] = None) -> ApiError:
    """spec = (code, default_message, status, retryable)。"""
    code, default_msg, status, retryable = spec
    return ApiError(code, message or default_msg, status,
                    retryable=retryable, stage=stage, details=details)


# ---------------------------------------------------------------------------
# 稳定错误码：(code, default_message, http_status, retryable)
# ---------------------------------------------------------------------------
E_SESSION_NOT_FOUND = ("SESSION_NOT_FOUND", "session not found", 404, False)
E_SESSION_OWNER_UNAVAILABLE = (
    "SESSION_OWNER_UNAVAILABLE",
    "owner node unavailable; re-authenticate to obtain a new session",
    503, True)
E_NODE_UNAVAILABLE = ("NODE_UNAVAILABLE", "no healthy s-node available",
                      503, True)
E_CHALLENGE_INVALID = ("CHALLENGE_INVALID", "challenge invalid or already used",
                       400, False)
E_CHALLENGE_EXPIRED = ("CHALLENGE_EXPIRED", "challenge expired", 400, False)
E_BIO_NOT_ENROLLED = ("BIO_NOT_ENROLLED", "biometric not enrolled for session",
                      409, False)
E_BIO_VERIFY_FAILED = ("BIO_VERIFY_FAILED", "biometric verification failed",
                       401, False)
E_BIO_BLOCKED = ("BIO_BLOCKED",
                 "subject blocked after too many failed attempts", 423, False)
E_BIO_PROBE_REQUIRED = ("BIO_PROBE_REQUIRED",
                        "image mode requires a biometric probe image",
                        400, False)
E_BIOMETRIC_MODE_UNAVAILABLE = (
    "BIOMETRIC_MODE_UNAVAILABLE",
    "requested biometric mode unavailable on this node", 503, False)
E_NOT_AUTHENTICATED = ("NOT_AUTHENTICATED",
                       "session not authenticated or token expired", 401, True)
E_DEVICE_ALREADY_REGISTERED = (
    "DEVICE_ALREADY_REGISTERED", "device already registered", 409, False)
E_ADMISSION_REQUIRED = ("ADMISSION_REQUIRED",
                        "network admission required before this operation",
                        409, False)
E_TUNNEL_REQUIRED = ("TUNNEL_REQUIRED",
                     "an active admitted P2P tunnel is required",
                     409, False)
E_TUNNEL_EXPIRED = ("TUNNEL_EXPIRED", "P2P tunnel expired", 401, False)
E_GRANT_REQUIRED = ("GRANT_REQUIRED",
                    "mcp grant required or expired for this session",
                    409, False)
E_GRANT_REVOKED = ("GRANT_REVOKED", "mcp grant has been revoked", 403, False)
E_TICKET_EXPIRED = ("TICKET_EXPIRED", "ticket expired", 401, False)
E_NONCE_REPLAY = ("NONCE_REPLAY", "nonce/ticket replay detected", 403, False)
E_TICKET_BINDING_MISMATCH = (
    "TICKET_BINDING_MISMATCH",
    "ticket binding mismatch (pair/parent/did)", 403, False)
E_SIGNATURE_CHAIN_INVALID = ("SIGNATURE_CHAIN_INVALID",
                             "signature chain verification failed", 403, False)
E_TOOL_NOT_PERMITTED = ("TOOL_NOT_PERMITTED",
                        "tool not permitted by grant claims", 403, False)
E_ACTION_NOT_PERMITTED = ("ACTION_NOT_PERMITTED",
                          "action not permitted by grant claims", 403, False)
E_TOOL_UNKNOWN = ("TOOL_UNKNOWN", "unknown tool", 404, False)
E_RESOURCE_UNKNOWN = ("RESOURCE_UNKNOWN", "resource not found", 404, False)
E_DATA_LEVEL_DENIED = ("DATA_LEVEL_DENIED",
                       "requested data level exceeds delegated clearance",
                       403, False)
E_DATA_TICKET_REQUIRED = ("DATA_TICKET_REQUIRED",
                          "important/core data requires a data ticket",
                          403, False)
E_TASK_AUTH_REQUIRED = ("TASK_AUTH_REQUIRED",
                        "valid human task authorization required", 403, False)
E_PLANNER_UNAVAILABLE = ("PLANNER_UNAVAILABLE",
                         "LLM planner is disabled or unavailable", 503, True)
E_MCP_NOT_INITIALIZED = ("MCP_NOT_INITIALIZED",
                         "mcp session not initialized", 409, False)
E_INVALID_REQUEST = ("INVALID_REQUEST", "malformed request", 400, False)
E_RATE_LIMITED = ("RATE_LIMITED", "rate limit exceeded", 429, True)
E_NOT_FOUND = ("NOT_FOUND", "resource not found", 404, False)
E_INTERNAL_ERROR = ("INTERNAL_ERROR", "internal error", 500, True)

MCP_STAGE_TO_ERROR = {
    # MCPServer 四步验证失败 → 稳定错误码
    "st_net": E_TICKET_EXPIRED,
    "st_data": E_TICKET_EXPIRED,
}
MCP_ERR_TO_ERROR = {
    "replay_detected": E_NONCE_REPLAY,
    "challenge_replay": E_NONCE_REPLAY,
    "did_mismatch": E_TICKET_BINDING_MISMATCH,
    "user_device_mismatch": E_TICKET_BINDING_MISMATCH,
    "pair_mismatch": E_TICKET_BINDING_MISMATCH,
    "parent_ticket_mismatch": E_TICKET_BINDING_MISMATCH,
    "binding_rejected": E_TICKET_BINDING_MISMATCH,
    "signature_chain_invalid": E_SIGNATURE_CHAIN_INVALID,
    "perm_denied": E_TOOL_NOT_PERMITTED,
    "expired": E_TICKET_EXPIRED,
    "perm_out_of_scope": E_TOOL_NOT_PERMITTED,
}
