/** 结构化 SDK 异常：保留后端稳定错误码与 trace_id，绝不携带敏感内容。 */

import type { ApiErrorShape } from "./types.js";

export class SdkError extends Error {
  readonly code: string;
  readonly stage: string;
  readonly traceId: string;
  readonly retryable: boolean;
  readonly status: number;
  readonly details: Record<string, unknown>;

  constructor(init: {
    code: string; message: string; status?: number;
    stage?: string; traceId?: string; retryable?: boolean;
    details?: Record<string, unknown>;
  }) {
    super(`[${init.code}] ${init.message}`);
    this.name = "SdkError";
    this.code = init.code;
    this.status = init.status ?? 0;
    this.stage = init.stage ?? "";
    this.traceId = init.traceId ?? "";
    this.retryable = init.retryable ?? false;
    this.details = init.details ?? {};
  }

  /** 由后端统一错误体构造。 */
  static fromApi(status: number, err: ApiErrorShape): SdkError {
    return new SdkError({
      code: err.code, message: err.message, status,
      stage: err.stage, traceId: err.trace_id,
      retryable: err.retryable, details: err.details,
    });
  }

  /** 会话不存在/过期：客户端应清除本地会话并重新认证。 */
  get isSessionExpired(): boolean {
    return this.code === "SESSION_NOT_FOUND" ||
      this.code === "NOT_AUTHENTICATED";
  }

  /** owner 节点不可用：可重试或重新 bootstrap（服务端不伪造迁移）。 */
  get isOwnerUnavailable(): boolean {
    return this.code === "SESSION_OWNER_UNAVAILABLE";
  }
}
