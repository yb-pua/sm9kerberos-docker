/** 网络传输抽象：request / upload / mcpRequest。
 *  终端差异（浏览器 fetch、微信 request、桌面 HTTP、Node http）由注入的
 *  FetchLike 实现处理；SDK 核心只面向本接口。 */

import type { BioInput, JsonRpcRequest, JsonRpcResponse } from "./types.js";
import { SdkError } from "./errors.js";

/** 最小 HTTP 响应面（fetch / wx.request / node 适配器共同子集）。 */
export interface ResponseLike {
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}

export interface RequestInitLike {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  signal?: unknown;
}

export type FetchLike = (
  url: string,
  init?: RequestInitLike,
) => Promise<ResponseLike>;

export interface ReqOpts {
  headers?: Record<string, string>;
  timeoutMs?: number;
  /** 自动重试次数：仅幂等请求生效（GET 或携带 idempotencyKey 的 POST）。 */
  retries?: number;
  idempotencyKey?: string;
  sessionToken?: string;
  sessionId?: string;
}

function randomTraceId(): string {
  const g = globalThis as { crypto?: { getRandomValues?: (a: Uint8Array) => Uint8Array } };
  const bytes = new Uint8Array(8);
  if (g.crypto?.getRandomValues) g.crypto.getRandomValues(bytes);
  else for (let i = 0; i < 8; i++) bytes[i] = Math.floor(Math.random() * 256);
  return "t-" + Array.from(bytes).map((x) => x.toString(16).padStart(2, "0")).join("");
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export class FetchTransport {
  private readonly fetchImpl: FetchLike;

  constructor(public readonly baseUrl: string, fetchImpl?: FetchLike) {
    if (fetchImpl) {
      this.fetchImpl = fetchImpl;
    } else {
      const f = (globalThis as { fetch?: FetchLike }).fetch;
      if (!f) {
        throw new Error("no global fetch; inject a FetchLike implementation");
      }
      this.fetchImpl = f.bind(globalThis);
    }
    this.baseUrl = baseUrl.replace(/\/+$/, "");
  }

  /** REST JSON 请求（含超时/有限重试/幂等键/trace 贯通/结构化错误）。 */
  async request<T>(method: string, path: string,
                   body?: unknown, opts: ReqOpts = {}): Promise<T> {
    const upper = method.toUpperCase();
    // 重试规则：GET 天然幂等；POST 仅在提供 Idempotency-Key 时可安全重试
    const canRetry = upper === "GET" ||
      (upper === "POST" && !!opts.idempotencyKey);
    let attempt = 0;
    for (;;) {
      try {
        return await this.once<T>(upper, path, body, opts);
      } catch (e) {
        const retryable = e instanceof SdkError ? e.retryable : true;
        const retriableHttp = e instanceof SdkError && e.status >= 500;
        if (!canRetry || attempt >= (opts.retries ?? 0) ||
            !(retryable || retriableHttp)) {
          throw e;
        }
        await sleep(100 * 2 ** attempt);
        attempt += 1;
      }
    }
  }

  /** 图像类生物输入上传（V9 以 images_b64 JSON 字段承载，非 multipart）。 */
  upload<T>(path: string, input: BioInput, extra?: Record<string, unknown>,
            opts: ReqOpts = {}): Promise<T> {
    return this.request<T>("POST", path, { ...input, ...extra }, opts);
  }

  /** MCP JSON-RPC 2.0（POST /mcp/v1）。 */
  async mcpRequest(msg: JsonRpcRequest, opts: ReqOpts = {},
                   timeoutMs = 30000): Promise<JsonRpcResponse> {
    const res = await this.once<JsonRpcResponse>(
      "POST", "/mcp/v1", msg, { ...opts, timeoutMs });
    return res;
  }

  // ------------------------------------------------------------------
  private async once<T>(method: string, path: string, body: unknown,
                        opts: ReqOpts): Promise<T> {
    const headers: Record<string, string> = { ...(opts.headers ?? {}) };
    headers["x-request-id"] = randomTraceId();
    if (body !== undefined) headers["content-type"] = "application/json";
    if (opts.sessionToken) headers.authorization = `Bearer ${opts.sessionToken}`;
    if (opts.sessionId) headers["x-session-id"] = opts.sessionId;
    if (opts.idempotencyKey) headers["idempotency-key"] = opts.idempotencyKey;

    const ctrl = typeof AbortController !== "undefined"
      ? new AbortController() : null;
    const timer = ctrl
      ? setTimeout(() => ctrl.abort(), opts.timeoutMs ?? 15000)
      : null;
    let res: ResponseLike;
    try {
      res = await this.fetchImpl(this.baseUrl + path, {
        method, headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: ctrl?.signal,
      });
    } catch (e) {
      throw new SdkError({
        code: "NETWORK_ERROR",
        message: e instanceof Error ? e.message : "network failure",
        retryable: true,
      });
    } finally {
      if (timer) clearTimeout(timer);
    }
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (res.status >= 400) {
      const errObj = data?.error as Parameters<typeof SdkError.fromApi>[1] | undefined;
      if (errObj && typeof errObj.code === "string") {
        throw SdkError.fromApi(res.status, errObj);
      }
      throw new SdkError({
        code: "HTTP_" + res.status, message: `http ${res.status}`,
        status: res.status, retryable: res.status >= 500,
      });
    }
    return data as T;
  }
}
