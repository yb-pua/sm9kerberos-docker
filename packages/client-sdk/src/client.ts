/** V9Client：面向 V10 各终端的高层 SDK。
 *
 * - 不包含任何安全核心逻辑（SM9/BioKey/DID/票据均在 S 端）；
 * - 只保存非敏感会话摘要与短期会话令牌；
 * - tools/call 永不自动重试（单次使用票据，重放会被拒绝）。
 */

import { SdkError } from "./errors.js";
import { FetchTransport } from "./transport.js";
import type { ReqOpts } from "./transport.js";
import { MemorySessionStorage } from "./storage.js";
import type { SessionStorage } from "./storage.js";
import type { DeviceAdapter } from "./device.js";
import type { BiometricInputAdapter } from "./bio.js";
import type {
  AdmissionResult, AuditChainResult, AuditEvent, AuthResult,
  BioInput, BootstrapResult, ChallengeInfo,
  DeviceIdentity, JsonRpcRequest, JsonRpcResponse,
  McpCallResult, McpGrant, McpTool, NetworkTopology, SessionInfo,
  StoredSessionState, SystemCapabilities, SystemTopology, UserIdentity,
} from "./types.js";

export interface V9ClientConfig {
  /** Gateway 或 S Node 的基础地址，如 http://localhost:8000 */
  baseUrl: string;
  transport?: FetchTransport;
  storage?: SessionStorage;
  device?: DeviceAdapter;
  bio?: BiometricInputAdapter;
  userId?: string;
  timeoutMs?: number;
}

let idemSeq = 0;
function newIdemKey(): string {
  return `idem-${Date.now().toString(36)}-${(idemSeq++).toString(36)}`;
}

export class V9Client {
  readonly transport: FetchTransport;
  readonly storage: SessionStorage;
  private readonly device: DeviceAdapter | null;
  private bio: BiometricInputAdapter | null;
  private readonly userId: string;
  private state: StoredSessionState = {};
  private mcpInitialized = false;

  constructor(cfg: V9ClientConfig) {
    this.transport = cfg.transport ??
      new FetchTransport(cfg.baseUrl);
    this.storage = cfg.storage ?? new MemorySessionStorage();
    this.device = cfg.device ?? null;
    this.bio = cfg.bio ?? null;
    this.userId = cfg.userId ?? "v10-user";
  }

  // ------------------------------------------------------------------
  // 本地状态
  // ------------------------------------------------------------------
  get sessionId(): string | undefined { return this.state.sessionId; }
  get ownerNode(): string | undefined { return this.state.ownerNode; }
  get userDid(): string | undefined { return this.state.userDid; }
  get agentDid(): string | undefined { return this.state.agentDid; }
  get authenticated(): boolean { return !!this.state.sessionToken; }

  setBioAdapter(a: BiometricInputAdapter): void { this.bio = a; }

  async restoreSession(): Promise<boolean> {
    const st = await this.storage.get();
    if (st?.sessionId) {
      this.state = st;
      return true;
    }
    return false;
  }

  async clearSession(): Promise<void> {
    this.state = {};
    this.mcpInitialized = false;
    await this.storage.remove();
  }

  // ------------------------------------------------------------------
  // 内部
  // ------------------------------------------------------------------
  private opts(extra: ReqOpts = {}): ReqOpts {
    return {
      sessionToken: this.state.sessionToken,
      sessionId: this.state.sessionId,
      timeoutMs: 15000, ...extra,
    };
  }

  private async persist(): Promise<void> {
    await this.storage.set(this.state);
  }

  private handleExpired(e: unknown): never {
    if (e instanceof SdkError && e.isSessionExpired) {
      void this.clearSession();
    }
    throw e;
  }

  // ------------------------------------------------------------------
  // 系统
  // ------------------------------------------------------------------
  capabilities(): Promise<SystemCapabilities> {
    return this.transport.request("GET", "/api/v1/system/capabilities",
      undefined, this.opts());
  }

  topology(): Promise<SystemTopology> {
    return this.transport.request("GET", "/api/v1/system/topology",
      undefined, this.opts());
  }

  nodes(): Promise<{ nodes: Array<Record<string, unknown>> }> {
    return this.transport.request("GET", "/api/v1/system/nodes",
      undefined, this.opts());
  }

  metricsSummary(): Promise<{ metrics: Record<string, unknown> }> {
    return this.transport.request("GET", "/api/v1/system/metrics-summary",
      undefined, this.opts());
  }

  // ------------------------------------------------------------------
  // 会话与生物门控
  // ------------------------------------------------------------------
  /** 创建新会话（覆盖本地旧态）。 */
  async createSession(fixtureSubjectId?: string): Promise<SessionInfo> {
    await this.clearSession();
    const deviceId = this.device ? await this.device.deviceId() : undefined;
    const r = await this.transport.request<Record<string, unknown>>(
      "POST", "/api/v1/sessions",
      { user_id: `${this.userId}${deviceId ? ":" + deviceId.slice(0, 8) : ""}`,
        fixture_subject_id: fixtureSubjectId ?? "" },
      this.opts());
    this.state.sessionId = String(r["session_id"]);
    this.state.ownerNode =
      r["owner_node"] !== undefined ? String(r["owner_node"]) : undefined;
    await this.persist();
    return r as unknown as SessionInfo;
  }

  async createChallenge(): Promise<ChallengeInfo> {
    if (!this.state.sessionId) await this.createSession();
    try {
      return await this.transport.request<ChallengeInfo>(
        "POST", "/api/v1/auth/challenges", {}, this.opts({ retries: 1 }));
    } catch (e) {
      return this.handleExpired(e);
    }
  }

  async enrollBiometric(input?: BioInput): Promise<AuthResult> {
    const bio = input ?? await this.requireBioCapture();
    try {
      return await this.transport.request<AuthResult>(
        "POST", "/api/v1/biometric/enroll", bio, this.opts());
    } catch (e) {
      return this.handleExpired(e);
    }
  }

  async verifyBiometric(input?: BioInput,
                        challengeId?: string): Promise<AuthResult> {
    let cid = challengeId;
    if (!cid && !input?.fixture_subject_id && !input?.images_b64?.length) {
      cid = (await this.createChallenge()).challenge_id;
    }
    const bio = input ?? await this.requireBioCapture();
    try {
      const r = await this.transport.request<AuthResult>(
        "POST", "/api/v1/auth/verify", cid ? { ...bio, challenge_id: cid }
          : bio, this.opts());
      if (r.session_token) {
        this.state.sessionToken = r.session_token;
        await this.persist();
      }
      return r;
    } catch (e) {
      return this.handleExpired(e);
    }
  }

  async getSession(sessionId?: string): Promise<SessionInfo> {
    const sid = sessionId ?? this.state.sessionId;
    if (!sid) throw new SdkError({ code: "NO_SESSION", message: "no local session" });
    return this.transport.request<SessionInfo>(
      "GET", `/api/v1/auth/sessions/${encodeURIComponent(sid)}`,
      undefined, this.opts({ retries: 1 }));
  }

  async logout(): Promise<void> {
    if (!this.state.sessionId) return;
    try {
      await this.transport.request("POST", "/api/v1/auth/logout", {},
        this.opts());
    } finally {
      await this.clearSession();
    }
  }

  // ------------------------------------------------------------------
  // 设备身份
  // ------------------------------------------------------------------
  async registerDevice(label?: string, deviceHint?: string): Promise<DeviceIdentity> {
    const platform = this.device?.platform() ?? "unknown";
    try {
      const r = await this.transport.request<DeviceIdentity>(
        "POST", "/api/v1/devices/register",
        { label: label ?? `v10-${platform}`, device_hint: deviceHint ?? "" },
        this.opts({ idempotencyKey: newIdemKey(), retries: 2 }));
      this.state.agentDid = r.agent_did;
      await this.persist();
      return r;
    } catch (e) {
      return this.handleExpired(e);
    }
  }

  async getDevice(agentDid?: string): Promise<UserIdentity & Record<string, unknown>> {
    const did = agentDid ?? this.state.agentDid;
    if (!did) throw new SdkError({ code: "NO_DEVICE", message: "device not registered" });
    return this.transport.request("GET",
      `/api/v1/devices/${encodeURIComponent(did)}`,
      undefined, this.opts({ retries: 1 }));
  }

  // ------------------------------------------------------------------
  // P2P/ST 准入（模拟）
  // ------------------------------------------------------------------
  async requestNetworkAdmission(): Promise<AdmissionResult> {
    try {
      const r = await this.transport.request<AdmissionResult>(
        "POST", "/api/v1/network/admissions", {},
        this.opts({ idempotencyKey: newIdemKey(), retries: 2 }));
      this.state.admissionId = r.admission_id;
      if (r.parent_ticket_id) this.state.lastTicketId = r.parent_ticket_id;
      await this.persist();
      return r;
    } catch (e) {
      return this.handleExpired(e);
    }
  }

  getAdmission(admissionId?: string): Promise<AdmissionResult> {
    const aid = admissionId ?? this.state.admissionId;
    if (!aid) throw new SdkError({ code: "NO_ADMISSION", message: "no admission" });
    return this.transport.request("GET",
      `/api/v1/network/admissions/${encodeURIComponent(aid)}`,
      undefined, this.opts({ retries: 1 }));
  }

  networkTopology(): Promise<NetworkTopology> {
    return this.transport.request("GET", "/api/v1/network/topology",
      undefined, this.opts({ retries: 1 }));
  }

  // ------------------------------------------------------------------
  // MCP 授权
  // ------------------------------------------------------------------
  async requestMcpGrant(tools?: string[], ttlSeconds?: number): Promise<McpGrant> {
    try {
      const r = await this.transport.request<McpGrant>(
        "POST", "/api/v1/mcp/grants",
        { tools, ttl: ttlSeconds },
        this.opts({ idempotencyKey: newIdemKey(), retries: 2 }));
      this.state.grantId = r.grant_id;
      await this.persist();
      return r;
    } catch (e) {
      return this.handleExpired(e);
    }
  }

  getMcpGrant(grantId?: string): Promise<McpGrant> {
    const gid = grantId ?? this.state.grantId;
    if (!gid) throw new SdkError({ code: "NO_GRANT", message: "no grant" });
    return this.transport.request("GET",
      `/api/v1/mcp/grants/${encodeURIComponent(gid)}`,
      undefined, this.opts({ retries: 1 }));
  }

  async revokeMcpGrant(grantId?: string): Promise<void> {
    const gid = grantId ?? this.state.grantId;
    if (!gid) throw new SdkError({ code: "NO_GRANT", message: "no grant" });
    try {
      await this.transport.request(
        "POST", `/api/v1/mcp/grants/${encodeURIComponent(gid)}/revoke`, {},
        this.opts());
      if (grantId === undefined || grantId === this.state.grantId) {
        this.state.grantId = undefined;
        await this.persist();
      }
    } catch (e) {
      return this.handleExpired(e);
    }
  }

  // ------------------------------------------------------------------
  // 高层编排
  // ------------------------------------------------------------------
  /** 一键完成 生物门控→DID→准入→Session Credential→MCP grant。 */
  async bootstrap(opts: {
    fixtureSubjectId?: string; imagesB64?: string[]; tools?: string[];
    sessionId?: string; idempotencyKey?: string;
  } = {}): Promise<BootstrapResult> {
    const body: Record<string, unknown> = {};
    if (opts.fixtureSubjectId !== undefined) {
      body.fixture_subject_id = opts.fixtureSubjectId;
    }
    if (opts.imagesB64?.length) body.images_b64 = opts.imagesB64;
    if (opts.tools) body.tools = opts.tools;
    body.session_id = opts.sessionId ?? this.state.sessionId;

    const r = await this.transport.request<BootstrapResult>(
      "POST", "/api/v1/flows/bootstrap", body,
      this.opts({ idempotencyKey: opts.idempotencyKey ?? newIdemKey(),
                  retries: 1, timeoutMs: 60000 }));

    this.state.sessionId = r.summary.session_id;
    this.state.sessionToken = r.session_token;
    this.state.ownerNode = r.summary.owner_node;
    this.state.userDid = r.summary.user_did;
    this.state.agentDid = r.summary.agent_did;
    this.state.admissionId = r.summary.admission_id;
    this.state.grantId = r.summary.grant_id;
    this.mcpInitialized = false;
    await this.persist();
    return r;
  }

  /**
   * 使用注入的生物适配器一键 bootstrap（simulated/image 由适配器决定）。
   * simulated：直接传 fixture；image：capture() 返回 images_b64。
   */
  async bootstrapWithAdapter(tools?: string[]): Promise<BootstrapResult> {
    const input = await this.requireBioCapture();
    return this.bootstrap({
      fixtureSubjectId: input.fixture_subject_id,
      imagesB64: input.images_b64,
      tools,
    });
  }

  // ------------------------------------------------------------------
  // MCP JSON-RPC
  // ------------------------------------------------------------------
  async initializeMcp(): Promise<void> {
    await this.mpc({ method: "initialize", params: {} });
    await this.mpc({ method: "notifications/initialized" }).catch(() => undefined);
    this.mcpInitialized = true;
  }

  async listTools(): Promise<McpTool[]> {
    if (!this.mcpInitialized) await this.initializeMcp();
    const r = await this.mpc({ method: "tools/list" });
    const tools = r.result?.tools as McpTool[] | undefined;
    return tools ?? [];
  }

  /** 工具调用：永不自动重试（票据单次使用）。 */
  async callTool(name: string,
                 args: Record<string, unknown> = {}): Promise<McpCallResult> {
    if (!this.mcpInitialized) await this.initializeMcp();
    const r = await this.mpc({
      method: "tools/call",
      params: { name, arguments: args },
    });
    return (r.result ?? {}) as McpCallResult;
  }

  // ------------------------------------------------------------------
  // 审计
  // ------------------------------------------------------------------
  async getAuditChain(ticketId?: string): Promise<AuditChainResult> {
    const tid = ticketId ?? this.state.lastTicketId ?? this.state.admissionId;
    if (!tid) throw new SdkError({ code: "NO_TICKET", message: "no ticket reference" });
    return this.transport.request<AuditChainResult>(
      "GET", `/api/v1/audit/chains/${encodeURIComponent(tid)}`,
      undefined, this.opts({ retries: 1 }));
  }

  auditEvents(query?: { sessionId?: string; ticketId?: string; limit?: number }):
    Promise<{ events: AuditEvent[]; count: number }> {
    const q = new URLSearchParams();
    if (query?.sessionId) q.set("session_id", query.sessionId);
    if (query?.ticketId) q.set("ticket_id", query.ticketId);
    if (query?.limit) q.set("limit", String(query.limit));
    const qs = q.toString();
    return this.transport.request("GET",
      `/api/v1/audit/events${qs ? "?" + qs : ""}`,
      undefined, this.opts({ retries: 1 }));
  }

  // ------------------------------------------------------------------
  private async requireBioCapture(): Promise<BioInput> {
    if (!this.bio) {
      throw new SdkError({
        code: "NO_BIO_ADAPTER",
        message: "set a BiometricInputAdapter or pass explicit input",
      });
    }
    return this.bio.capture();
  }

  private async mpc(init: { method: string; params?: Record<string, unknown> }):
    Promise<JsonRpcResponse> {
    if (!this.state.sessionId) {
      throw new SdkError({ code: "NO_SESSION", message: "bootstrap required" });
    }
    const msg: JsonRpcRequest = {
      jsonrpc: "2.0", id: `c-${Date.now().toString(36)}-${Math.floor(Math.random() * 1e6).toString(36)}`,
      method: init.method, params: init.params,
    };
    const resp = await this.transport.mcpRequest(msg, this.opts());
    if (resp.error) {
      throw new SdkError({
        code: `MCP_${resp.error.code}`,
        message: resp.error.message || init.method,
        details: (resp.error.data as Record<string, unknown>) ?? {},
      });
    }
    const meta = (resp.result?.meta ?? {}) as Record<string, unknown>;
    const tid = meta.ticket_id ?? meta.audit_chain_scope;
    if (typeof meta.owner_node === "string") {
      this.state.ownerNode = meta.owner_node;
      await this.persist();
    }
    if (typeof tid === "string") {
      this.state.lastTicketId = tid.replace(/^ticket:/, "");
      await this.persist();
    }
    return resp;
  }
}
