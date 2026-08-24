/** V9 平台类型定义。全部为公开 API 的安全子集（不含任何敏感密钥材料）。 */

/** 统一 API 错误体（后端结构化错误的安全子集）。 */
export interface ApiErrorShape {
  code: string;
  message: string;
  stage: string;
  trace_id: string;
  retryable: boolean;
  details: Record<string, unknown>;
}

export type PlatformType =
  | "web" | "miniprogram" | "android" | "ios" | "desktop" | "cli" | "unknown";

/** 用户身份（公开子集）。 */
export interface UserIdentity {
  user_did: string;
  label?: string;
  [k: string]: unknown;
}

/** 设备身份（Agent DID 及非敏感元数据）。 */
export interface DeviceIdentity {
  agent_did: string;
  status?: string;
  bound_user_did?: string;
  created_at?: number;
  [k: string]: unknown;
}

/** 会话信息摘要。 */
export interface SessionInfo {
  session_id: string;
  state: string;
  owner_node?: string;
  trace_id?: string;
  user_did?: string;
  agent_did?: string;
  [k: string]: unknown;
}

export interface ChallengeInfo {
  challenge_id: string;
  session_id: string;
  expires_in: number;
}

/** 生物输入：simulated 模式给 fixture_subject_id；image 模式给 1..5 张 base64 图像。 */
export interface BioInput {
  fixture_subject_id?: string;
  images_b64?: string[];
}

export interface AuthResult {
  ok: boolean;
  state?: string;
  session_token?: string;
  token_type?: string;
  expires_in?: number;
  [k: string]: unknown;
}

/** ST 准入结果（模拟 P2P overlay，不是真实公网 NAT 穿透）。 */
export interface AdmissionResult {
  admission_id: string;
  vaddr?: string;
  parent_ticket_id?: string;
  transport?: string;
  [k: string]: unknown;
}

export interface NetworkTopology {
  transport: string;
  relay?: string;
  self_vaddr?: string | null;
  admission_id?: string | null;
  [k: string]: unknown;
}

/** MCP 授权 grant。 */
export interface McpGrant {
  grant_id: string;
  tools?: string[];
  expires_at?: number;
  revoked?: boolean;
  parent_ticket_id?: string;
  [k: string]: unknown;
}

export interface McpTool {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  [k: string]: unknown;
}

/** MCP 调用结果（meta 为审计引用的安全子集）。 */
export interface McpCallResult {
  [k: string]: unknown;
  meta?: {
    request_id?: string;
    trace_id?: string;
    ticket_id?: string;
    pair_id?: string;
    audit_chain_scope?: string;
    owner_node?: string;
    elapsed_ms?: number;
    [k: string]: unknown;
  };
}

export interface AuditEvent {
  event_type: string;
  result?: string;
  ts?: number | string;
  scope?: string;
  ticket_id?: string;
  node_id?: string;
  [k: string]: unknown;
}

export interface AuditChainResult {
  ticket_id: string;
  events: AuditEvent[];
  chain: { intact?: boolean; length?: number; [k: string]: unknown };
}

export interface SystemCapabilities {
  node_id?: string;
  api_version?: string;
  mcp_protocol_version?: string;
  service_id?: string;
  biometric?: Record<string, unknown>;
  simulated_components?: string[];
  [k: string]: unknown;
}

export interface SystemTopology {
  mode: string;
  gateway?: Record<string, unknown> | null;
  nodes: Array<Record<string, unknown>>;
}

/** bootstrap 编排结果（每步摘要 + 会话令牌）。 */
export interface BootstrapStep {
  step: string;
  ok: boolean;
  state?: string;
  agent_did?: string;
  admission_id?: string;
  grant_id?: string;
  [k: string]: unknown;
}

export interface BootstrapSummary {
  session_id: string;
  trace_id: string;
  user_did: string;
  agent_did: string;
  admission_id: string;
  vaddr?: string;
  parent_ticket_id?: string;
  grant_id?: string;
  owner_node?: string;
  [k: string]: unknown;
}

export interface BootstrapResult {
  ok: boolean;
  steps: BootstrapStep[];
  session_token: string;
  token_type: string;
  expires_in: number;
  summary: BootstrapSummary;
  session_id?: string;
}

/** MCP JSON-RPC 2.0 消息。 */
export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id: string | number;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id?: string | number;
  result?: Record<string, unknown>;
  error?: { code: number; message: string; data?: unknown };
}

/** 客户端本地保存的会话态（均为非敏感摘要与短期令牌）。 */
export interface StoredSessionState {
  sessionId?: string;
  sessionToken?: string;
  ownerNode?: string;
  userDid?: string;
  agentDid?: string;
  admissionId?: string;
  grantId?: string;
  lastTicketId?: string;
  deviceId?: string;
}
