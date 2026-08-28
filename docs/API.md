# V9 API 约定

机器可读规格：`GET /openapi.json`（OpenAPI 3.1，Swagger UI 在 `/docs`）。
本文是行为约定摘要。

## 1. 通用约定

- 前缀：REST 一律 `/api/v1/...`；MCP 入口 `POST /mcp/v1`（JSON-RPC 2.0）。
- 成功响应：`{"ok": true, ...}`；失败：
  ```json
  {"ok": false, "error": {"code": "STABLE_CODE", "message": "...",
   "stage": "st_net", "trace_id": "t-...", "retryable": false, "details": {}}}
  ```
- 关联头：请求可带 `X-Request-ID` / `X-Trace-ID`；响应回传
  `X-Request-ID`、`X-Trace-ID`、`X-Error-Code`（CORS Expose）。
- 会话标识：`X-Session-ID` 头或 body `session_id` 字段均可路由（Gateway 按
  owner routing 转发）；鉴权用 `Authorization: Bearer <session_token>`。
- 幂等：写操作支持 `Idempotency-Key` 头，同 key 重放返回首次结果。
- CORS：Gateway 全局允许跨域并处理 OPTIONS 预检（供 V10 独立前端直连）。
- 限流：按客户端 IP 滑窗（默认 200 次/10s，`RATE_LIMIT_MAX/WINDOW` 可调），
  超限 `429 RATE_LIMITED (retryable=true)`。

## 2. REST 接口一览

| 方法/路径 | 说明 |
|---|---|
| POST `/api/v1/sessions` | 创建会话 `{user_id, fixture_subject_id?}` → `session_id/owner_node/state` |
| GET `/api/v1/auth/sessions/{sid}` | 会话信息（state/owner_node 等） |
| POST `/api/v1/auth/challenges` | 下发一次性挑战 `{challenge_id, expires_in}` |
| POST `/api/v1/biometric/enroll` | 生物注册（fixture_subject_id 或 images_b64） |
| POST `/api/v1/auth/verify` | 生物验证（消费 challenge；重放→CHALLENGE_INVALID） |
| POST `/api/v1/auth/logout` | 注销（token 立即失效） |
| POST `/api/v1/devices/register` | 设备注册 → `agent_did` |
| GET `/api/v1/devices/{agent_did}` | 设备公钥/描述查询 |
| POST `/api/v1/network/admissions` | 模拟 P2P 准入 → `admission_id/vaddr` |
| GET `/api/v1/network/admissions/{id}` | 准入详情（仅本会话可见） |
| GET `/api/v1/network/topology` | 准入拓扑 |
| POST `/api/v1/mcp/grants` | 显式创建 MCP grant `{tools?, ttl?}` |
| GET `/api/v1/mcp/grants/{id}` · POST `.../revoke` | 查询/撤销 grant |
| POST `/api/v1/flows/bootstrap` | **一站式全链**：enroll+verify+device+admission+parent ST+grant+token |
| GET `/api/v1/audit/events` | 审计事件查询（`session_id/ticket_id/limit` 过滤） |
| GET `/api/v1/audit/chains/{ticket_id}` | 审计链校验 → `{chain:{intact,length,head_hash}}` |
| GET `/api/v1/system/nodes|topology|capabilities|metrics-summary` | 系统聚合（Gateway 本地/共享存储回答） |

探针：`GET /healthz`、`GET /readyz`（gateway 含 `healthy_nodes`）、
`GET /metrics`。

### bootstrap 响应要点

```json
{"ok": true,
 "steps": [{"step":"biometric.enroll","ok":true,"state":"ENROLLED"}, ...],
 "session_token": "...", "token_type": "Bearer", "expires_in": 3600,
 "summary": {"session_id":"s-..","user_did":"didsm9:alice:...",
             "agent_did":"didsm9:dev-..@didsm9:alice:..",
             "admission_id":"..","vaddr":"10.200.0.1",
             "parent_ticket_id":"..","grant_id":"g-..",
             "owner_node":"<node_id>","trace_id":"t-.."}}
```

## 3. MCP 入口（JSON-RPC 2.0）

序列必须为：

```
initialize → notifications/initialized → tools/list → tools/call*
```

未 initialize 直接调用 → `MCP_NOT_INITIALIZED`。内置工具 ≥3：

| 工具 | 说明 |
|---|---|
| `system.status` | 运行时状态摘要 |
| `protected.echo` | 受保护回声（走完整四步验证，用于演示/压测） |
| `audit.query_self` | 查询本会话审计事件 |
| `node.info` | 所在节点信息 |
| `data.important.read` | 读重要级演示数据（必须追加数据票据） |
| `data.core.read` | 读核心级演示数据（必须追加数据票据） |

每次 **tools/call 都在 S 端新签网络票据（st_net）**；当目标资源为
重要/核心级时，服务端按资源目录判定等级并**追加数据票据（st_data）**。
一般数据不签发第二张数据票据。执行四步验证后返回：

```json
{"result": {"ok": true, ...,
 "meta": {"ticket_id": "..", "network_ticket_id": "..",
          "data_ticket_id": "..", "data_level": "general|important|core",
          "task_id": "..", "grant_id": "..", "tunnel_id": "..",
          "audit_chain_scope": "ticket:<ticket_id>",
          "owner_node": "<node_id>", "trace_id": "t-..", "elapsed_ms": ..}}}
```

注意：**票据单次使用**，因此 SDK 对 tools/call 永不自动重试。

## 4. 错误码（稳定集合）

| code | HTTP | retryable | 场景 |
|---|---|---|---|
| INVALID_REQUEST | 400 | no | JSON/jsonrpc 格式错 |
| CHALLENGE_INVALID / _EXPIRED | 400 | no | 挑战已消费/过期/绑定他 session |
| BIO_VERIFY_FAILED 等 BIO_* | 400/403 | no | 生物未注册/不匹配/被锁 |
| NOT_AUTHENTICATED | 401 | no | 缺 token/token 失效 |
| TICKET_EXPIRED | 401 | no | ST 过期 |
| GRANT_REQUIRED / GRANT_REVOKED | 403 | no | 未建 grant / 已撤销 |
| NONCE_REPLAY | 403 | no | nonce/票据重放 |
| TICKET_BINDING_MISMATCH | 403 | no | DID/pair/父票据绑定不符 |
| SIGNATURE_CHAIN_INVALID | 403 | no | 签名链断裂 |
| TOOL_NOT_PERMITTED / ACTION_NOT_PERMITTED | 403 | no | 不在 grant 白名单 |
| TOOL_UNKNOWN | 404 | no | 工具不存在 |
| SESSION_NOT_FOUND | 404 | no | 会话不存在 |
| MCP_NOT_INITIALIZED | 400 | no | 未做 initialize |
| SESSION_OWNER_UNAVAILABLE | 503 | **yes** | owner 死亡（不迁移语义） |
| NODE_UNAVAILABLE | 503 | yes | 无健康节点 |
| RATE_LIMITED | 429 | yes | 限流 |
| INTERNAL_ERROR | 500 | yes | 内部错误 |

## 5. 客户端重试规则（SDK 内建）

- GET：天然幂等，可安全重试；
- POST：仅当携带 `Idempotency-Key` 才自动重试；
- MCP `tools/call`：**永不自动重试**（票据单次使用）；
- 仅 `retryable=true` 的错误才退避重试；默认 `retries=0`。
