# V9 总体架构

## 1. 部署拓扑

```
                       ┌────────────────────────┐
   浏览器/前端 ────────▶│ reference-client :8080 │（nginx 静态 + 同源反代）
                       └───────────┬────────────┘
                                   │ /api/* /mcp/* → gateway:8000
 C 端应用（TS SDK）────────────────┼──────────────▶ ┌──────────────────┐
 （不持任何敏感材料）               │                │ Gateway :8000    │
                                   │                │ 唯一公网入口      │
                                   │                └───┬─────────┬────┘
                                   │            RR 选节点│         │owner 定位
                                   │                    ▼         ▼
                                   │      ┌──────────────────────────────┐
                                   │      │ 内部网络 expose:9100          │
                                   │      │ s-node #1 #2 … #N（同构副本） │
                                   │      │ 每进程一套共享 ServerRuntime： │
                                   │      │ sm9 / bioTEE / kdc / relay / │
                                   │      │ registry / mcp               │
                                   │      └───────┬──────────┬───────────┘
                                   │              │          │
                                   │        ┌─────▼───┐  ┌───▼─────────┐
                                   └───────▶│ Redis   │  │ PostgreSQL  │
                                            │ 注册表/  │  │ 审计链/票据/ │
                                            │ owner/  │  │ grant 持久化 │
                                            │ chal/…  │  └─────────────┘
                                            └─────────┘
```

- **Gateway 是唯一公网入口**：宿主机仅暴露 gateway(8000) 与 reference-client(8080)。
  s-node 只在内部网络 `expose 9100`，外部无法直连。
- **s-node 无固定 container_name**，`--scale s-node=N` 即可水平扩容。

## 2. 共享 ServerRuntime（每 S 节点一套）

V8 中每个会话各自实例化 SM9Engine/KDC/Relay 等重型对象；V9 改为**每个 S Node
进程持有一套共享运行时**（`v9plat/runtime.py`）：

```
ServerRuntime（进程级单例）
 ├── sm9 引擎（KGC 视角：主密钥仅存在于 S 端内存）
 ├── SimulatedBioTEE（simulated/image 双模式生物适配）
 ├── KDC（ST 票据签发/验证）
 ├── Relay（P2P 模拟准入）
 ├── ToolsRegistry（MCP 工具注册表）
 └── sessions: dict[session_id, Session]   ← 会话只是轻量状态对象
```

多会话隔离 = 同一运行时内不同 `Session` 对象互不可见（票据绑定 session、
grant 绑定 session、审计 scope 绑定 session/ticket）。单元测试
`TestIsolation` 与集成场景 11 分别在进程内与 HTTP 层验证。

## 3. owner routing（会话粘滞）

- 会话创建时，被选中的 S Node 通过 `store.owner_set(sid, node_id,
  SESSION_TOKEN_TTL*2)` 写入 Redis；Gateway 后续按 `X-Session-ID` 或 body
  `session_id` **定位 owner 并续期**，把请求转发给 owner 而非 RR 轮询。
- 新会话用 Round-Robin 在健康节点间分配；不健康节点自动跳过。
- **owner 死亡语义**：Gateway 不伪造无状态迁移——该会话所有请求返回

  ```json
  {"ok": false, "error": {"code": "SESSION_OWNER_UNAVAILABLE",
   "message": "...", "retryable": true, ...}}
  ```
  HTTP 503。客户端可提示重试或重新建会话；新会话自然落到存活节点。
  审计数据归属 owner 本地写入的数据库（见 DEPLOYMENT 的 PG 约束）。

## 4. 存储层

| 存储 | Key/表 | 用途 |
|---|---|---|
| Redis | `v9:nodes:` | s-node 心跳注册表（addr/capabilities/metrics/TTL 15s） |
| | `v9:rr:` | RR 游标 |
| | `v9:owner:<sid>` | 会话→owner 映射 |
| | `v9:chal:<cid>` | 一次性挑战（GETDEL 原子消费） |
| | `v9:nonce:` | 票据/nonce 重放防护（SETNX） |
| | `v9:rl:` | 限流滑窗 |
| | `v9:idem:` | Idempotency-Key 去重 |
| | `v9:tok:` | 会话令牌哈希 |
| | `v9:metrics:` | 节点指标聚合 |
| PostgreSQL | audit_events / tickets / grants | 审计链、双票据、grant 持久化 |

SQLite 仅作为**单节点回退**（无 Redis/PG 时本地跑通）；多节点部署必须
PostgreSQL，原因见 [DEPLOYMENT.md](DEPLOYMENT.md)。

## 5. 请求生命周期（bootstrap 一站式）

```
POST /api/v1/flows/bootstrap {user_id, session_id, fixture_subject_id|images_b64}
  Gateway ──owner 路由──▶ S Node：
   1 biometric.enroll+verify   （SimulatedBioTEE / image 模型）
   2 devices.register          （设备 DID，agent_did）
   3 network.admissions        （模拟 P2P 准入，vaddr）
   4 KDC parent ST             （parent_ticket_id）
   5 mcp.grants                （grant_id，工具白名单）
   → session_token(Bearer, TTL 3600) + summary 一次性返回
```

之后 MCP 调用走 `POST /mcp/v1`：initialize → notifications/initialized →
tools/list → tools/call。每次 tools/call 在 S 端执行**四步验证**
（st_net/st_data 双票据 + 绑定 + 权限 + 签名链），成功后返回
`meta.ticket_id / meta.owner_node / meta.audit_chain_scope`，
并落一条审计事件（scope=`ticket:<id>`），可用
`GET /api/v1/audit/chains/<ticket_id>` 校验 `chain.intact`。

## 6. 可观测性

- 每个进程暴露 `/metrics`（Prometheus 文本）：`v9_http_requests_total`、
  `v9_http_latency_seconds`、`v9_sessions_active`、`v9_mcp_calls_*` 等。
- Prometheus 通过 **DNS SD** 自动发现 `gateway:8000` 与 `s-node:9100`
  的全部副本（scale 扩容零配置）；Grafana 数据源自动 provisioning。
