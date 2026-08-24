# V8 → V9 组件映射

V8 参考：`sm9kerberos-mvp @ v8-web-integration (14043b2)`，只读，不修改不推送。
V9 遵循"**复用不改语义**"：安全核心目录原样同步，改动集中在平台层与部署层。

## 1. 目录/组件映射

| V8（sm9kerberos-mvp） | V9（sm9kerberos-docker） | 处理方式 |
|---|---|---|
| `core/sm9_engine.py`（KGC 完整引擎） | `core/sm9_engine.py` | **原样复用**；仅 S 端实例化 |
| `core/st_ticket.py` / `kdc.py` / `kdc_tee.py` | 同名同位置 | 原样复用 |
| `core/did.py` / `binding_table.py` / `auth_context.py` / `authorization.py` / `crypto_roles.py` / `common.py` / `audit_logger.py` | 同名同位置 | 原样复用 |
| `生物/simulated_bio_tee.py` 等 9 模块 | 同名同位置 | 原样复用；V9 经 `v9plat/bio_adapter.py` 适配 simulated/image 两模式 |
| `认证/kerberos_enhanced.py`、`circuit_breaker.py` | 同名同位置 | 原样复用（RS/BCH 熔断语义保留） |
| `组网/discovery.py`、`relay.py`、`nat_layer.py`、`tunnel.py`、`shaping.py`、`device.py` | 同名同位置 | 原样复用（P2P 为接口级模拟） |
| `mcp/mcp_server.py`、`mcp_agent.py`、`mcp_protocol.py`、`claims_checker.py`、`mcp_gateway.py` | 同名同位置 | 原样复用；由 `v9plat/tools_registry.py` 统一注册暴露 |
| 单进程内直接函数调用 | HTTP `/api/v1` + `/mcp/v1` | **新增平台层** `v9plat/`（runtime/api/snode_app/gateway） |
| 会话各自 new 引擎（重型对象每会话一份） | 每 S Node 进程一套共享 `ServerRuntime`，会话为轻量状态对象 | **架构重构**（多会话隔离测试覆盖） |
| — | Redis 注册表/owner 路由/挑战/幂等/限流 | 新增（多节点必需） |
| — | PostgreSQL 审计链/票据/grant 持久化 | 新增（SQLite 仅单机回退） |
| `client.py` / `web_server.py` 直连进程内对象 | `packages/client-sdk`（TS）+ reference-client（Web） | C 端重写为纯 SDK，禁导入安全核心 |
| V8 web（单进程页面） | reference-client 五页签演示 + V10 独立前端指南 | 演示形态升级 |

## 2. 行为差异（有意变更）

| 维度 | V8 行为 | V9 行为 |
|---|---|---|
| 部署 | 本机 venv 单进程 demo | Compose 多容器，Gateway 唯一公网入口，s-node 可 scale |
| 密钥归属 | 同进程共享 msk | msk 仅存 S 端容器内存；C 端只持主公钥+短期 token |
| 会话语义 | 进程内对象引用 | session_id + owner routing；owner 死亡明确 503 不迁移 |
| API 面 | Python 函数调用 | 版本化 REST + JSON-RPC MCP + OpenAPI + 结构化错误码 |
| 幂等/限流 | 无 | Idempotency-Key + 每 IP 滑窗限流 |
| 观测 | 打印日志 | Prometheus 指标 + trace_id/request_id 贯通 |
| 随机源 | 固定 SEED 确定性 rand_bytes（实验可复现） | **未改**（已知限制，生产需换 os.urandom） |

## 3. 为什么安全核心"一行不动"

1. 论文/实验结果的可复现性依赖 V8 的确定性实现；
2. V9 的验收点是**工程形态**（容器化/多节点/API 化），不是密码学变更；
3. 核心行为由 V8 测试向量锚定，V9 单元/集成测试全部以黑盒经 HTTP 断言，
   保证映射等价性可验证。

## 4. 数据流对照示例

```
V8:  client.mcp_agent → mcp_server（同进程）→ kdc.verify_st ×4 步
V9:  SDK.mcpCall → Gateway(owner 路由) → snode /mcp/v1
       → ServerRuntime.tools_call → core/kdc 四步验证 → 审计链 append
     返回 meta{ticket_id, pair_id, owner_node} → SDK 可查 chain.intact
```
