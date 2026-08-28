# V9 安全模型

## 1. 信任边界与密钥归属

```
┌────────── C 端（不可信设备）──────────┐      ┌──────────── S 端（可信域）────────────┐
│ 仅持有：                               │      │ 持有：                                 │
│ · SM9 主公钥（mpk_s/mpk_e）           │ HTTP │ · KGC 主密钥（msk，仅 S 端内存）        │
│ · 本会话 session_token（短期）         │─────▶│ · SimulatedBioTEE / 生物模板哈希       │
│ · 非敏感会话摘要（DID/vaddr/grant_id） │      │ · KDC / Relay / 审计链                 │
│ 不持有：msk、生物原图、票据签名私钥     │◀─────│                                        │
└───────────────────────────────────────┘      └────────────────────────────────────────┘
```

- **C 端不持任何长期敏感材料**：SM9 私钥派生、KDC 签发、四步验证全部在
  S 端完成；SDK 只保存非敏感摘要与短期 Bearer 会话令牌。
- Gateway 是转发与路由层，**不做密码学决策**；所有安全判断在 S Node 的
  ServerRuntime 内完成。

## 2. 认证链路

1. **挑战一次性**：`POST /auth/challenges` 下发 `challenge_id`，Redis
   `GETDEL`/SETNX 原子消费——重放第二次必得 `CHALLENGE_INVALID`
   （集成场景 9）。挑战与会话绑定，跨会话使用同样拒绝。
2. **生物门控**：SimulatedBioTEE 在 S 端比对；simulated 模式按 subject
   合成 embedding，image 模式用 InsightFace 提特征。原图不落盘。
3. **设备 DID**：注册生成 `agent_did`，后续 ST 绑定 user_did × agent_did 对。
4. **ST 分级票据链**：
   - parent ST（bootstrap 时签发，绑定会话）；
   - 每次 MCP tools/call 现签 **st_net 网络票据**；服务端按资源目录判定
     数据等级，重要/核心级数据**追加 st_data 数据票据**（pair_id 关联），
     一般数据不签发数据票据，执行四步验证：
     `格式/签名 → 绑定（DID、pair、父票据）→ 权限（grant 白名单）→ nonce 重放检查`。

## 3. 授权（MCP grant 与任务授权）

- 完整 7 步引导：enroll → authenticate → device → admission → tunnel →
  task_authorize → grant，之后才可 MCP 调用。
- 申请 grant 前必须完成网络准入、建立 SM9 隧道、并由 Human 签署任务授权；
  grant 只能缩小任务授权的工具/资源/等级范围。
- grant 绑定会话并限定工具白名单；`revoke` 后调用立即 `GRANT_REVOKED`。
- 工具不在白名单 → `TOOL_NOT_PERMITTED`；未知工具 → `TOOL_UNKNOWN`。
- 未完成 initialize 序列 → `MCP_NOT_INITIALIZED`。

## 4. 重放与多节点语义

| 威胁 | 防护 |
|---|---|
| challenge 重放 | GETDEL/SETNX 一次性消费 + 会话绑定 |
| 票据重放 | Redis SETNX nonce 标记；单次使用后标记 consumed |
| 跨会话窃取 token | token 与 session 绑定且 logout 即失效；审计 scope 按 session/ticket 隔离 |
| owner 单点故障 | 明确 `SESSION_OWNER_UNAVAILABLE(503, retryable)`，**绝不伪造无状态迁移**（迁移即绕过会话粘滞安全假设） |
| 日志泄漏敏感值 | sanitize 层对 token/private_key/sigma/biometric 等键统一脱敏（单元 TestSanitize 覆盖） |
| RS/BCH 纠错失效 | 复用 V8 core 熔断语义：纠错失败按错误上抛，不静默吞掉 |

## 5. 审计链

- 每个 ticket scope 追加哈希链事件（`audit_events` 表），头哈希可验证：
  `GET /api/v1/audit/chains/<ticket_id>` → `{intact, length, head_hash}`。
- 多节点下审计写入共享 PostgreSQL；单节点 SQLite 回退时审计数据归 owner
  节点本地卷。

## 6. 已知限制（如实陈述，勿当已实现能力）

1. **模拟组件**：SimulatedBioTEE、P2P 准入（Relay）、网络拓扑均为接口级
   模拟，不代表真实 TEE 或 NAT 穿透。
2. **确定性随机（V8 设计继承）**：`core/common.py rand_bytes()` 从全局固定
   SEED + 计数器派生（保证论文实验可复现）。因此 simulated 模式下
   ticket_id 等"随机"标识**跨进程可复现甚至可能重复**；生产部署必须替换为
   OS 熵源（os.urandom）。V9 未改动该核心（遵循"复用不改语义"约束）。
3. **传输加密**：容器内网明文 HTTP；对外 TLS 由部署方在前置负载均衡/
   Ingress 终结（compose 未含 TLS 终结组件）。
4. **image 生物模式**需额外模型文件与依赖（insightface/onnxruntime），
   默认镜像仅含 simulated 最小运行时面。
5. **限流按 IP**：经 LB/NAT 后多客户端同源时会互相影响阈值。
6. 密钥下发类管理接口（如未来开放 KGC 管理面）未纳入 V9 API 面。
7. **性能特征（验证机实测，2026-08）**：SM9 为纯 Python 实现，单次
   bootstrap 全链 ~6.5s；单次 MCP tools/call 需新签网络票据并完成四步
   AP 交换（重要/核心数据再追加数据票据，票据按 V8 语义不复用），一般
   数据 ~1.5s、重要数据 ~1.8s、核心数据 ~1.85s；核心安全操作经
   `_sec_lock` 串行化。吞吐受密码学计算成本约束属设计内行为，压测采用
   低并发+长超时参数并如实报告 p50/p95/p99/QPS。
