# V9 任务跟踪

> 无人值守交付跟踪。规格来源：V9 任务指令（二十章节 + 23 条验收标准）。
> V8 参考：sm9kerberos-mvp @ v8-web-integration / 14043b2（只读，禁止修改推送）。

## 阶段 1：共享 ServerRuntime（复用 V8 安全核心）+ 基础测试 ✅
- [x] 审计 V9 仓库现状与 V8 参考代码（git/docker/node 环境）
- [x] 同步 V8 安全核心到 V9（core/ mcp/ 组网/ 生物/ 认证/）
- [x] platform/ 共享运行时：config/errors/sanitize/metrics/stores/db
- [x] platform/bio_adapter.py（simulated + image 双模式生物适配层）
- [x] platform/tools_registry.py（MCP 工具注册表 + 3 内置工具）
- [x] platform/runtime.py（进程级共享 ServerRuntime，多会话隔离）
- [x] tests/unit 基础测试（32 个：全流程/隔离/负向/存储/脱敏/审计链）
- [x] pytest 全部通过；TASKS.md / pytest.ini / .gitignore
- [ ] 提交 `feat: establish shared server runtime from v8 security core`

## 阶段 2：统一接口层 ⏳
- [ ] HTTP 层 /api/v1（system/auth/biometric/devices/network/mcp/audit/flows）
- [ ] MCP 入口 POST /mcp/v1（JSON-RPC 2.0）
- [ ] OpenAPI 文档 + Swagger 入口
- [ ] 统一错误格式 / X-Request-ID / Idempotency-Key / trace_id 贯通
- [ ] Gateway 进程骨架（snode 注册、owner routing、RR 选择）
- [ ] 提交 `feat: expose versioned platform and mcp interfaces`

## 阶段 3：Redis/PostgreSQL 与多 S 扩容 ⏳
- [ ] RedisStore（owner routing/challenge/nonce/rate/idem/token/nodes）
- [ ] PostgreSQL Database 接入（PG_DSN）
- [ ] 多会话隔离验证 + owner 不可用语义 SESSION_OWNER_UNAVAILABLE
- [ ] 提交 `feat: add gateway routing and multi-server runtime`

## 阶段 4：Client SDK / Reference Client / Docker ⏳
- [ ] packages/client-sdk（Transport/SessionStorage/DeviceAdapter/BiometricInputAdapter）
- [ ] Reference Web Client（纯 SDK 调用，禁导入安全核心）
- [ ] Dockerfile 重写（gateway/s-node/reference-client）+ Compose 单S/多S + healthcheck
- [ ] .env.example / secrets 挂载方式
- [ ] 提交 `feat: add client sdk and docker deployment`

## 阶段 5：测试 / 验证产物 / 文档 / CI ⏳
- [ ] 集成测试（单S全链 + 3S 多节点 11 条安全场景）
- [ ] 并发压测脚本（≥100 会话 / ≥1000 次 MCP 调用，1S vs 3S）
- [ ] artifacts/v9_validation/<ts>/（manifest 等 11 类产物）
- [ ] docs/ 六篇（README/ARCHITECTURE/API/SECURITY_MODEL/DEPLOYMENT/V10_FRONTEND_GUIDE/V8_TO_V9_MAPPING）
- [ ] CI workflow
- [ ] 提交 `test: validate multi-node security platform`

## 收尾 ⏳
- [ ] 最终自审 P0/P1 → 修复 → 全量测试
- [ ] 推送 origin/main，远端 HEAD 一致，git status 干净
