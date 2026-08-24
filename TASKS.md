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
- [x] tests/unit 基础测试（全流程/隔离/负向/存储/脱敏/审计链）
- [x] pytest 全部通过；TASKS.md / pytest.ini / .gitignore
- [x] 提交 `feat: establish shared server runtime from v8 security core` → cae7e1d

## 阶段 2：统一接口层 ✅
- [x] HTTP 层 /api/v1（system/auth/biometric/devices/network/mcp/audit/flows）
- [x] MCP 入口 POST /mcp/v1（JSON-RPC 2.0）
- [x] OpenAPI 文档 + Swagger 入口
- [x] 统一错误格式 / X-Request-ID / Idempotency-Key / trace_id 贯通
- [x] 真机冒烟：bootstrap 全链 / MCP initialize+list+call / 重放拒绝 / 审计链 intact
- [x] 提交 `feat: expose versioned platform and mcp interfaces` → 3b2a9b7

## 阶段 3：Redis/PostgreSQL 与多 S 扩容 ✅
- [x] RedisStore 接入验证（owner routing/challenge GETDEL/nonce SETNX/rate/idem/token/nodes/metrics）
- [x] PostgreSQL Database 接入（PG_DSN；多节点模式强制要求，SQLite 仅单节点回退）
- [x] platform/gateway_main.py：Router(RR+owner) / 转发透传头 / system 聚合
- [x] S Node 心跳广播 addr + metrics_push；SESSION_OWNER_UNAVAILABLE 语义
- [x] 多进程冒烟：Redis + nodeA/nodeB + Gateway —— RR 分配、粘滞路由、
      owner 死亡→明确报错不迁移、新会话避障、MCP/审计贯通
- [x] tests/unit/test_gateway.py（16 个路由语义测试）；48 测试全绿
- [x] 提交 `feat: add gateway routing and multi-server runtime`

## 阶段 4：Client SDK / Reference Client / Docker ✅
- [x] packages/client-sdk（零运行时依赖；FetchTransport/SessionStorage/DeviceAdapter/
      BiometricInputAdapter 四接口注入 + V9Client + SdkError 结构化错误；
      重试规则：GET 可重试、POST 仅 Idempotency-Key 可重试、tools/call 永不自动重试）
- [x] SDK 测试 8/8 全绿（node:test，可编程 fake fetch，覆盖存储/引导/MCP 序列/
      NONCE_REPLAY/重试三规则/超时中止/会话过期清态）
- [x] Reference Web Client（五页签单页；仅 import SDK，禁导入安全核心；
      双槽位 per-tab 会话隔离、fixture/image 双生物模式、脱敏渲染）
- [x] reference-client nginx 同源反代（/api /mcp /healthz → gateway:8000，消除跨域）+ CORS 支持
- [x] Dockerfile（python:3.12-slim 单镜像多角色，非 root uid 10001，最小运行时面
      requirements-runtime.txt）；reference-client/Dockerfile（node:22 编译 SDK dist → nginx:1.27）
- [x] docker-compose.yml：redis/postgres healthy 门控；s-node 无 container_name 可
      --scale s-node=3、expose 9100 仅内网、NODE_ADVERTISE_HOST 空则自动探测容器 IP；
      gateway/refc 唯一宿主端口；healthcheck；logging 滚动；monitoring profile（prom+grafana DNS SD）
- [x] .env.example / .dockerignore
- [x] stdlib 冲突修复：包 platform/ 重命名 v9plat/（python -m platform.* 会遮蔽标准库导致崩溃）
- [x] reedsolo 钉 >=1.7（2.x 全 yanked beta）
- [x] 容器冒烟：单 S readyz healthy_nodes=1 → sessions/bootstrap/MCP init+list+call/
      audit chain.intact=true；--scale s-node=3 三节点 healthy、RR 分配 + owner 粘滞路由通过；
      refc 页面 200 + 反代 API 通
- [x] 已知特性记录：simulated 模式 rand_bytes 为全局固定 SEED 确定性派生（V8 设计，
      测试可复现），ticket_id 跨会话可能重复 —— 文档化约束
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
