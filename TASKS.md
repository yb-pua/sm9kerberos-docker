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
- [x] 提交 `feat: add client sdk and docker deployment` → 488f08d

## 阶段 5：测试 / 验证产物 / 文档 / CI ⏳（代码与脚本全部就绪，待全量验证跑通后提交）
- [x] tests/integration 集成测试 12 条（单S全链 + 多节点 11 条安全场景，
      V9_INTEG_KILL=1 触发 owner 宕机）；单 S 实测 8 通过 + 4 skip（多节点场景）
- [x] test_06/test_10 修复：snode_app.py resolve() Bearer 无效即拒绝需补
      E_NOT_AUTHENTICATED import（此前 NameError→500，修复后正确 401）
- [x] tests/load/load_test.py 并发压测（100 会话/1000 调用；phase_A 会话创建/
      phase_B bootstrap 全链/phase_C MCP tools/call 双票据；p50/p95/p99/QPS +
      error_kinds 失败分类；--concurrency 6 --timeout 600 现实参数）
- [x] grant TTL 三层封顶问题定位与配置化修复（第八轮压测 310×409 根因）：
      授权链 AUTH_TTL(设备授权 ST) → SESSION_CREDENTIAL_TTL(准入凭证,
      relay.py 原硬编码 now+1800) → min(cred_exp, TICKET_TTL) 封顶 grant；
      新增 AUTH_TTL / SESSION_CREDENTIAL_TTL 环境变量（config.py，默认 1800
      不变），runtime 传参 Relay(credential_ttl=)/obtain_authorization(ttl=)；
      compose/.env.example/run_validation.sh 透传（栈内调大 14400）；
      冒烟验证：env 调大时 cred/grant exp≈14400s ✓，无 env 默认 1798s ✓
- [x] scripts/run_validation.sh 全量验证编排（清场防 tag 冲突、EXIT trap 抓取
      compose 日志 gzip 落盘、TTL 注释说明生效链、产物 manifest sha256）
- [x] docs/ 七篇（ARCHITECTURE/API/SECURITY_MODEL/DEPLOYMENT/V10_FRONTEND_GUIDE/
      V8_TO_V9_MAPPING/README 补充）；SECURITY_MODEL 已知限制含性能特征与 TTL 链
- [x] .github/workflows CI
- [x] 网关 owner 宕机快速失败：http_forward 改用 http.client 分离 connect
      短超时(GW_CONNECT_TIMEOUT=5s)/read 完整超时——死容器 IP 在网桥 ARP 黑洞，
      内核默认 syn_retries 会挂 ~127s；修复后 5s 内返回 503 SESSION_OWNER_UNAVAILABLE
- [x] query string 404 修复：Request 分离 path/query（regex 原按含 `?` 全串匹配
      导致一切带 query 的 GET 404）；gateway 转发 raw_path + resolve_sid 支持
      query.session_id；tests/unit/test_gateway.py 新增 2 条回归用例（54 全绿）
- [x] run_validation.sh 增加 SKIP_LOAD 开关：默认 1=跑通模式（跳过压测，~8min），
      0=全量含压测（~1.5h）。压测逻辑已在第十二轮真实跑通（1S/3S pass）
- [x] **第十四轮跑通验证 EXIT=0**（SKIP_LOAD=1）：构建/单测 50/SDK 通过/
      集成单S 8+4skip/扩容3S/集成3S 12通过(含 owner 宕机)/产物收集+manifest
- [x] 提交 `test: validate multi-node security platform`

## 收尾 ⏳
- [ ] 最终自审 P0/P1 → 修复 → 全量测试
- [ ] 推送 origin/main，远端 HEAD 一致，git status 干净
