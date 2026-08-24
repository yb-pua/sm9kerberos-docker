# SM9 Kerberos V9 —— 容器化多节点安全服务平台

生物门控 + 设备 DID + ST 双票据 + MCP 工具授权的**容器化安全平台**。
V8 单机端到端系统（sm9kerberos-mvp）的安全核心被完整复用，V9 将其重构为：

```
C 端（不持敏感材料）→ TS Client SDK → Gateway（唯一公网入口）
    → N 个同构 S Node（每节点一套进程级共享 ServerRuntime）
    → Redis（注册表/路由/挑战/幂等/限流） + PostgreSQL（审计/票据持久化）
```

> V9 定位为**工程与部署形态升级**：密码学协议（SM9 / BioKey / DID / ST /
> 审计链）与 V8 保持同一套实现，未做算法改动。所有模拟组件
> （SimulatedBioTEE、simulated P2P）为接口级模拟。

## 快速开始

```bash
# 单 S 节点（默认）
docker compose up -d --build

# 3 个同构 S Node（无固定 container_name，可任意 scale）
docker compose up -d --build --scale s-node=3

# 可选监控（Prometheus 自动发现全部 s-node 副本 + Grafana）
docker compose --profile monitoring up -d prometheus grafana
```

入口：

| 服务 | 地址 | 说明 |
|---|---|---|
| Gateway API | http://localhost:8000 | 唯一公网入口：`/api/v1/*`、`POST /mcp/v1` |
| OpenAPI 文档 | http://localhost:8000/openapi.json （`/docs` Swagger UI） | 手写 OpenAPI 3.1 |
| Reference Web Client | http://localhost:8080 | 五页签演示前端，仅经 SDK 调用 |

健康探针：`GET /healthz`（存活）、`GET /readyz`（就绪，含 `healthy_nodes`）、
`GET /metrics`（Prometheus 文本格式）。

## 一条命令跑通最小链路

```bash
SID=$(curl -s -X POST localhost:8000/api/v1/sessions \
  -H 'Content-Type: application/json' \
  -d '{"user_id":"alice","fixture_subject_id":"subj-1"}' | python3 -c "import json,sys;print(json.load(sys.stdin)['session_id'])")

curl -s -X POST localhost:8000/api/v1/flows/bootstrap \
  -H "X-Session-ID: $SID" -H 'Content-Type: application/json' \
  -d "{\"user_id\":\"alice\",\"session_id\":\"$SID\",\"fixture_subject_id\":\"subj-1\"}"
# → 生物注册+验证 → 设备 DID → ST 准入 → MCP grant → session_token(Bearer)
```

拿到 `session_token` 后即可调 MCP：

```bash
curl -s -X POST localhost:8000/mcp/v1 \
  -H "Authorization: Bearer $TOKEN" -H "X-Session-ID: $SID" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
curl -s -X POST localhost:8000/mcp/v1 \
  -H "Authorization: Bearer $TOKEN" -H "X-Session-ID: $SID" \
  -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
curl -s -X POST localhost:8000/mcp/v1 \
  -H "Authorization: Bearer $TOKEN" -H "X-Session-ID: $SID" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"protected.echo","arguments":{"message":"hi"}}}'
```

## 目录导览

```
├── v9plat/               # 平台层：共享 ServerRuntime / 统一 API / Gateway
│   ├── runtime.py        #   进程级共享 ServerRuntime（sm9/tee/kdc/relay/mcp 一套）
│   ├── snode_app.py      #   S Node HTTP 应用（/api/v1 + /mcp/v1）
│   ├── gateway_main.py   #   Gateway：RR + owner routing + 聚合
│   ├── stores.py         #   RedisStore / MemoryStore（owner/chal/nonce/rate/idem/token）
│   ├── db.py             #   PostgreSQL / SQLite（审计链 + 票据表）
│   └── openapi.py        #   OpenAPI 3.1 手写规格
├── core/ mcp/ 组网/ 认证/ 生物/   # V8 安全核心（原样复用，禁止改动语义）
├── packages/client-sdk/  # TypeScript Client SDK（零运行时依赖，四接口注入）
├── reference-client/     # Reference Web Client（仅经 SDK 调用）
├── tests/unit            # 单元测试（48 个）
├── tests/integration     # 集成测试（单S全链 + 多节点 11 条安全场景）
├── tests/load            # 并发压测（100 会话 / 1000 MCP 调用，1S vs 3S）
├── scripts/run_validation.sh   # 一键全量验证 → artifacts/
├── deploy/               # Prometheus / Grafana provisioning
└── docs/                 # 架构/API/安全模型/部署/V10 前端指南/V8 映射
```

## 文档索引

| 文档 | 内容 |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | 总体架构、owner routing、共享运行时 |
| [docs/API.md](docs/API.md) | REST + MCP 接口约定、错误模型、幂等与重试 |
| [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) | 安全边界、双票据链、已知限制 |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Compose 部署、扩容、PG 要求、监控 |
| [docs/V10_FRONTEND_GUIDE.md](docs/V10_FRONTEND_GUIDE.md) | 前端接入 SDK 指南 |
| [docs/V8_TO_V9_MAPPING.md](docs/V8_TO_V9_MAPPING.md) | V8 → V9 组件映射与差异 |
| [TASKS.md](TASKS.md) | 交付任务跟踪 |
| artifacts/v9_validation/&lt;ts&gt;/ | 全量验证产物（测试/压测/拓扑/审计样本） |

## 验证

```bash
# 单元 + SDK 测试（无 Docker 依赖）
.venv/bin/python -m pytest tests/unit -q
cd packages/client-sdk && npm install && npm test

# 全量验证（构建栈 → 单S/3S 集成 11 场景 → 压测对比 → artifacts 落盘）
bash scripts/run_validation.sh
```
