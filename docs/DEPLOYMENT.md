# V9 部署指南（Docker Compose）

## 1. 前置要求

- Docker ≥ 24 与 Compose v2（验证环境：Docker 29.7.2 / Compose v5.5.0）
- 端口：8000（gateway）、8080（reference-client）可调（见 `.env.example`）
- 可选监控端口：9090（Prometheus）、3000（Grafana）

> 中文路径注意：若项目路径含非 ASCII 字符，buildx 可能报
> `x-docker-expose-session-sharedkey contains value with non-printable ASCII`，
> 用 `DOCKER_BUILDKIT=0 docker compose build` 走传统 builder（验证脚本已内置）。

## 2. 启动

```bash
cp .env.example .env      # 按需改端口/密码
docker compose up -d --build          # 单 S
docker compose up -d --scale s-node=3 # 任意扩容（无固定 container_name）
```

就绪判据：

```bash
curl -s localhost:8000/readyz
# {"status":"ready","component":"gateway","healthy_nodes":3,"ok":true}
curl -s localhost:8000/api/v1/system/nodes    # 节点注册表（心跳 TTL 15s）
```

服务健康由 compose healthcheck 保证：redis/pg `service_healthy` 门控，
s-node/gateway 自带 `/healthz` 探针。

## 3. 存储后端约束（重要）

| 形态 | Redis | PostgreSQL | 说明 |
|---|---|---|---|
| 单节点回退 | 可选 | 可选 | 无 PG_DSN 时审计落 SQLite（owner 本地卷 `/data`） |
| **多节点（≥2 S）** | 必须 | **必须** | 审计链/票据/grant 必须集中存储；否则各 owner 只写本地 SQLite，跨节点不可见 |

compose 默认即带 postgres:16-alpine，多节点开箱即用。连接串：
`PG_DSN=postgresql://<user>:<pass>@postgres:5432/<db>`。

## 4. 环境变量（`.env.example` 全集）

| 变量 | 默认 | 说明 |
|---|---|---|
| GW_PORT / REFC_PORT | 8000 / 8080 | 宿主机暴露端口 |
| PROM_PORT / GRAFANA_PORT | 9090 / 3000 | 监控 profile 端口 |
| POSTGRES_USER/PASSWORD/DB | v9 / v9_dev_only / v9 | PG 凭据（生产必改） |
| GRAFANA_PASSWORD | admin_dev_only | Grafana admin |
| BIOMETRIC_MODE | simulated | `simulated` 或 `image` |
| LOG_LEVEL | INFO | 日志级别 |
| RATE_LIMIT_MAX / _WINDOW | 200 / 10s | Gateway 每 IP 限流 |
| TICKET_TTL / SESSION_TOKEN_TTL | 1800s / 3600s | 票据/会话令牌有效期（长时压测须同步调大，见下） |
| AUTH_TTL / SESSION_CREDENTIAL_TTL | 均为 1800s | 设备授权 ST / 准入凭证有效期；grant 有效期 =
  min(凭证 exp, TICKET_TTL)，三层须同步调整，仅调 TICKET_TTL 无效 |
| GW_UPSTREAM_TIMEOUT / GW_CONNECT_TIMEOUT | 30s / 5s | Gateway 上游读超时 / TCP connect 超时
  （connect 短超时使死节点快速失败——容器死亡后 IP 在网桥 ARP 黑洞，
  默认内核行为会挂 ~127s） |

S Node 内部变量（compose 已设好）：`REDIS_URL`、`PG_DSN`、`DATA_DIR=/data`、
`NODE_ADVERTISE_HOST=""`（留空则自动探测容器 IP——Docker 内嵌 DNS 不解析
容器 hostname，故广播地址用 IP）。

## 5. 生物 image 模式

默认镜像为最小运行时面（numpy/gmalg/reedsolo/Pillow/redis/psycopg2），
仅支持 simulated。启用 image 模式需要：

1. 安装重依赖：在 Dockerfile 追加
   `opencv-python-headless onnxruntime insightface==1.0.1 --no-deps`；
2. 挂载模型目录到容器（insightface 权重约 900MB），并设
   `INSIGHTFACE_ROOT` 指向挂载点；
3. `.env` 设 `BIOMETRIC_MODE=image` 后重建 s-node；
4. 客户端用 SDK 的 `ImagePickBioAdapter`（1~5 张人脸图 base64）替代
   fixture。

模型未就绪时 image 模式会明确返回 `BIOMETRIC_MODE_UNAVAILABLE`，不会静默
回退 simulated。

## 6. 监控

```bash
docker compose --profile monitoring up -d prometheus grafana
```

- Prometheus 通过 DNS SD 自动发现 `gateway:8000`、`s-node:9100` 的全部副本，
  scale 扩容零配置；
- Grafana 数据源自动 provisioning（http://prometheus:9090），
  登录 http://localhost:3000（admin / GRAFANA_PASSWORD）。
- 关键指标：`v9_http_requests_total`、`v9_http_latency_seconds_*`、
  `v9_sessions_active`、`v9_mcp_calls_ok_total`、`v9_mcp_calls_rejected_total`。

## 7. 数据卷与清理

命名卷：`redis-data` / `pg-data` / `prom-data` / `grafana-data`。

```bash
docker compose down        # 停栈保留数据
docker compose down -v     # 连数据一起清空（慎用）
```

## 8. 全量验证

```bash
bash scripts/run_validation.sh
# 构建→单S集成→压测1S→扩容3S→集成(含宕机场景)→压测3S→artifacts/v9_validation/<ts>/
```

产物 11 类（manifest/env/unit/sdk/integration×2/load×2/topology/audit/
limitations）只提交摘要，junit 大文件不入库。

## 9. 生产化清单（超出 compose 范围，部署方负责）

- TLS 终结（Ingress/LB）+ HSTS；
- 更换全部默认口令；PG 定期备份；
- 镜像签名与漏洞扫描；
- 替换 core 的确定性随机源为 os.urandom（见 SECURITY_MODEL 已知限制 2）；
- 为 gateway 配置真实域名与 CDN/WAF。
