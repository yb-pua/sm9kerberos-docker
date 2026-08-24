# V9 服务端镜像（单镜像多角色：s-node / gateway 由 compose command 决定）。
# 最小化：simulated 生物模式不需要 opencv/onnxruntime/insightface。
FROM python:3.12-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY requirements-runtime.txt .
RUN pip install --no-cache-dir -r requirements-runtime.txt

# 安全核心与平台层（中文目录名保留 V8 模块语义）
COPY core/ ./core/
COPY 生物/ ./生物/
COPY 组网/ ./组网/
COPY 认证/ ./认证/
COPY mcp/ ./mcp/
COPY v9plat/ ./v9plat/

# 非 root 运行；/data 为 SQLite 回退目录（compose 中由 PG 取代）
RUN useradd -r -u 10001 v9 \
    && mkdir -p /data \
    && chown -R v9:v9 /app /data
USER v9

EXPOSE 9100 8000
# CMD 由 docker compose 指定：
#   s-node:  python -B -m v9plat.snode_main
#   gateway: python -B -m v9plat.gateway_main
