# V9 系统验证 · Docker 镜像（单镜像多角色：server / client / web）
# 构建：docker build -t v9-system .
FROM python:3.12-slim

WORKDIR /app

# opencv-headless 运行所需的最小系统库（不含 libGL，保持无头）
RUN apt-get update && apt-get install -y --no-install-recommends \
    libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

# 依赖：insightface 用 --no-deps 单独装（其 opencv-python 依赖已由 headless 替代）
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && pip install --no-cache-dir --no-deps insightface==1.0.1

# 源码
COPY . .

# 默认容器内数据挂载点（可被 compose 环境变量/卷覆盖）
ENV PYTHONUNBUFFERED=1 \
    INSIGHTFACE_ROOT=/models/insightface \
    V7_ROOT=/v7

# 前端演示端口 + Server RPC 端口
EXPOSE 8765 9100

CMD ["python", "-B", "web_server.py"]
