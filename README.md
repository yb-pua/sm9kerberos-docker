# V9 系统验证（Docker 化 · CS 真分离）

在 V8 端到端跑通系统基础上引入 **Docker 容器化**，并将 Client/Server 由
单进程共享改为 **CS 真分离**（KGC 主密钥仅存服务端容器，客户端只持主公钥 +
自身私钥，通过 HTTP RPC 交互）。展示与调用统一用 Docker 完成。

## 一、与 V8 的区别

| 维度 | V8 | V9 |
|---|---|---|
| 部署形态 | 本机 `.venv` + `python -B run_demo.py` | Docker 镜像 + Compose 编排 |
| CS 模型 | 单进程共享 `SM9Engine`（含 KGC 主密钥） | 双容器分离，主密钥仅存 server |
| 客户端密钥 | 本地 `derive_sk`（持主密钥） | 受限引擎 + RPC 派生下发 |
| 展示 | `web_server.py` 直跑 | `web` 容器（端口 8765） |
| 路径 | 硬编码绝对路径 | 环境变量 + 挂载卷 |

**密码学/协议实现零改动**：只新增了传输层（RPC）与受限密钥引擎，复用
V8 的 core/生物/认证/组网/mcp 全部逻辑。

## 二、目录结构（新增部分）

```
V9-Docker版/
├── Dockerfile            # 单镜像（python:3.12-slim + 精炼依赖）
├── docker-compose.yml    # server / client / web 三服务编排
├── requirements.txt      # V9 专属依赖（cv2→headless，insightface 单独 --no-deps）
├── .dockerignore
├── run_server.py         # 服务端入口：KGC 主密钥 + HTTP API（:9100）
├── run_client.py         # 客户端入口：受限引擎 + 全流程（注册→认证→VPN→MCP）
├── core/rpc_codec.py     # RPC 通用序列化（bytes↔hex，双方共用）
├── core/sm9_engine.py    # 新增 SM9ClientEngine（受限引擎）+ 密钥导出接口
├── client/remote.py      # RemoteServer / RemoteKDC 代理 + make_remote_client
├── server/api_server.py  # 服务端 HTTP API（/sm9/* + /rpc）
└── （其余与 V8 相同的 core/生物/认证/组网/mcp/client/server/web）
```

## 三、运行方式

### 方式一：Docker Compose（推荐）

```bash
cd /home/yfish/trae/code/V9-Docker版
docker compose up --build
```

- `server`：KGC 主密钥 + 认证/MCP 服务端，暴露 `:9100`。
- `client`：启动后等待 server 就绪，自动跑完整流程（注册→认证→P2PVPN→MCP），
  日志在 `docker compose logs client` 查看。
- `web`：前端演示，浏览器打开 http://127.0.0.1:8765 （摄像头 + 真实人脸）。

只跑 CS 分离流程（不起前端）：

```bash
docker compose up server client
```

只跑前端演示：

```bash
docker compose up web
```

### 方式二：本机直接运行（无 Docker 调试用）

```bash
# 终端 1：服务端（持主密钥）
DATA_DIR=/tmp/v9-data python -B run_server.py

# 终端 2：客户端（受限引擎，走 RPC）
DATA_DIR=/tmp/v9-data SERVER_URL=http://127.0.0.1:9100 python -B run_client.py
```

## 四、CS 真分离架构

```
┌─ server 容器（KGC 主密钥）──────────────┐
│ SM9Engine（完整，含 msk）                │
│  GET /sm9/public      → mpk_s/mpk_e     │
│  POST /sm9/derive_keys → 用户私钥下发    │
│  POST /rpc            → 认证/组网/MCP    │
└──────────────┬──────────────────────────┘
               │ HTTP（内网 compose 网络）
┌──────────────▼──────────────────────────┐
│ client 容器（SM9ClientEngine，无主密钥） │
│ 仅持主公钥 + 自身私钥；derive_sk 走 RPC  │
│ RemoteServer/RemoteKDC 代理对象直调      │
└─────────────────────────────────────────┘
```

- 客户端 `client.py` / `device.py` / `mcp_agent.py` 的调用代码**零改动**：
  传入的 `server`/`kdc` 替换为 `RemoteServer`/`RemoteKDC` 代理即可。
- 密钥下发为**明文 HTTP（内网演示简化）**，真实部署需用安全信道；README 明确标注。

## 五、依赖 / 模型 / 数据（挂载卷，镜像内不含大文件）

| 内容 | 宿主机路径 | 容器内路径 | 大小 |
|---|---|---|---|
| insightface 模型 | `/home/yfish/trae/code/dataset/insightface` | `/models/insightface` | 927MB |
| V7 实验数据/cache | `/home/yfish/trae/code/V7大论文逻辑版-预上线` | `/v7` | 20MB+ |
| faces 演示照片 | `/home/yfish/trae/code/V8系统验证/数据/faces` | `/app/数据/faces` | 43MB |
| 日志/结果 | `./数据` | `/data`（或 `/app/数据`） | 小 |

依赖清单（`requirements.txt`）：`numpy / gmalg / reedsolo / Pillow /
opencv-python-headless / onnx / onnxruntime / tqdm / requests / scipy /
scikit-image`，另 `insightface==1.0.1` 以 `--no-deps` 安装（其 `opencv-python`
依赖由 headless 替代）。

## 六、与 V8 的关系

- V9 复用 V8 全部密码学/协议实现（core/生物/认证/组网/mcp），未修改。
- 改动集中在：路径外置（`INSIGHTFACE_ROOT`/`V7_ROOT` 环境变量化）、
  SM9 客户端受限引擎、RPC 传输层、Docker 编排。
