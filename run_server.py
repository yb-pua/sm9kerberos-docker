"""V9 服务端入口：持有 KGC 主密钥 + Server + HTTP API。

CS 分离：主密钥仅存在于本容器；客户端通过 /sm9/* 与 /rpc 交互。
运行：python -B run_server.py   （DATA_DIR/HOST/PORT 可用环境变量覆盖）
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from core.sm9_engine import SM9Engine
from server.server import Server
from server.api_server import run_api_server

DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "9100"))


def main():
    (DATA_DIR / "logs").mkdir(parents=True, exist_ok=True)
    sm9 = SM9Engine()  # KGC 主密钥（仅服务端持有）
    server = Server(sm9, str(DATA_DIR))
    print(f"[server] KDC={server.kdc.kdc_did} "
          f"service={server.service_id} impl={sm9.impl}", flush=True)
    run_api_server(server, HOST, PORT)


if __name__ == "__main__":
    main()
