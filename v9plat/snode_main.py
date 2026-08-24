"""S Node 进程入口：python -m v9plat.snode_main

环境变量见 platform/config.py（NODE_ID/NODE_PORT/REDIS_URL/PG_DSN/
BIOMETRIC_MODE/DATA_DIR 等）。
"""

import os
import signal
import socket
import sys

from v9plat import config as cfg
from v9plat.api import serve
from v9plat.db import open_db
from v9plat.sanitize import setup_logging
from v9plat.stores import MemoryStore, RedisStore, open_store


def main() -> int:
    log = setup_logging(cfg.LOG_LEVEL)
    node_id = cfg.NODE_ID or socket.gethostname()
    data_dir = cfg.DATA_DIR
    os.makedirs(data_dir, exist_ok=True)

    store = open_store(cfg.REDIS_URL)
    db = open_db(cfg.PG_DSN, fallback_dir=data_dir)

    from v9plat.runtime import ServerRuntime
    rt = ServerRuntime(node_id=node_id, store=store, db=db,
                       biometric_mode=os.environ.get("BIOMETRIC_MODE",
                                                     "simulated"))

    # 节点注册 + 心跳线程
    stop_flag = {"stop": False}
    # 对外广播的可达地址：容器内取本机 IP（同网络直连，无 DNS 依赖），
    # 本机调试可用 NODE_ADVERTISE_HOST=127.0.0.1 覆盖
    advertise = (os.environ.get("NODE_ADVERTISE_HOST")
                 or socket.gethostbyname(socket.gethostname()))

    def heartbeat():
        import time
        info = {"node_id": node_id,
                "hostname": socket.gethostname(),
                "addr": f"{advertise}:{cfg.NODE_PORT}",
                "capabilities": ["sm9", "bio-tee", "kdc", "relay", "mcp"],
                "started_at": rt.started_at,
                "health": "healthy", "biometric_mode": rt.bio.mode}
        store.node_register(node_id, dict(info), cfg.HEARTBEAT_TTL)
        while not stop_flag["stop"]:
            extra = dict(info)
            extra["active_sessions"] = sum(
                1 for s in rt.sessions.values() if s.state != "CLOSED")
            try:
                snap = rt.metrics_snapshot()
                extra["metrics"] = snap
                store.metrics_push(node_id, snap, cfg.HEARTBEAT_TTL * 3)
            except Exception:
                pass
            store.node_heartbeat(node_id, extra, cfg.HEARTBEAT_TTL)
            time.sleep(cfg.HEARTBEAT_INTERVAL)

    import threading
    threading.Thread(target=heartbeat, daemon=True).start()

    from v9plat.snode_app import build_snode_app
    app = build_snode_app(rt)

    from v9plat.api import TextResponse
    from v9plat.openapi import DOCS_HTML, OPENAPI_SPEC

    def _serve_openapi(_req):
        return OPENAPI_SPEC
    app.get("/openapi.json")(_serve_openapi)

    def _serve_docs(_req):
        return TextResponse(DOCS_HTML, content_type="text/html")
    app.get("/docs")(_serve_docs)

    srv = serve(app, cfg.NODE_HOST, cfg.NODE_PORT)
    log.info("s-node %s listening on %s:%d (store=%s, db=%s)",
             node_id, cfg.NODE_HOST, cfg.NODE_PORT,
             type(store).__name__, type(db).__name__)

    def _shutdown(*_a):
        stop_flag["stop"] = True
        try:
            store.node_heartbeat(node_id, {"health": "stopping"},
                                 cfg.HEARTBEAT_TTL)
        except Exception:
            pass
        rt.shutdown()
        srv.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    threading.Event().wait()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
