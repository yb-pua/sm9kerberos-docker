"""S Node 进程入口：python -m platform.snode_main

环境变量见 platform/config.py（NODE_ID/NODE_PORT/REDIS_URL/PG_DSN/
BIOMETRIC_MODE/DATA_DIR 等）。
"""

import os
import signal
import socket
import sys

from platform import config as cfg
from platform.api import serve
from platform.db import open_db
from platform.sanitize import setup_logging
from platform.stores import MemoryStore, RedisStore, open_store


def main() -> int:
    log = setup_logging(cfg.LOG_LEVEL)
    node_id = cfg.NODE_ID or socket.gethostname()
    data_dir = cfg.DATA_DIR
    os.makedirs(data_dir, exist_ok=True)

    store = open_store(cfg.REDIS_URL)
    db = open_db(cfg.PG_DSN, fallback_dir=data_dir)

    from platform.runtime import ServerRuntime
    rt = ServerRuntime(node_id=node_id, store=store, db=db,
                       biometric_mode=os.environ.get("BIOMETRIC_MODE",
                                                     "simulated"))

    # 节点注册 + 心跳线程
    stop_flag = {"stop": False}

    def heartbeat():
        import time
        info = {"hostname": socket.gethostname(),
                "capabilities": ["sm9", "bio-tee", "kdc", "relay", "mcp"],
                "started_at": rt.started_at,
                "health": "healthy", "biometric_mode": rt.bio.mode}
        store.node_register(node_id, dict(info), cfg.HEARTBEAT_TTL)
        while not stop_flag["stop"]:
            extra = dict(info)
            extra["active_sessions"] = sum(
                1 for s in rt.sessions.values() if s.state != "CLOSED")
            try:
                extra["metrics"] = rt.metrics_snapshot()
            except Exception:
                pass
            store.node_heartbeat(node_id, extra, cfg.HEARTBEAT_TTL)
            time.sleep(cfg.HEARTBEAT_INTERVAL)

    import threading
    threading.Thread(target=heartbeat, daemon=True).start()

    from platform.snode_app import build_snode_app
    app = build_snode_app(rt)

    from platform.api import TextResponse
    from platform.openapi import DOCS_HTML, OPENAPI_SPEC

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
