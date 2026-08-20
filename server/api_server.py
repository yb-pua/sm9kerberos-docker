"""V9 服务端 HTTP API（标准库 http.server，无额外框架依赖）。

CS 分离：Server 容器持有 KGC 主密钥，Client 容器通过本 API 完成
注册/认证/组网/MCP，全程不接触主密钥。

路由：
  GET  /health           → 健康检查
  GET  /sm9/public       → KGC 主公钥公开参数（mpk_s / mpk_e / impl）
  POST /sm9/derive_keys  → 批量派生用户私钥（演示：明文下发，README 标注）
  POST /rpc              → Server/KDC 方法远程调用 {method, args}
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.rpc_codec import decode_arg, encode_arg


class ApiHandler(BaseHTTPRequestHandler):
    server_instance = None  # 由 run_api_server 注入 Server 实例

    def log_message(self, *args):
        pass

    def _send(self, code: int, body: bytes, ctype: str = "application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code: int = 200):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def _read_body(self) -> dict:
        n = int(self.headers.get("Content-Length", 0))
        if n == 0:
            return {}
        return json.loads(self.rfile.read(n).decode("utf-8"))

    def _dispatch(self, method: str, args: list):
        srv = self.server_instance
        if method == "server.service_id":
            return srv.service_id
        if method.startswith("server."):
            return getattr(srv, method[len("server."):])(*args)
        if method.startswith("kdc."):
            return getattr(srv.kdc, method[len("kdc."):])(*args)
        raise KeyError(f"unknown method: {method}")

    def do_GET(self):
        try:
            if self.path == "/health":
                return self._json({"ok": True,
                                   "service": self.server_instance.service_id})
            if self.path == "/sm9/public":
                return self._json(self.server_instance.sm9.export_public_params())
            return self._json({"error": "not_found"}, 404)
        except Exception as e:
            return self._json({"ok": False, "error": str(e)}, 500)

    def do_POST(self):
        try:
            body = self._read_body()
            if self.path == "/sm9/derive_keys":
                dids = body.get("dids", [])
                return self._json(self.server_instance.sm9.derive_keys_batch(dids))
            if self.path == "/rpc":
                method = body.get("method")
                args = [decode_arg(a) for a in body.get("args", [])]
                result = self._dispatch(method, args)
                return self._json({"ok": True, "result": encode_arg(result)})
            return self._json({"error": "not_found"}, 404)
        except Exception as e:
            return self._json({"ok": False, "error": str(e)}, 500)


def run_api_server(server_instance, host: str = "0.0.0.0", port: int = 9100):
    ApiHandler.server_instance = server_instance
    httpd = ThreadingHTTPServer((host, port), ApiHandler)
    print(f"[server] RPC API 启动: http://{host}:{port}", flush=True)
    httpd.serve_forever()
