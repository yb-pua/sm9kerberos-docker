"""轻量 HTTP 框架（标准库实现，零额外依赖）。

职责：
- 路由表（{param} 路径参数）
- 统一请求上下文：X-Request-ID / trace_id、Authorization Bearer、X-Session-ID、
  Idempotency-Key 解析
- ApiError → 结构化 JSON 错误；未知异常 → INTERNAL_ERROR（日志脱敏）
- 限流钩子 / 幂等键缓存钩子
"""

import json
import re
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from v9plat.errors import ApiError, E_INTERNAL_ERROR, E_RATE_LIMITED, \
    api_error
from v9plat.sanitize import log


class Request:
    def __init__(self, method, path, headers, body, client_ip=""):
        self.method = method
        base, _, qs = path.partition("?")
        self.path = base                  # 仅路径：路由匹配/转发/日志
        self.raw_path = path              # 原始请求目标（含 query string）
        self.headers = headers            # 大小写不敏感 dict
        self.body = body                  # bytes
        self.client_ip = client_ip
        self.params = {}                  # 路径参数
        self.query = {k: v[-1] for k, v in          # ?k=v（首个同名取最后）
                      urllib.parse.parse_qs(
                          qs, keep_blank_values=True).items()}
        self._json = None
        self.request_id = headers.get("x-request-id", "") or \
            f"r-{secrets.token_hex(8)}"
        self.trace_id = self.request_id if \
            self.request_id.startswith("t-") else \
            f"t-{secrets.token_hex(8)}"
        self.session_id = headers.get("x-session-id", "")
        auth = headers.get("authorization", "")
        self.bearer_token = auth[7:].strip() if \
            auth.lower().startswith("bearer ") else ""
        self.idempotency_key = headers.get("idempotency-key", "")

    def json(self) -> dict:
        if self._json is None:
            if not self.body:
                self._json = {}
            else:
                try:
                    self._json = json.loads(self.body)
                except ValueError:
                    raise api_error(
                        ("INVALID_REQUEST", "body is not valid json",
                         400, False))
                if not isinstance(self._json, dict):
                    raise api_error(
                        ("INVALID_REQUEST", "body must be a json object",
                         400, False))
        return self._json


class Response:
    def __init__(self, obj=None, status=200):
        self.obj = obj if obj is not None else {"ok": True}
        self.status = status


class TextResponse(Response):
    """text/plain 响应（/metrics）。"""

    def __init__(self, text: str, status: int = 200,
                 content_type: str = "text/plain; version=0.0.4"):
        super().__init__({"__raw__": text}, status)
        self.content_type = content_type


def ok(**kw) -> Response:
    kw.setdefault("ok", True)
    return Response(kw, 200)


class App:
    """路由应用。handler(request) -> Response | dict。"""

    def __init__(self, name: str):
        self.name = name
        self._routes = []                 # (method, regex, param_names, fn)
        self.rate_limiter = None          # fn(client_ip) -> bool(allow)

    def route(self, method: str, pattern: str):
        names = re.findall(r"\{(\w+)\}", pattern)
        regex = re.compile("^" + re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)",
                                        pattern) + "$")

        def deco(fn):
            self._routes.append((method.upper(), regex, names, fn))
            return fn
        return deco

    def get(self, pattern):
        return self.route("GET", pattern)

    def post(self, pattern):
        return self.route("POST", pattern)

    def dispatch(self, req: Request) -> Response:
        if self.rate_limiter and not self.rate_limiter(req.client_ip):
            raise api_error(E_RATE_LIMITED)
        for m, regex, _names, fn in self._routes:
            if m != req.method:
                continue
            mt = regex.match(req.path)
            if mt:
                req.params = mt.groupdict()
                out = fn(req)
                if isinstance(out, Response):
                    return out
                return Response(out, 200)
        raise api_error(("NOT_FOUND", f"no route: {req.method} {req.path}",
                         404, False))


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "v9/1.0"

        def log_message(self, fmt, *args):   # 默认 access log 关闭
            pass

        def _do(self):
            t0 = time.perf_counter()
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            req = Request(self.command, self.path,
                          {k.lower(): v for k, v in self.headers.items()},
                          body, self.client_address[0])
            status, payload, ctype = 500, {}, "application/json; charset=utf-8"
            try:
                resp = app.dispatch(req)
                status = resp.status
                ctype = getattr(resp, "content_type", ctype)
                payload = resp.obj
            except ApiError as e:
                status, payload = e.status, e.to_json(req.trace_id)
            except Exception as e:            # noqa: BLE001
                log().error("internal error: %s %s -> %r",
                            req.method, req.path, e)
                e2 = api_error(E_INTERNAL_ERROR)
                status, payload = e2.status, e2.to_json(req.trace_id)
            data = (payload["__raw__"].encode()
                    if isinstance(payload, dict) and "__raw__" in payload
                    else json.dumps(payload).encode())
            path_base = req.path.split("?")[0]
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Request-ID", req.request_id)
            self.send_header("X-Trace-ID", req.trace_id)
            # CORS：允许 V10 各终端 Web 前端跨端口直连（仅开发便利，
            # 生产建议经 Gateway/反向代理同源部署）
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers",
                             "Content-Type, Authorization, X-Session-ID, "
                             "X-Request-ID, X-Trace-ID, Idempotency-Key")
            self.send_header("Access-Control-Expose-Headers",
                             "X-Request-ID, X-Trace-ID, X-Error-Code")
            if ctype.startswith("application/json") and \
                    isinstance(payload, dict) and \
                    payload.get("ok") is False and \
                    isinstance(payload.get("error"), dict):
                self.send_header("X-Error-Code",
                                 str(payload["error"].get("code", "")))
            REG_ADD(app.name, path_base, status, time.perf_counter() - t0)
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_DELETE = _do

        def do_OPTIONS(self):              # CORS 预检
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers",
                             "Content-Type, Authorization, X-Session-ID, "
                             "X-Request-ID, X-Trace-ID, Idempotency-Key")
            self.send_header("Access-Control-Max-Age", "86400")
            self.send_header("Content-Length", "0")
            self.end_headers()

    return Handler


# 每进程 HTTP 指标注册点（由 server 启动时注入）
_HTTP_METRICS = {"gw": None}


def REG_ADD(app_name, path, status, elapsed_s):
    try:
        from v9plat.metrics import REGISTRY
        lbl = {"app": app_name, "path": path,
               "code": str(status)[0] + "xx"}
        REGISTRY.counter("v9_http_requests_total",
                         "http requests", labels=lbl)
        REGISTRY.observe("v9_http_latency_seconds", elapsed_s,
                         "http latency", labels={"app": app_name})
    except Exception:
        pass


def serve(app: App, host: str, port: int) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((host, port), make_handler(app))
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv
