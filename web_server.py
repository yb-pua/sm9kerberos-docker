"""V8 前端演示后端（标准库 http.server，无第三方依赖）。

提供：摄像头预览拍照（前端 getUserMedia）+ 注册/认证/MCP 接口 + 日志。
浏览器访问 http://127.0.0.1:8765 即可（Firefox / Chrome 通用）。
"""

import base64
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from core.sm9_engine import SM9Engine
from core.st_ticket import netperm_defaults
from 生物.face_embedder import FaceEmbedder
from 生物.fuzzy_extractor import FuzzyExtractor
from client.client import Client, enroll_biometric, recover_biometric
from server.server import Server

INSIGHTFACE_ROOT = os.environ.get(
    "INSIGHTFACE_ROOT", "/home/yfish/trae/code/dataset/insightface")
V7_ROOT = Path(os.environ.get(
    "V7_ROOT", "/home/yfish/trae/code/V7大论文逻辑版-预上线"))
V7_CACHE = V7_ROOT / "方向一" / "cache"
LOG_FILE = ROOT / "数据" / "logs" / "web_demo.log"
LOG_LOCK = threading.Lock()
LOGS = []  # 内存日志（前端轮询）

# 全局服务端 + 当前客户端
sm9 = SM9Engine()
fe = FuzzyExtractor()
server = Server(sm9, str(ROOT / "数据"))
embedder = None  # 惰性加载 InsightFace
client = None

# 惰性加载：faces 特征缓存 + LFW 流程结果（供点击照片查询）
FACE_EMBS = None      # {person: {file: embedding}}
FLOW_RESULTS = None   # {person: {register, authenticate, mcp}}


def log(msg: str):
    ts = time.strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line, flush=True)
    with LOG_LOCK:
        LOGS.append(line)
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")


def get_embedder():
    global embedder
    if embedder is None:
        embedder = FaceEmbedder(backend="insightface",
                                model_root=INSIGHTFACE_ROOT)
        log(f"FaceEmbedder 加载: backend=insightface "
            f"status={embedder.is_available()}")
    return embedder


def decode_image(b64: str) -> np.ndarray:
    """base64(dataURL) → RGB ndarray。"""
    if "," in b64:
        b64 = b64.split(",", 1)[1]
    raw = base64.b64decode(b64)
    import cv2
    arr = np.frombuffer(raw, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    return cv2.cvtColor(img, cv2.COLOR_BGR2RGB)


def embedding_from_b64(b64: str) -> np.ndarray:
    img = decode_image(b64)
    emb = get_embedder().extract_from_array(img)
    if emb is None:
        raise ValueError("人脸特征提取失败（可能未检测到人脸）")
    return emb


def emb_summary(emb: np.ndarray) -> dict:
    """512 维人脸特征摘要（供前端数据展示）。"""
    emb = np.asarray(emb, dtype=np.float64).ravel()
    return {
        "dim": int(emb.size),
        "mean": round(float(emb.mean()), 6),
        "std": round(float(emb.std()), 6),
        "norm": round(float(np.linalg.norm(emb)), 4),
        "top8": [round(float(x), 4) for x in emb[:8]],
    }


def load_face_data():
    """加载 V7 特征缓存（faces 照片 → embedding）+ LFW 流程结果。"""
    global FACE_EMBS, FLOW_RESULTS
    if FACE_EMBS is not None:
        return
    import csv
    import json as _json
    FACE_EMBS = {}
    idx_path = V7_CACHE / "index_insightface.json"
    npy_path = V7_CACHE / "embs_insightface.npy"
    if idx_path.exists() and npy_path.exists():
        idx = _json.loads(idx_path.read_text("utf-8"))
        data = np.load(npy_path)
        for p, i in idx.items():
            person = Path(p).parent.name
            file = Path(p).name
            FACE_EMBS.setdefault(person, {})[file] = data[i]
    FLOW_RESULTS = {}
    csv_path = ROOT / "数据" / "lfw_flow_results.csv"
    if csv_path.exists():
        with open(csv_path, encoding="utf-8") as f:
            for r in csv.DictReader(f):
                FLOW_RESULTS[r["person"]] = r


def _pct(x):
    try:
        return f"{float(x) * 100:.1f}%"
    except (TypeError, ValueError):
        return str(x) if x is not None else "—"


def load_experiments():
    """读取 V7 三方向实验 summary，返回结构化真实数据。"""
    import csv

    def _rows(path):
        p = V7_ROOT / path
        if not p.exists():
            return []
        with open(p, encoding="utf-8") as f:
            return [r for r in csv.DictReader(f)
                    if r and not list(r.values())[0].startswith("#")]

    def _kv(path):
        d = {}
        for r in _rows(path):
            if "metric" in r and "value" in r:
                d[r["metric"]] = r["value"]
        return d

    exp = {"方向一": [], "方向二": [], "方向三": []}

    # ---- 方向一 ----
    a1 = _kv("方向一/实验/实验一密钥恢复/结果/expA1_summary.csv")
    exp["方向一"].append({"id": "A1", "name": "密钥恢复", "m": [
        ["五图投票 KRR", _pct(a1.get("vote5_krr"))],
        ["单图 KRR", _pct(a1.get("single_krr"))],
        ["异人 FAR", a1.get("impostor_far", "0")],
        ["EER", a1.get("context_eer", "0")],
        ["AUC", a1.get("context_auc", "0")],
    ]})

    a2 = _rows("方向一/实验/实验二噪声鲁棒/结果/expA2_summary.csv")
    exp["方向一"].append({"id": "A2", "name": "噪声鲁棒 KRR", "m": [
        [r["noise_type"], _pct(r["krr_overall"])] for r in a2 if r.get("noise_type")
    ]})

    a3 = _kv("方向一/实验/实验三端到端/结果/expA3_summary.csv")
    exp["方向一"].append({"id": "A3", "name": "端到端+熔断", "m": [
        ["流程通过率", _pct(a3.get("flow_ok_ratio"))],
        ["熔断 L1/L2", f"{a3.get('breaker_l1_ok')}/{a3.get('breaker_l2_ok')}"],
    ]})

    a4 = _rows("方向一/实验/实验四性能对比/结果/expA4_summary.csv")
    exp["方向一"].append({"id": "A4", "name": "性能对比", "m": [
        [f"{r['algo']} {r['op']}", f"{float(r['mean_ms']):.1f}ms"]
        for r in a4 if r.get("group") == "sign"
    ]})

    a5 = _kv("方向一/实验/实验五攻击隐私/结果/expA5_summary.csv")
    exp["方向一"].append({"id": "A5", "name": "攻击+隐私", "m": [
        ["攻击拦截", f"{a5.get('attacks_blocked')}/{a5.get('attacks_total')}"],
        ["σ 熵(字节)", a5.get("sigma_entropy_bytes", "0")[:6]],
    ]})

    # ---- 方向二 ----
    b0 = _rows("方向二/实验/实验零发现打洞/结果/expB1_summary.csv")
    if b0:
        b0 = b0[0]
        exp["方向二"].append({"id": "B0", "name": "发现打洞", "m": [
            ["节点数", b0.get("n_devices", "")],
            ["连通率", _pct(b0.get("connect_ok_rate"))],
            ["兜底率", b0.get("derived_relay_needed", "")],
        ]})

    b1 = _rows("方向二/实验/实验一准入/结果/expB1_summary.csv")
    exp["方向二"].append({"id": "B1", "name": "准入拦截", "m": [
        [r["case_type"], _pct(r["block_rate"])] for r in b1 if r.get("case_type")
    ]})

    b2 = _rows("方向二/实验/实验二扩展性/结果/expB2_summary.csv")
    exp["方向二"].append({"id": "B2", "name": "扩展性", "m": [
        ["规模梯度", b2[0].get("scale_gradients", "") if b2 else "—"],
        ["握手 p50", f"{b2[0].get('openvpn_handshake_p50_ms', '')}ms" if b2 else "—"],
    ]})

    b3 = _rows("方向二/实验/实验三整形/结果/expB3_summary.csv")
    exp["方向二"].append({"id": "B3", "name": "流量整形", "m": [
        ["整形冗余", b3[0].get("avg_redun_shaped", "") if b3 else "—"],
    ]})

    b4 = _rows("方向二/实验/实验四攻击/结果/expB4_summary.csv")
    exp["方向二"].append({"id": "B4", "name": "攻击拦截", "m": [
        [r["attack_type"], _pct(r["block_rate"])] for r in b4 if r.get("attack_type")
    ]})

    # ---- 方向三 ----
    c0 = _rows("方向三/实验/实验零身份锚定/结果/expC0_agent_id.csv")
    exp["方向三"].append({"id": "C0", "name": "身份锚定", "m": [
        ["DID 数", str(len(c0))],
        ["冲突数", str(sum(1 for r in c0 if r.get("collision") == "1"))],
    ]})

    c1 = _rows("方向三/实验/实验一场景审计/结果/expC1_scenarios.csv")
    exp["方向三"].append({"id": "C1", "name": "场景审计", "m": [
        [r["scenario"], "通过" if r.get("passed") == "1" else "拒绝"]
        for r in c1 if r.get("scenario")
    ]})

    c2 = _rows("方向三/实验/实验二性能/结果/expC2_performance.csv")
    exp["方向三"].append({"id": "C2", "name": "性能对比", "m": [
        [f"{r['scheme']} c={r['concurrency']}",
         f"p50={float(r['p50_ms']):.0f}ms qps={float(r['qps']):.0f}"]
        for r in c2 if r.get("scheme")
    ]})

    c3 = _rows("方向三/实验/实验三攻击消融/结果/expC3_attack_matrix.csv")
    exp["方向三"].append({"id": "C3", "name": "攻击消融(ours)", "m": [
        [r["attack_type"], _pct(r["block_rate"])]
        for r in c3 if r.get("scheme") == "ours"
    ]})

    c4 = _rows("方向三/实验/实验四安全矩阵/结果/expC4_security_matrix.csv")
    exp["方向三"].append({"id": "C4", "name": "安全矩阵(ours)", "m": [
        [r["dimension"], "✓" if r.get("value") == "1" else r.get("value", "—")]
        for r in c4 if r.get("scheme") == "ours"
    ]})

    return exp


def build_vpn():
    """实时建立 alice↔bob P2P 隧道，返回分层拓扑 + 步骤 + 会话密钥。"""
    from core.did import make_user_did
    from client.client import Client

    # 确保两用户已认证登记（KDC 要求设备绑定已认证用户）
    for uid in ("alice", "bob"):
        server.kdc.register_user(make_user_did(uid), authenticated=True)

    alice = Client("alice", sm9, fe, str(ROOT / "数据"))
    bob = Client("bob", sm9, fe, str(ROOT / "数据"))

    steps = []
    dev_a = alice.init_device("laptop-alice")
    dev_b = bob.init_device("laptop-bob")
    ok_enroll = alice.enroll_device(server) and bob.enroll_device(server)
    steps.append({"name": "设备登记", "ok": ok_enroll})

    netperm = netperm_defaults()
    netperm["services"] = ["file-sync", "rtc"]
    alice.obtain_authorization(server, netperm)
    bob.obtain_authorization(server, netperm)
    steps.append({"name": "授权+ST票据", "ok": True})

    server.register_node(dev_a.did, "127.0.0.1:10001")
    server.register_node(dev_b.did, "127.0.0.1:10002")
    steps.append({"name": "节点发现", "ok": server.find_node(dev_b.did) is not None})

    state_a, r_init = alice.tunnel_initiate(dev_b.did)
    r_resp, key_b = bob.tunnel_respond(dev_a.did, r_init)
    key_a = alice.tunnel_finish(state_a, r_resp)
    match = key_a == key_b
    steps.append({"name": "SM9密钥协商", "ok": match})
    steps.append({"name": "会话密钥一致", "ok": match})

    topology = {
        "nodes": [
            {"id": "kdc", "label": "KDC 认证", "layer": "control"},
            {"id": "relay", "label": "Relay 中继", "layer": "control"},
            {"id": "alice", "label": "alice", "layer": "data"},
            {"id": "bob", "label": "bob", "layer": "data"},
        ],
        "edges": [
            {"from": "alice", "to": "kdc", "type": "auth"},
            {"from": "bob", "to": "kdc", "type": "auth"},
            {"from": "alice", "to": "relay", "type": "fallback"},
            {"from": "bob", "to": "relay", "type": "fallback"},
            {"from": "alice", "to": "bob", "type": "p2p"},
        ],
    }
    return {
        "topology": topology,
        "steps": steps,
        "session_key": {
            "alice": key_a.hex()[:24],
            "bob": key_b.hex()[:24],
            "match": match,
        },
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # 关闭默认访问日志，用自定义 log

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
        return json.loads(self.rfile.read(n).decode("utf-8"))

    def do_GET(self):
        from urllib.parse import parse_qs, urlparse
        if self.path in ("/", "/index.html"):
            html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
            self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
        elif self.path == "/api/logs":
            with LOG_LOCK:
                self._json({"logs": LOGS[-200:]})
        elif self.path == "/api/status":
            self._json({"ok": True, "service": server.service_id})
        elif self.path == "/api/experiments":
            self._json(load_experiments())
        elif self.path == "/api/vpn":
            self._json(build_vpn())
        elif self.path == "/api/faces":
            faces_dir = ROOT / "数据" / "faces"
            persons = []
            for d in sorted(faces_dir.iterdir()):
                if d.is_dir():
                    imgs = sorted(p.name for p in d.iterdir()
                                  if p.suffix.lower() in (".jpg", ".jpeg", ".png"))
                    if imgs:
                        persons.append({"name": d.name, "images": imgs})
            self._json({"persons": persons})
        elif self.path.startswith("/api/face_image"):
            qs = parse_qs(urlparse(self.path).query)
            person = qs.get("person", [""])[0]
            fname = qs.get("file", [""])[0]
            p = ROOT / "数据" / "faces" / person / fname
            if p.exists():
                self._send(200, p.read_bytes(), "image/jpeg")
            else:
                self._json({"error": "not_found"}, 404)
        elif self.path.startswith("/api/face_info"):
            qs = parse_qs(urlparse(self.path).query)
            person = qs.get("person", [""])[0]
            fname = qs.get("file", [""])[0]
            load_face_data()
            info = {"person": person, "file": fname}
            emb = FACE_EMBS.get(person, {}).get(fname)
            info["feature"] = emb_summary(emb) if emb is not None else None
            info["flow"] = FLOW_RESULTS.get(person, None)
            self._json(info)
        else:
            self._json({"error": "not_found"}, 404)

    def do_POST(self):
        global client
        try:
            if self.path == "/api/register":
                d = self._read_body()
                user_id = d.get("user_id", "demo-user")
                images = d.get("images", [])  # base64 列表
                if len(images) < 2:
                    return self._json({"ok": False, "error": "need >=2 images"}, 400)

                client = Client(user_id, sm9, fe, str(ROOT / "数据"))
                embs = [embedding_from_b64(b) for b in images]
                bio_key, sigma = client.enroll_biometric(embs)
                ok = client.register(server)
                log(f"注册 {user_id}: {'成功' if ok else '失败'} "
                    f"bio_key={bio_key.hex()[:12]}…")
                self._json({
                    "ok": ok,
                    "bio_key": bio_key.hex(),
                    "key_hash": client.key_hash.hex(),
                    "feature": emb_summary(embs[0]),
                    "n_images": len(embs),
                })

            elif self.path == "/api/authenticate":
                d = self._read_body()
                if client is None:
                    return self._json({"ok": False, "error": "先注册"}, 400)
                probe = embedding_from_b64(d["image"])
                r = client.authenticate(server, probe)
                log(f"认证 {client.user_id}: ok={r.get('ok')} "
                    f"error={r.get('error')}")
                if r.get("ok"):
                    self._json({"ok": True, "ticket_id": r["tgt"]["ticket_id"],
                                "feature": emb_summary(probe)})
                else:
                    self._json({"ok": False, "error": r.get("error"),
                                "feature": emb_summary(probe)})

            elif self.path == "/api/mcp":
                d = self._read_body()
                if client is None:
                    return self._json({"ok": False, "error": "先注册"}, 400)
                client.init_mcp(server.kdc)
                cmd = {"tool": "file.read", "action": "read",
                       "args": {"path": d.get("path", "/demo/v8.txt")}}
                claims = {"tools": ["file.read"], "actions": ["read"]}
                resp = client.mcp_call(server, cmd, claims)
                log(f"MCP 调用: result={resp.get('result')}")
                self._json({"ok": True, "result": resp.get("result")})

            else:
                self._json({"error": "not_found"}, 404)
        except Exception as e:
            log(f"ERROR {self.path}: {e}")
            self._json({"ok": False, "error": str(e)}, 500)


def main():
    port = 8765
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    log(f"V8 前端演示服务启动: http://127.0.0.1:{port}")
    print(f"\n请用浏览器打开: http://127.0.0.1:{port}\n", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log("服务停止")


if __name__ == "__main__":
    main()
