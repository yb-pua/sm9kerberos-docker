"""LFW（≥5 张）批量跑 V8 完整流程：注册 → 认证 → MCP。

复用 V7 方向一已提取的 InsightFace 特征缓存（避免重提取 2000+ 张）。
输出：数据/lfw_flow_results.csv + 数据/logs/lfw_flow.log
"""

import csv
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from core.sm9_engine import SM9Engine
from 生物.fuzzy_extractor import FuzzyExtractor
from client.client import Client
from server.server import Server

V7_CACHE = Path(os.environ.get(
    "V7_ROOT", "/home/yfish/trae/code/V7大论文逻辑版-预上线")) / "方向一" / "cache"
RESULTS_CSV = ROOT / "数据" / "lfw_flow_results.csv"
LOG_FILE = ROOT / "数据" / "logs" / "lfw_flow.log"


def log(msg):
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def load_embeddings():
    index = json.loads((V7_CACHE / "index_insightface.json").read_text("utf-8"))
    data = np.load(V7_CACHE / "embs_insightface.npy")
    return {k: data[i] for k, i in index.items()}


def main():
    log("=== LFW ≥5 张 批量流程开始 ===")
    sm9 = SM9Engine()
    fe = FuzzyExtractor()
    server = Server(sm9, str(ROOT / "数据"))

    embs = load_embeddings()
    counts = Counter(Path(p).parent.name for p in embs)
    persons = sorted(p for p, c in counts.items() if c >= 5)
    log(f"特征缓存 {len(embs)} 张；≥5 张的人 {len(persons)} 人")

    rows = []
    t0 = time.perf_counter()
    for idx, person in enumerate(persons, 1):
        paths = sorted(p for p in embs if Path(p).parent.name == person)
        enroll_embs = [embs[p] for p in paths[:5]]
        probe_emb = embs[paths[5]] if len(paths) > 5 else enroll_embs[-1]

        try:
            client = Client(person, sm9, fe, str(ROOT / "数据"))
            client.enroll_biometric(enroll_embs)
            reg_ok = bool(client.register(server))

            auth = client.authenticate(server, probe_emb)
            auth_ok = bool(auth.get("ok"))

            mcp_ok = False
            if auth_ok:
                client.init_mcp(server.kdc)
                cmd = {"tool": "file.read", "action": "read",
                       "args": {"path": f"/lfw/{person}"}}
                claims = {"tools": ["file.read"], "actions": ["read"]}
                resp = client.mcp_call(server, cmd, claims)
                mcp_ok = "result" in resp
        except Exception as e:
            reg_ok = auth_ok = mcp_ok = False
            log(f"  [{idx}] {person} 异常: {e}")

        rows.append({"person": person, "register": reg_ok,
                     "authenticate": auth_ok, "mcp": mcp_ok})
        if idx % 20 == 0 or idx == len(persons):
            log(f"  [{idx}/{len(persons)}] {person}: "
                f"reg={reg_ok} auth={auth_ok} mcp={mcp_ok}")

    # 汇总
    n = len(rows)
    reg_n = sum(r["register"] for r in rows)
    auth_n = sum(r["authenticate"] for r in rows)
    mcp_n = sum(r["mcp"] for r in rows)
    log(f"=== 汇总 === 注册 {reg_n}/{n}  认证 {auth_n}/{n}  MCP {mcp_n}/{n}")
    log(f"总耗时 {time.perf_counter() - t0:.0f}s")

    with open(RESULTS_CSV, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["person", "register",
                                          "authenticate", "mcp"])
        w.writeheader()
        w.writerows(rows)
    log(f"结果已写入 {RESULTS_CSV}")


if __name__ == "__main__":
    main()
