"""单主机双UDP端点的P2P协议实验。

两个独立UDP socket模拟对等端，实际经内核网络栈传递ST_net、SM9交换参数
和SM4/HMAC-SM3帧。该实验验证协议链和数据面，不宣称真实TUN设备、跨公网
NAT穿透或生产VPN吞吐。输出逐次原始数据、汇总统计和负向用例。
"""

import argparse
import base64
import csv
import json
import socket
import statistics
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.common import sm3
from core.sm9_engine import SM9Engine
from core.st_ticket import STService, netperm_defaults
from 组网.tunnel import Tunnel


def summarize(name, values, note):
    vals = sorted(float(v) for v in values)
    idx95 = max(0, int(len(vals) * 0.95) - 1)
    return {
        "metric": name,
        "count": len(vals),
        "mean": round(statistics.mean(vals), 3),
        "median": round(statistics.median(vals), 3),
        "stdev": round(statistics.pstdev(vals), 3),
        "p95": round(vals[idx95], 3),
        "min": round(min(vals), 3),
        "max": round(max(vals), 3),
        "note": note,
    }


class UdpPeerExperiment:
    def __init__(self, require_real=False):
        self.sm9 = SM9Engine()
        if require_real and not self.sm9.is_real_gmalg():
            raise RuntimeError("gmalg real SM9 implementation is required")
        self.did_a = "didsm9:p2p:udp-peer-a"
        self.did_b = "didsm9:p2p:udp-peer-b"
        self.kdc_did = "didsm9:p2p:kdc"
        for did in (self.did_a, self.did_b, self.kdc_did):
            self.sm9.derive_sk(did)
        self.st = STService(self.sm9, self.kdc_did)
        self.service = "p2p-udp@REALM"

    def ticket(self):
        perm = netperm_defaults()
        perm["services"] = [self.service]
        perm["bandwidth_mbps"] = 10.0
        return self.st.issue_ticket(
            self.did_a, self.service, perm, caddr="127.0.0.1",
            user_did="didsm9:user:paper")

    def exchange(self, *, bad_ticket=False, tamper_frame=False,
                 replay_frame=False):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        client.bind(("127.0.0.1", 0))
        server.settimeout(20)
        client.settimeout(20)
        server_addr = server.getsockname()
        errors = []
        ready = threading.Event()

        def responder_worker():
            try:
                ready.set()
                raw, addr = server.recvfrom(65535)
                hello = json.loads(raw.decode("utf-8"))
                checked = self.st.verify_ticket(
                    hello["st_net"], self.service)
                if not checked.get("ok"):
                    server.sendto(json.dumps({
                        "ok": False, "error": checked.get("error")
                    }).encode(), addr)
                    return
                responder = Tunnel(self.sm9, self.did_b, self.did_a)
                r_init = base64.b64decode(hello["r_init"])
                r_resp, _ = responder.handshake_responder(r_init)
                server.sendto(json.dumps({
                    "ok": True, "r_resp": base64.b64encode(r_resp).decode()
                }).encode(), addr)
                frame_count = 2 if replay_frame else 1
                for _ in range(frame_count):
                    frame, frame_addr = server.recvfrom(65535)
                    try:
                        dst, plain, seq = responder.frame_decrypt(frame)
                        reply = {"ok": True, "dst": dst, "seq": seq,
                                 "digest": sm3(plain).hex()}
                    except ValueError as exc:
                        reply = {"ok": False, "error": str(exc)}
                    server.sendto(json.dumps(reply).encode(), frame_addr)
            except Exception as exc:
                errors.append(f"{type(exc).__name__}:{exc}")

        worker = threading.Thread(target=responder_worker, daemon=True)
        worker.start()
        ready.wait(2)
        ticket = self.ticket()
        if bad_ticket:
            ticket["sig"] = "00" * (len(ticket["sig"]) // 2)
        initiator = Tunnel(self.sm9, self.did_a, self.did_b)
        hs_start = time.perf_counter()
        state, r_init = initiator.handshake_initiator()
        client.sendto(json.dumps({
            "st_net": ticket,
            "r_init": base64.b64encode(r_init).decode(),
        }, sort_keys=True).encode(), server_addr)
        raw, _ = client.recvfrom(65535)
        hello_resp = json.loads(raw.decode("utf-8"))
        if not hello_resp.get("ok"):
            worker.join(2)
            server.close()
            client.close()
            return {
                "ok": False, "stage": "admission",
                "error": hello_resp.get("error", "unknown"),
                "handshake_ms": round(
                    (time.perf_counter() - hs_start) * 1000.0, 3),
            }
        r_resp = base64.b64decode(hello_resp["r_resp"])
        initiator.handshake_finish(state, r_resp)
        handshake_ms = (time.perf_counter() - hs_start) * 1000.0

        payload = b"paper-p2p-udp-frame"
        frame = initiator.frame_encrypt(payload, "10.200.0.2", 1)
        if tamper_frame:
            changed = bytearray(frame)
            changed[-1] ^= 1
            frame = bytes(changed)
        frame_start = time.perf_counter()
        client.sendto(frame, server_addr)
        ack_raw, _ = client.recvfrom(65535)
        ack = json.loads(ack_raw.decode("utf-8"))
        frame_rtt_ms = (time.perf_counter() - frame_start) * 1000.0
        replay_ack = None
        if replay_frame:
            client.sendto(frame, server_addr)
            replay_raw, _ = client.recvfrom(65535)
            replay_ack = json.loads(replay_raw.decode("utf-8"))
        worker.join(2)
        server.close()
        client.close()
        if errors:
            raise RuntimeError(";".join(errors))
        return {
            "ok": bool(ack.get("ok")),
            "stage": "frame",
            "error": ack.get("error", ""),
            "handshake_ms": round(handshake_ms, 3),
            "frame_rtt_ms": round(frame_rtt_ms, 3),
            "payload_digest_match": ack.get("digest") == sm3(payload).hex(),
            "replay_error": (replay_ack or {}).get("error", ""),
            "server_addr": f"{server_addr[0]}:{server_addr[1]}",
            "client_addr": f"{client.getsockname()[0]}:{client.getsockname()[1]}"
            if client.fileno() >= 0 else "closed",
        }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--repeat", type=int, default=30)
    ap.add_argument("--require-real", action="store_true")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    exp = UdpPeerExperiment(require_real=args.require_real)

    for _ in range(args.warmup):
        result = exp.exchange()
        if not result.get("ok"):
            raise RuntimeError(result)
    rows = []
    for idx in range(1, args.repeat + 1):
        result = exp.exchange()
        if not result.get("ok") or not result.get("payload_digest_match"):
            raise RuntimeError(result)
        rows.append({"iteration": idx,
                     "handshake_ms": result["handshake_ms"],
                     "frame_rtt_ms": result["frame_rtt_ms"]})

    negative = []
    bad_ticket = exp.exchange(bad_ticket=True)
    negative.append({
        "case_id": "P1-invalid-st-net",
        "expected": "signature_invalid",
        "actual": bad_ticket.get("error"),
        "passed": bad_ticket.get("error") == "signature_invalid",
    })
    bad_frame = exp.exchange(tamper_frame=True)
    negative.append({
        "case_id": "P2-frame-mac-tamper",
        "expected": "integrity check failed",
        "actual": bad_frame.get("error"),
        "passed": bad_frame.get("error") == "integrity check failed",
    })
    replay = exp.exchange(replay_frame=True)
    negative.append({
        "case_id": "P3-frame-replay",
        "expected": "frame_replay",
        "actual": replay.get("replay_error"),
        "passed": replay.get("replay_error") == "frame_replay",
    })

    with (out / "p2p_udp_raw.csv").open(
            "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=["iteration", "handshake_ms", "frame_rtt_ms"])
        writer.writeheader()
        writer.writerows(rows)
    with (out / "p2p_udp_negative.csv").open(
            "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(negative[0]))
        writer.writeheader()
        writer.writerows(negative)

    metrics = [
        summarize("P2P-UDP-SM9-handshake",
                  [r["handshake_ms"] for r in rows],
                  "ST_net通过后，双UDP端点SM9协商的端到端时延"),
        summarize("P2P-UDP-frame-rtt",
                  [r["frame_rtt_ms"] for r in rows],
                  "SM4-CBC+HMAC-SM3帧经UDP内核栈的往返确认时延"),
    ]
    summary = {
        "transport": "single-host two-endpoint UDP sockets",
        "not_claimed": ["real TUN device", "public-network NAT traversal",
                        "production VPN throughput"],
        "sm9_impl": exp.sm9.impl,
        "warmup": args.warmup,
        "repeat": args.repeat,
        "metrics": metrics,
        "negative_total": len(negative),
        "negative_passed": sum(bool(x["passed"]) for x in negative),
        "all_passed": all(bool(x["passed"]) for x in negative),
    }
    (out / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({**summary, "out": str(out)}, ensure_ascii=False))
    return 0 if summary["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
