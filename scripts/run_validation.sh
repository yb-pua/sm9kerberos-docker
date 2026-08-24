#!/usr/bin/env bash
# V9 全量验证编排：单S冒烟+集成 → 3S 集成(含 owner 宕机) → 压测 1S vs 3S → 产物落盘。
# 用法：bash scripts/run_validation.sh
# 前置：docker compose 可用；Python venv 在 .venv（或系统 python3 可用）。
set -euo pipefail
cd "$(dirname "$0")/.."

TS="$(date +%Y%m%d-%H%M%S)"
OUT="artifacts/v9_validation/$TS"
mkdir -p "$OUT"
export V9_GATEWAY_URL="${V9_GATEWAY_URL:-http://localhost:8000}"
# 压测单 IP 请求量远超默认限流（200/10s），验证栈内放开
export RATE_LIMIT_MAX="${RATE_LIMIT_MAX:-100000}"
# 压测全程（1000 次四步验证 ~40 分钟）须长于默认 grant/session 有效期，
# 否则授权按安全语义合法过期（GRANT_REQUIRED 409）；生产保持默认短 TTL。
# TTL 生效链：AUTH_TTL(授权 ST) ≥ SESSION_CREDENTIAL_TTL(准入凭证) 封顶
# min(cred_exp, TICKET_TTL) → 三者须同步调大，仅调 TICKET_TTL 无效
export TICKET_TTL="${TICKET_TTL:-14400}"
export AUTH_TTL="${AUTH_TTL:-14400}"
export SESSION_CREDENTIAL_TTL="${SESSION_CREDENTIAL_TTL:-14400}"
export SESSION_TOKEN_TTL="${SESSION_TOKEN_TTL:-14400}"
export GW_UPSTREAM_TIMEOUT="${GW_UPSTREAM_TIMEOUT:-120}"
# 跑通模式（默认）：跳过压测，只验证单测/SDK/单S集成/3S集成(含owner宕机)/产物。
# 需压测时设 SKIP_LOAD=0（100会话/1000调用，1S vs 3S，约 1 小时）。
SKIP_LOAD="${SKIP_LOAD:-1}"
PY="${PY:-.venv/bin/python}"; [ -x "$PY" ] || PY=python3

log() { printf '\n===== %s =====\n' "$*"; }

wait_ready() { # $1=最少健康节点数 $2=超时秒
  local need="$1" deadline=$((SECONDS + ${2:-180}))
  while (( SECONDS < deadline )); do
    local n
    n="$("$PY" -c "import json,urllib.request as u;print(json.load(u.urlopen('$V9_GATEWAY_URL/readyz',timeout=4)).get('healthy_nodes',0))" 2>/dev/null || echo 0)"
    [ "${n:-0}" -ge "$need" ] && { echo "ready: healthy_nodes=$n"; return 0; }
    sleep 3
  done
  echo "timeout waiting healthy_nodes>=$need" >&2; return 1
}

# 退出前抓取容器日志（压缩）便于事后诊断，再清场
trap 'docker compose logs --no-color 2>/dev/null | gzip > "$OUT/compose_logs.txt.gz"; docker compose down >/dev/null 2>&1 || true' EXIT

# 传统 builder 在旧栈运行时重建易产生 tag 冲突，先清场
docker compose down --remove-orphans >/dev/null 2>&1 || true
docker rmi -f v9-platform:latest >/dev/null 2>&1 || true

log "构建并启动单 S 栈"
DOCKER_BUILDKIT=0 docker compose up -d --build --quiet-pull
wait_ready 1 240

log "单测 + SDK 测试"
"$PY" -m pytest tests/unit -q --no-header 2>&1 | tee "$OUT/03_unit_pytest.txt" | tail -2
(cd packages/client-sdk && npm test 2>&1 | tee "../../$OUT/04_sdk_tests.txt" | tail -3)

log "集成：单 S"
"$PY" -m pytest tests/integration -q --no-header \
  --junitxml="$OUT/integration_single.junit.xml" \
  2>&1 | tee "$OUT/05_integration_single.txt" | tail -3

if [ "$SKIP_LOAD" = "0" ]; then
  log "压测 1S（100 会话 / 1000 调用）"
  # SM9 纯 Python 四步验证单次 ~3s 且被安全锁串行化，低并发长超时是现实参数
  "$PY" tests/load/load_test.py --sessions 100 --calls 1000 --concurrency 6 \
    --timeout 600 --out "$OUT/07_load_1s.json" | tee "$OUT/07_load_1s.txt" | tail -5
else
  log "跳过压测 1S（跑通模式 SKIP_LOAD=1）"
fi

log "扩容到 3 S 并等待健康"
docker compose up -d --scale s-node=3 --quiet-pull
wait_ready 3 240

log "集成：3 S（含 owner 宕机场景）"
V9_INTEG_KILL=1 "$PY" -m pytest tests/integration -q --no-header \
  --junitxml="$OUT/integration_multi.junit.xml" \
  2>&1 | tee "$OUT/06_integration_multi.txt" | tail -3

if [ "$SKIP_LOAD" = "0" ]; then
  log "压测 3S（100 会话 / 1000 调用）"
  "$PY" tests/load/load_test.py --sessions 100 --calls 1000 --concurrency 6 \
    --timeout 600 --out "$OUT/08_load_3s.json" | tee "$OUT/08_load_3s.txt" | tail -5
else
  log "跳过压测 3S（跑通模式 SKIP_LOAD=1）"
fi

log "收集环境/拓扑/审计样本产物"
cat > "$OUT/11_known_limitations.md" <<'MD'
# 已知限制（验证时点快照）
1. SimulatedBioTEE / P2P 准入为接口级模拟，非真实 TEE/NAT。
2. core rand_bytes 为固定 SEED 确定性派生（V8 可复现设计）：
   simulated 模式下 ticket_id 等标识跨进程可复现，生产必须换 os.urandom。
3. 容器内网明文 HTTP，TLS 由部署方在 LB/Ingress 终结。
4. 默认镜像为 simulated 最小运行时面；image 生物模式需额外模型与依赖。
5. Gateway 限流按客户端 IP，经 NAT/LB 后多客户端共享阈值。
6. 性能特征（验证机实测）：SM9 纯 Python 实现下单次 bootstrap 全链 ~6.5s、
   单次 MCP tools/call（双票据签发+四步验证，每次调用均为完整 AP 交换，
   票据不复用）~3.3s，且核心安全操作经 _sec_lock 串行化——吞吐受限是
   密码学计算成本所致，压测采用低并发(6)+长超时(600s)的现实参数。
7. 长时压测须同步调大 AUTH_TTL / SESSION_CREDENTIAL_TTL / TICKET_TTL /
   SESSION_TOKEN_TTL（见脚本头部注释），否则授权链按安全语义合法过期。
详见 docs/SECURITY_MODEL.md 第 6 节。
MD
"$PY" scripts/collect_artifacts.py --out-dir "$OUT"

log "生成 manifest"
"$PY" - "$OUT" <<'PYEOF'
import hashlib, json, os, sys, time
out = sys.argv[1]
entries = {}
for name in sorted(os.listdir(out)):
    p = os.path.join(out, name)
    if os.path.isfile(p):
        h = hashlib.sha256(open(p, "rb").read()).hexdigest()
        entries[name] = {"sha256": h[:16], "bytes": os.path.getsize(p)}
manifest = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "validation_id": os.path.basename(out), "files": entries}
with open(os.path.join(out, "01_manifest.json"), "w", encoding="utf-8") as f:
    json.dump(manifest, f, ensure_ascii=False, indent=2)
print(json.dumps(manifest, ensure_ascii=False, indent=2))
PYEOF

log "停栈（保留卷）"
docker compose down
rm -f "$OUT"/integration_*.junit.xml   # 只提交摘要，不提交大文件
log "完成 → $OUT"
ls -la "$OUT"
