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
PROJECT="${COMPOSE_PROJECT_NAME:-paper-mvp}"
DC=(docker compose -p "$PROJECT")
export DEMO_BOOTSTRAP_ENABLED=1
export SECURITY_PROFILE="${SECURITY_PROFILE:-paper}"
export CRYPTO_RANDOM_MODE="${CRYPTO_RANDOM_MODE:-secure}"
export REQUIRE_REAL_CRYPTO="${REQUIRE_REAL_CRYPTO:-1}"
export HUMAN_CLEARANCE_POLICY_JSON="${HUMAN_CLEARANCE_POLICY_JSON:-{\"paper-important\":\"important\",\"paper-core\":\"core\"}}"
# 论文矩阵含 LLM 越权拒绝场景（B20），用确定性回放模式不接触真实模型
export LLM_MODE="${LLM_MODE:-replay}"
# 压测单 IP 请求量远超默认限流（200/10s），验证栈内放开
export RATE_LIMIT_MAX="${RATE_LIMIT_MAX:-100000}"
# 压测全程（1000 次四步验证 ~40 分钟）须长于默认 grant/session 有效期，
# 否则授权按安全语义合法过期（GRANT_REQUIRED 409）；生产保持默认短 TTL。
# TTL 生效链：AUTH_TTL(授权 ST) ≥ SESSION_CREDENTIAL_TTL(准入凭证) 封顶
# min(cred_exp, TICKET_TTL)，且 Human 任务授权 TASK_AUTH_TTL 也封顶 grant；
# 四者须同步调大，仅调 TICKET_TTL 无效。此外 warrant 委托书 PROXY_WARRANT_TTL
# 必须 ≥ SESSION_CREDENTIAL_TTL，否则长会话凭证会被过期 warrant 连累判失效。
export TICKET_TTL="${TICKET_TTL:-14400}"
export AUTH_TTL="${AUTH_TTL:-14400}"
export SESSION_CREDENTIAL_TTL="${SESSION_CREDENTIAL_TTL:-14400}"
export TASK_AUTH_TTL="${TASK_AUTH_TTL:-14400}"
export PROXY_WARRANT_TTL="${PROXY_WARRANT_TTL:-14400}"
export SESSION_TOKEN_TTL="${SESSION_TOKEN_TTL:-14400}"
export GW_UPSTREAM_TIMEOUT="${GW_UPSTREAM_TIMEOUT:-120}"
# 跑通模式（默认）：跳过压测，只验证单测/SDK/单S集成/3S集成(含owner宕机)/产物。
# 需压测时设 SKIP_LOAD=0（100会话/1000调用，1S vs 3S，约 1 小时）。
SKIP_LOAD="${SKIP_LOAD:-1}"
# 性能数据采集（预热3+重复30次，约 15 分钟）；SKIP_PERF=1 可跳过
SKIP_PERF="${SKIP_PERF:-0}"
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

# 异常退出时抓取容器日志并清场。正常路径会在 manifest 生成前显式完成，
# 使日志本身也进入产物哈希清单。
CLEANED=0
cleanup() {
  if [ "$CLEANED" = "0" ]; then
    "${DC[@]}" logs --no-color 2>/dev/null | gzip > "$OUT/compose_logs.txt.gz" || true
    "${DC[@]}" down >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# 只清理本次隔离项目的旧容器；保留卷与其他项目镜像。
"${DC[@]}" down --remove-orphans >/dev/null 2>&1 || true
# 传统 builder 对 s-node/gateway 共享 v9-platform:latest 并行构建存在 tag
# 冲突（AlreadyExists）；精确删除本项目构建产物镜像即可规避，非 docker
# system prune，不影响其他项目镜像与缓存。
docker rmi -f v9-platform:latest >/dev/null 2>&1 || true

log "构建并启动单 S 栈"
DOCKER_BUILDKIT=0 "${DC[@]}" up -d --build --quiet-pull
wait_ready 1 240

log "单测 + SDK 测试"
"$PY" -m pytest tests/unit -q --no-header 2>&1 | tee "$OUT/03_unit_pytest.txt" | tail -2
(cd packages/client-sdk && npm test 2>&1 | tee "../../$OUT/04_sdk_tests.txt" | tail -3)

log "集成：单 S"
"$PY" -m pytest tests/integration -q --no-header \
  --junitxml="$OUT/integration_single.junit.xml" \
  2>&1 | tee "$OUT/05_integration_single.txt" | tail -3

log "论文安全与分级授权矩阵（经 Gateway 实跑，退出码反映是否全符合预期）"
"$PY" experiments/paper_v9/run_api_matrix.py \
  --gateway "$V9_GATEWAY_URL" \
  --out "$OUT/paper_api_matrix" | tee "$OUT/10_paper_matrix.txt" | tail -3

log "密码学与票据异常矩阵（组件级真实算法验证）"
"$PY" experiments/paper_v9/run_crypto_negative_matrix.py \
  --out "$OUT/crypto_negative_matrix" --require-real \
  | tee "$OUT/10_crypto_negative_matrix.txt" | tail -3

log "双UDP端点P2P协议实验（票据准入、SM9协商、加密帧与负向用例）"
"$PY" experiments/paper_v9/run_p2p_udp_bench.py \
  --out "$OUT/p2p_udp_bench" --warmup 3 --repeat 30 --require-real \
  | tee "$OUT/10_p2p_udp_bench.txt" | tail -3

if [ "$SKIP_PERF" = "0" ]; then
  log "性能数据采集（预热+30次重复，各安全阶段耗时）"
  "$PY" experiments/paper_v9/run_perf_bench.py \
    --gateway "$V9_GATEWAY_URL" \
    --out "$OUT/paper_perf_bench" | tee "$OUT/10_perf_bench.txt" | tail -3
else
  log "跳过性能数据采集（SKIP_PERF=1）"
fi

if [ "$SKIP_LOAD" = "0" ]; then
  log "压测 1S（100 会话 / 1000 调用）"
  # SM9 纯 Python 四步验证单次 ~3s 且被安全锁串行化，低并发长超时是现实参数
  "$PY" tests/load/load_test.py --sessions 100 --calls 1000 --concurrency 6 \
    --timeout 600 --out "$OUT/07_load_1s.json" | tee "$OUT/07_load_1s.txt" | tail -5
else
  log "跳过压测 1S（跑通模式 SKIP_LOAD=1）"
fi

log "扩容到 3 S 并等待健康"
"${DC[@]}" up -d --scale s-node=3 --quiet-pull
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
1. SimulatedBioTEE 为软件模拟，非真实 TEE。P2P 数据面已通过单机两个独立
   UDP 端点验证票据准入、SM9 协商和加密帧传输，但不等同于真实 TUN 设备、
   跨公网 NAT 穿透或生产级 VPN 吞吐。
2. CRYPTO_RANDOM_MODE 默认 secure（os.urandom 熵源）；仅显式设为
   deterministic 才用固定 SEED（仅测试向量，生产禁用）。
3. 容器内网明文 HTTP，TLS 由部署方在 LB/Ingress 终结。
4. 默认镜像为 simulated 最小运行时面；image 生物模式需额外模型与依赖。
5. Gateway 限流按客户端 IP，经 NAT/LB 后多客户端共享阈值。
6. 性能特征（验证机实测）：SM9 纯 Python 实现下，单次 MCP tools/call
   新签网络票据并完成四步 AP 交换（重要/核心数据再追加数据票据，票据
   不复用）——一般 ~1.5s、重要 ~1.8s、核心 ~1.85s；核心安全操作经
   _sec_lock 串行化，吞吐受密码学计算成本约束。
7. 长时压测须同步调大 AUTH_TTL / SESSION_CREDENTIAL_TTL / TICKET_TTL /
   TASK_AUTH_TTL / PROXY_WARRANT_TTL / SESSION_TOKEN_TTL（见脚本头部注释），
   否则授权链按安全语义合法过期。
详见 docs/SECURITY_MODEL.md 第 6 节。
MD
"$PY" scripts/collect_artifacts.py --out-dir "$OUT"

log "停栈并固化诊断日志"
"${DC[@]}" logs --no-color 2>/dev/null | gzip > "$OUT/compose_logs.txt.gz" || true
"${DC[@]}" down
CLEANED=1
rm -f "$OUT"/integration_*.junit.xml   # 只保留简洁测试摘要

log "生成 manifest"
"$PY" scripts/generate_artifact_manifest.py --out-dir "$OUT"

log "完成 → $OUT"
ls -la "$OUT"
