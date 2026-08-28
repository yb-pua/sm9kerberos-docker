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
