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
