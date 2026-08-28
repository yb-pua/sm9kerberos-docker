# V9 论文实验

本目录提供可重复执行的论文验证脚本。默认通过
`scripts/run_validation.sh` 统一编排，结果写入带时间戳的
`artifacts/v9_validation/<validation-id>/`。

## 实验与可支撑结论

- `run_api_matrix.py`：经 Gateway 验证人员认证、节点准入、隧道前置条件、
  Human/Agent 约束、三级数据策略与重要/核心数据追加票据等端到端行为。
- `run_crypto_negative_matrix.py`：直接使用实际密码组件验证票据密文/MAC/签名
  篡改、过期、服务错配、主体错配和重放拒绝，不通过调试接口伪造内部状态。
- `run_p2p_udp_bench.py`：两个独立 UDP socket 经内核网络栈交换 ST_net、
  SM9 协商参数和 SM4/HMAC-SM3 帧，输出 30 次原始样本及异常用例。
- `run_perf_bench.py`：经 Docker Gateway 采集各机制阶段的原始耗时和统计量；
  C14 使用同序号样本的配对差值，C15 明确是 replay 候选计划的本地策略裁决，
  不作为真实大模型推理延迟。

## 结论边界

这些实验能够说明所实现安全链路的功能可行性、异常拒绝能力和验证环境中的
性能开销。双 UDP 端点实验不是实际 TUN 设备测试，不证明公网 NAT 穿透能力，
也不代表生产 VPN 吞吐；replay 规划实验不用于评价大模型推理质量。论文引用
数据时应同时给出重复次数、实现方式、部署拓扑和上述边界。

## 快速执行

```bash
SKIP_LOAD=1 SKIP_PERF=0 bash scripts/run_validation.sh
```

如需运行耗时较长的 1S/3S 压测，可显式设置 `SKIP_LOAD=0`。正式论文数据不应
混用不同验证批次；选定批次后应引用该目录中的 `01_manifest.json` 校验产物。
