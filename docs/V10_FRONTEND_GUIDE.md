# V10 前端接入指南（Client SDK）

V10 的各终端前端（Web / 桌面 / 移动 H5）统一通过
`packages/client-sdk` 调用 V9 平台。SDK **零运行时依赖**，不绑定 React、
DOM 或任何具体终端；差异全部通过四个注入点解决。

## 1. 安装与构建

```bash
cd packages/client-sdk
npm install && npm run build     # dist/ 产物即引入目标（不进 git，构建期生成）
```

浏览器直连 `<script type="module">` 或打包器 import 均可：

```ts
import { V9Client, FetchTransport, WebStorageSessionStorage,
         DefaultDeviceAdapter, FixtureBioAdapter } from "@v9/client-sdk";
```

## 2. 实例化（四接口注入）

```ts
const client = new V9Client({
  transport: new FetchTransport("https://gw.example.com"), // FetchLike 可替换（小程序 request 等）
  storage: new WebStorageSessionStorage(localStorage),      // 或 MemorySessionStorage
  device: new DefaultDeviceAdapter(),                       // 最小设备信息，无隐私采集
  bio: new FixtureBioAdapter("subject-01"),                 // 或 ImagePickBioAdapter(picker)
});
```

| 注入点 | 默认实现 | V10 替换场景 |
|---|---|---|
| `FetchLike` | `globalThis.fetch` | 小程序/Node 端自定义请求函数 |
| `SessionStorage` | Memory（实例内隔离） | Web 用 localStorage；多账号同页用前缀包装 |
| `DeviceAdapter` | 随机设备 ID 本地持久化 | 需要接入厂商设备信息的端 |
| `BiometricInputAdapter` | fixture / image picker | 接入真实摄像头/TEE 采集 |

## 3. 标准调用序列

```ts
// ① 引导：一次性完成 生物注册+验证 → 设备 DID → 准入 → ST → grant → token
const boot = await client.bootstrap({ userId: "alice", subjectId: "subject-01" });

// ② MCP：initialize 序列（SDK 维护状态）
await client.mcpInitialize();
const tools = await client.mcpListTools();

// ③ 工具调用：返回体含双票据 meta
const r = await client.mcpCall("protected.echo", { message: "hi" });
r.meta.ticket_id;    // ← 本次调用的 st_data 票据
r.meta.owner_node;   // ← 服务该会话的 S Node

// ④ 审计链校验（自动使用最近一次 ticket_id）
const chain = await client.getAuditChain();
chain.chain.intact;  // true

// ⑤ 会话恢复/注销
await client.restore();     // 从 storage 恢复摘要并探活
await client.logout();
```

## 4. 错误处理与重试

- 所有错误抛 `SdkError`（`code/message/status/retryable/stage/traceId`）；
- `err.isSessionExpired` → SDK 已清空本地会话态，引导重新 bootstrap；
- `err.isOwnerUnavailable`（SESSION_OWNER_UNAVAILABLE, 503）→ 提示用户稍后重试或重建会话；
- 重试规则（SDK 内建，勿在前端重复实现）：GET 可重试；POST 仅带
  Idempotency-Key 可重试；**tools/call 永不自动重试**（票据单次使用）。

## 5. 多标签页 / 多账号隔离

每个 `V9Client` 实例的 MemorySessionStorage 天然隔离。若多个标签页共享
localStorage，用前缀包装避免互踩（reference-client/main.js 有现成实现）：

```ts
storage: prefixedStorage(`v9.${slot}.`)   // 见 reference-client/main.js
```

## 6. 网络形态建议

- **同源反代**（推荐，reference-client 即此方案）：前端 nginx 把 `/api`、
  `/mcp`、`/healthz` 反代到 gateway:8000，彻底消除跨域；
- **跨域直连**：Gateway 已开 CORS（含 OPTIONS 预检、Expose
  X-Request-ID/X-Trace-ID/X-Error-Code），V10 前端可独立域名部署。

## 7. 安全红线（前端侧）

1. **禁止**在前端导入任何 `core/` 安全核心——SDK 是唯一合法通道；
2. 不落盘生物原图（ImagePickBioAdapter 仅在内存转 base64 上送）；
3. 渲染任何响应时对 `token/private/key_hash/sigma/biometric` 类字段脱敏
   （reference-client 的 `redact()` 可复用）；
4. session_token 是短期凭证，只存 sessionStorage/localStorage，
   不写入 cookie 域属性之外的位置，更不得入 URL。
