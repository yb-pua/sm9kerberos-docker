# @v9/client-sdk

V9 安全服务平台客户端 SDK —— 供 V10 各终端前端复用。

**零运行时依赖**；不绑定 React、浏览器 DOM 或任何具体终端。终端差异全部
通过注入适配器解决：

| 抽象 | 用途 | 默认实现 |
| --- | --- | --- |
| `FetchTransport` / 自定义 `FetchLike` | HTTP + MCP JSON-RPC 传输 | `globalThis.fetch` |
| `SessionStorage` | 会话态持久化 | `MemorySessionStorage`（每实例独立 → 天然多会话隔离）；Web 端可用 `WebStorageSessionStorage(localStorage)` |
| `DeviceAdapter` | 最小化设备信息 | `DefaultDeviceAdapter`（随机设备 ID 本地持久化，不采集隐私字段） |
| `BiometricInputAdapter` | 生物输入采集 | `FixtureBioAdapter`（simulated）/ `ImagePickBioAdapter`（image，picker 注入） |

SDK 只保存非敏感会话摘要与短期会话令牌；SM9、BioKey、DID 私钥、票据验证
等安全核心全部在 S 端完成。

## 构建

```bash
cd packages/client-sdk
npm install          # 仅安装 typescript（devDependency）
npm run build        # 输出到 dist/
node --test tests/   # 运行 SDK 测试
```

## 最小使用示例

```ts
import {
  V9Client, MemorySessionStorage, DefaultDeviceAdapter,
  FixtureBioAdapter,
} from "@v9/client-sdk";

const client = new V9Client({
  baseUrl: "http://localhost:8000",            // Gateway 地址
  storage: new MemorySessionStorage(),
  device: new DefaultDeviceAdapter(),
  bio: new FixtureBioAdapter("demo-subject"),  // simulated 模式
});

// 一键：生物门控 → user_did → agent_did → ST 准入 → Session Credential → MCP grant
const boot = await client.bootstrapWithAdapter();
console.log("owner:", client.ownerNode, "userDid:", client.userDid);

// MCP
await client.initializeMcp();
console.log(await client.listTools());
const r = await client.callTool("protected.echo", { msg: "hello" });
console.log(r.meta?.ticket_id, r.meta?.audit_chain_scope);

// 审计链
console.log(await client.getAuditChain());

// 登出
await client.logout();
```

### 分步 API（论文演示/调试用）

```ts
await client.createSession();                 // POST /api/v1/sessions
await client.createChallenge();               // POST /api/v1/auth/challenges
await client.enrollBiometric();               // POST /api/v1/biometric/enroll
await client.verifyBiometric();               // POST /api/v1/auth/verify
await client.registerDevice();                // POST /api/v1/devices/register
await client.requestNetworkAdmission();       // POST /api/v1/network/admissions
await client.requestMcpGrant(["system.status"]); // POST /api/v1/mcp/grants
```

## 各终端接入要点（详见 docs/V10_FRONTEND_GUIDE.md）

- **Web**：`new FetchTransport(baseUrl)` 即可；storage 用
  `new WebStorageSessionStorage(localStorage)`。
- **微信小程序**：用 `wx.request` 包装一个约 40 行的 `FetchLike`
  （返回 `{ ok, status, json() }`），其余代码完全一致。
- **Android/Desktop/CLI**：注入基于 OkHttp / libcurl / Node http 的
  `FetchLike`；生物适配器接相机或文件选择。
- **tools/call 不自动重试**：票据单次使用，重试会被重放防护拒绝；
  其余幂等请求（GET 或带 Idempotency-Key 的 POST）支持有限自动重试。
- 错误统一抛 `SdkError`（`code/stage/traceId/retryable/status`）；
  `isSessionExpired` 为 true 时应清除本地态并重新 bootstrap；
  `isOwnerUnavailable` 为 true 时提示用户稍后重新认证（owner 节点不可用，
  服务端不会伪造迁移）。
