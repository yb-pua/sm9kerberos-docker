/** SDK 单元测试（node:test）：Transport 注入 / 存储 / bootstrap / MCP /
 *  超时 / 重试规则 / 错误解析 / trace 传播。运行：npm test */

import test from "node:test";
import assert from "node:assert/strict";

import {
  V9Client, MemorySessionStorage, WebStorageSessionStorage,
  FetchTransport, FixtureBioAdapter, SdkError,
} from "../dist/index.js";

/** 可编程 fake fetch：记录每次调用并按 handler 返回。 */
function makeFetch(handler) {
  const calls = [];
  const impl = async (url, init = {}) => {
    const u = new URL(url);
    const method = (init.method || "GET").toUpperCase();
    let body;
    try { body = init.body ? JSON.parse(init.body) : undefined; } catch { body = null; }
    calls.push({ method, path: u.pathname, body, headers: init.headers ?? {} });
    const r = handler({ method, path: u.pathname, body, headers: init.headers ?? {}, index: calls.length - 1 });
    if (r instanceof Promise) return r;
    return { ok: r.status < 400, status: r.status, json: async () => r.json };
  };
  impl.calls = calls;
  return impl;
}

function bootJson(sid) {
  return {
    ok: true,
    steps: [{ step: "biometric.enroll", ok: true }, { step: "auth.verify", ok: true },
      { step: "devices.register", ok: true }, { step: "network.admission", ok: true },
      { step: "mcp.grant", ok: true }],
    session_token: `tok-${sid}`,
    token_type: "Bearer",
    expires_in: 3600,
    summary: {
      session_id: sid, trace_id: "t-x", owner_node: "nodeA",
      user_did: "didsm9:user:a", agent_did: "didsm9:dev:b",
      admission_id: "adm-1", vaddr: "10.200.0.1",
      parent_ticket_id: "pt-1", grant_id: "g-1",
    },
    session_id: sid,
  };
}

const ERR_503 = { status: 503, json: { ok: false, error: { code: "NODE_UNAVAILABLE", message: "", stage: "", trace_id: "t", retryable: true, details: {} } } };

test("MemorySessionStorage roundtrip", async () => {
  const s = new MemorySessionStorage();
  assert.equal(await s.get(), undefined);
  await s.set({ sessionId: "s1" });
  assert.equal((await s.get()).sessionId, "s1");
  await s.remove();
  assert.equal(await s.get(), undefined);
});

test("WebStorageSessionStorage works over StorageLike", async () => {
  const backing = new Map();
  const like = {
    getItem: (k) => (backing.has(k) ? backing.get(k) : null),
    setItem: (k, v) => backing.set(k, v),
    removeItem: (k) => backing.delete(k),
  };
  const s = new WebStorageSessionStorage(like);
  await s.set({ sessionId: "s2", ownerNode: "n1" });
  assert.equal(backing.size, 1);
  assert.equal((await s.get()).ownerNode, "n1");
});

test("bootstrap stores session and propagates bearer token + trace id", async () => {
  const fetchImpl = makeFetch(({ path }) => {
    if (path === "/api/v1/flows/bootstrap") {
      return { status: 200, json: bootJson("sb-1") };
    }
    if (path === "/api/v1/system/nodes") {
      return { status: 200, json: { nodes: [{ node_id: "nodeA" }] } };
    }
    return { status: 404, json: { ok: false, error: { code: "NOT_FOUND", message: "no route", stage: "", trace_id: "t-", retryable: false, details: {} } } };
  });
  const client = new V9Client({
    baseUrl: "http://gw.test",
    storage: new MemorySessionStorage(),
    bio: new FixtureBioAdapter("subj"),
    userId: "tester",
  });
  // 注入 fake transport（模拟终端注入自定义 FetchLike）
  client.transport = new FetchTransport("http://gw.test", fetchImpl);

  const boot = await client.bootstrap({ fixtureSubjectId: "subj" });
  assert.equal(boot.summary.owner_node, "nodeA");
  assert.equal(client.sessionId, "sb-1");
  assert.equal(client.authenticated, true);
  // 本地态已持久化到 storage
  const stored = await client.storage.get();
  assert.equal(stored.sessionToken, "tok-sb-1");

  // bootstrap 后请求自动带 Bearer 与 x-request-id（t- 前缀）
  await client.nodes();
  const bootCall = fetchImpl.calls[0];
  assert.equal(bootCall.headers["idempotency-key"] !== undefined, true);
  assert.match(bootCall.headers["x-request-id"], /^t-/);
  const nodesCalls = fetchImpl.calls.filter((c) => c.path === "/api/v1/system/nodes");
  assert.equal(nodesCalls.length, 1);
  assert.equal(nodesCalls[0].headers.authorization, "Bearer tok-sb-1");
  assert.equal(nodesCalls[0].headers["x-session-id"], "sb-1");
});

test("tools/list and tools/call through MCP with meta extraction", async () => {
  const fetchImpl = makeFetch(({ path, body }) => {
    if (path === "/api/v1/audit/chains/tk-9") {
      return { status: 200, json: { ok: true, ticket_id: "tk-9", events: [], chain: { intact: true } } };
    }
    if (path !== "/mcp/v1") throw new Error("unexpected " + path);
    if (body.method === "initialize") {
      return { status: 200, json: { jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2024-11-05" } } };
    }
    if (body.method === "notifications/initialized") {
      return { status: 200, json: { jsonrpc: "2.0" } };
    }
    if (body.method === "tools/list") {
      return { status: 200, json: { jsonrpc: "2.0", id: body.id, result: { tools: [{ name: "system.status" }, { name: "protected.echo" }] } } };
    }
    if (body.method === "tools/call") {
      return {
        status: 200,
        json: { jsonrpc: "2.0", id: body.id, result: { ok: true, echo: body.params.arguments, meta: { request_id: body.id, trace_id: "t-mcp", ticket_id: "tk-9", pair_id: "p-1", audit_chain_scope: "ticket:tk-9", owner_node: "nodeB" } } },
      };
    }
    throw new Error("unreachable");
  });
  const client = new V9Client({
    baseUrl: "http://gw.test",
    storage: new MemorySessionStorage(),
  });
  client.transport = new FetchTransport("http://gw.test", fetchImpl);
  // 预置本地会话态（模拟已完成 bootstrap）
  client.state = { sessionId: "s-live", sessionToken: "tok-live", ownerNode: "nodeA" };

  const tools = await client.listTools();   // 内部自动 initialize
  assert.deepEqual(tools.map((t) => t.name), ["system.status", "protected.echo"]);
  const mcpCalls = fetchImpl.calls.filter((c) => c.path === "/mcp/v1");
  assert.deepEqual(mcpCalls.map((c) => c.body.method),
    ["initialize", "notifications/initialized", "tools/list"]);

  const out = await client.callTool("protected.echo", { msg: "hi" });
  assert.equal(out.meta.ticket_id, "tk-9");
  assert.equal(out.meta.owner_node, "nodeB");
  assert.equal(client.ownerNode, "nodeB");   // meta 回写本地 owner

  // 审计链使用最近 ticket（scope 前缀剥离）
  fetchImpl.calls.length = 0;
  await client.getAuditChain();
  assert.ok(fetchImpl.calls[0].path.endsWith("/audit/chains/tk-9"));
});

test("structured error parsing keeps stable code and trace", async () => {
  const fetchImpl = makeFetch(() => ({
    status: 403,
    json: { ok: false, error: { code: "NONCE_REPLAY", message: "replay detected", stage: "mcp", trace_id: "t-r1", retryable: false, details: { nonce: "n1" } } },
  }));
  const client = new V9Client({ baseUrl: "http://gw.test", storage: new MemorySessionStorage() });
  client.transport = new FetchTransport("http://gw.test", fetchImpl);
  client.state = { sessionId: "s1", sessionToken: "tok" };
  client.mcpInitialized = true;              // 直接命中 tools/call
  await assert.rejects(
    () => client.callTool("system.status"),
    (e) => e instanceof SdkError && e.code === "NONCE_REPLAY" &&
      e.traceId === "t-r1" && e.status === 403 && !e.retryable &&
      e.details.nonce === "n1");
});

test("retry rules: GET retries with backoff; bare POST never retries", async () => {
  // GET：retries=2，前两次 503 retryable，第三次成功
  let n = 0;
  const getTp = new FetchTransport("http://gw.test", makeFetch(() => {
    n += 1;
    return n < 3 ? ERR_503 : { status: 200, json: { nodes: [] } };
  }));
  const out = await getTp.request("GET", "/api/v1/system/nodes", undefined, { retries: 2 });
  assert.equal(n, 3);
  assert.deepEqual(out, { nodes: [] });

  // POST 无 Idempotency-Key：即使 retries=3 也绝不自动重试（不可幂等）
  let p = 0;
  const postTp = new FetchTransport("http://gw.test", makeFetch(() => {
    p += 1;
    return ERR_503;
  }));
  await assert.rejects(
    () => postTp.request("POST", "/api/v1/auth/challenges", {}, { retries: 3 }),
    (e) => e instanceof SdkError && e.code === "NODE_UNAVAILABLE");
  assert.equal(p, 1);

  // POST 携带 Idempotency-Key：允许有限重试
  let k = 0;
  const idemTp = new FetchTransport("http://gw.test", makeFetch(() => {
    k += 1;
    return k < 2 ? ERR_503 : { status: 200, json: { ok: true } };
  }));
  await idemTp.request("POST", "/api/v1/devices/register", {}, { retries: 2, idempotencyKey: "idem-x" });
  assert.equal(k, 2);
});

test("timeout aborts hanging upstream", async () => {
  const hanging = async (_url, init = {}) => new Promise((_resolve, reject) => {
    const sig = init.signal;
    if (sig && typeof sig.addEventListener === "function") {
      sig.addEventListener("abort", () => reject(new Error("aborted")));
    } else {
      reject(new Error("no signal support"));
    }
  });
  const tp = new FetchTransport("http://gw.test", hanging);
  await assert.rejects(
    () => tp.request("GET", "/api/v1/system/nodes", undefined, { timeoutMs: 30 }),
    (e) => e instanceof SdkError && e.code === "NETWORK_ERROR" && e.retryable);
});

test("session expiry clears local state", async () => {
  const fetchImpl = makeFetch(() => ({
    status: 404,
    json: { ok: false, error: { code: "SESSION_NOT_FOUND", message: "gone", stage: "", trace_id: "t-e", retryable: false, details: {} } },
  }));
  const storage = new MemorySessionStorage();
  const client = new V9Client({ baseUrl: "http://gw.test", storage });
  client.transport = new FetchTransport("http://gw.test", fetchImpl);
  client.state = { sessionId: "s-gone", sessionToken: "tok-gone" };
  await storage.set({ sessionId: "s-gone" });
  await assert.rejects(() => client.nodes(), (e) => e.isSessionExpired);
  // requestNetworkAdmission 走 handleExpired：清本地态与持久化存储
  await assert.rejects(() => client.requestNetworkAdmission(),
    (e) => e.isSessionExpired);
  assert.equal(client.sessionId, undefined);
  assert.equal(await storage.get(), undefined);
});
