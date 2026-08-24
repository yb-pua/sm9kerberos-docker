/** V9 Reference Web Client —— 完全通过 @v9/client-sdk 调用后端。
 *  本文件不导入任何 S 端安全核心（SM9/BioKey/DID/票据验证均在服务端）；
 *  仅保存非敏感会话摘要与短期会话令牌（sessionStorage，按标签页隔离）。 */

import {
  V9Client, WebStorageSessionStorage,
  FixtureBioAdapter, ImagePickBioAdapter, SdkError,
} from "./sdk/index.js";

const $ = (id) => document.getElementById(id);
const show = (id, obj) => { $(id).textContent = typeof obj === "string" ? obj : JSON.stringify(obj, null, 2); };

/* ------------------------------------------------------------------ */
/* 输出脱敏：任何 token/secret/私钥类字段一律掩码，不渲染完整内部票据。 */
/* ------------------------------------------------------------------ */
function redact(obj) {
  const clone = JSON.parse(JSON.stringify(obj ?? null));
  const walk = (o) => {
    if (!o || typeof o !== "object") return;
    for (const k of Object.keys(o)) {
      if (/token|secret|private|key_hash|sigma|biometric/i.test(k)) o[k] = "***";
      else walk(o[k]);
    }
  };
  walk(clone);
  return clone;
}

function fmtErr(e) {
  if (e instanceof SdkError) {
    return `✗ [${e.code}] ${e.message}\n  stage=${e.stage} trace=${e.traceId} retryable=${e.retryable}`;
  }
  return `✗ ${e.message ?? String(e)}`;
}

/* ------------------------------------------------------------------ */
/* 会话槽位：A/B 相互隔离；sessionStorage 按浏览器标签页隔离。          */
/* ------------------------------------------------------------------ */
function prefixedStorage(prefix) {
  return {
    getItem: (k) => sessionStorage.getItem(prefix + k),
    setItem: (k, v) => sessionStorage.setItem(prefix + k, v),
    removeItem: (k) => sessionStorage.removeItem(prefix + k),
  };
}

let gwBase = "";
const slots = { A: null, B: null };   // slot -> V9Client
const slotBase = { A: "", B: "" };    // 各槽位构建时的 Gateway 地址

function bioAdapter() {
  if (document.querySelector("input[name=bio-mode]:checked").value === "image") {
    return new ImagePickBioAdapter(async () => {
      const files = [...$("img-input").files];
      if (!files.length) throw new Error("请先选择 1~5 张图片");
      return Promise.all(files.map(fileToB64));
    });
  }
  return new FixtureBioAdapter($("fixture-id").value.trim() || "subject-001");
}

function fileToB64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result).replace(/^data:[^;]+;base64,/, ""));
    r.onerror = () => reject(new Error(`read ${file.name} failed`));
    r.readAsDataURL(file);
  });
}

function makeClient(slot) {
  return new V9Client({
    baseUrl: gwBase,
    storage: new WebStorageSessionStorage(prefixedStorage(`v9.refc.${slot}.`)),
    bio: bioAdapter(),
    userId: `refc-${slot.toLowerCase()}`,
  });
}

function activeClient() {
  const s = $("slot").value;
  if (!slots[s] || slotBase[s] !== gwBase) {
    slots[s] = makeClient(s);
    slotBase[s] = gwBase;
  }
  return slots[s];
}

async function restoreActive() {
  const c = activeClient();
  await c.restoreSession();
  refreshHeader();
}

function refreshHeader(traceId) {
  const c = activeClient();
  $("hdr-owner").textContent = c.ownerNode ?? "-";
  $("hdr-trace").textContent = traceId ?? "-";
}

/* ------------------------------------------------------------------ */
/* 顶栏                                                                 */
/* ------------------------------------------------------------------ */
$("gw-apply").addEventListener("click", async () => {
  gwBase = $("gw-base").value.trim().replace(/\/+$/, "");
  Object.keys(slots).forEach((s) => { slots[s] = null; });
  await checkHealth();
  await restoreActive();
});

document.querySelectorAll("nav button").forEach((b) => {
  b.addEventListener("click", () => {
    document.querySelectorAll("nav button").forEach((x) => x.classList.toggle("on", x === b));
    document.querySelectorAll(".tab").forEach((t) =>
      t.classList.toggle("on", t.id === "tab-" + b.dataset.tab));
    if (b.dataset.tab === "system") void probeConn();
  });
});

document.querySelectorAll("input[name=bio-mode]").forEach((r) => {
  r.addEventListener("change", () => {
    const image = r.value === "image" && r.checked;
    $("img-input").disabled = !image;
  });
});

$("slot").addEventListener("change", () => void restoreActive());

async function probeConn() {
  try {
    const res = await fetch((gwBase || "") + "/healthz", { method: "GET" });
    const j = await res.json();
    markConn(j?.ok === true ? "ok" : "err",
      j?.ok === true ? `已连接${j.node_id ? " · " + j.node_id : ""}` : "异常");
  } catch {
    markConn("err", "不可达");
  }
}
async function checkHealth() { await probeConn(); }
function markConn(cls, text) { $("conn-state").className = "pill " + cls; $("conn-state").textContent = text; }

/* ------------------------------------------------------------------ */
/* Tab：系统                                                            */
/* ------------------------------------------------------------------ */
document.querySelectorAll("[data-sys]").forEach((b) => {
  b.addEventListener("click", async () => {
    const kind = b.dataset.sys;
    try {
      let out;
      if (kind === "healthz" || kind === "readyz") {
        const res = await fetch((gwBase || "") + "/" + kind);
        out = await res.json();
      } else {
        out = await activeClient()[kind === "metrics-summary" ? "metricsSummary" : kind]();
      }
      const el2 = $("sys-out");
      el2.className = "out ok";
      show("sys-out", redact(out));
      if (kind === "nodes" || kind === "topology") refreshHeader();
    } catch (e) {
      $("sys-out").className = "out err";
      show("sys-out", fmtErr(e));
    }
  });
});

/* ------------------------------------------------------------------ */
/* Tab：Bootstrap                                                       */
/* ------------------------------------------------------------------ */
$("btn-bootstrap").addEventListener("click", async () => {
  const btn = $("btn-bootstrap");
  btn.disabled = true;
  try {
    const c = activeClient();
    // image 模式走显式 images_b64；fixture 模式走 bootstrapWithAdapter
    let result;
    if (bioAdapter().mode() === "image") {
      result = await c.bootstrap({ imagesB64: await bioAdapter().capture().then((x) => x.images_b64) });
    } else {
      result = await c.bootstrapWithAdapter();
    }
    $("boot-out").className = "out ok";
    show("boot-out", redact(result.steps));
    renderSummary(result.summary);
    refreshHeader(result.summary.trace_id);
  } catch (e) {
    $("boot-out").className = "out err";
    show("boot-out", fmtErr(e));
  } finally { btn.disabled = false; }
});

function renderSummary(s) {
  const rows = [
    ["session_id", s.session_id], ["owner_node", s.owner_node],
    ["user_did", s.user_did], ["agent_did", s.agent_did],
    ["admission_id", s.admission_id], ["vaddr(模拟)", s.vaddr],
    ["parent_ticket", s.parent_ticket_id], ["mcp grant", s.grant_id],
    ["trace_id", s.trace_id],
  ];
  $("boot-summary").innerHTML =
    rows.map(([k, v]) => `<tr><td>${k}</td><td>${String(v ?? "-")}</td></tr>`).join("");
}

$("btn-logout").addEventListener("click", async () => {
  try { await activeClient().logout(); } catch { /* 忽略 */ }
  $("boot-out").textContent = "已清除本槽位会话。";
  $("boot-summary").innerHTML = "";
  refreshHeader();
});

/* ------------------------------------------------------------------ */
/* Tab：分步调试                                                        */
/* ------------------------------------------------------------------ */
const STEP_FNS = {
  createSession: (c) => c.createSession($("fixture-id").value.trim()),
  enrollBiometric: (c) => c.enrollBiometric(),
  verifyBiometric: (c) => c.verifyBiometric(),
  registerDevice: (c) => c.registerDevice(),
  requestNetworkAdmission: (c) => c.requestNetworkAdmission(),
  requestMcpGrant: (c) => c.requestMcpGrant(),
};
const stepLog = [];
function logStep(name, ok, data) {
  stepLog.push(`== ${name} ${ok ? "OK" : "FAIL"} ==\n` +
    (ok ? JSON.stringify(redact(data), null, 2) : fmtErr(data)));
  $("step-log").textContent = stepLog.join("\n\n");
  $("step-log").scrollTop = $("step-log").scrollHeight;
}
document.querySelectorAll("[data-step]").forEach((b) => {
  b.addEventListener("click", async () => {
    const name = b.dataset.step;
    try {
      const r = await STEP_FNS[name](activeClient());
      logStep(name, true, r);
      refreshHeader();
    } catch (e) { logStep(name, false, e); }
  });
});
$("step-clear").addEventListener("click", () => { stepLog.length = 0; $("step-log").textContent = "// 分步执行日志"; });

/* ------------------------------------------------------------------ */
/* Tab：MCP                                                             */
/* ------------------------------------------------------------------ */
$("mcp-init").addEventListener("click", async () => {
  try {
    const c = activeClient();
    await c.initializeMcp();
    const tools = await c.listTools();
    $("mcp-tools").innerHTML =
      tools.map((t) => `<li data-tool="${t.name}">${t.name}</li>`).join("");
    document.querySelectorAll("#mcp-tools li").forEach((li) => {
      li.addEventListener("click", () => {
        $("mcp-tool").value = li.dataset.tool;
        $("mcp-args").value = JSON.stringify(
          tools.find((t) => t.name === li.dataset.tool)?.input_schema_example ?? {}, null, 2);
      });
    });
    $("mcp-out").className = "out ok";
    show("mcp-out", { initialized: true, tools: tools.map((t) => t.name) });
    refreshHeader();
  } catch (e) {
    $("mcp-out").className = "out err";
    show("mcp-out", fmtErr(e));
  }
});

$("mcp-call").addEventListener("click", async () => {
  try {
    let args = {};
    const raw = $("mcp-args").value.trim();
    if (raw) args = JSON.parse(raw);
    const r = await activeClient().callTool($("mcp-tool").value.trim(), args);
    $("mcp-out").className = "out ok";
    show("mcp-out", redact(r));
    refreshHeader(r.meta?.trace_id);
    // 记录最近票据，供审计页使用
    if (r.meta?.ticket_id) $("audit-ticket").placeholder = r.meta.ticket_id;
  } catch (e) {
    $("mcp-out").className = "out err";
    show("mcp-out", fmtErr(e));
  }
});

/* ------------------------------------------------------------------ */
/* Tab：审计                                                            */
/* ------------------------------------------------------------------ */
$("audit-chain").addEventListener("click", async () => {
  try {
    const tid = $("audit-ticket").value.trim();
    const r = await activeClient().getAuditChain(tid || undefined);
    $("audit-out").className = "out ok";
    show("audit-out", redact(r));
  } catch (e) {
    $("audit-out").className = "out err";
    show("audit-out", fmtErr(e));
  }
});
$("audit-events").addEventListener("click", async () => {
  try {
    const sid = $("audit-session").value.trim();
    const lim = parseInt($("audit-limit").value || "50", 10);
    const r = await activeClient().auditEvents({ sessionId: sid || undefined, limit: lim });
    $("audit-out").className = "out ok";
    show("audit-out", redact(r));
  } catch (e) {
    $("audit-out").className = "out err";
    show("audit-out", fmtErr(e));
  }
});

/* 启动：探测连接并恢复本地会话 */
void probeConn();
void restoreActive();
