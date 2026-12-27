const NAV = [
  ["dashboard", "/dashboard", "总览", "grid"],
  ["audits", "/audits", "审计任务", "scan"],
  ["findings", "/findings", "发现", "bug"],
  ["reports", "/reports", "报告中心", "doc"],
  ["llm", "/llm", "AI 模型", "brain"],
  ["mcp", "/mcp", "执行节点", "plug"],
  ["caps", "/caps", "能力矩阵", "radar"],
  ["kb", "/kb", "知识库", "book"],
  ["approvals", "/approvals", "审批门", "shield"],
  ["users", "/users", "用户管理", "users"],
  ["evolution", "/evolution", "进化", "loop"],
  ["architecture", "/architecture", "架构", "layers"],
];

const STAGES = [
  ["extract", "事实"],
  ["plan", "规划"],
  ["detect", "假设"],
  ["verify", "验证"],
  ["campaign", "战役"],
  ["done", "报告"],
];

const state = {
  route: { name: "dashboard" },
  meta: {},
  list: [],
  detail: null,
  findings: [],
  approvals: [],
  reports: [],
  users: [],
  policies: [],
  roles: [],
  filter: "all",
  evolution: null,
  llm: { providers: [], routes: {}, usage: { totals: {}, rows: [] } },
  mcp: { servers: [], workers: [], tools: [] },
  kb: [],
  caps: { capabilities: [], providers: {} },
  wizard: { step: 1, source: "local", workspace: null, tree: [], paths: [], domains: ["all"], mode: "deep", budget: 180, rounds: 0, providers: [], mcp: [], mcpIDs: [], changedOnly: false, error: "" },
  showRejected: false,
  collapsed: localStorage.getItem("canglong-collapsed") === "1",
  live: false,
};

const ICONS = {
  grid: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>',
  scan: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 8V5h3M20 8V5h-3M4 16v3h3M20 16v3h-3"/><path d="M4 12h16"/></svg>',
  bug: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M8 9a4 4 0 0 1 8 0v2a4 4 0 0 1-8 0V9z"/><path d="M4 11h4M16 11h4M4 16h4M16 16h4M12 17v4"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z"/></svg>',
  layers: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 12l9 5 9-5"/><path d="M3 17l9 5 9-5"/></svg>',
  users: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M16 19v-1a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v1"/><circle cx="9.5" cy="8" r="3"/><path d="M20 19v-1a3 3 0 0 0-2.2-2.9"/><path d="M16 5.1a3 3 0 0 1 0 5.8"/></svg>',
  loop: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 12a7 7 0 0 1 12-4l2-2v6h-6l2-2a5 5 0 1 0 1 6"/></svg>',
  brain: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M9 4a3 3 0 0 0-3 3v1a3 3 0 0 0 0 5v1a3 3 0 0 0 3 3"/><path d="M15 4a3 3 0 0 1 3 3v1a3 3 0 0 1 0 5v1a3 3 0 0 1-3 3"/><path d="M12 4v16M9 8h3M12 12h3M9 16h3"/></svg>',
  plug: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M9 3v6M15 3v6M7 9h10v3a5 5 0 0 1-10 0V9z"/><path d="M12 17v4"/></svg>',
  book: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v17H6.5A2.5 2.5 0 0 0 4 22V5.5z"/><path d="M4 5.5V22M8 7h8M8 11h8"/></svg>',
  radar: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l4.5-4.5"/><line x1="3" y1="3" x2="7" y2="7"/></svg>',
  doc: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9l-6-6z"/><path d="M14 3v6h6M9 13h6M9 17h6"/></svg>',
  sun: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M19.1 4.9l-1.4 1.4M6.3 17.7l-1.4 1.4"/></svg>',
  menu: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 7h16M4 12h16M4 17h16"/></svg>',
};

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function sevText(s) {
  return { critical: "严重", high: "高", medium: "中", low: "低", info: "信息" }[s] || s || "";
}
function statusText(s) {
  return {
    confirmed: "已确认", "needs-review": "待复核", likely: "待复核", rejected: "已驳回", blocked: "已阻断",
    pending: "待处理", approved: "已签收", running: "进行中", completed: "已完成", failed: "失败", unsupported: "语言不支持", done: "已完成", refuted: "已反证",
    queued: "排队", open: "进行中", met: "已覆盖", exhausted: "已收口",
  }[s] || s || "";
}
function can(permission) {
  return (state.user?.permissions || []).includes(permission);
}
function roleText(role) {
  return { admin: "管理员", auditor: "审计员", reviewer: "复核员", viewer: "观察员" }[role] || role || "";
}
function clearanceText(c) {
  return { standard: "标准", elevated: "提升", privileged: "特权" }[c] || c || "";
}
function pct(n) { return (Number(n || 0) * 100).toFixed(1) + "%"; }

function parseHash() {
  const parts = (location.hash.replace(/^#/, "") || "/dashboard").split("/").filter(Boolean);
  if (parts[0] === "engagement" && parts[1]) {
    return { name: "engagement", id: decodeURIComponent(parts[1]), tab: parts[2] || "overview" };
  }
  return { name: parts[0] || "dashboard" };
}
function go(path) { location.hash = path; }

async function api(path, opts = {}) {
  const res = await fetch(path, { ...opts, headers: { "Content-Type": "application/json", ...(opts.headers || {}) } });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = { error: text }; }
  if (res.status === 401 && path !== "/api/login") {
    state.user = null;
    showLogin();
    const err = new Error((data && data.error) || "需要登录");
    err.status = 401;
    throw err;
  }
  if (!res.ok) {
    const err = new Error((data && data.error) || res.statusText);
    err.status = res.status;
    throw err;
  }
  return data;
}
function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.add("hidden"), 2800);
}

function renderShell() {
  document.body.classList.toggle("collapsed", state.collapsed);
  const active = state.route.name === "engagement" ? "audits" : state.route.name;
  const items = NAV.filter(([id]) => (id !== "users" || can("user:read")) && (id !== "llm" || can("llm:read")) && (id !== "mcp" || can("mcp:read")) && (id !== "kb" || can("kb:read")));
  document.getElementById("sidebar").innerHTML = `
    <div class="brand">
      <div class="mark">苍</div>
      <div class="brand-text"><span class="brand-name">苍龙</span><span class="brand-sub">CANGLONG</span></div>
    </div>
    <nav class="nav">
      ${items.map(([id, href, label, icon]) => `<button class="${active === id ? "active" : ""}" data-href="${href}">${ICONS[icon]}<span>${label}</span></button>`).join("")}
    </nav>
    <div class="side-foot">可验证审计 · ${esc(state.meta.version || "")}</div>`;
  document.getElementById("navbar").innerHTML = `
    <button class="icon-btn" id="collapse" title="折叠导航">${ICONS.menu}</button>
    <div class="crumb" id="crumb"></div>
    <div class="spacer"></div>
    <span class="who"><span class="avatar">${esc((state.user?.display_name || state.user?.username || "?").slice(0, 1))}</span>${esc(state.user?.display_name || "")} · ${esc(roleText(state.user?.role))}</span>
    <button class="btn-ghost" id="password">修改口令</button>
    <button class="btn-ghost" id="logout">退出</button>
    <button class="icon-btn" id="theme" title="切换主题">${ICONS.sun}</button>
    ${can("engagement:create") ? `<button class="btn" id="new-audit">新建审计</button>` : ""}`;
  document.querySelectorAll("#sidebar [data-href]").forEach((btn) => btn.onclick = () => {
    if (window.matchMedia("(max-width:800px)").matches) document.body.classList.remove("nav-open");
    go(btn.dataset.href);
  });
  document.getElementById("collapse").onclick = () => {
    if (window.matchMedia("(max-width:800px)").matches) {
      document.body.classList.toggle("nav-open");
      return;
    }
    state.collapsed = !state.collapsed;
    localStorage.setItem("canglong-collapsed", state.collapsed ? "1" : "0");
    renderShell();
    renderPage();
  };
  document.getElementById("theme").onclick = () => {
    const dark = !document.documentElement.classList.contains("dark");
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("canglong-theme", dark ? "dark" : "light");
  };
  document.getElementById("logout").onclick = logout;
  document.getElementById("password").onclick = openPassword;
  const create = document.getElementById("new-audit");
  if (create) create.onclick = openCreate;
}

function titleOf() {
  const map = { dashboard: "总览", audits: "审计任务", findings: "发现", reports: "报告中心", llm: "AI 模型", mcp: "执行节点", caps: "能力矩阵", kb: "知识库", approvals: "审批门", users: "用户管理", evolution: "进化", architecture: "架构" };
  if (state.route.name === "engagement") return state.detail?.engagement?.name || "审计任务";
  return map[state.route.name] || "苍龙";
}

function renderPage() {
  const y = document.getElementById("content").scrollTop;
  document.getElementById("crumb").textContent = titleOf();
  document.title = titleOf() + " · 苍龙智能体";
  document.getElementById("tags").innerHTML = `<span class="tag active">${esc(titleOf())}</span><span class="muted small">假设不是结论，确认来自验证器</span>`;
  const root = document.getElementById("content");
  const view = {
    dashboard: viewDashboard,
    audits: viewAudits,
    findings: viewFindings,
    reports: viewReports,
    llm: viewLLM,
    mcp: viewMCP,
    caps: viewCaps,
    kb: viewKB,
    approvals: viewApprovals,
    users: viewUsers,
    evolution: viewEvolution,
    architecture: viewArchitecture,
    engagement: viewEngagement,
  }[state.route.name] || viewDashboard;
  root.innerHTML = view();
  bindPage(root);
  root.scrollTop = y;
}

function viewDashboard() {
  const confirmed = state.list.reduce((n, x) => n + (x.confirmed || 0), 0);
  const likely = state.list.reduce((n, x) => n + (x.likely || 0), 0);
  const rejected = state.list.reduce((n, x) => n + (x.rejected || 0), 0);
  const uncovered = state.list.reduce((n, x) => n + (x.uncovered || 0), 0);
  const prec = confirmed + rejected === 0 ? 0 : confirmed / (confirmed + rejected);
  const sev = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  (state.findings || []).forEach((r) => { const s = r.finding?.severity; if (s && sev[s] !== undefined) sev[s]++; });
  return `
    <div class="page-head"><div><h1>总览</h1><p>确定性事实打底，多轮编排推进，验证器把假设收成可行动的发现。</p></div></div>
    <div class="grid stats">
      ${stat("任务", state.list.length, "")}
      ${stat("已确认", confirmed, "ok")}
      ${stat("已驳回", rejected, "warn")}
      ${stat("未覆盖", uncovered, "warn")}
      ${stat("精确率", pct(prec), "gold")}
    </div>
    ${dashboardInsights()}
    <div class="grid split" style="margin-top:16px">
      <section class="card"><div class="label">严重度分布</div>${severityBars(sev)}</section>
      <section class="card"><div class="label">裁决构成</div>${verdictSplit({ confirmed, likely, rejected })}</section>
    </div>
    <div class="grid cards-2" style="margin-top:16px">
      <section class="card">
        <div class="label">最近任务</div>
        ${engagementTable(state.list.slice(0, 8))}
      </section>
      <section class="card prose">
        <h2>这一轮在做什么</h2>
        <p>规划器只下发领域目标。第一轮跑高信号规则，后续轮次展开 ORM、模板等启发式规则，执行器并行产出假设。验证器重新检查常量参数、清理函数、污点和入口可达性。覆盖账本把汇点面和假设对账，没有检查过的类别不会被写成干净。</p>
        <p style="margin-top:10px">红队侧是受治理的证据链：复核、影响面、修复建议、签收。不生成载荷，也不执行利用。模型复核只补充意见，不改变裁决。</p>
      </section>
    </div>`;
}
const SEV_ORDER = ["critical", "high", "medium", "low", "info"];
const CAPS = [["whitebox", "白盒审计"], ["web-blackbox", "Web 黑盒"], ["rev", "二进制逆向"], ["pwn", "PWN 利用"], ["social", "仿真社工"], ["agent-vuln", "Agent 漏洞"]];
function severityBars(counts) {
  const total = SEV_ORDER.reduce((n, s) => n + (counts[s] || 0), 0);
  if (!total) return `<div class="empty">还没有发现。</div>`;
  return `<div class="bars">${SEV_ORDER.map((s) => {
    const n = counts[s] || 0;
    const p = Math.round((n / total) * 100);
    return `<div class="bar-row">
      <span class="bar-label">${sevText(s)}</span>
      <div class="bar-track"><div class="bar-fill ${s}" style="width:${p}%"></div></div>
      <span class="bar-value">${n}</span>
    </div>`;
  }).join("")}</div>`;
}
function verdictSplit(slices) {
  const data = [
    { label: "已确认", value: slices.confirmed || 0, color: "var(--success)" },
    { label: "待复核", value: slices.likely || 0, color: "var(--warning)" },
    { label: "已驳回", value: slices.rejected || 0, color: "var(--danger)" },
  ];
  const total = data.reduce((n, d) => n + d.value, 0);
  if (!total) return `<div class="empty">还没有裁决。</div>`;
  const donut = donutSVG(data, total);
  const legend = data.map((d) => `<div class="legend-row"><span class="legend-dot" style="background:${d.color}"></span><span>${d.label}</span><b>${d.value}</b></div>`).join("");
  return `<div class="donut-wrap">${donut}<div class="legend">${legend}</div></div>`;
}
function donutSVG(data, total) {
  const r = 42, c = 2 * Math.PI * r;
  let off = 0;
  const segs = data.filter((d) => d.value > 0).map((d) => {
    const len = (d.value / total) * c;
    const seg = `<circle cx="64" cy="64" r="${r}" fill="none" stroke="${d.color}" stroke-width="18" stroke-dasharray="${len} ${c - len}" stroke-dashoffset="${-off}"/>`;
    off += len;
    return seg;
  }).join("");
  return `<svg viewBox="0 0 128 128" width="128" height="128" role="img" aria-label="裁决构成">${segs}
    <text x="64" y="61" text-anchor="middle" font-size="22" font-weight="700" fill="var(--text)">${total}</text>
    <text x="64" y="79" text-anchor="middle" font-size="11" fill="var(--muted)">发现</text></svg>`;
}
function stat(label, value, cls) {
  return `<section class="card stat ${cls}"><span>${label}</span><b>${esc(value)}</b></section>`;
}
function dashboardInsights() {
  const running = state.list.filter((x) => x.status === "running");
  const failed = state.list.filter((x) => x.status === "failed" || x.status === "unsupported");
  const pending = (state.approvals || []).filter((r) => r.approval?.status === "pending");
  const uncovered = state.list.reduce((n, x) => n + (x.uncovered || 0), 0);
  const items = [];
  if (running.length) items.push(["warn", "有任务正在跑", `${running.length} 个审计还没结束，打开任务页看阶段。`, "/audits"]);
  if (pending.length) items.push(["warn", "审批门有待处理", `${pending.length} 条高影响项在等签收或放行。`, "/approvals"]);
  if (uncovered) items.push(["warn", "覆盖账本有缺口", `${uncovered} 个汇点面还没有对应假设，不能当成干净。`, "/audits"]);
  if (failed.length) items.push(["warn", "有任务没有完成", `${failed.length} 个任务失败或语言不受支持。`, "/audits"]);
  if (!items.length) items.push(["ok", "当前没有卡住的事项", state.list.length ? "没有进行中的任务，也没有待审批。" : "还没有审计。点右上角新建一次。", state.list.length ? "/audits" : "/dashboard"]);
  return `<div class="insights">${items.map(([cls, title, detail, href]) => `<button class="insight ${cls}" data-href="${href}"><b>${esc(title)}</b><span>${esc(detail)}</span></button>`).join("")}</div>`;
}

function viewAudits() {
  return `
    <div class="page-head"><div><h1>审计任务</h1><p>目标是本机上的 Go 源码目录。样例在仓库的 testdata/vulnapp。</p></div></div>
    <section class="card">${engagementTable(state.list)}</section>`;
}

function engagementTable(rows) {
  if (!rows.length) return `<div class="empty">还没有任务。点右上角「新建审计」。</div>`;
  return `<table><thead><tr><th>名称</th><th>状态</th><th>阶段</th><th>确认</th><th>驳回</th><th>轮次</th><th>未覆盖</th><th>精确率</th><th></th></tr></thead><tbody>
    ${rows.map((r) => `<tr>
      <td><b>${esc(r.name)}</b><div class="muted small">${esc(r.target)}</div><div class="muted small">${esc([r.owner, r.team].filter(Boolean).join(" · "))}</div></td>
      <td><span class="pill ${esc(r.status)}">${esc(statusText(r.status))}</span></td>
      <td>${esc(stageName(r.stage))}</td>
      <td>${r.confirmed || 0}</td><td>${r.rejected || 0}</td><td>${r.rounds || 0}</td><td>${r.uncovered || 0}</td><td>${pct(r.precision)}</td>
      <td><button class="btn-ghost" data-open="${esc(r.id)}">进入</button></td>
    </tr>`).join("")}
  </tbody></table>`;
}

function viewFindings() {
  const rows = state.findings.filter((r) => state.filter === "all" || r.finding.status === state.filter);
  return `
    <div class="page-head"><div><h1>发现</h1><p>已确认来自验证器。待复核表示数据流还没有被证明。</p></div></div>
    <div class="filters">
      ${chip("all", "全部")}${chip("confirmed", "已确认")}${chip("needs-review", "待复核")}
    </div>
    <section class="card">${findingTable(rows.map((r) => ({ ...r.finding, engagement_id: r.engagement_id, engagement_name: r.engagement_name })), "")}</section>`;
}
function chip(id, label) {
  return `<button class="btn-ghost ${state.filter === id ? "on" : ""}" data-filter="${id}">${label}</button>`;
}

function gradeClass(score) {
  if (score >= 90) return "done";
  if (score >= 75) return "info";
  if (score >= 60) return "pending";
  if (score >= 40) return "warn";
  return "critical";
}
function gradePill(r) {
  const score = typeof r.score === "number" ? r.score : 100;
  return `<span class="pill ${gradeClass(score)}">${esc(r.grade || "—")} · ${score}</span>`;
}
function exportMenu(id, compact) {
  const links = [["html", "HTML"], ["json", "JSON"], ["sarif", "SARIF"], ["md", "Markdown"], ["pdf", "PDF"]];
  return links.map(([f, t]) => `<a class="btn-ghost" href="/api/engagements/${esc(id)}/report/export?format=${f}">${t}</a>`).join(compact ? " " : "");
}
function viewReports() {
  const rows = state.reports || [];
  const done = rows.filter((r) => r.status === "completed" || r.status === "done");
  const avg = rows.length ? Math.round(rows.reduce((n, r) => n + (typeof r.score === "number" ? r.score : 100), 0) / rows.length) : 0;
  const critical = rows.filter((r) => typeof r.score === "number" && r.score < 40).length;
  return `
    <div class="page-head"><div><h1>报告中心</h1><p>评分 0–100 分，越低风险越高。导出 HTML / JSON / SARIF / Markdown；本机装有 Edge 或 Chrome 时可导出 PDF。</p></div></div>
    <div class="grid stats">
      ${stat("报告", rows.length, "")}
      ${stat("已完成", done.length, "ok")}
      ${stat("平均评分", avg, "")}
      ${stat("高风险", critical, "critical")}
    </div>
    <section class="card" style="margin-top:16px">
      <table><thead><tr><th>任务</th><th>评分</th><th>状态</th><th>确认</th><th>待复核</th><th>驳回</th><th>未覆盖</th><th>精确率</th><th></th></tr></thead><tbody>
        ${rows.map((r) => `<tr>
          <td><b>${esc(r.name)}</b><div class="muted small">${esc(r.target)}</div></td>
          <td>${gradePill(r)}</td>
          <td><span class="pill ${esc(r.status)}">${esc(statusText(r.status))}</span></td>
          <td>${r.confirmed || 0}</td><td>${r.likely || 0}</td><td>${r.rejected || 0}</td><td>${r.uncovered || 0}</td><td>${pct(r.precision)}</td>
          <td class="row-actions"><button class="btn-ghost" data-open="${esc(r.id)}">查看</button>${exportMenu(r.id, true)}</td>
        </tr>`).join("") || `<tr><td colspan="9" class="empty">还没有报告。完成一次审计后即可在这里导出。</td></tr>`}
      </tbody></table>
    </section>`;
}

function findingTable(rows, engId) {
  if (!rows.length) return `<div class="empty">没有符合条件的发现。</div>`;
  return `<table><thead><tr><th>级别</th><th>状态</th><th>规则</th><th>位置</th><th>说明</th><th></th></tr></thead><tbody>
    ${rows.map((f) => {
      const eid = engId || f.engagement_id || "";
      return `<tr>
      <td><span class="pill ${esc(f.severity)}">${esc(sevText(f.severity))}</span></td>
      <td><span class="pill ${esc(f.status)}">${esc(statusText(f.status))}</span></td>
      <td class="mono">${esc(f.rule_id)}</td>
      <td>${esc(f.engagement_name || "")}<div class="mono">${esc(f.file)}:${f.line || ""} ${esc(f.function || "")}</div></td>
      <td><b>${esc(f.title)}</b><div class="evidence">${esc(f.evidence || "")}</div><div class="muted small">${esc(f.remediation || "")}</div>
        ${f.source ? `<div class="muted small">来源 ${esc(f.source)}${f.advisory ? ` · 复核 ${esc(f.advisory.verdict)}/${esc(f.advisory.priority)}：${esc(f.advisory.rationale)}` : ""}</div>` : ""}</td>
      <td><button class="btn-ghost" data-open-finding="${esc(eid)}" data-fid="${esc(f.id)}">详情</button></td>
    </tr>`;
    }).join("")}
  </tbody></table>`;
}

function healthDot(status) {
  const cls = status === "ok" ? "ok" : status === "error" ? "bad" : "idle";
  const text = status === "ok" ? "在线" : status === "error" ? "异常" : "未测试";
  return `<span class="dot ${cls}"></span>${text}`;
}
function costText(micros) {
  const n = Number(micros || 0) / 1e6;
  return n === 0 ? "—" : n.toFixed(4);
}
function providerOptions(selected, providers) {
  return `<option value="">自动选择</option>` + (providers || []).map((p) =>
    `<option value="${esc(p.id)}" ${selected === p.id ? "selected" : ""}>${esc(p.name)} · ${esc(p.model)}</option>`).join("");
}
function routeRow(role, label, routes, providers) {
  const route = (routes || {})[role] || {};
  return `<label class="route-row"><span>${label}</span>
    <select id="route-${role}">${providerOptions(route.provider_id, providers)}</select>
    <input id="route-${role}-model" type="text" value="${esc(route.model || "")}" placeholder="模型覆盖（留空用供应商默认）" />
  </label>`;
}
function viewLLM() {
  if (!can("llm:read")) return `<section class="card"><div class="empty">当前角色不能查看模型中心。</div></section>`;
  const providers = state.llm.providers || [];
  const routes = state.llm.routes || {};
  const usage = state.llm.usage || {};
  const totals = usage.totals || {};
  const rows = usage.rows || [];
  const enabled = providers.filter((p) => p.enabled).length;
  const providerRows = providers.map((p) => `<tr>
      <td><b>${esc(p.name)}</b><div class="muted small mono">${esc(p.format)} · ${esc(p.base_url)}</div></td>
      <td class="mono">${esc(p.model)}</td>
      <td class="mono">${esc(p.masked_key || (p.has_key ? "****" : "—"))}</td>
      <td><span class="health">${healthDot(p.health_status)}</span><div class="muted small">${p.health_latency_ms ? p.health_latency_ms + " ms" : ""}</div></td>
      <td>${p.enabled ? `<span class="pill done">启用</span>` : `<span class="pill failed">停用</span>`}</td>
      <td class="row-actions">
        <button class="btn-ghost" data-provider-test="${esc(p.id)}">测试</button>
        ${can("llm:write") ? `<button class="btn-ghost" data-provider-edit="${esc(p.id)}">编辑</button><button class="btn-danger" data-provider-del="${esc(p.id)}">删除</button>` : ""}
      </td>
    </tr>`).join("");
  const usageRows = rows.map((u) => `<tr>
      <td><span class="pill ${esc(u.role)}">${esc(u.role)}</span></td>
      <td>${esc(u.provider_name || u.provider_id || "—")}</td>
      <td class="mono">${esc(u.model || "")}</td>
      <td>${u.calls || 0}</td>
      <td>${u.prompt_tokens || 0} / ${u.completion_tokens || 0}</td>
      <td>${costText(u.cost_micros)}</td>
      <td>${u.average_latency_ms || 0} ms</td>
    </tr>`).join("");
  return `
    <div class="page-head"><div><h1>AI 模型</h1><p>按角色路由模型。密钥加密存储，接口只返回掩码；测试会记录延迟与健康状态。</p></div>
      ${can("llm:write") ? `<button class="btn" id="new-provider">新增供应商</button>` : ""}</div>
    <div class="grid stats">
      ${stat("供应商", providers.length, "")}
      ${stat("已启用", enabled, "ok")}
      ${stat("调用", totals.calls || 0, "")}
      ${stat("Token", (totals.prompt_tokens || 0) + (totals.completion_tokens || 0), "gold")}
      ${stat("成本", costText(totals.cost_micros), "warn")}
    </div>
    <section class="card" style="margin-top:16px">
      <div class="label">供应商</div>
      <table><thead><tr><th>名称</th><th>模型</th><th>密钥</th><th>健康</th><th>状态</th><th></th></tr></thead><tbody>
        ${providerRows || `<tr><td colspan="6" class="empty">还没有模型供应商。新增一个后即可在这里做连通性测试。</td></tr>`}
      </tbody></table>
    </section>
    <section class="card" style="margin-top:16px">
      <div class="label">角色路由</div>
      <div class="routes">
        ${routeRow("fast", "Fast / 初筛", routes, providers)}
        ${routeRow("reasoning", "Reasoning / 审计", routes, providers)}
        ${routeRow("embedding", "Embedding / 检索", routes, providers)}
      </div>
      ${can("llm:write") ? `<div class="dialog-actions" style="padding:12px 0 0"><button class="btn" id="save-routing">保存路由</button></div>` : ""}
      <p class="muted small">未绑定角色时自动使用第一个启用的供应商。Fast 用于反证，Reasoning 用于复核与修复叙述。</p>
    </section>
    <section class="card" style="margin-top:16px">
      <div class="label">用量与成本</div>
      <table><thead><tr><th>角色</th><th>供应商</th><th>模型</th><th>调用</th><th>输入/输出 Token</th><th>成本</th><th>平均延迟</th></tr></thead><tbody>
        ${usageRows || `<tr><td colspan="7" class="empty">还没有模型调用。完成一次带模型的审计后会出现统计。</td></tr>`}
      </tbody></table>
      <p class="muted small">成本按供应商配置的每千 Token 微单位计算；未配置价格时显示为 —。</p>
    </section>`;
}
function openProvider(id) {
  const p = (state.llm.providers || []).find((x) => x.id === id) || {
    format: "openai", enabled: true, timeout_sec: 30, allow_private: false,
    input_cost_micros_per_1k: 0, output_cost_micros_per_1k: 0,
  };
  const modal = document.getElementById("modal");
  modal.classList.remove("hidden");
  modal.innerHTML = `<form class="dialog wide" id="provider-form">
    <h2>${id ? "编辑供应商" : "新增供应商"}</h2>
    <p class="muted small">API Key 使用 AES-256-GCM 加密落库；保存后只显示掩码。编辑时留空表示保持原密钥。</p>
    <div class="form grid-form">
      <label>名称<input name="name" type="text" value="${esc(p.name || "")}" required /></label>
      <label>格式<select name="format">
        ${["openai", "anthropic", "ollama"].map((f) => `<option value="${f}" ${p.format === f ? "selected" : ""}>${f}</option>`).join("")}
      </select></label>
      <label class="span-2">Base URL<input name="base_url" type="text" value="${esc(p.base_url || "")}" placeholder="https://api.example.com/v1 或 http://127.0.0.1:11434" required /></label>
      <label>模型<input name="model" type="text" value="${esc(p.model || "")}" required /></label>
      <label>API Key<input name="api_key" type="password" placeholder="${id && p.has_key ? "留空保持现有密钥 " + esc(p.masked_key) : "sk-..."}" /></label>
      <label>代理（可选）<input name="proxy" type="text" value="${esc(p.proxy || "")}" placeholder="http://127.0.0.1:7890" /></label>
      <label>超时（秒）<input name="timeout_sec" type="number" min="1" max="300" value="${p.timeout_sec || 30}" /></label>
      <label>输入成本（微单位/千 Token）<input name="input_cost" type="number" min="0" value="${p.input_cost_micros_per_1k || 0}" /></label>
      <label>输出成本（微单位/千 Token）<input name="output_cost" type="number" min="0" value="${p.output_cost_micros_per_1k || 0}" /></label>
      <div class="checks span-2">
        <label><input name="enabled" type="checkbox" ${p.enabled ? "checked" : ""}/>启用</label>
        <label><input name="allow_private" type="checkbox" ${p.allow_private ? "checked" : ""}/>允许内网/本机地址（Ollama 自动允许）</label>
        ${id && p.has_key ? `<label><input name="clear_key" type="checkbox" />清除已保存密钥</label>` : ""}
      </div>
    </div>
    <div class="dialog-actions">
      <button type="button" class="btn-ghost" id="cancel">取消</button>
      <button class="btn" type="submit">保存</button>
    </div>
  </form>`;
  modal.querySelector("#cancel").onclick = closeModal;
  modal.onclick = (ev) => { if (ev.target === modal) closeModal(); };
  modal.querySelector("#provider-form").onsubmit = (ev) => submitProvider(ev, id);
}
async function submitProvider(ev, id) {
  ev.preventDefault();
  const fd = new FormData(ev.target);
  const body = {
    name: fd.get("name"),
    format: fd.get("format"),
    base_url: fd.get("base_url"),
    model: fd.get("model"),
    api_key: fd.get("api_key") || "",
    proxy: fd.get("proxy") || "",
    enabled: fd.get("enabled") === "on",
    allow_private: fd.get("allow_private") === "on",
    timeout_sec: Number(fd.get("timeout_sec") || 30),
    input_cost_micros_per_1k: Number(fd.get("input_cost") || 0),
    output_cost_micros_per_1k: Number(fd.get("output_cost") || 0),
    clear_key: fd.get("clear_key") === "on",
  };
  try {
    await api(id ? `/api/llm/providers/${id}` : "/api/llm/providers", {
      method: id ? "PATCH" : "POST", body: JSON.stringify(body),
    });
    closeModal();
    toast(id ? "供应商已更新" : "供应商已创建");
    await refresh();
  } catch (err) { toast(err.message); }
}
async function testProvider(id) {
  try {
    const health = await api(`/api/llm/providers/${id}/test`, { method: "POST", body: "{}" });
    toast(health.status === "ok" ? `连通正常 · ${health.latency_ms} ms` : `连通失败：${health.error || health.status}`);
    await refresh();
  } catch (err) { toast(err.message); }
}
async function deleteProvider(id) {
  if (!confirm("删除这个供应商？绑定它的角色路由会一并移除。")) return;
  try {
    await api(`/api/llm/providers/${id}`, { method: "DELETE" });
    toast("供应商已删除");
    await refresh();
  } catch (err) { toast(err.message); }
}
async function saveRouting() {
  const routes = {};
  for (const role of ["fast", "reasoning", "embedding"]) {
    const sel = document.getElementById("route-" + role);
    const model = document.getElementById("route-" + role + "-model");
    routes[role] = { provider_id: sel ? sel.value : "", model: model ? model.value.trim() : "" };
  }
  try {
    await api("/api/llm/routing", { method: "PUT", body: JSON.stringify({ routes }) });
    toast("角色路由已保存");
    await refresh();
  } catch (err) { toast(err.message); }
}

function mcpTransportText(t) {
  return { stdio: "stdio", ssh: "stdio-over-SSH", sse: "SSE", http: "Streamable HTTP" }[t] || t || "";
}
function viewMCP() {
  if (!can("mcp:read")) return `<section class="card"><div class="empty">当前角色不能查看执行节点。</div></section>`;
  const servers = state.mcp.servers || [];
  const workers = state.mcp.workers || [];
  const online = servers.filter((s) => s.health_status === "ok").length;
  const tools = servers.reduce((n, s) => n + (s.tool_count || 0), 0);
  const serverRows = servers.map((s) => `<tr>
      <td><b>${esc(s.name)}</b><div class="muted small mono">${esc(mcpTransportText(s.transport))}</div></td>
      <td class="mono small">${esc(s.transport === "stdio" || s.transport === "ssh" ? [s.ssh_host, s.command].filter(Boolean).join(" · ") : s.endpoint || "")}</td>
      <td><span class="health">${healthDot(s.health_status)}</span><div class="muted small">${s.health_latency_ms ? s.health_latency_ms + " ms" : ""}${s.health_error ? " · " + esc(s.health_error) : ""}</div></td>
      <td>${s.tool_count || 0}</td>
      <td>${s.enabled ? `<span class="pill done">启用</span>` : `<span class="pill failed">停用</span>`}</td>
      <td class="row-actions">
        ${can("mcp:write") ? `<button class="btn-ghost" data-mcp-test="${esc(s.id)}">测试</button><button class="btn-ghost" data-mcp-discover="${esc(s.id)}">发现工具</button>` : ""}
        <button class="btn-ghost" data-mcp-tools="${esc(s.id)}">白名单</button>
        ${can("mcp:write") ? `<button class="btn-ghost" data-mcp-edit="${esc(s.id)}">编辑</button><button class="btn-danger" data-mcp-del="${esc(s.id)}">删除</button>` : ""}
      </td>
    </tr>`).join("");
  const workerRows = workers.map((w) => `<tr>
      <td><b>${esc(w.name || w.id)}</b><div class="muted small mono">${esc(w.id)}</div></td>
      <td><span class="pill ${esc(w.kind || "info")}">${esc(w.kind || "")}</span></td>
      <td class="small">${esc((w.capabilities || []).join(" · "))}</td>
      <td><span class="health">${healthDot(w.health?.status)}</span></td>
      <td>${(w.tools || []).length}</td>
    </tr>`).join("");
  return `
    <div class="page-head"><div><h1>执行节点 (MCP)</h1><p>统一纳管本地确定性引擎、受控沙箱与 MCP/Hermes 节点。工具必须先发现并加入白名单才能调用。</p></div>
      ${can("mcp:write") ? `<button class="btn" id="new-mcp">新增节点</button>` : ""}</div>
    <div class="grid stats">
      ${stat("节点", servers.length, "")}
      ${stat("在线", online, "ok")}
      ${stat("已发现工具", tools, "")}
      ${stat("总线 Worker", workers.length, "gold")}
    </div>
    <section class="card" style="margin-top:16px">
      <div class="label">执行节点</div>
      <table><thead><tr><th>名称</th><th>地址 / 命令</th><th>健康</th><th>工具</th><th>状态</th><th></th></tr></thead><tbody>
        ${serverRows || `<tr><td colspan="6" class="empty">还没有 MCP 节点。新增后先测试连通性，再发现工具。</td></tr>`}
      </tbody></table>
    </section>
    <section class="card" style="margin-top:16px">
      <div class="label">执行总线</div>
      <table><thead><tr><th>Worker</th><th>类型</th><th>能力</th><th>健康</th><th>工具</th></tr></thead><tbody>
        ${workerRows || `<tr><td colspan="5" class="empty">总线还没有 Worker。</td></tr>`}
      </tbody></table>
    </section>`;
}
function openMCP(id) {
  const p = (state.mcp.servers || []).find((x) => x.id === id) || {
    transport: "stdio", enabled: true, timeout_sec: 60, ssh_port: 22, allow_private: false, args: [],
  };
  const modal = document.getElementById("modal");
  modal.classList.remove("hidden");
  modal.innerHTML = `<form class="dialog wide" id="mcp-form">
    <h2>${id ? "编辑执行节点" : "新增执行节点"}</h2>
    <p class="muted small">stdio 只允许白名单命令；SSH 使用本机 OpenSSH 客户端并拒绝 shell 元字符；HTTP 鉴权 Token 加密存储。编辑时留空密钥表示保持原值。</p>
    <div class="form grid-form">
      <label>名称<input name="name" type="text" value="${esc(p.name || "")}" required /></label>
      <label>传输<select name="transport">
        ${[["stdio", "stdio"], ["ssh", "stdio-over-SSH"], ["sse", "SSE"], ["http", "Streamable HTTP"]].map(([v, t]) => `<option value="${v}" ${p.transport === v ? "selected" : ""}>${t}</option>`).join("")}
      </select></label>
      <label class="span-2">HTTP Endpoint<input name="endpoint" type="text" value="${esc(p.endpoint || "")}" placeholder="https://mcp.example.com/mcp" /></label>
      <label>命令<input name="command" type="text" value="${esc(p.command || "")}" placeholder="npx / node / canglong-mcp" /></label>
      <label>SSH 主机<input name="ssh_host" type="text" value="${esc(p.ssh_host || "")}" placeholder="10.0.0.10" /></label>
      <label>SSH 用户<input name="ssh_user" type="text" value="${esc(p.ssh_user || "")}" placeholder="root" /></label>
      <label>SSH 端口<input name="ssh_port" type="number" min="1" max="65535" value="${p.ssh_port || 22}" /></label>
      <label>超时（秒）<input name="timeout_sec" type="number" min="1" max="300" value="${p.timeout_sec || 60}" /></label>
      <label class="span-2">参数（每行一个）<textarea name="args" rows="3">${esc((p.args || []).join("\n"))}</textarea></label>
      <label>HTTP 鉴权 Token<input name="auth_token" type="password" placeholder="${id && p.has_auth ? "留空保持现有 Token " + esc(p.auth_masked) : "Bearer token"}" /></label>
      <label class="span-2">SSH 私钥<textarea name="ssh_key" rows="3" placeholder="${id && p.has_ssh_key ? "留空保持现有私钥 " + esc(p.ssh_key_masked) : "-----BEGIN OPENSSH PRIVATE KEY-----"}"></textarea></label>
      <div class="checks span-2">
        <label><input name="enabled" type="checkbox" ${p.enabled ? "checked" : ""}/>启用</label>
        <label><input name="allow_private" type="checkbox" ${p.allow_private ? "checked" : ""}/>允许内网/本机 HTTP 地址</label>
        ${id && p.has_auth ? `<label><input name="clear_auth" type="checkbox" />清除 Token</label>` : ""}
        ${id && p.has_ssh_key ? `<label><input name="clear_ssh_key" type="checkbox" />清除私钥</label>` : ""}
      </div>
    </div>
    <div class="dialog-actions">
      <button type="button" class="btn-ghost" id="cancel">取消</button>
      <button class="btn" type="submit">保存</button>
    </div>
  </form>`;
  modal.querySelector("#cancel").onclick = closeModal;
  modal.onclick = (ev) => { if (ev.target === modal) closeModal(); };
  modal.querySelector("#mcp-form").onsubmit = (ev) => submitMCP(ev, id);
}
async function submitMCP(ev, id) {
  ev.preventDefault();
  const fd = new FormData(ev.target);
  const body = {
    name: fd.get("name"),
    transport: fd.get("transport"),
    endpoint: fd.get("endpoint") || "",
    command: fd.get("command") || "",
    args: String(fd.get("args") || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
    auth_token: fd.get("auth_token") || "",
    ssh_host: fd.get("ssh_host") || "",
    ssh_user: fd.get("ssh_user") || "",
    ssh_port: Number(fd.get("ssh_port") || 22),
    ssh_key: fd.get("ssh_key") || "",
    allow_private: fd.get("allow_private") === "on",
    enabled: fd.get("enabled") === "on",
    timeout_sec: Number(fd.get("timeout_sec") || 60),
    clear_auth: fd.get("clear_auth") === "on",
    clear_ssh_key: fd.get("clear_ssh_key") === "on",
  };
  try {
    await api(id ? `/api/mcp/servers/${id}` : "/api/mcp/servers", {
      method: id ? "PATCH" : "POST", body: JSON.stringify(body),
    });
    closeModal();
    toast(id ? "执行节点已更新" : "执行节点已创建");
    await refresh();
  } catch (err) { toast(err.message); }
}
async function testMCP(id) {
  try {
    const health = await api(`/api/mcp/servers/${id}/test`, { method: "POST", body: "{}" });
    toast(health.status === "ok" ? `连通正常 · ${health.latency_ms} ms` : `连通失败：${health.error || health.status}`);
    await refresh();
  } catch (err) { toast(err.message); }
}
async function discoverMCP(id) {
  try {
    const tools = await api(`/api/mcp/servers/${id}/discover`, { method: "POST", body: "{}" });
    toast(`已发现 ${Array.isArray(tools) ? tools.length : 0} 个工具`);
    await refresh();
  } catch (err) { toast(err.message); }
}
async function deleteMCP(id) {
  if (!confirm("删除这个执行节点？工具白名单会一并移除。")) return;
  try {
    await api(`/api/mcp/servers/${id}`, { method: "DELETE" });
    toast("执行节点已删除");
    await refresh();
  } catch (err) { toast(err.message); }
}
async function openMCPTools(id) {
  let tools = [];
  try { tools = await api(`/api/mcp/servers/${id}/tools`) || []; }
  catch (err) { toast(err.message); return; }
  const modal = document.getElementById("modal");
  modal.classList.remove("hidden");
  modal.innerHTML = `<div class="dialog wide">
    <h2>工具白名单</h2>
    <p class="muted small">只有勾选的工具可以被审计编排调用。Schema 只保留截断后的描述，避免撑爆上下文。</p>
    <div class="tool-list">
      ${tools.map((t) => `<label class="tool-row"><input type="checkbox" data-tool-name="${esc(t.name)}" ${t.allowed ? "checked" : ""}/><span><b>${esc(t.name)}</b><span class="muted small">${esc(t.description || "")}</span></span></label>`).join("") || `<div class="empty">还没有发现工具。先点击「发现工具」。</div>`}
    </div>
    <div class="dialog-actions"><button type="button" class="btn-ghost" id="cancel">关闭</button>${can("mcp:write") ? `<button class="btn" id="save-mcp-tools">保存白名单</button>` : ""}</div>
  </div>`;
  modal.querySelector("#cancel").onclick = closeModal;
  modal.onclick = (ev) => { if (ev.target === modal) closeModal(); };
  const save = modal.querySelector("#save-mcp-tools");
  if (save) save.onclick = () => saveMCPTools(id, modal);
}
async function saveMCPTools(id, modal) {
  const tools = Array.from(modal.querySelectorAll("[data-tool-name]")).map((box) => ({ name: box.dataset.toolName, allowed: box.checked }));
  try {
    await api(`/api/mcp/servers/${id}/tools`, { method: "PUT", body: JSON.stringify({ tools }) });
    closeModal();
    toast("工具白名单已保存");
    await refresh();
  } catch (err) { toast(err.message); }
}

function viewCaps() {
  const data = state.caps || { capabilities: [], providers: {} };
  const rows = (data.capabilities || []).map((c) => {
    const providers = (data.providers || {})[c.id] || [];
    const ready = providers.length > 0;
    return `<tr>
      <td><b>${esc(c.name)}</b><div class="mono small">${esc(c.id)}</div></td>
      <td>${esc(c.category)}</td>
      <td class="small">${esc(c.description)}</td>
      <td>${c.approval ? `<span class="pill warn">需放行</span>` : `<span class="pill done">自动</span>`}</td>
      <td>${ready ? providers.map((p) => `<span class="pill info">${esc(p)}</span>`).join(" ") : `<span class="pill pending">待接入</span>`}</td>
      <td>${["web-blackbox", "rev", "pwn", "agent-vuln"].includes(c.id) && ready && can("campaign:run") ? `<button class="btn-ghost" data-cap-probe="${esc(c.id)}">探测</button>` : ""}</td>
    </tr>`;
  }).join("");
  return `
    <div class="page-head"><div><h1>能力矩阵</h1><p>全链路攻防按能力方向挂载到统一总线。白盒、黑盒、逆向、PWN 与 Agent 漏洞检测已接入，社工待接入，执行类动作需放行。</p></div></div>
    <section class="card">
      <table><thead><tr><th>能力</th><th>类别</th><th>说明</th><th>门槛</th><th>提供者</th><th></th></tr></thead><tbody>
        ${rows || `<tr><td colspan="6" class="empty">能力目录为空。</td></tr>`}
      </tbody></table>
    </section>
    <div id="cap-probe-slot"></div>`;
}
function openCapProbe(id) {
  const slot = document.getElementById("cap-probe-slot");
  if (!slot) return;
  if (id === "rev") {
    slot.innerHTML = `<section class="card" style="margin-top:16px">
      <div class="label">二进制逆向事实层（静态解析）</div>
      <div class="grid-form" style="margin-top:12px">
        <label class="span-2">二进制路径<input id="cap-path" type="text" placeholder="F:\\path\\to\\binary" /></label>
      </div>
      <div class="dialog-actions">
        <button class="btn-ghost" id="cap-cancel">收起</button>
        <button class="btn" id="cap-run">提取事实</button>
      </div>
      <div id="cap-result"></div>
    </section>`;
  } else if (id === "pwn") {
    slot.innerHTML = `<section class="card" style="margin-top:16px">
      <div class="label">PWN 利用规划（确定性策略，不执行）</div>
      <div class="grid-form" style="margin-top:12px">
        <label class="span-2">二进制路径<input id="cap-path" type="text" placeholder="F:\\path\\to\\binary" /></label>
      </div>
      <div class="dialog-actions">
        <button class="btn-ghost" id="cap-cancel">收起</button>
        <button class="btn" id="cap-run">生成利用规划</button>
      </div>
      <div id="cap-result"></div>
    </section>`;
  } else if (id === "agent-vuln") {
    slot.innerHTML = `<section class="card" style="margin-top:16px">
      <div class="label">Agent 产品漏洞检测（确定性规则）</div>
      <div class="grid-form" style="margin-top:12px">
        <label class="span-2">系统提示<textarea id="cap-system" rows="4" placeholder="粘贴被审计 Agent 的系统提示 / 指令"></textarea></label>
        <label class="span-2">工具定义（可选 JSON 数组）<textarea id="cap-tools" rows="3" placeholder='[{"name":"run_shell","description":"执行命令","unsafe":true,"permissions":["shell"]}]'></textarea></label>
      </div>
      <div class="dialog-actions">
        <button class="btn-ghost" id="cap-cancel">收起</button>
        <button class="btn" id="cap-run">审计</button>
      </div>
      <div id="cap-result"></div>
    </section>`;
  } else {
    slot.innerHTML = `<section class="card" style="margin-top:16px">
      <div class="label">Web 黑盒探测（nuclei）</div>
      <div class="grid-form" style="margin-top:12px">
        <label>目标 URL<input id="cap-target" type="text" placeholder="http://target:8000" /></label>
        <label>Severity<input id="cap-severity" type="text" value="critical,high,medium" /></label>
        <label class="span-2">模板（可选）<input id="cap-templates" type="text" placeholder="留空使用 nuclei 默认模板" /></label>
      </div>
      <div class="dialog-actions">
        <button class="btn-ghost" id="cap-cancel">收起</button>
        <button class="btn" id="cap-run">运行探测</button>
      </div>
      <div id="cap-result"></div>
    </section>`;
  }
  slot.querySelector("#cap-cancel").onclick = () => { slot.innerHTML = ""; };
  slot.querySelector("#cap-run").onclick = () => runCapProbe(id, slot);
}
async function runCapProbe(id, slot) {
  const result = slot.querySelector("#cap-result");
  result.innerHTML = `<div class="muted small">运行中…</div>`;
  try {
    if (id === "rev") {
      const path = slot.querySelector("#cap-path").value.trim();
      if (!path) { toast("请填写二进制路径"); return; }
      const data = await api(`/api/capabilities/rev/probe`, { method: "POST", body: JSON.stringify({ path }) });
      result.innerHTML = renderBinFacts(data);
      return;
    }
    if (id === "pwn") {
      const path = slot.querySelector("#cap-path").value.trim();
      if (!path) { toast("请填写二进制路径"); return; }
      const data = await api(`/api/capabilities/pwn/probe`, { method: "POST", body: JSON.stringify({ path }) });
      result.innerHTML = renderPwnPlan(data);
      return;
    }
    if (id === "agent-vuln") {
      const system = slot.querySelector("#cap-system").value.trim();
      if (!system) { toast("请填写系统提示"); return; }
      let tools = [];
      const raw = slot.querySelector("#cap-tools").value.trim();
      if (raw) { try { tools = JSON.parse(raw); } catch { toast("工具定义不是有效 JSON"); return; } }
      const data = await api(`/api/capabilities/agent-vuln/probe`, { method: "POST", body: JSON.stringify({ system, tools }) });
      result.innerHTML = renderAgentFindings(data);
      return;
    }
    const target = slot.querySelector("#cap-target").value.trim();
    if (!target) { toast("请填写目标 URL"); return; }
    const data = await api(`/api/capabilities/web-blackbox/probe`, { method: "POST", body: JSON.stringify({
      target, severity: slot.querySelector("#cap-severity").value.trim(),
      templates: slot.querySelector("#cap-templates").value.trim(),
    }) });
    const hits = data.results || [];
    result.innerHTML = `<div class="label" style="margin-top:12px">命中 ${data.matched || hits.length} 条</div>
      ${hits.length ? `<table style="margin-top:8px"><thead><tr><th>模板</th><th>名称</th><th>级别</th><th>位置</th></tr></thead><tbody>
        ${hits.map((h) => `<tr><td class="mono">${esc(h.template_id)}</td><td>${esc(h.name)}</td><td><span class="pill ${esc(h.severity)}">${esc(sevText(h.severity))}</span></td><td class="mono small">${esc(h.matched_at)}</td></tr>`).join("")}
      </tbody></table>` : `<div class="empty">没有命中。</div>`}`;
  } catch (err) { result.innerHTML = `<div class="pill rejected" style="margin-top:12px">${esc(err.message)}</div>`; }
}
function renderPwnPlan(d) {
  return `<div class="grid" style="margin-top:12px;grid-template-columns:repeat(auto-fit,minmax(140px,1fr))">
      <section class="card stat"><span>架构</span><b>${esc(d.arch)} · ${esc(d.bits)} 位</b></section>
      <section class="card stat"><span>策略</span><b>${esc(d.strategy)}</b></section>
    </div>
    <div class="label" style="margin-top:12px">选择理由</div><p class="small muted">${esc(d.reason || "")}</p>
    ${(d.steps || []).length ? `<div class="label" style="margin-top:12px">利用步骤</div><ol class="list">${d.steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>` : ""}
    ${d.template ? `<div class="label" style="margin-top:12px">pwntools 模板</div><pre class="code">${esc(d.template)}</pre>` : ""}`;
}
function renderAgentFindings(d) {
  const fs = d.findings || [];
  return `<div class="label" style="margin-top:12px">命中 ${d.count || fs.length} 条</div>
    ${fs.length ? fs.map((f) => `<section class="card" style="margin-top:8px">
      <div><span class="pill ${esc(f.severity)}">${esc(sevText(f.severity))}</span> <span class="pill info">${esc(f.kind)}</span> <b>${esc(f.title)}</b></div>
      <p class="small muted" style="margin-top:6px">${esc(f.detail)}</p>
      <div class="mono small" style="margin-top:6px">证据：${esc(f.evidence)}</div>
      <p class="small" style="margin-top:6px">修复：${esc(f.remediation)}</p>
    </section>`).join("") : `<div class="empty" style="margin-top:8px">未命中已知规则。</div>`}`;
}
function renderBinFacts(d) {
  const bits = [["格式", d.format], ["架构", `${d.arch} · ${d.bits} 位`], ["NX", d.nx ? "开" : "关"], ["PIE", d.pie ? "开" : "关"], ["RELRO", d.relro], ["Canary", d.canary ? "开" : "关"], ["Fortify", d.fortify ? "开" : "关"]];
  return `<div class="grid" style="margin-top:12px;grid-template-columns:repeat(auto-fit,minmax(120px,1fr))">
      ${bits.map(([k, v]) => `<section class="card stat"><span>${k}</span><b>${esc(v)}</b></section>`).join("")}
    </div>
    ${(d.dangerous || []).length ? `<div class="label" style="margin-top:12px">危险函数</div><div class="checks">${d.dangerous.map((x) => `<span class="pill warn">${esc(x)}</span>`).join(" ")}</div>` : ""}
    ${(d.imports || []).length ? `<div class="label" style="margin-top:12px">导入（前 40）</div><div class="mono small">${esc((d.imports || []).slice(0, 40).join(" "))}</div>` : ""}
    ${(d.strings || []).length ? `<div class="label" style="margin-top:12px">关注字符串</div><div class="mono small">${esc((d.strings || []).join("  "))}</div>` : ""}
    ${(d.notes || []).length ? `<div class="label" style="margin-top:12px">提示</div><ul class="list">${d.notes.map((n) => `<li>${esc(n)}</li>`).join("")}</ul>` : ""}`;
}

function viewKB() {
  if (!can("kb:read")) return `<section class="card"><div class="empty">当前角色不能查看知识库。</div></section>`;
  const cards = state.kb || [];
  const rows = cards.map((c) => `<article class="kb-card card">
      <div class="kb-head"><h3>${esc(c.name)}</h3>${can("kb:write") ? `<button class="btn-ghost" data-kb-del="${esc(c.id)}">删除</button>` : ""}</div>
      <p class="muted small">${esc(c.description || "")}</p>
      <div class="kb-badges">${(c.domains || []).map((d) => `<span class="pill ${esc(d)}">${esc(d)}</span>`).join("")}${(c.cwes || []).map((x) => `<span class="pill info">${esc(x)}</span>`).join("")}</div>
      ${(c.falsify_checks || []).length ? `<div class="label">证伪检查</div><ul class="list">${c.falsify_checks.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}
      ${(c.oracle_criteria || []).length ? `<div class="label">验证标准</div><ul class="list">${c.oracle_criteria.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}
      <div class="muted small mono">${esc((c.languages || []).join(" · "))}${c.remediation ? " · " + esc(c.remediation) : ""}</div>
    </article>`).join("");
  return `
    <div class="page-head"><div><h1>知识库</h1><p>结构化战术卡：适用指纹、攻击模式、证伪检查与验证标准。任务会按语言、框架、漏洞域和 CWE 自动匹配。</p></div>
      ${can("kb:write") ? `<button class="btn" id="new-kb">新增战术卡</button>` : ""}</div>
    <div class="kb-grid">${rows || `<section class="card"><div class="empty">还没有战术卡。</div></section>`}</div>`;
}
function openKBCard(card) {
  const c = card || { id: "", name: "", description: "", languages: [], frameworks: [], domains: [], cwes: [], fingerprints: [], attack_patterns: [], falsify_checks: [], oracle_criteria: [], remediation: "" };
  const modal = document.getElementById("modal");
  modal.classList.remove("hidden");
  modal.innerHTML = `<form class="dialog wide" id="kb-form">
    <h2>${card ? "编辑战术卡" : "新增战术卡"}</h2>
    <p class="muted small">列表字段用逗号或分号分隔。战术卡只指导审计，不改变验证器裁决。</p>
    <div class="form grid-form">
      <label>ID<input name="id" type="text" value="${esc(c.id)}" ${card ? "readonly" : ""} required /></label>
      <label>名称<input name="name" type="text" value="${esc(c.name)}" required /></label>
      <label class="span-2">描述<textarea name="description" rows="2">${esc(c.description || "")}</textarea></label>
      <label>语言<input name="languages" type="text" value="${esc((c.languages || []).join(", "))}" placeholder="go, java, python" /></label>
      <label>框架<input name="frameworks" type="text" value="${esc((c.frameworks || []).join(", "))}" placeholder="Gin, Spring Boot" /></label>
      <label>漏洞域<input name="domains" type="text" value="${esc((c.domains || []).join(", "))}" placeholder="injection, path" /></label>
      <label>CWE<input name="cwes" type="text" value="${esc((c.cwes || []).join(", "))}" placeholder="CWE-89" /></label>
      <label class="span-2">指纹<input name="fingerprints" type="text" value="${esc((c.fingerprints || []).join(", "))}" placeholder="sql, query, execute" /></label>
      <label class="span-2">攻击模式<textarea name="attack_patterns" rows="2">${esc((c.attack_patterns || []).join("\n"))}</textarea></label>
      <label class="span-2">证伪检查<textarea name="falsify_checks" rows="3">${esc((c.falsify_checks || []).join("\n"))}</textarea></label>
      <label class="span-2">验证标准<textarea name="oracle_criteria" rows="2">${esc((c.oracle_criteria || []).join("\n"))}</textarea></label>
      <label class="span-2">修复方向<textarea name="remediation" rows="2">${esc(c.remediation || "")}</textarea></label>
    </div>
    <div class="dialog-actions"><button type="button" class="btn-ghost" id="cancel">取消</button><button class="btn" type="submit">保存</button></div>
  </form>`;
  modal.querySelector("#cancel").onclick = closeModal;
  modal.onclick = (ev) => { if (ev.target === modal) closeModal(); };
  modal.querySelector("#kb-form").onsubmit = saveKBCard;
}
async function saveKBCard(ev) {
  ev.preventDefault();
  const fd = new FormData(ev.target);
  const list = (name) => String(fd.get(name) || "").split(/[\n,;；]/).map((s) => s.trim()).filter(Boolean);
  const card = {
    id: fd.get("id"), name: fd.get("name"), description: fd.get("description") || "",
    languages: list("languages"), frameworks: list("frameworks"), domains: list("domains"), cwes: list("cwes"),
    fingerprints: list("fingerprints"), attack_patterns: list("attack_patterns"),
    falsify_checks: list("falsify_checks"), oracle_criteria: list("oracle_criteria"),
    remediation: fd.get("remediation") || "",
  };
  try {
    await api("/api/kb/cards", { method: "POST", body: JSON.stringify(card) });
    closeModal();
    toast("战术卡已保存");
    await refresh();
  } catch (err) { toast(err.message); }
}
async function deleteKBCard(id) {
  if (!confirm("删除这张战术卡？内置卡片会在重启后恢复。")) return;
  try {
    await api("/api/kb/cards/" + id, { method: "DELETE" });
    toast("战术卡已删除");
    await refresh();
  } catch (err) { toast(err.message); }
}

function viewApprovals() {
  if (!state.approvals.length) return `<div class="page-head"><div><h1>审批门</h1><p>高影响发现会停在这里。</p></div></div><section class="card"><div class="empty">当前没有审批。</div></section>`;
  return `
    <div class="page-head"><div><h1>审批门</h1><p>执行放行只覆盖受控沙箱 / MCP 验证；结论签收记录人类裁决，两者都不会启动利用。</p></div></div>
    <section class="card"><table><thead><tr><th>任务</th><th>类型</th><th>发现</th><th>位置 / 预览</th><th>状态</th><th></th></tr></thead><tbody>
      ${state.approvals.map((r) => `<tr>
        <td>${esc(r.engagement_name)}</td>
        <td><span class="pill ${r.approval.kind === "execution" ? "warn" : "done"}">${esc(r.approval.kind === "execution" ? "执行放行" : "结论签收")}</span></td>
        <td><span class="pill ${esc(r.approval.severity)}">${esc(sevText(r.approval.severity))}</span> ${esc(r.approval.finding_title || r.approval.title)}
          <div class="muted small">${esc(r.approval.reason)}</div></td>
        <td class="mono small">${esc(r.approval.location || "—")}
          ${r.approval.context ? `<div class="muted small" style="margin-top:4px">${esc(r.approval.context)}</div>` : ""}
          ${r.approval.action_preview ? `<div class="muted small" style="margin-top:4px">${esc(r.approval.action_preview)}</div>` : ""}</td>
        <td><span class="pill ${esc(r.approval.status)}">${esc(statusText(r.approval.status))}</span></td>
        <td>${approvalActions(r)}</td>
      </tr>`).join("")}
    </tbody></table></section>`;
}

function approvalActions(r) {
  if (r.approval.status !== "pending") return esc(r.approval.comment || "");
  if (!can("approval:decide")) return `<span class="muted small">当前角色不能签收</span>`;
  return `<button class="btn" data-decide="approved" data-eng="${esc(r.engagement_id)}" data-id="${esc(r.approval.id)}">签收</button> <button class="btn-danger" data-decide="rejected" data-eng="${esc(r.engagement_id)}" data-id="${esc(r.approval.id)}">驳回</button>`;
}

function viewUsers() {
  if (!can("user:read")) return `<section class="card"><div class="empty">当前角色不能管理用户。</div></section>`;
  return `
    <div class="page-head"><div><h1>用户管理</h1><p>角色决定操作，团队、路径和许可级别决定能不能碰到这一条任务。</p></div>
      <div class="actions">${can("user:write") ? `<button class="btn" id="new-user">新建用户</button>` : ""}</div></div>
    <section class="card"><table><thead><tr><th>用户</th><th>角色</th><th>团队</th><th>许可</th><th>路径范围</th><th>状态</th><th></th></tr></thead><tbody>
      ${(state.users || []).map((u) => `<tr>
        <td><div class="user-cell"><span class="avatar">${esc((u.display_name || u.username || "?").slice(0, 1))}</span><span><b>${esc(u.display_name)}</b><div class="mono">${esc(u.username)}</div></span></div></td>
        <td><span class="pill info">${esc(roleText(u.role))}</span></td>
        <td>${esc(u.team || "—")}</td>
        <td>${esc(clearanceText(u.clearance))}</td>
        <td class="small">${esc((u.scopes || []).join("，") || "不限制")}</td>
        <td>${u.disabled ? `<span class="pill failed">停用</span>` : `<span class="pill done">启用</span>`}</td>
        <td>${can("user:write") ? `<button class="btn-ghost" data-user-edit="${esc(u.id)}">编辑</button>` : ""}</td>
      </tr>`).join("") || `<tr><td colspan="7" class="empty">还没有用户</td></tr>`}
    </tbody></table></section>
    <section class="card prose" style="margin-top:16px"><h2>属性策略</h2><ul class="list">${(state.policies || []).map((p) => `<li>${esc(p)}</li>`).join("")}</ul>    </section>`;
}

const STAGE_TEXT = {
  RAW_TRACE: "原始轨迹", DRAFT_SKILL: "草稿", ARENA_TESTING: "靶场中",
  PENDING_PR: "待审阅", FLEET_ACTIVE: "已合入", HARDENED_CODE: "已硬化", RETIRED: "已淘汰",
};
function viewEvolution() {
  const data = state.evolution || { assets: [], red_lines: [], counts: {} };
  const assets = data.assets || [];
  const STAGE_ORDER = ["RAW_TRACE", "DRAFT_SKILL", "ARENA_TESTING", "PENDING_PR", "FLEET_ACTIVE", "HARDENED_CODE", "RETIRED"];
  const stageCounts = {};
  STAGE_ORDER.forEach((s, i) => {
    stageCounts[s] = (data.counts && data.counts[s] !== undefined) ? data.counts[s] : assets.filter((a) => a.stage === s).length;
    stageCounts[s + "_idx"] = i;
  });
  const pipeline = STAGE_ORDER.map((s, i) => `<div class="evo-stage ${stageCounts[s] ? "on" : ""}"><em>${i + 1}</em><span>${esc(STAGE_TEXT[s] || s)}</span><b>${stageCounts[s] || 0}</b></div>`).join("");
  const rows = assets.map((a) => `<tr>
      <td><b>${esc(a.title || a.rule_id)}</b><div class="muted small">${esc(a.kind)} · ${esc(a.rule_id || "")}</div></td>
      <td><span class="pill ${a.stage === "PENDING_PR" ? "pending" : a.stage === "RETIRED" ? "rejected" : "done"}">${esc(STAGE_TEXT[a.stage] || a.stage)}</span></td>
      <td>${a.hits || 0}</td>
      <td class="small">${esc(a.rejection || a.body || "")}</td>
      <td class="cell-actions">${a.stage === "PENDING_PR" && can("user:write") ? `<button class="btn" data-evo-accept="${esc(a.id)}">合入</button>` : ""}${a.stage === "HARDENED_CODE" && can("user:write") ? `<button class="btn-ghost" data-evo-publish="${esc(a.id)}">发布</button>` : ""}</td>
    </tr>`).join("");
  return `
    <div class="page-head"><div><h1>进化</h1><p>候选先在断网的正负样本上和当前检测器对比。打平的不晋升；只有帕累托更优或需要权衡的才进入审阅。发布只写规则目录。</p>
      ${can("user:write") && data.revision_count ? `<button class="btn-ghost" id="evo-rollback">回退上一版</button>` : ""}</div></div>
    <div class="grid stats">
      ${stat("候选资产", assets.length, "")}
      ${stat("靶场中", stageCounts.ARENA_TESTING, "warn")}
      ${stat("待审阅", stageCounts.PENDING_PR, "gold")}
      ${stat("已合入", (stageCounts.FLEET_ACTIVE || 0) + (stageCounts.HARDENED_CODE || 0), "ok")}
    </div>
    <section class="card" style="margin-top:16px"><div class="label">进化流水线</div><div class="evo-pipeline">${pipeline}</div></section>
    <section class="card prose" style="margin-top:16px"><h2>红线</h2><ul class="list">${(data.red_lines || []).map((p) => `<li>${esc(p)}</li>`).join("")}</ul></section>
    <section class="card" style="margin-top:16px"><table><thead><tr><th>资产</th><th>阶段</th><th>命中</th><th>说明</th><th></th></tr></thead><tbody>
      ${rows || `<tr><td colspan="5" class="empty">还没有候选。完成一次审计后会出现在这里。</td></tr>`}
    </tbody></table></section>`;
}
async function acceptEvolution(id) {
  try {
    await api("/api/evolution/" + id + "/accept", { method: "POST", body: "{}" });
    toast("已合入知识库");
    await refresh();
  } catch (err) { toast(err.message); }
}
async function publishEvolution(id) {
  try {
    await api("/api/evolution/" + id + "/publish", { method: "POST", body: "{}" });
    toast("已写入规则目录");
    await refresh();
  } catch (err) { toast(err.message); }
}
async function rollbackEvolution() {
  try {
    await api("/api/evolution/rollback", { method: "POST", body: "{}" });
    toast("已回退到上一版");
    await refresh();
  } catch (err) { toast(err.message); }
}

function viewArchitecture() {
  const items = [
    ["规划器", "按导入和结构标记把审计拆成领域目标，不给执行器逐步指令。"],
    ["编排器", "第一轮跑高信号规则，后续轮次展开 ORM、模板等启发式规则；没有新假设时提前收口。"],
    ["执行器", "注入、路径、网络、密码学、凭据、暴露面、供应链并行产生假设，并扫描用户态 C、操作系统内核、Android / iOS，以及 Java / Python / PHP / JS。"],
    ["验证器", "重放调用、常量参数、清理函数、污点和入口可达性。常量汇点直接驳回。"],
    ["覆盖账本", "把汇点面和假设对账。有汇点面却没有假设的类别记为未覆盖，不能算干净。"],
    ["裁决器", "只有确认或待复核能成为发现。外部扫描和启发式规则不能单独升级为确认。"],
    ["记忆", "目标、假设、裁决、发现、覆盖和审批是一张可切片的图，不是整段对话。"],
    ["审批门", "高影响发现先停住。战役步骤只有复核、影响面、修复建议和签收。"],
    ["访问控制", "RBAC 决定角色能做哪类操作。ABAC 再用团队、授权路径和许可级别收紧到具体任务。"],
    ["进化", "确认和驳回收成脱敏卡片。靶场门禁通过后仍要人工合入；反复命中的规则才生成未加载的检查器。"],
  ];
  return `
    <div class="page-head"><div><h1>架构</h1><p>${esc(state.meta.tagline || "")}。精度来自验证层的厚度，不来自模型单独下结论。</p></div></div>
    <div class="arch">${items.map(([h, p]) => `<article class="card"><h3>${h}</h3><p>${p}</p></article>`).join("")}</div>
    <section class="card prose" style="margin-top:16px">
      <h2>事实从哪里来</h2>
      <ul class="list">
        <li>标准库语法树、包内与本模块跨包污点传播、清理函数识别、从 main / init / HTTP 处理函数出发的可达性。</li>
        <li>C/C++ 原生扫描覆盖用户态无界拷贝，以及 Linux copy_from_user、Windows METHOD_NEITHER、XNU/BSD copyin 等内核入口。验证器会重读源码行。</li>
        <li>Android / iOS 扫描覆盖导出组件、备份与调试开关、明文传输、WebView 桥接、Keychain 属性和 ATS 任意加载。验证器会重读清单与源码。</li>
        <li>Java / Python / PHP / JS 原生扫描覆盖命令执行、动态 SQL、反序列化和 eval。验证器会重读源码行。</li>
        <li>可选的 govulncheck、gosec，以及 npm audit / pip-audit。govulncheck 可以成为供应链发现，其余外部扫描只保留为待复核假设。</li>
        <li>若配置了 OpenAI 兼容接口，模型可以给发现补写修复叙述或复核意见，不能改裁决。</li>
      </ul>
    </section>`;
}

function viewEngagement() {
  const res = state.detail;
  if (!res) return `<section class="card"><div class="empty">正在读取任务…</div></section>`;
  const e = res.engagement;
  const tab = state.route.tab || "overview";
  const tabs = [["overview", "概览"], ["findings", "发现"], ["verify", "验证"], ["memory", "记忆"], ["events", "事件"], ["campaign", "战役"], ["report", "报告"]];
  return `
    <div class="page-head">
      <div><h1>${esc(e.name)}</h1><p class="mono">${esc(e.target)}</p></div>
      <div><span class="pill ${esc(e.status)}" data-eng-status>${esc(statusText(e.status))}</span></div>
    </div>
    ${e.error ? `<section class="card" style="margin-bottom:12px">${esc(e.error)}</section>` : ""}
    ${stepper(e.stage, e.status)}
    <div class="tabs">${tabs.map(([id, label]) => `<button class="${tab === id ? "on" : ""}" data-tab="${id}">${label}</button>`).join("")}</div>
    ${tabBody(res, tab)}`;
}

function stepper(stage, status) {
  const idx = stageIndex(stage, status);
  return `<div class="stepper" style="margin-bottom:16px">${STAGES.map(([id, label], i) => `<div class="step ${i < idx ? "done" : ""} ${i === idx ? "on" : ""}"><em>0${i + 1}</em>${label}</div>`).join("")}</div>`;
}
function stageIndex(stage, status) {
  if (status === "completed" || stage === "done") return 5;
  if (stage === "queued" || stage === "extract") return 0;
  if (stage === "external" || stage === "plan") return 1;
  if (stage === "detect") return 2;
  if (stage === "verify") return 3;
  if (stage === "campaign" || stage === "report") return 4;
  return 0;
}
function stageName(stage) {
  const found = STAGES.find((s) => s[0] === stage);
  return found ? found[1] : (stage || "");
}

function tabBody(res, tab) {
  if (tab === "findings") return `<section class="card">${findingTable(res.findings || [], res.engagement.id)}</section>`;
  if (tab === "verify") return verifyTab(res);
  if (tab === "memory") return `<section class="card">${memoryGraph(res.memory)}</section>`;
  if (tab === "events") return eventsTab(res);
  if (tab === "campaign") return campaignTab(res);
  if (tab === "report") return reportTab(res);
  const s = res.stats || {};
  const sum = res.summary || {};
  return `<div class="grid stats">
      ${stat("假设", s.hypotheses || 0, "")}
      ${stat("确认", s.confirmed || 0, "ok")}
      ${stat("待复核", s.likely || 0, "warn")}
      ${stat("驳回", s.rejected || 0, "gold")}
      ${stat("轮次", s.rounds || 0, "")}
      ${stat("未覆盖", s.uncovered || 0, "warn")}
    </div>
    <section class="card" style="margin-top:16px">
      <div class="label">程序事实</div>
      <p>模块 ${esc(sum.module || "未识别")} · 文件 ${sum.files || 0} · 函数 ${sum.funcs || 0} · 调用 ${sum.calls || 0} · 耗时 ${s.duration_ms || 0} ms · 精确率 ${pct(s.precision)}</p>
      ${(sum.notes || []).map((n) => `<div class="muted small">${esc(n)}</div>`).join("")}
    </section>
    ${coverageCard(res)}
    <section class="card" style="margin-top:16px"><div class="label">优先看的发现</div>${findingTable((res.findings || []).slice(0, 8), res.engagement.id)}</section>`;
}

function coverageCard(res) {
  const cov = res.coverage || [];
  if (!cov.length) return "";
  return `<section class="card" style="margin-top:16px">
    <div class="label">覆盖账本</div>
    <table><thead><tr><th>领域</th><th>类别</th><th>汇点面</th><th>假设</th><th>确认</th><th>待复核</th><th>驳回</th><th>未覆盖</th></tr></thead><tbody>
      ${cov.flatMap((c) => (c.categories || []).map((cat) => `<tr>
        <td>${esc(c.domain)} <span class="pill ${c.complete ? "done" : "pending"}">${c.complete ? "完整" : "有缺口"}</span></td>
        <td class="mono">${esc(cat.category)}</td><td>${cat.surfaces || 0}</td><td>${cat.hypotheses || 0}</td>
        <td>${cat.confirmed || 0}</td><td>${cat.likely || 0}</td><td>${cat.rejected || 0}</td>
        <td>${cat.uncovered || 0}</td>
      </tr>`)).join("")}
    </tbody></table>
    <p class="muted small" style="margin-top:10px">没有覆盖证据的类别不会被写成干净。第一轮跑高信号规则，后续轮次展开启发式规则。</p>
  </section>`;
}

function verifyTab(res) {
  const rows = (res.verdicts || []).filter((v) => state.showRejected || v.status !== "rejected");
  return `<section class="card">
    <label class="checks"><input type="checkbox" id="show-rejected" ${state.showRejected ? "checked" : ""}/> 显示已驳回</label>
    <table><thead><tr><th>裁决</th><th>置信</th><th>规则</th><th>函数</th><th>轨迹</th></tr></thead><tbody>
      ${rows.map((v) => `<tr><td><span class="pill ${esc(v.status)}">${esc(statusText(v.status))}</span>${v.sanitized ? ' <span class="muted small">已清理</span>' : ""}</td><td>${esc(v.confidence || "—")}</td><td class="mono">${esc(v.rule_id)}</td><td>${esc(v.func_name || "")}</td><td>${esc((v.trace || []).join("；"))}</td></tr>`).join("") || `<tr><td colspan="5" class="empty">没有裁决</td></tr>`}
    </tbody></table></section>`;
}

function eventsTab(res) {
  return `<section class="card">
    <div class="label">事件时间线</div>
    ${timelineHTML(res.events)}
  </section>`;
}
function timelineHTML(events) {
  const items = (events || []).map(timelineItem).join("");
  return `<div class="timeline" id="event-timeline">${items || `<div class="empty">还没有事件。</div>`}</div>`;
}
function timelineItem(e) {
  return `<div class="tl-item">
    <span class="tl-dot ${esc(e.kind)}"></span>
    <div class="tl-body">
      <div class="tl-meta"><time>${esc(e.time)}</time><span class="pill ${esc(e.kind)}">${esc(e.agent)}</span><span class="muted small">${esc(stageName(e.stage))}</span></div>
      <p>${esc(e.message)}</p>
    </div>
  </div>`;
}

let eventSource = null;
function closeEventStream() {
  if (eventSource) { eventSource.close(); eventSource = null; }
  state.live = false;
}
function initEventStream() {
  closeEventStream();
  const id = state.route.id;
  if (!id || !state.detail || state.detail.engagement?.status !== "running" || !window.EventSource) return;
  const seen = new Set((state.detail.events || []).map((e) => e.id));
  state.live = true;
  eventSource = new EventSource(`/api/engagements/${id}/events`);
  eventSource.addEventListener("status", (evt) => {
    try {
      const s = JSON.parse(evt.data);
      if (!state.detail) return;
      state.detail.engagement.status = s.status;
      state.detail.engagement.stage = s.stage;
      if (s.stats) state.detail.stats = s.stats;
      const pill = document.querySelector("[data-eng-status]");
      if (pill) { pill.className = "pill " + s.status; pill.textContent = statusText(s.status); }
      if (s.status !== "running") closeEventStream();
    } catch { /* ignore malformed frame */ }
  });
  eventSource.addEventListener("event", (evt) => {
    try {
      const ev = JSON.parse(evt.data);
      if (!ev.id || seen.has(ev.id)) return;
      seen.add(ev.id);
      const list = document.getElementById("event-timeline");
      if (list) {
        const empty = list.querySelector(".empty");
        if (empty) empty.remove();
        list.insertAdjacentHTML("beforeend", timelineItem(ev));
      }
      if (state.detail) state.detail.events = (state.detail.events || []).concat(ev);
    } catch { /* ignore malformed frame */ }
  });
  eventSource.onerror = () => closeEventStream();
}

function campaignTab(res) {
  const steps = res.campaign?.steps || [];
  if (!steps.length) return `<section class="card"><div class="empty">确认发现出现后才会生成验证战役。</div></section>`;
  const approvals = Object.fromEntries((res.approvals || []).map((a) => [a.finding_id, a]));
  return `<section class="card"><div class="chain">${steps.map((st) => {
    const ap = approvals[st.finding_id];
    const wait = st.kind === "signoff" && st.needs_approval && ap && ap.status === "pending";
    return `<article>
      <div class="phase">${esc(st.phase)}</div>
      <div><b>${esc(st.title)}</b><div class="muted small">${esc(st.detail || "等待执行")}</div></div>
      <div>${stepAction(st, wait)}</div>
    </article>`;
  }).join("")}</div>
  <p class="muted small" style="margin-top:12px">允许的动作只有证据复核、影响面、修复建议和签收。</p></section>`;
}

function stepAction(st, wait) {
  if (st.status === "done") return `<button class="btn" disabled>已完成</button>`;
  if (st.status === "blocked") return `<span class="pill blocked">已阻断</span>`;
  if (wait) return `<span class="pill pending">先签收</span>`;
  if (!can("campaign:run")) return `<span class="muted small">当前角色不能推进</span>`;
  return `<button class="btn" data-step="${esc(st.id)}">执行</button>`;
}

function reportTab(res) {
  return `<section class="card">
    <div class="page-head"><div><h1 style="font-size:16px">证据报告</h1></div>
      <div class="row-actions">${exportMenu(res.engagement.id, false)}</div></div>
    <pre class="mono" style="white-space:pre-wrap">${esc(res.report_markdown || "报告还没生成")}</pre>
  </section>`;
}

function memoryGraph(mem) {
  const all = (mem && mem.nodes) || [];
  let nodes = all.filter((n) => n.status !== "rejected");
  if (nodes.length > 48) nodes = nodes.filter((n) => n.kind === "goal" || n.kind === "finding" || n.kind === "approval" || n.kind === "fact" || n.kind === "coverage" || n.kind === "card" || n.status === "confirmed");
  if (!nodes.length) return `<div class="empty">记忆图还是空的。</div>`;
  const ids = new Set(nodes.map((n) => n.id));
  const edges = ((mem && mem.edges) || []).filter((e) => ids.has(e.from) && ids.has(e.to));
  const cols = ["fact", "goal", "card", "coverage", "hypothesis", "verdict", "finding", "approval"];
  const grouped = cols.map((k) => nodes.filter((n) => n.kind === k)).filter((g) => g.length);
  const pos = {};
  const colW = 180, rowH = 64, pad = 20;
  grouped.forEach((g, ci) => g.forEach((n, ri) => { pos[n.id] = { x: pad + ci * colW, y: pad + ri * rowH }; }));
  const width = pad * 2 + grouped.length * colW;
  const height = pad * 2 + Math.max(...grouped.map((g) => g.length), 1) * rowH;
  const lines = edges.map((e) => {
    const a = pos[e.from], b = pos[e.to];
    if (!a || !b) return "";
    return `<line x1="${a.x + 70}" y1="${a.y + 16}" x2="${b.x}" y2="${b.y + 16}" stroke="currentColor" opacity="0.35"/>`;
  }).join("");
  const boxes = nodes.map((n) => {
    const p = pos[n.id];
    if (!p) return "";
    return `<g><rect x="${p.x}" y="${p.y}" width="140" height="32" rx="6" fill="var(--card)" stroke="var(--line)"/><text x="${p.x + 8}" y="${p.y + 20}" font-size="11" fill="currentColor">${esc(n.title).slice(0, 16)}</text></g>`;
  }).join("");
  return `<div class="graph"><svg viewBox="0 0 ${width} ${height}" width="${width}" height="${height}">${lines}${boxes}</svg></div>`;
}

function bindPage(root) {
  root.querySelectorAll("[data-href]").forEach((btn) => btn.onclick = () => go(btn.dataset.href));
  root.querySelectorAll("[data-open]").forEach((btn) => btn.onclick = () => go("/engagement/" + btn.dataset.open + "/overview"));
  root.querySelectorAll("[data-tab]").forEach((btn) => btn.onclick = () => go(`/engagement/${state.route.id}/${btn.dataset.tab}`));
  root.querySelectorAll("[data-filter]").forEach((btn) => btn.onclick = () => { state.filter = btn.dataset.filter; renderPage(); });
  const box = root.querySelector("#show-rejected");
  if (box) box.onchange = () => { state.showRejected = box.checked; renderPage(); };
  const neu = root.querySelector("#new-user");
  if (neu) neu.onclick = () => openUser(null);
  root.querySelectorAll("[data-user-edit]").forEach((btn) => btn.onclick = () => openUser((state.users || []).find((u) => u.id === btn.dataset.userEdit)));
  root.querySelectorAll("[data-decide]").forEach((btn) => btn.onclick = () => decide(btn.dataset.eng, btn.dataset.id, btn.dataset.decide));
  root.querySelectorAll("[data-step]").forEach((btn) => btn.onclick = () => runStep(btn.dataset.step));
  root.querySelectorAll("[data-open-finding]").forEach((btn) => btn.onclick = () => openFinding(btn.dataset.openFinding, btn.dataset.fid));
  root.querySelectorAll("[data-evo-accept]").forEach((btn) => btn.onclick = () => acceptEvolution(btn.dataset.evoAccept));
  root.querySelectorAll("[data-evo-publish]").forEach((btn) => btn.onclick = () => publishEvolution(btn.dataset.evoPublish));
  const rollback = root.querySelector("#evo-rollback");
  if (rollback) rollback.onclick = rollbackEvolution;
  const newProvider = root.querySelector("#new-provider");
  if (newProvider) newProvider.onclick = () => openProvider(null);
  root.querySelectorAll("[data-provider-edit]").forEach((btn) => btn.onclick = () => openProvider(btn.dataset.providerEdit));
  root.querySelectorAll("[data-provider-test]").forEach((btn) => btn.onclick = () => testProvider(btn.dataset.providerTest));
  root.querySelectorAll("[data-provider-del]").forEach((btn) => btn.onclick = () => deleteProvider(btn.dataset.providerDel));
  const saveRoute = root.querySelector("#save-routing");
  if (saveRoute) saveRoute.onclick = saveRouting;
  const newMCP = root.querySelector("#new-mcp");
  if (newMCP) newMCP.onclick = () => openMCP(null);
  root.querySelectorAll("[data-mcp-edit]").forEach((btn) => btn.onclick = () => openMCP(btn.dataset.mcpEdit));
  root.querySelectorAll("[data-mcp-test]").forEach((btn) => btn.onclick = () => testMCP(btn.dataset.mcpTest));
  root.querySelectorAll("[data-mcp-discover]").forEach((btn) => btn.onclick = () => discoverMCP(btn.dataset.mcpDiscover));
  root.querySelectorAll("[data-mcp-tools]").forEach((btn) => btn.onclick = () => openMCPTools(btn.dataset.mcpTools));
  root.querySelectorAll("[data-mcp-del]").forEach((btn) => btn.onclick = () => deleteMCP(btn.dataset.mcpDel));
  const newKB = root.querySelector("#new-kb");
  if (newKB) newKB.onclick = () => openKBCard(null);
  root.querySelectorAll("[data-kb-del]").forEach((btn) => btn.onclick = () => deleteKBCard(btn.dataset.kbDel));
  root.querySelectorAll("[data-cap-probe]").forEach((btn) => btn.onclick = () => openCapProbe(btn.dataset.capProbe));
  if (state.route.tab === "events") initEventStream();
}

async function openCreate() {
  state.wizard = {
    step: 1, source: "local", workspace: null, tree: [], paths: [], domains: ["all"],
    tactical: [], mode: "deep", budget: 180, rounds: 0, providers: [], mcp: [], mcpIDs: [], changedOnly: false, error: "", caps: [],
  };
  try {
    const [providers, mcp] = await Promise.all([
      api("/api/llm/providers").catch(() => []),
      can("mcp:read") ? api("/api/mcp/servers").catch(() => []) : [],
    ]);
    state.wizard.providers = providers || [];
    state.wizard.mcp = mcp || [];
  } catch { /* 模型/MCP 可选 */ }
  renderWizard();
}
function closeModal() {
  if (state.wizard?.es) { try { state.wizard.es.close(); } catch {} state.wizard.es = null; }
  if (state.wizard?.timer) { clearInterval(state.wizard.timer); state.wizard.timer = null; }
  document.getElementById("modal").classList.add("hidden");
}
function wizardError() {
  const w = state.wizard;
  return w.error ? `<section class="card" style="margin-bottom:12px"><div class="pill rejected">${esc(w.error)}</div></section>` : "";
}
function renderWizard() {
  const w = state.wizard;
  const modal = document.getElementById("modal");
  modal.classList.remove("hidden");
  let body = "";
  if (w.step === 1) body = wizardStep1(w);
  else if (w.step === 2) body = wizardStep2(w);
  else body = wizardStep3(w);
  modal.innerHTML = `<div class="dialog wide wizard">
    <div class="wizard-head"><h2>新建审计</h2><span class="muted small">步骤 ${w.step} / 3</span></div>
    <div class="wizard-steps">${[["目标来源", 1], ["范围与维度", 2], ["模式与资源", 3]].map(([label, n]) => `<span class="${w.step === n ? "on" : w.step > n ? "done" : ""}"><em>${n}</em>${label}</span>`).join("")}</div>
    ${wizardError()}
    ${body}
  </div>`;
  bindWizard();
}
function wizardStep1(w) {
  const ws = w.workspace;
  if (ws && (ws.status === "fetching" || ws.status === "extracting")) {
    return `<section class="card">
      <div class="label">${ws.status === "fetching" ? "正在拉取仓库" : "正在解压源码"}</div>
      <div class="progress"><span style="width:${Math.max(3, ws.progress || 0)}%"></span></div>
      <p class="muted small">${esc(ws.source_url || ws.name)} · ${ws.progress || 0}%</p>
    </section>`;
  }
  if (ws && (ws.status === "error" || ws.status === "unsupported")) {
    return `<section class="card"><div class="empty">${esc(ws.error || ws.profile?.reason || "工作区不可用")}</div>
      <div class="dialog-actions"><button class="btn-ghost" data-wz-back>返回</button></div></section>`;
  }
  const tabs = `<div class="tabs">${[["local", "本地目录"], ["git", "Git 仓库"], ["upload", "上传源码"]].map(([id, label]) => `<button class="${w.source === id ? "on" : ""}" data-wz-source="${id}">${label}</button>`).join("")}</div>`;
  if (w.source === "local") {
    return `${tabs}<form id="wizard-local" class="form card" style="margin-top:12px">
      <label>名称<input name="name" type="text" placeholder="例如:支付服务" /></label>
      <label>目标路径<input name="path" type="text" placeholder="F:\\path\\to\\module" required /></label>
      ${state.meta.sample ? `<p class="muted small">样例：<button type="button" class="btn-ghost" id="wz-sample">${esc(state.meta.sample)}</button></p>` : ""}
      <div class="dialog-actions"><button type="button" class="btn-ghost" data-wz-cancel>取消</button><button class="btn" type="submit">预检并继续</button></div>
    </form>`;
  }
  if (w.source === "git") {
    return `${tabs}<form id="wizard-git" class="form card" style="margin-top:12px">
      <p class="muted small">只允许 https:// 或 ssh://。默认浅克隆；填写基线引用可启用增量 Diff 审计。</p>
      <label>名称<input name="name" type="text" placeholder="例如:order-service" /></label>
      <label>仓库地址<input name="url" type="text" placeholder="https://github.com/org/repo.git" required /></label>
      <div class="grid-form">
        <label>分支 / Tag / Commit<input name="ref" type="text" placeholder="main" /></label>
        <label>基线引用（可选）<input name="base_ref" type="text" placeholder="main 或 commit" /></label>
      </div>
      <label>HTTPS Token（可选）<input name="auth_token" type="password" placeholder="仅用于本次拉取，不落盘" /></label>
      <label>SSH 私钥（可选）<textarea name="ssh_key" rows="3" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea></label>
      <label class="checks"><input name="allow_private" type="checkbox" ${can("user:write") ? "" : "disabled"} />允许内网 / 本机 Git 地址（仅管理员）</label>
      <div class="dialog-actions"><button type="button" class="btn-ghost" data-wz-cancel>取消</button><button class="btn" type="submit">拉取并预检</button></div>
    </form>`;
  }
  return `${tabs}<form id="wizard-upload" class="form card" style="margin-top:12px">
    <p class="muted small">支持 .zip / .tar / .tar.gz / .tgz。服务端会拒绝路径穿越、符号链接和超限包。</p>
    <label>名称<input name="name" type="text" placeholder="例如:上传源码" /></label>
    <label>源码包<input name="file" type="file" accept=".zip,.tar,.gz,.tgz" required /></label>
    <div class="dialog-actions"><button type="button" class="btn-ghost" data-wz-cancel>取消</button><button class="btn" type="submit">上传并预检</button></div>
  </form>`;
}
function renderWizardTree(nodes, depth, selected) {
  return (nodes || []).map((n) => {
    const pad = 8 + depth * 16;
    const icon = n.type === "dir" ? "▸" : "·";
    return `<div class="wz-node" style="padding-left:${pad}px">
      <label><input type="checkbox" data-wz-path="${esc(n.path)}" ${selected.includes(n.path) ? "checked" : ""}/><span class="mono">${icon} ${esc(n.name)}</span>${n.type === "file" ? `<span class="muted small">${n.size || 0} B</span>` : ""}</label>
      ${n.children?.length ? renderWizardTree(n.children, depth + 1, selected) : ""}
    </div>`;
  }).join("");
}
function wizardStep2(w) {
  const ws = w.workspace;
  if (!ws) return `<section class="card"><div class="empty">工作区未就绪。</div></section>`;
  const p = ws.profile || {};
  const domains = [["injection", "注入 / SQLi / 命令 / 反序列化"], ["path", "路径穿越 / 压缩条目"], ["network", "SSRF / 重定向 / 超时 / CORS"], ["crypto", "弱加密 / 随机数 / TLS"], ["secret", "硬编码凭据 / 日志泄露"], ["exposure", "过宽权限 / Cookie / 鉴权"], ["supply", "供应链"]];
  const packs = [["web-injection", "Web 注入"], ["ssrf", "SSRF 与出站"], ["traversal", "路径穿越"], ["authz", "认证 / 越权"], ["deserialization", "反序列化"], ["secrets", "硬编码凭据"]];
  return `<section class="card">
    <div class="grid stats">
      ${stat("语言", (p.languages || []).join(" / ") || "未识别", "")}
      ${stat("Go 文件", p.go_files || 0, "ok")}
      ${stat("C/C++ 文件", p.c_files || 0, "")}
      ${stat("移动端文件", p.mobile_files || 0, "")}
      ${stat("框架", (p.frameworks || []).join(" / ") || "—", "")}
      ${stat("变更文件", (ws.changed_files || []).length, "gold")}
    </div>
    <p class="muted small" style="margin-top:10px">构建文件：${esc((p.build_files || []).join("，") || "—")}</p>
    ${p.supported ? "" : `<div class="pill rejected">${esc(p.reason || "当前工作区没有可分析的 Go 源码")}</div>`}
  </section>
  <section class="card" style="margin-top:12px">
    <div class="label">审计路径（不选表示整个工作区）</div>
    <label class="checks" style="margin-bottom:8px"><input id="wz-changed-only" type="checkbox" ${w.changedOnly ? "checked" : ""}/>只审计 Git 变更文件（未选择路径时生效）</label>
    <div class="wz-tree">${renderWizardTree(w.tree || [], 0, w.paths || []) || `<div class="empty">目录为空</div>`}</div>
  </section>
  <section class="card" style="margin-top:12px">
    <div class="label">漏洞维度</div>
    <div class="checks wz-checks">
      <label><input type="checkbox" data-wz-domain="all" ${w.domains.includes("all") ? "checked" : ""}/>全部</label>
      ${domains.map(([id, label]) => `<label><input type="checkbox" data-wz-domain="${id}" ${w.domains.includes(id) ? "checked" : ""}/>${label}</label>`).join("")}
    </div>
    <div class="grid-form" style="margin-top:12px">
      <label>CWE（可选，逗号分隔）<input name="wz-cwes" type="text" value="${esc(w.cwes || "")}" placeholder="CWE-89,CWE-918" /></label>
      <label>忽略规则（每行一个 glob）<textarea name="wz-ignore" rows="3" placeholder="**/*_test.go&#10;internal/generated/**">${esc(w.ignore || "")}</textarea></label>
    </div>
    <div class="checks wz-checks" style="margin-top:10px">
      ${packs.map(([id, label]) => `<label><input type="checkbox" data-wz-pack="${id}" ${w.tactical?.includes(id) ? "checked" : ""}/>${label}</label>`).join("")}
    </div>
  </section>
  <div class="dialog-actions">
    <button class="btn-ghost" data-wz-back>上一步</button>
    <button class="btn" data-wz-next ${p.supported ? "" : "disabled"}>下一步</button>
  </div>`;
}
function wizardStep3(w) {
  const providers = w.providers || [];
  const mcp = w.mcp || [];
  return `<section class="card">
    <div class="grid-form">
      <label>审计模式<select id="wz-mode">
        ${[["quick", "快速初筛（Tier 0）"], ["deep", "深度代码审计（多轮 + 知识库）"], ["hybrid", "混合深度挖掘（MCP / 远端核验）"]].map(([v, t]) => `<option value="${v}" ${w.mode === v ? "selected" : ""}>${t}</option>`).join("")}
      </select></label>
      <label>预算（秒）<input id="wz-budget" type="number" min="10" max="3600" value="${w.budget || 180}" /></label>
      <label>编排轮次（0 = 按模式）<input id="wz-rounds" type="number" min="0" max="8" value="${w.rounds || 0}" /></label>
      <label>模型供应商<select id="wz-provider"><option value="">自动 / 环境变量</option>${providers.map((p) => `<option value="${esc(p.id)}" ${w.provider === p.id ? "selected" : ""}>${esc(p.name)} · ${esc(p.model)}</option>`).join("")}</select></label>
    </div>
    <div class="label" style="margin-top:14px">能力方向</div>
    <div class="checks wz-checks">
      ${CAPS.map(([id, name]) => `<label><input type="checkbox" data-wz-cap="${id}" ${(w.caps || []).includes(id) ? "checked" : ""}/>${name}</label>`).join("")}
    </div>
    <p class="muted small">不选表示使用默认白盒流水线。Web 黑盒 / PWN 等执行类能力需要后续放行。</p>
    <div class="label" style="margin-top:14px">MCP / Hermes 执行节点</div>
    <div class="checks wz-checks">
      ${mcp.length ? mcp.map((s) => `<label><input type="checkbox" data-wz-mcp="${esc(s.id)}" ${w.mcpIDs?.includes(s.id) ? "checked" : ""}/>${esc(s.name)} <span class="muted small">${esc(s.transport)}</span></label>`).join("") : `<span class="muted small">没有已配置的 MCP 节点</span>`}
    </div>
    <p class="muted small" style="margin-top:12px">混合模式会记录 MCP 节点绑定；当前确定性引擎仍以本地事实和验证器为准，MCP 工具调用在 M3 审批门之后开放。</p>
  </section>
  <div class="dialog-actions">
    <button class="btn-ghost" data-wz-back>上一步</button>
    <button class="btn" data-wz-start>开始审计</button>
  </div>`;
}
function bindWizard() {
  const modal = document.getElementById("modal");
  modal.querySelectorAll("[data-wz-source]").forEach((btn) => btn.onclick = () => { state.wizard.source = btn.dataset.wzSource; state.wizard.workspace = null; state.wizard.error = ""; renderWizard(); });
  modal.querySelectorAll("[data-wz-cancel]").forEach((btn) => btn.onclick = closeModal);
  const sample = modal.querySelector("#wz-sample");
  if (sample) sample.onclick = () => { modal.querySelector("[name=path]").value = state.meta.sample; if (!modal.querySelector("[name=name]").value) modal.querySelector("[name=name]").value = "样例 vulnapp"; };
  const local = modal.querySelector("#wizard-local");
  if (local) local.onsubmit = wizardLocal;
  const git = modal.querySelector("#wizard-git");
  if (git) git.onsubmit = wizardGit;
  const upload = modal.querySelector("#wizard-upload");
  if (upload) upload.onsubmit = wizardUpload;
  modal.querySelectorAll("[data-wz-path]").forEach((box) => box.onchange = () => {
    const p = box.dataset.wzPath;
    const set = new Set(state.wizard.paths || []);
    if (box.checked) set.add(p); else set.delete(p);
    state.wizard.paths = Array.from(set);
  });
  modal.querySelectorAll("[data-wz-domain]").forEach((box) => box.onchange = () => {
    const id = box.dataset.wzDomain;
    if (id === "all") state.wizard.domains = box.checked ? ["all"] : [];
    else {
      const set = new Set((state.wizard.domains || []).filter((x) => x !== "all"));
      if (box.checked) set.add(id); else set.delete(id);
      state.wizard.domains = Array.from(set);
    }
  });
  modal.querySelectorAll("[data-wz-pack]").forEach((box) => box.onchange = () => {
    const set = new Set(state.wizard.tactical || []);
    if (box.checked) set.add(box.dataset.wzPack); else set.delete(box.dataset.wzPack);
    state.wizard.tactical = Array.from(set);
  });
  modal.querySelectorAll("[data-wz-mcp]").forEach((box) => box.onchange = () => {
    const set = new Set(state.wizard.mcpIDs || []);
    if (box.checked) set.add(box.dataset.wzMcp); else set.delete(box.dataset.wzMcp);
    state.wizard.mcpIDs = Array.from(set);
  });
  modal.querySelectorAll("[data-wz-cap]").forEach((box) => box.onchange = () => {
    const set = new Set(state.wizard.caps || []);
    if (box.checked) set.add(box.dataset.wzCap); else set.delete(box.dataset.wzCap);
    state.wizard.caps = Array.from(set);
  });
  const changedOnly = modal.querySelector("#wz-changed-only");
  if (changedOnly) changedOnly.onchange = () => { state.wizard.changedOnly = changedOnly.checked; };
  const back = modal.querySelector("[data-wz-back]");
  if (back) back.onclick = () => { state.wizard.step = Math.max(1, state.wizard.step - 1); if (state.wizard.step === 1) state.wizard.workspace = null; renderWizard(); };
  const next = modal.querySelector("[data-wz-next]");
  if (next) next.onclick = () => {
    state.wizard.cwes = modal.querySelector("[name=wz-cwes]")?.value || "";
    state.wizard.ignore = modal.querySelector("[name=wz-ignore]")?.value || "";
    state.wizard.step = 3;
    renderWizard();
  };
  const start = modal.querySelector("[data-wz-start]");
  if (start) start.onclick = () => startWizardAudit(modal);
  modal.onclick = (ev) => { if (ev.target === modal) closeModal(); };
}
async function wizardLocal(ev) {
  ev.preventDefault();
  const fd = new FormData(ev.target);
  try {
    const ws = await api("/api/workspaces/local", { method: "POST", body: JSON.stringify({ name: fd.get("name"), path: fd.get("path") }) });
    await enterWorkspace(ws);
  } catch (err) { state.wizard.error = err.message; renderWizard(); }
}
async function wizardGit(ev) {
  ev.preventDefault();
  const fd = new FormData(ev.target);
  try {
    const ws = await api("/api/workspaces/git", {
      method: "POST",
      body: JSON.stringify({
        name: fd.get("name"), url: fd.get("url"), ref: fd.get("ref"), base_ref: fd.get("base_ref"),
        auth_token: fd.get("auth_token") || "", ssh_key: fd.get("ssh_key") || "",
        allow_private: fd.get("allow_private") === "on",
      }),
    });
    state.wizard.workspace = ws;
    state.wizard.error = "";
    renderWizard();
    watchWorkspace(ws.id);
  } catch (err) { state.wizard.error = err.message; renderWizard(); }
}
async function wizardUpload(ev) {
  ev.preventDefault();
  const form = new FormData(ev.target);
  try {
    const res = await fetch("/api/workspaces/upload", { method: "POST", body: form });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "上传失败");
    state.wizard.workspace = data;
    state.wizard.error = "";
    renderWizard();
    watchWorkspace(data.id);
  } catch (err) { state.wizard.error = err.message; renderWizard(); }
}
function watchWorkspace(id) {
  if (state.wizard.es) { try { state.wizard.es.close(); } catch {} }
  if (window.EventSource) {
    const es = new EventSource(`/api/workspaces/${id}/events`);
    state.wizard.es = es;
    es.onmessage = async (evt) => {
      try {
        const ws = JSON.parse(evt.data);
        state.wizard.workspace = ws;
        if (["ready", "unsupported", "error"].includes(ws.status)) {
          es.close(); state.wizard.es = null;
          await enterWorkspace(ws);
        } else renderWizard();
      } catch { /* ignore */ }
    };
    es.onerror = () => { es.close(); state.wizard.es = null; pollWorkspace(id); };
  } else {
    pollWorkspace(id);
  }
}
function pollWorkspace(id) {
  if (state.wizard.timer) clearInterval(state.wizard.timer);
  state.wizard.timer = setInterval(async () => {
    try {
      const ws = await api(`/api/workspaces/${id}`);
      state.wizard.workspace = ws;
      if (["ready", "unsupported", "error"].includes(ws.status)) {
        clearInterval(state.wizard.timer); state.wizard.timer = null;
        await enterWorkspace(ws);
      } else renderWizard();
    } catch (err) {
      clearInterval(state.wizard.timer); state.wizard.timer = null;
      state.wizard.error = err.message; renderWizard();
    }
  }, 1200);
}
async function enterWorkspace(ws) {
  state.wizard.workspace = ws;
  if (ws.status !== "ready") {
    state.wizard.error = ws.error || ws.profile?.reason || "工作区不可用";
    state.wizard.step = 1;
    renderWizard();
    return;
  }
  try {
    const tree = await api(`/api/workspaces/${ws.id}/tree`);
    state.wizard.tree = tree || [];
    state.wizard.paths = (ws.changed_files || []).slice();
    state.wizard.changedOnly = (ws.changed_files || []).length > 0;
    state.wizard.step = 2;
    state.wizard.error = "";
  } catch (err) { state.wizard.error = err.message; }
  renderWizard();
}
async function startWizardAudit(modal) {
  const w = state.wizard;
  if (!w.workspace) { toast("工作区未就绪"); return; }
  try {
    const created = await api("/api/engagements", {
      method: "POST",
      body: JSON.stringify({
        name: w.workspace.name,
        workspace_id: w.workspace.id,
        paths: w.paths || [],
        ignore: String(w.ignore || "").split(/\r?\n/).map((s) => s.trim()).filter(Boolean),
        domains: w.domains && w.domains.length ? w.domains : ["all"],
        cwes: String(w.cwes || "").split(",").map((s) => s.trim()).filter(Boolean),
        tactical_packs: w.tactical || [],
        mode: modal.querySelector("#wz-mode")?.value || "deep",
        budget_seconds: Number(modal.querySelector("#wz-budget")?.value || 180),
        max_rounds: Number(modal.querySelector("#wz-rounds")?.value || 0),
        mcp_server_ids: w.mcpIDs || [],
        llm_provider_id: modal.querySelector("#wz-provider")?.value || "",
        changed_only: !!w.changedOnly,
        capabilities: w.caps || [],
      }),
    });
    closeModal();
    toast("审计已开始");
    go("/engagement/" + created.id + "/overview");
  } catch (err) { state.wizard.error = err.message; renderWizard(); }
}

async function decide(eng, id, decision) {
  const comment = decision === "approved" ? "同意记录，不执行攻击动作" : "驳回";
  try {
    await api(`/api/engagements/${eng}/approvals/${id}`, { method: "POST", body: JSON.stringify({ decision, comment }) });
    toast(decision === "approved" ? "已签收" : "已驳回");
    await refresh();
  } catch (err) { toast(err.message); }
}
async function runStep(stepID) {
  try {
    state.detail = await api(`/api/engagements/${state.route.id}/steps/${stepID}`, { method: "POST", body: "{}" });
    renderPage();
  } catch (err) { toast(err.message); }
}

function codeBlock(code) {
  if (!code || !code.length) return "";
  return `<pre class="code">${code.map((l) => `<span class="${l.hit ? "hit" : ""}"><i>${l.number}</i>${esc(l.text)}</span>`).join("")}</pre>`;
}
function pathSteps(path) {
  if (!path || !path.length) return "";
  return `<div class="taint-path">${path.map((p) => `<div class="taint-step ${esc(p.kind)}"><b>${esc(p.kind)}</b><span>${esc(p.text)}</span></div>`).join("")}</div>`;
}
async function openFinding(engId, fid) {
  if (!engId || !fid) return;
  try {
    const fr = await api(`/api/engagements/${engId}/findings/${fid}`);
    renderFindingDrawer(fr);
  } catch (err) { toast(err.message); }
}
function renderFindingDrawer(fr) {
  const f = fr.finding || {};
  const cvss = fr.cvss || {};
  const panel = document.getElementById("drawer-panel");
  panel.innerHTML = `
    <div class="drawer-head">
      <div class="row-actions"><span class="pill ${esc(f.severity)}">${esc(sevText(f.severity))}</span><span class="pill ${esc(f.status)}">${esc(statusText(f.status))}</span></div>
      <button class="icon-btn" id="drawer-close" title="关闭">✕</button>
    </div>
    <h2>${esc(f.title)}</h2>
    <p class="mono muted small">${esc(f.rule_id)} · ${esc(f.cwe || "—")} · ${esc(f.file)}:${f.line || ""} ${esc(f.function || "")}</p>
    ${cvss.score ? `<div class="cvss"><div class="cvss-score ${esc(f.severity)}">${cvss.score.toFixed(1)}</div><div><div class="label">CVSS 3.1</div><code>${esc(cvss.vector || "")}</code></div></div>` : ""}
    ${fr.epss ? `<div class="label">EPSS 野外利用概率</div><div class="cvss"><div class="cvss-score">${(fr.epss.score * 100).toFixed(1)}%</div><div><div class="label">分位 ${(fr.epss.percentile * 100).toFixed(1)}%</div><code class="muted small">${esc(fr.epss.source)}</code></div></div>` : ""}
    ${pathSteps(fr.path)}
    ${codeBlock(fr.code)}
    ${fr.patch ? `<div class="label">修复示例</div><pre class="code diff">${esc(fr.patch)}</pre>` : ""}
    <div class="label">修复建议</div><p class="muted">${esc(f.remediation || "—")}</p>
    ${f.evidence ? `<div class="label">证据</div><div class="evidence">${esc(f.evidence)}</div>` : ""}
    ${(f.reproduction || []).length ? `<div class="label">复现过程</div><ol>${f.reproduction.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>` : ""}
    ${f.poc && f.poc.script ? `<div class="label">复现 PoC（${esc(f.poc.engine)}）</div><pre class="code">${esc(f.poc.script)}</pre>` : ""}
    ${f.poc && f.poc.target ? `<div class="label">验证</div><p class="muted">目标 ${esc(f.poc.target)} · 状态 ${esc(f.poc.status)}${f.poc.verified ? " · 已验证" : ""}</p>` : ""}
    ${f.poc && f.poc.output ? `<div class="label">验证输出</div><pre class="code">${esc(f.poc.output)}</pre>` : ""}
    ${f.poc && f.poc.screenshot ? `<div class="label">复现截图</div><code class="mono small">${esc(f.poc.screenshot)}</code>` : ""}
    ${f.poc && f.poc.pcap ? `<div class="label">验证抓包（pcap）</div><pre class="code">${esc(f.poc.pcap)}</pre>` : ""}
    ${f.poc && (f.poc.suricata || []).length ? `<div class="label">Suricata 检测规则</div><pre class="code">${esc(f.poc.suricata.join("\n"))}</pre>` : ""}
    ${f.advisory ? `<div class="label">模型复核（不改变裁决）</div><p class="muted">${esc(f.advisory.verdict)} / ${esc(f.advisory.priority)}：${esc(f.advisory.rationale)}</p>` : ""}
  `;
  document.getElementById("drawer").classList.add("open");
  document.getElementById("drawer-close").onclick = closeDrawer;
}
function closeDrawer() {
  document.getElementById("drawer").classList.remove("open");
}

async function refresh() {
  if (!state.user) return;
  if (!(state.route.name === "engagement" && state.route.tab === "events")) closeEventStream();
  try {
    state.list = await api("/api/engagements");
    if (state.route.name === "engagement") state.detail = await api("/api/engagements/" + state.route.id);
    if (state.route.name === "findings" || state.route.name === "dashboard") state.findings = await api("/api/findings");
    if (state.route.name === "reports") state.reports = await api("/api/reports");
    if (state.route.name === "approvals" || state.route.name === "dashboard") state.approvals = await api("/api/approvals");
    if (state.route.name === "llm" && can("llm:read")) {
      const [providers, routes, usage] = await Promise.all([
        api("/api/llm/providers"), api("/api/llm/routing"), api("/api/llm/usage?limit=200"),
      ]);
      state.llm = { providers: providers || [], routes: routes || {}, usage: usage || { totals: {}, rows: [] } };
      if ((providers || []).some((p) => p.enabled)) state.meta.llm = true;
    }
    if (state.route.name === "mcp" && can("mcp:read")) {
      const [servers, workers] = await Promise.all([api("/api/mcp/servers"), api("/api/bus/workers")]);
      state.mcp = { servers: servers || [], workers: workers || [], tools: [] };
    }
    if (state.route.name === "kb" && can("kb:read")) {
      state.kb = await api("/api/kb/cards") || [];
    }
    if (state.route.name === "caps") {
      const caps = await api("/api/capabilities");
      state.caps = caps || { capabilities: [], providers: {} };
    }
    if (state.route.name === "evolution") state.evolution = await api("/api/evolution");
    if (state.route.name === "users" && can("user:read")) {
      state.users = await api("/api/users");
      const catalog = await api("/api/roles");
      state.roles = catalog.roles || [];
      state.policies = catalog.policies || [];
    }
  } catch (err) {
    if (err.status === 401) return;
    toast(err.message);
  }
  renderPage();
}

function showLogin() {
  document.getElementById("layout").classList.add("hidden");
  document.getElementById("login").classList.remove("hidden");
}
function showApp() {
  document.getElementById("login").classList.add("hidden");
  document.getElementById("layout").classList.remove("hidden");
}

async function logout() {
  try { await api("/api/logout", { method: "POST", body: "{}" }); } catch { /* 已退出 */ }
  state.user = null;
  state.list = [];
  state.detail = null;
  showLogin();
}

function openPassword() {
  const modal = document.getElementById("modal");
  modal.classList.remove("hidden");
  modal.innerHTML = `<form class="dialog" id="password-form">
    <h2>修改口令</h2>
    <div class="form">
      <label>原口令<input name="old" type="password" required /></label>
      <label>新口令<input name="next" type="password" minlength="8" required /></label>
      <div class="dialog-actions"><button type="button" class="btn-ghost" id="cancel">取消</button><button class="btn" type="submit">保存</button></div>
    </div>
  </form>`;
  modal.querySelector("#cancel").onclick = closeModal;
  modal.onclick = (ev) => { if (ev.target === modal) closeModal(); };
  modal.querySelector("#password-form").onsubmit = async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api("/api/me/password", { method: "POST", body: JSON.stringify({ old_password: fd.get("old"), new_password: fd.get("next") }) });
      closeModal();
      toast("口令已更新");
    } catch (err) { toast(err.message); }
  };
}

function openUser(user) {
  const modal = document.getElementById("modal");
  modal.classList.remove("hidden");
  const roles = state.roles.length ? state.roles : [
    { id: "auditor", name: "审计员" }, { id: "reviewer", name: "复核员" }, { id: "viewer", name: "观察员" }, { id: "admin", name: "管理员" },
  ];
  const clearances = [["standard", "标准"], ["elevated", "提升"], ["privileged", "特权"]];
  modal.innerHTML = `<form class="dialog" id="user-form">
    <h2>${user ? "编辑用户" : "新建用户"}</h2>
    <div class="form">
      ${user ? `<label>用户名<input type="text" value="${esc(user.username)}" disabled /></label>` : `<label>用户名<input name="username" type="text" required /></label>`}
      <label>显示名<input name="display_name" type="text" value="${esc(user?.display_name || "")}" required /></label>
      <label>口令<input name="password" type="password" ${user ? "" : "required"} placeholder="${user ? "留空则不修改" : "至少 8 位"}" /></label>
      <label>角色<select name="role">${roles.map((r) => `<option value="${esc(r.id)}" ${user?.role === r.id ? "selected" : ""}>${esc(r.name)}</option>`).join("")}</select></label>
      <label>团队<input name="team" type="text" value="${esc(user?.team || "")}" placeholder="留空表示不参与团队隔离" /></label>
      <label>许可级别<select name="clearance">${clearances.map(([id, name]) => `<option value="${id}" ${(user?.clearance || "standard") === id ? "selected" : ""}>${name}</option>`).join("")}</select></label>
      <label>授权路径<textarea name="scopes" rows="3" placeholder="每行一个目录前缀，留空表示不限制">${esc((user?.scopes || []).join("\n"))}</textarea></label>
      ${user ? `<label class="checks"><input name="disabled" type="checkbox" ${user.disabled ? "checked" : ""}/> 停用账号</label>` : ""}
      <div class="dialog-actions"><button type="button" class="btn-ghost" id="cancel">取消</button><button class="btn" type="submit">保存</button></div>
    </div>
  </form>`;
  modal.querySelector("#cancel").onclick = closeModal;
  modal.onclick = (ev) => { if (ev.target === modal) closeModal(); };
  modal.querySelector("#user-form").onsubmit = async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const body = {
      username: user ? user.username : fd.get("username"),
      display_name: fd.get("display_name"),
      password: fd.get("password") || "",
      role: fd.get("role"),
      team: fd.get("team") || "",
      clearance: fd.get("clearance"),
      scopes: String(fd.get("scopes") || "").split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
      disabled: fd.get("disabled") === "on",
    };
    try {
      if (user) await api("/api/users/" + user.id, { method: "PATCH", body: JSON.stringify(body) });
      else await api("/api/users", { method: "POST", body: JSON.stringify(body) });
      closeModal();
      toast(user ? "用户已更新" : "用户已创建");
      await refresh();
    } catch (err) { toast(err.message); }
  };
}

async function boot() {
  state.route = parseHash();
  try {
    state.user = await api("/api/me");
  } catch (err) {
    if (err.status !== 401) toast(err.message);
    return;
  }
  showApp();
  try { state.meta = await api("/api/meta"); } catch { state.meta = {}; }
  renderShell();
  await refresh();
}

window.addEventListener("hashchange", async () => {
  state.route = parseHash();
  if (!state.user) return;
  renderShell();
  await refresh();
});
document.getElementById("login-form").onsubmit = async (ev) => {
  ev.preventDefault();
  const fd = new FormData(ev.target);
  const errEl = document.getElementById("login-error");
  errEl.textContent = "";
  try {
    state.user = await api("/api/login", { method: "POST", body: JSON.stringify({ username: fd.get("username"), password: fd.get("password") }) });
    showApp();
    try { state.meta = await api("/api/meta"); } catch { state.meta = {}; }
    renderShell();
    await refresh();
  } catch (err) {
    errEl.textContent = err.message;
  }
};
document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") { closeModal(); closeDrawer(); } });
document.querySelector("#drawer .drawer-backdrop").onclick = closeDrawer;
setInterval(async () => {
  const running = state.list.some((x) => x.status === "running") || state.detail?.engagement?.status === "running";
  if (!running || state.live || !document.getElementById("modal").classList.contains("hidden")) return;
  await refresh();
}, 1200);
boot();
