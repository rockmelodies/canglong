const NAV = [
  ["dashboard", "/dashboard", "总览", "grid"],
  ["audits", "/audits", "审计任务", "scan"],
  ["findings", "/findings", "发现", "bug"],
  ["approvals", "/approvals", "审批门", "shield"],
  ["users", "/users", "用户管理", "users"],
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
  users: [],
  policies: [],
  roles: [],
  filter: "all",
  showRejected: false,
  collapsed: localStorage.getItem("canglong-collapsed") === "1",
};

const ICONS = {
  grid: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>',
  scan: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 8V5h3M20 8V5h-3M4 16v3h3M20 16v3h-3"/><path d="M4 12h16"/></svg>',
  bug: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M8 9a4 4 0 0 1 8 0v2a4 4 0 0 1-8 0V9z"/><path d="M4 11h4M16 11h4M4 16h4M16 16h4M12 17v4"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z"/></svg>',
  layers: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 12l9 5 9-5"/><path d="M3 17l9 5 9-5"/></svg>',
  users: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M16 19v-1a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v1"/><circle cx="9.5" cy="8" r="3"/><path d="M20 19v-1a3 3 0 0 0-2.2-2.9"/><path d="M16 5.1a3 3 0 0 1 0 5.8"/></svg>',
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
    pending: "待处理", approved: "已签收", running: "进行中", completed: "已完成", failed: "失败", done: "已完成",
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
  const items = NAV.filter(([id]) => id !== "users" || can("user:read"));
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
    <span class="who">${esc(state.user?.display_name || "")} · ${esc(roleText(state.user?.role))}</span>
    <button class="btn-ghost" id="password">修改口令</button>
    <button class="btn-ghost" id="logout">退出</button>
    <button class="icon-btn" id="theme" title="切换主题">${ICONS.sun}</button>
    ${can("engagement:create") ? `<button class="btn" id="new-audit">新建审计</button>` : ""}`;
  document.querySelectorAll("#sidebar [data-href]").forEach((btn) => btn.onclick = () => go(btn.dataset.href));
  document.getElementById("collapse").onclick = () => {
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
  const map = { dashboard: "总览", audits: "审计任务", findings: "发现", approvals: "审批门", users: "用户管理", architecture: "架构" };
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
    approvals: viewApprovals,
    users: viewUsers,
    architecture: viewArchitecture,
    engagement: viewEngagement,
  }[state.route.name] || viewDashboard;
  root.innerHTML = view();
  bindPage(root);
  root.scrollTop = y;
}

function viewDashboard() {
  const confirmed = state.list.reduce((n, x) => n + (x.confirmed || 0), 0);
  const rejected = state.list.reduce((n, x) => n + (x.rejected || 0), 0);
  const uncovered = state.list.reduce((n, x) => n + (x.uncovered || 0), 0);
  const prec = confirmed + rejected === 0 ? 0 : confirmed / (confirmed + rejected);
  return `
    <div class="page-head"><div><h1>总览</h1><p>确定性事实打底，多轮编排推进，验证器把假设收成可行动的发现。</p></div></div>
    <div class="grid stats">
      ${stat("任务", state.list.length, "")}
      ${stat("已确认", confirmed, "ok")}
      ${stat("已驳回", rejected, "warn")}
      ${stat("未覆盖", uncovered, "warn")}
      ${stat("精确率", pct(prec), "gold")}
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
function stat(label, value, cls) {
  return `<section class="card stat ${cls}"><span>${label}</span><b>${esc(value)}</b></section>`;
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
    <section class="card">${findingTable(rows.map((r) => ({ ...r.finding, engagement_id: r.engagement_id, engagement_name: r.engagement_name })))}</section>`;
}
function chip(id, label) {
  return `<button class="btn-ghost ${state.filter === id ? "on" : ""}" data-filter="${id}">${label}</button>`;
}

function findingTable(rows) {
  if (!rows.length) return `<div class="empty">没有符合条件的发现。</div>`;
  return `<table><thead><tr><th>级别</th><th>状态</th><th>规则</th><th>位置</th><th>说明</th></tr></thead><tbody>
    ${rows.map((f) => `<tr>
      <td><span class="pill ${esc(f.severity)}">${esc(sevText(f.severity))}</span></td>
      <td><span class="pill ${esc(f.status)}">${esc(statusText(f.status))}</span></td>
      <td class="mono">${esc(f.rule_id)}</td>
      <td>${esc(f.engagement_name || "")}<div class="mono">${esc(f.file)}:${f.line || ""} ${esc(f.function || "")}</div></td>
      <td><b>${esc(f.title)}</b><div class="evidence">${esc(f.evidence || "")}</div><div class="muted small">${esc(f.remediation || "")}</div>
        ${f.source ? `<div class="muted small">来源 ${esc(f.source)}${f.advisory ? ` · 复核 ${esc(f.advisory.verdict)}/${esc(f.advisory.priority)}：${esc(f.advisory.rationale)}` : ""}</div>` : ""}</td>
    </tr>`).join("")}
  </tbody></table>`;
}

function viewApprovals() {
  if (!state.approvals.length) return `<div class="page-head"><div><h1>审批门</h1><p>高影响发现会停在这里。</p></div></div><section class="card"><div class="empty">当前没有审批。</div></section>`;
  return `
    <div class="page-head"><div><h1>审批门</h1><p>签收只记录人类裁决。它不会启动利用。</p></div></div>
    <section class="card"><table><thead><tr><th>任务</th><th>发现</th><th>状态</th><th></th></tr></thead><tbody>
      ${state.approvals.map((r) => `<tr>
        <td>${esc(r.engagement_name)}</td>
        <td><span class="pill ${esc(r.approval.severity)}">${esc(sevText(r.approval.severity))}</span> ${esc(r.approval.title)}
          <div class="muted small">${esc(r.approval.reason)}</div></td>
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
      ${can("user:write") ? `<button class="btn" id="new-user">新建用户</button>` : ""}</div>
    <section class="card"><table><thead><tr><th>用户</th><th>角色</th><th>团队</th><th>许可</th><th>路径范围</th><th>状态</th><th></th></tr></thead><tbody>
      ${(state.users || []).map((u) => `<tr>
        <td><b>${esc(u.display_name)}</b><div class="mono">${esc(u.username)}</div></td>
        <td>${esc(roleText(u.role))}</td>
        <td>${esc(u.team || "—")}</td>
        <td>${esc(clearanceText(u.clearance))}</td>
        <td class="small">${esc((u.scopes || []).join("，") || "不限制")}</td>
        <td>${u.disabled ? `<span class="pill failed">停用</span>` : `<span class="pill done">启用</span>`}</td>
        <td>${can("user:write") ? `<button class="btn-ghost" data-user-edit="${esc(u.id)}">编辑</button>` : ""}</td>
      </tr>`).join("") || `<tr><td colspan="7" class="empty">还没有用户</td></tr>`}
    </tbody></table></section>
    <section class="card prose" style="margin-top:16px"><h2>属性策略</h2><ul class="list">${(state.policies || []).map((p) => `<li>${esc(p)}</li>`).join("")}</ul>    </section>`;
}

function viewArchitecture() {
  const items = [
    ["规划器", "按导入和结构标记把审计拆成领域目标，不给执行器逐步指令。"],
    ["编排器", "第一轮跑高信号规则，后续轮次展开 ORM、模板等启发式规则；没有新假设时提前收口。"],
    ["执行器", "注入、路径、网络、密码学、凭据、暴露面、供应链并行产生假设。"],
    ["验证器", "重放调用、常量参数、清理函数、污点和入口可达性。常量汇点直接驳回。"],
    ["覆盖账本", "把汇点面和假设对账。有汇点面却没有假设的类别记为未覆盖，不能算干净。"],
    ["裁决器", "只有确认或待复核能成为发现。外部扫描和启发式规则不能单独升级为确认。"],
    ["记忆", "目标、假设、裁决、发现、覆盖和审批是一张可切片的图，不是整段对话。"],
    ["审批门", "高影响发现先停住。战役步骤只有复核、影响面、修复建议和签收。"],
    ["访问控制", "RBAC 决定角色能做哪类操作。ABAC 再用团队、授权路径和许可级别收紧到具体任务。"],
  ];
  return `
    <div class="page-head"><div><h1>架构</h1><p>${esc(state.meta.tagline || "")}。精度来自验证层的厚度，不来自模型单独下结论。</p></div></div>
    <div class="arch">${items.map(([h, p]) => `<article class="card"><h3>${h}</h3><p>${p}</p></article>`).join("")}</div>
    <section class="card prose" style="margin-top:16px">
      <h2>事实从哪里来</h2>
      <ul class="list">
        <li>标准库语法树、包内与跨函数污点传播、清理函数识别、从 main / init / HTTP 处理函数出发的可达性。</li>
        <li>可选的 govulncheck 与 gosec。前者可以成为供应链发现，后者只保留为待复核假设。</li>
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
      <div><span class="pill ${esc(e.status)}">${esc(statusText(e.status))}</span></div>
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
  if (tab === "findings") return `<section class="card">${findingTable(res.findings || [])}</section>`;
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
    <section class="card" style="margin-top:16px"><div class="label">优先看的发现</div>${findingTable((res.findings || []).slice(0, 8))}</section>`;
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
  const rows = res.events || [];
  if (!rows.length) return `<section class="card"><div class="empty">还没有事件。</div></section>`;
  return `<section class="card"><table><thead><tr><th>时间</th><th>角色</th><th>阶段</th><th>事件</th></tr></thead><tbody>
    ${rows.map((e) => `<tr><td class="mono">${esc(e.time)}</td><td>${esc(e.agent)}</td><td>${esc(stageName(e.stage))}</td><td>${esc(e.message)}</td></tr>`).join("")}
  </tbody></table></section>`;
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
    <div class="page-head"><div><h1 style="font-size:16px">证据报告</h1></div><a class="btn" href="/api/engagements/${esc(res.engagement.id)}/report">下载 Markdown</a></div>
    <pre class="mono" style="white-space:pre-wrap">${esc(res.report_markdown || "报告还没生成")}</pre>
  </section>`;
}

function memoryGraph(mem) {
  const all = (mem && mem.nodes) || [];
  let nodes = all.filter((n) => n.status !== "rejected");
  if (nodes.length > 48) nodes = nodes.filter((n) => n.kind === "goal" || n.kind === "finding" || n.kind === "approval" || n.kind === "fact" || n.kind === "coverage" || n.status === "confirmed");
  if (!nodes.length) return `<div class="empty">记忆图还是空的。</div>`;
  const ids = new Set(nodes.map((n) => n.id));
  const edges = ((mem && mem.edges) || []).filter((e) => ids.has(e.from) && ids.has(e.to));
  const cols = ["fact", "goal", "coverage", "hypothesis", "verdict", "finding", "approval"];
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
}

function openCreate() {
  const modal = document.getElementById("modal");
  modal.classList.remove("hidden");
  modal.innerHTML = `<form class="dialog" id="create-form">
    <h2>新建审计</h2>
    <p class="muted small">只读取本机路径。高影响动作不会自动执行。</p>
    <div class="form">
      <label>名称<input name="name" type="text" placeholder="例如 vulnapp" /></label>
      <label>目标路径<input name="target" type="text" placeholder="F:\\path\\to\\module" required /></label>
      <label>预算（秒）<input name="budget" type="number" min="10" max="3600" value="180" /></label>
      <label>编排轮次<input name="rounds" type="number" min="1" max="8" value="3" /></label>
      <div class="checks">
        <label><input name="tests" type="checkbox" />包含测试文件</label>
        <label><input name="vuln" type="checkbox" checked />govulncheck</label>
        <label><input name="gosec" type="checkbox" />gosec 仅作假设</label>
        ${state.meta.llm ? `<label><input name="triage" type="checkbox" ${state.meta.triage ? "checked" : ""}/>模型复核（只给意见）</label>` : ""}
      </div>
      <div class="dialog-actions">
        ${state.meta.sample ? `<button type="button" class="btn-ghost" id="use-sample">填入样例</button>` : ""}
        <button type="button" class="btn-ghost" id="cancel">取消</button>
        <button class="btn" type="submit">开始</button>
      </div>
    </div>
  </form>`;
  modal.querySelector("#cancel").onclick = closeModal;
  const sample = modal.querySelector("#use-sample");
  if (sample) sample.onclick = () => { modal.querySelector("[name=target]").value = state.meta.sample; if (!modal.querySelector("[name=name]").value) modal.querySelector("[name=name]").value = "样例 vulnapp"; };
  modal.querySelector("#create-form").onsubmit = submitCreate;
  modal.onclick = (ev) => { if (ev.target === modal) closeModal(); };
}
function closeModal() { document.getElementById("modal").classList.add("hidden"); }

async function submitCreate(ev) {
  ev.preventDefault();
  const fd = new FormData(ev.target);
  try {
    const created = await api("/api/engagements", {
      method: "POST",
      body: JSON.stringify({
        name: fd.get("name"),
        target: fd.get("target"),
        budget_seconds: Number(fd.get("budget") || 180),
        max_rounds: Number(fd.get("rounds") || 3),
        include_tests: fd.get("tests") === "on",
        enable_vulncheck: fd.get("vuln") === "on",
        enable_gosec: fd.get("gosec") === "on",
        enable_triage: fd.get("triage") === "on",
      }),
    });
    closeModal();
    toast("审计已开始");
    go("/engagement/" + created.id + "/overview");
  } catch (err) { toast(err.message); }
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

async function refresh() {
  if (!state.user) return;
  try {
    state.list = await api("/api/engagements");
    if (state.route.name === "engagement") state.detail = await api("/api/engagements/" + state.route.id);
    if (state.route.name === "findings") state.findings = await api("/api/findings");
    if (state.route.name === "approvals" || state.route.name === "dashboard") state.approvals = await api("/api/approvals");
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
document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") closeModal(); });
setInterval(async () => {
  const running = state.list.some((x) => x.status === "running") || state.detail?.engagement?.status === "running";
  if (!running || !document.getElementById("modal").classList.contains("hidden")) return;
  await refresh();
}, 1200);
boot();
