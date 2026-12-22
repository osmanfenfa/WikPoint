"use strict";
// WikPoint console. Device-supplied strings are untrusted: they are only ever
// inserted with textContent (via el()), never as HTML.

const $ = (id) => document.getElementById(id);
const REFRESH_MS = 10000;
let token = sessionStorage.getItem("wp_token");
let selectedId = null;
let timer = null;

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "onclick") node.addEventListener("click", v);
    else node.setAttribute(k, v);
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
  });
  if (res.status === 401 && path !== "/api/admin/login") { signOut(); throw new Error("Signed out"); }
  const body = res.headers.get("content-type")?.includes("json") ? await res.json() : null;
  if (!res.ok) throw new Error(body?.detail || `Request failed (${res.status})`);
  return body;
}

// ---------------------------------------------------------------- formatting

function ago(ts) {
  if (!ts) return "never";
  const s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}
const when = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : "–");
const riskClass = (r) => (r >= 60 ? "r-crit" : r >= 30 ? "r-high" : r >= 10 ? "r-med" : "r-low");
const PLATFORM = { windows: "Windows", macos: "macOS", linux: "Linux", android: "Android" };

function riskCell(score) {
  const fill = el("span", { class: riskClass(score) });
  fill.style.width = `${Math.max(4, score)}%`;
  return el("span", { class: "risk" }, el("span", { class: "bar" }, fill), el("span", { class: "num" }, score));
}

const complianceClass = (c) => (c >= 80 ? "c-good" : c >= 50 ? "c-mid" : "c-bad");

function complianceCell(score) {
  if (score === null || score === undefined) return el("span", { class: "sub" }, "–");
  const fill = el("span", { class: complianceClass(score) });
  fill.style.width = `${Math.max(4, score)}%`;
  return el("span", { class: "compliance" },
    el("span", { class: "bar" }, fill), el("span", { class: "num" }, `${score}%`));
}

const SVG = "http://www.w3.org/2000/svg";
function sparkline(points, key, color) {
  // points: [{received_at, risk_score, compliance}], oldest first. Values are 0–100.
  const w = 300, h = 40, n = points.length;
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
  svg.setAttribute("class", "spark");
  svg.setAttribute("preserveAspectRatio", "none");
  if (n < 2) return svg;
  const coords = points.map((p, i) => {
    const x = (i / (n - 1)) * w;
    const y = h - (Math.max(0, Math.min(100, p[key])) / 100) * (h - 4) - 2;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const path = document.createElementNS(SVG, "polyline");
  path.setAttribute("points", coords.join(" "));
  path.setAttribute("fill", "none");
  path.setAttribute("stroke", color);
  path.setAttribute("stroke-width", "2");
  path.setAttribute("stroke-linejoin", "round");
  svg.append(path);
  return svg;
}

// ---------------------------------------------------------------- views

async function loadFleet() {
  const [summary, devices] = await Promise.all([api("/api/admin/summary"), api("/api/admin/devices")]);
  const s = summary.open_findings;
  $("t-devices").textContent = summary.devices;
  $("t-online").textContent = summary.online;
  $("t-crit").textContent = (s.CRITICAL || 0) + (s.HIGH || 0);
  const comp = $("t-compliance");
  if (summary.compliance === null || summary.compliance === undefined) comp.textContent = "–";
  else { comp.replaceChildren(el("span", { class: complianceClass(summary.compliance) }, `${summary.compliance}%`)); }
  $("t-alerts").textContent = summary.open_alerts;

  const badge = $("alerts-badge");
  badge.textContent = summary.open_alerts;
  badge.hidden = summary.open_alerts === 0;

  const body = $("fleet-body");
  body.replaceChildren(...devices.map((d) =>
    el("tr", { class: `clickable${d.id === selectedId ? " selected" : ""}`, onclick: () => selectDevice(d.id) },
      el("td", {}, el("span", { class: `dot ${d.online ? "on" : "off"}` }), d.online ? "Online" : "Offline"),
      el("td", {}, el("div", { class: "host" }, d.hostname), el("div", { class: "sub" }, d.label)),
      el("td", {}, PLATFORM[d.platform] || d.platform, el("div", { class: "sub" }, d.os_version)),
      el("td", {}, complianceCell(d.compliance)),
      el("td", {}, riskCell(d.risk_score)),
      el("td", { class: "num" }, d.open_findings),
      el("td", { class: "sub" }, ago(d.last_seen)),
    )));
  $("fleet-empty").hidden = devices.length > 0;
  $("refreshed").textContent = `Updated ${new Date().toLocaleTimeString()}`;
  if (selectedId) await loadDetail(selectedId);
}

function checkRow(name, value) {
  const [cls, text] = value === true ? ["check-ok", "OK"] : value === false ? ["check-bad", "FAIL"] : ["check-unk", "Unknown"];
  return [el("span", {}, name.replaceAll("_", " ")), el("span", { class: cls }, text)];
}

async function loadDetail(id) {
  let d, history = [];
  try {
    [d, history] = await Promise.all([
      api(`/api/admin/devices/${encodeURIComponent(id)}`),
      api(`/api/admin/devices/${encodeURIComponent(id)}/history`).catch(() => []),
    ]);
  }
  catch { closeDetail(); return; }
  const panel = $("detail");
  const p = d.posture || {};
  const open = d.findings.filter((f) => !f.resolved_at);
  const resolved = d.findings.filter((f) => f.resolved_at).slice(0, 10);

  const cmd = (type, label) => el("button", { type: "button", onclick: async (e) => {
    e.target.disabled = true;
    try { await api(`/api/admin/devices/${encodeURIComponent(id)}/commands`, { method: "POST", body: JSON.stringify({ type }) }); }
    catch (err) { alert(err.message); }
    await loadDetail(id);
  } }, label);

  const finding = (f) => el("div", { class: `finding${f.resolved_at ? " resolved" : ""}` },
    el("span", { class: `sev ${f.severity}` }, f.severity),
    el("span", { class: "f-title" }, f.title),
    el("span", { class: "f-detail" }, f.detail, f.resolved_at ? ` · resolved ${ago(f.resolved_at)}` : ` · since ${ago(f.first_seen)}`));

  panel.replaceChildren(
    el("div", { class: "panel-head" },
      el("h2", {}, d.hostname),
      el("button", { class: "ghost", type: "button", onclick: closeDetail }, "Close")),
    el("div", {}, el("span", { class: `dot ${d.online ? "on" : "off"}` }), d.online ? "Online" : `Offline · last seen ${ago(d.last_seen)}`),
    el("dl", { class: "kv" },
      el("dt", {}, "Label"), el("dd", {}, d.label),
      el("dt", {}, "Platform"), el("dd", {}, `${PLATFORM[d.platform] || d.platform} · ${d.os_version}`),
      el("dt", {}, "Risk score"), el("dd", {}, riskCell(d.risk_score)),
      el("dt", {}, "Compliance"), el("dd", {}, complianceCell(d.compliance)),
      el("dt", {}, "Agent"), el("dd", {}, d.agent_version),
      el("dt", {}, "Enrolled"), el("dd", {}, when(d.enrolled_at)),
      el("dt", {}, "Last report"), el("dd", {}, p.received_at ? ago(p.received_at) : "none yet"),
      el("dt", {}, "Device ID"), el("dd", { class: "sub" }, d.id)),
    el("div", { class: "detail-actions" },
      cmd("scan_now", "Run full scan"),
      cmd("refresh_posture", "Refresh posture"),
      el("button", { class: "danger", type: "button", onclick: async () => {
        if (!confirm(`Retire ${d.hostname}? Its token stops working and it leaves the fleet.`)) return;
        await api(`/api/admin/devices/${encodeURIComponent(id)}`, { method: "DELETE" });
        closeDetail(); loadFleet();
      } }, "Retire")),
    history.length > 1 ? el("h3", {}, "Compliance trend") : null,
    history.length > 1 ? el("div", { class: "spark-wrap" },
      sparkline(history, "compliance", "var(--accent)"),
      el("span", { class: "sub" }, `${history.length} reports · latest ${history[history.length - 1].compliance}%`)) : null,
    el("h3", {}, `Open findings (${open.filter((f) => f.severity !== "INFO").length})`),
    open.length ? el("div", {}, ...open.map(finding)) : el("p", { class: "muted" }, "Nothing open."),
    p.checks ? el("h3", {}, "Posture checks") : null,
    p.checks ? el("div", { class: "checks" }, ...Object.entries(p.checks).flatMap(([k, v]) => checkRow(k, v))) : null,
    p.listening_ports?.length ? el("h3", {}, "Listening ports") : null,
    p.listening_ports?.length ? el("p", { class: "sub" }, p.listening_ports.join(", ")) : null,
    d.commands.length ? el("h3", {}, "Recent commands") : null,
    ...d.commands.slice(0, 5).map((c) => el("div", { class: "sub" },
      `${c.type} · ${c.status} · ${ago(c.created_at)}${c.result ? ` · ${c.result}` : ""}`)),
    resolved.length ? el("h3", {}, "Recently resolved") : null,
    ...resolved.map(finding),
  );
  panel.hidden = false;
  panel.parentElement.classList.add("has-detail");
}

function selectDevice(id) {
  selectedId = id;
  loadFleet();
}
function closeDetail() {
  selectedId = null;
  $("detail").hidden = true;
  $("detail").parentElement.classList.remove("has-detail");
  document.querySelectorAll("#fleet-body tr.selected").forEach((r) => r.classList.remove("selected"));
}

async function loadAlerts() {
  const showAll = $("alerts-show-all").checked;
  const rows = await api(`/api/admin/alerts?open_only=${showAll ? "false" : "true"}`);
  const body = $("alerts-body");
  const ackBtn = (a) => el("button", { class: "ghost small", type: "button", onclick: async (e) => {
    e.target.disabled = true;
    try { await api(`/api/admin/alerts/${a.id}/ack`, { method: "POST" }); } catch (err) { alert(err.message); }
    loadAlerts(); loadFleet().catch(() => {});
  } }, "Acknowledge");
  body.replaceChildren(...rows.map((a) =>
    el("tr", { class: `${a.acked_at ? "alert-acked" : ""} alert-${a.severity.toLowerCase()}` },
      el("td", { class: "sub" }, when(a.created_at)),
      el("td", {}, el("span", { class: `sev ${a.severity}` }, a.severity)),
      el("td", {}, a.hostname),
      el("td", {}, el("div", {}, a.title), el("div", { class: "sub" }, a.detail)),
      el("td", {}, a.acked_at ? el("span", { class: "sub" }, "acknowledged") : ackBtn(a)))));
  $("alerts-empty").hidden = rows.length > 0;
}

async function exportReport() {
  try {
    const res = await fetch("/api/admin/report?format=csv", { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) throw new Error(`Export failed (${res.status})`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = el("a", { href: url, download: "wikpoint-compliance.csv" });
    document.body.append(a); a.click(); a.remove();
    URL.revokeObjectURL(url);
  } catch (err) { alert(err.message); }
}

async function loadAudit() {
  const rows = await api("/api/admin/audit");
  $("audit-body").replaceChildren(...rows.map((r) =>
    el("tr", {}, el("td", { class: "sub" }, when(r.at)), el("td", {}, r.actor), el("td", {}, r.action),
      el("td", {}, r.target), el("td", { class: "sub" }, r.detail))));
}

function showTab(name) {
  $("fleet-view").hidden = name !== "fleet";
  $("alerts-view").hidden = name !== "alerts";
  $("audit-view").hidden = name !== "audit";
  $("nav-fleet").classList.toggle("active", name === "fleet");
  $("nav-alerts").classList.toggle("active", name === "alerts");
  $("nav-audit").classList.toggle("active", name === "audit");
  const load = name === "fleet" ? loadFleet : name === "alerts" ? loadAlerts : loadAudit;
  load().catch(() => {});
}

// ---------------------------------------------------------------- session

function startApp() {
  $("login-view").hidden = true;
  $("app-view").hidden = false;
  showTab("fleet");
  clearInterval(timer);
  timer = setInterval(() => {
    if (!$("fleet-view").hidden) loadFleet().catch(() => {});
    else if (!$("alerts-view").hidden) loadAlerts().catch(() => {});
    else if (!$("audit-view").hidden) loadAudit().catch(() => {});
  }, REFRESH_MS);
}
function signOut() {
  if (token) fetch("/api/admin/logout", { method: "POST", headers: { Authorization: `Bearer ${token}` } }).catch(() => {});
  token = null;
  sessionStorage.removeItem("wp_token");
  clearInterval(timer);
  $("app-view").hidden = true;
  $("login-view").hidden = false;
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("login-error").textContent = "";
  try {
    const { token: t } = await api("/api/admin/login", { method: "POST", body: JSON.stringify({ password: $("password").value }) });
    token = t;
    sessionStorage.setItem("wp_token", t);
    $("password").value = "";
    startApp();
  } catch (err) { $("login-error").textContent = err.message; }
});
$("btn-logout").addEventListener("click", signOut);
$("nav-fleet").addEventListener("click", () => showTab("fleet"));
$("nav-alerts").addEventListener("click", () => showTab("alerts"));
$("nav-audit").addEventListener("click", () => showTab("audit"));
$("btn-report").addEventListener("click", exportReport);
$("alerts-show-all").addEventListener("change", () => loadAlerts().catch(() => {}));
$("btn-ack-all").addEventListener("click", async () => {
  if (!confirm("Acknowledge all open alerts?")) return;
  try { await api("/api/admin/alerts/ack-all", { method: "POST" }); } catch (err) { alert(err.message); }
  loadAlerts(); loadFleet().catch(() => {});
});

// enrollment dialog
$("btn-enroll").addEventListener("click", () => {
  $("enroll-result").hidden = true;
  $("enroll-create").hidden = false;
  $("enroll-label").value = "";
  $("enroll-dialog").showModal();
});
$("enroll-close").addEventListener("click", () => $("enroll-dialog").close());
$("enroll-copy").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("enroll-cmd").textContent);
    $("enroll-copy").textContent = "Copied";
  } catch { $("enroll-copy").textContent = "Select the text and copy it"; }
  setTimeout(() => { $("enroll-copy").textContent = "Copy command"; }, 2000);
});
$("enroll-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const r = await api("/api/admin/enrollment-tokens", { method: "POST",
      body: JSON.stringify({ label: $("enroll-label").value, ttl_minutes: Number($("enroll-ttl").value) }) });
    $("enroll-code").textContent = r.code;
    $("enroll-expiry").textContent = `Single use · expires ${when(r.expires_at)}`;
    $("enroll-cmd").textContent =
      `python -m wikpoint_agent enroll --server ${location.origin} --code ${r.code}` +
      (r.ca_fingerprint ? ` --ca-fingerprint ${r.ca_fingerprint}` : "");
    $("enroll-phone").textContent = `Phone: open WikPoint Agent, enter server ${location.origin} and code ${r.code}.`;
    $("enroll-result").hidden = false;
    $("enroll-create").hidden = true;
  } catch (err) { alert(err.message); }
});

if (token) startApp(); else signOut();
