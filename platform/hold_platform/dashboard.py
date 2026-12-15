"""Self-hosted Hold Platform dashboard served by the same FastAPI service."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

DASHBOARD_HTML = r'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hold Platform</title>
<style>
:root{color-scheme:dark;--bg:#0b1220;--panel:#111b2e;--line:#22314d;--text:#e6eefb;--muted:#9bb0d0;--accent:#1e88ff;--danger:#ff5c6c;--warn:#ffb547;--ok:#43d18a}
*{box-sizing:border-box}body{margin:0;font:15px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text)}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding:14px 20px;border-bottom:1px solid var(--line);background:#0d1626;position:sticky;top:0;z-index:5}
h1{font-size:18px;margin:0;letter-spacing:.02em}main{max-width:1180px;margin:0 auto;padding:18px 16px 60px}
input,select,textarea,button{font:inherit}input,select,textarea{width:100%;background:#0a1322;color:var(--text);border:1px solid var(--line);border-radius:8px;padding:9px 10px}
button{background:var(--accent);color:#04101f;border:0;border-radius:8px;padding:9px 13px;font-weight:650;cursor:pointer}button:disabled{opacity:.55;cursor:wait}button.ghost{background:#17243b;color:var(--text);border:1px solid var(--line)}button.small{padding:5px 9px;font-size:13px}
label{display:block;font-size:12px;color:var(--muted);margin:10px 0 4px;text-transform:uppercase;letter-spacing:.05em}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin:14px 0}.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px}
.card h2{font-size:13px;color:var(--muted);margin:0 0 8px;text-transform:uppercase;letter-spacing:.05em}.big{font-size:26px;font-weight:700}
section{margin:18px 0;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px}section h2{font-size:15px;margin:0 0 10px}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px 6px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted);font-weight:600}
.row{display:flex;flex-wrap:wrap;gap:10px;align-items:end}.row>div{flex:1;min-width:170px}.muted{color:var(--muted)}.pill{display:inline-block;padding:2px 8px;border-radius:99px;font-size:12px;background:#1a2a45}
.crit,.high{color:var(--danger)}.medium{color:var(--warn)}.low,.info{color:var(--muted)}.ok{color:var(--ok)}
.tabs{display:flex;flex-wrap:wrap;gap:6px;margin:12px 0}.tabs button{background:#14213a;color:var(--text);border:1px solid var(--line)}.tabs button.active{background:var(--accent);color:#04101f}
.hidden{display:none}.toast{font-size:13px;color:var(--muted);margin-top:8px;min-height:18px}.tokenbox{background:#091221;border:1px dashed var(--line);padding:10px;border-radius:8px;word-break:break-all;font-family:ui-monospace,monospace;font-size:13px;margin-top:8px}
.login{max-width:420px;margin:9vh auto;padding:20px}.switch{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:8px 0;border-bottom:1px solid var(--line)}
@media(max-width:700px){th:nth-child(3),td:nth-child(3){display:none}}
</style>
</head>
<body>
<div id="loginView" class="card login">
  <h1>Hold Platform</h1>
  <p class="muted">Self-hosted device and mail security console.</p>
  <label for="email">Email</label><input id="email" type="email" autocomplete="username" placeholder="owner@company.com">
  <label for="password">Password</label><input id="password" type="password" autocomplete="current-password">
  <p><button id="loginBtn" style="width:100%">Sign in</button></p>
  <div id="loginMsg" class="toast"></div>
</div>
<div id="appView" class="hidden">
  <header>
    <h1>Hold Platform</h1>
    <div class="row" style="align-items:center;gap:8px">
      <span id="who" class="muted"></span>
      <button class="ghost small" id="refreshBtn">Refresh</button>
      <button class="ghost small" id="logoutBtn">Sign out</button>
    </div>
  </header>
  <main>
    <div class="tabs" id="tabs">
      <button data-tab="overview" class="active">Overview</button>
      <button data-tab="devices">Devices</button>
      <button data-tab="alerts">Alerts</button>
      <button data-tab="policy">Policy</button>
      <button data-tab="enroll">Enrollment</button>
      <button data-tab="mail">Mail</button>
      <button data-tab="audit">Audit</button>
    </div>
    <div id="msg" class="toast"></div>
    <div id="tab-overview">
      <div class="grid" id="summaryCards"></div>
      <section><h2>Latest devices</h2><div id="overviewDevices" class="muted">Loading…</div></section>
    </div>
    <div id="tab-devices" class="hidden"><section><h2>Devices</h2><div id="devicesTable" class="muted">Loading…</div></section></div>
    <div id="tab-alerts" class="hidden"><section><h2>Alerts</h2><div id="alertsList" class="muted">Loading…</div></section></div>
    <div id="tab-policy" class="hidden">
      <section>
        <h2>Policy</h2>
        <p class="muted" id="policyVersion"></p>
        <div id="policySwitches"></div>
        <p><button id="savePolicyBtn">Save policy</button></p>
        <div class="toast" id="policyMsg"></div>
      </section>
    </div>
    <div id="tab-enroll" class="hidden">
      <section>
        <h2>Create enrollment token</h2>
        <div class="row">
          <div><label for="enrollLabel">Device label (optional)</label><input id="enrollLabel" maxlength="200" placeholder="Finance laptop"></div>
          <div><label for="enrollMinutes">Expires in minutes (1–10080)</label><input id="enrollMinutes" type="number" min="1" max="10080" value="60"></div>
          <div style="flex:0"><button id="createEnrollBtn">Create token</button></div>
        </div>
        <div id="enrollOut"></div>
        <p class="muted">A token works once. Give it to the agent; the agent exchanges it for a device token.</p>
      </section>
    </div>
    <div id="tab-mail" class="hidden">
      <section>
        <h2>Mail connections</h2>
        <div id="mailList" class="muted">Loading…</div>
        <p class="muted">Live Microsoft 365 and Google Workspace connections need tenant admin consent. Mock connections are for local tests only and are refused unless the server enables mock mail.</p>
      </section>
    </div>
    <div id="tab-audit" class="hidden"><section><h2>Audit log (latest 200)</h2><div id="auditTable" class="muted">Loading…</div></section></div>
  </main>
</div>
<script>
const $ = (s) => document.querySelector(s);
let token = sessionStorage.getItem("hold_token") || "";
let me = null;
let currentPolicy = null;
const POLICY_LABELS = {
  scan_files:"Scan files (SHA-256; local engines)", file_upload:"Allow file upload", clamav:"ClamAV local scan", yara:"YARA local scan",
  check_installed_apps:"Installed app inventory", sms_module:"SMS module (Android optional)", quarantine_mail:"Quarantine risky mail",
  allow_sideload:"Allow sideloaded apps", block_unknown_sources:"Flag unknown sources"
};
function esc(v){return String(v ?? "").replace(/[&<>"']/g, c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function msg(t){$("#msg").textContent=t || "";}
function setTab(name){
  document.querySelectorAll("#tabs button").forEach(b=>b.classList.toggle("active", b.dataset.tab===name));
  ["overview","devices","alerts","policy","enroll","mail","audit"].forEach(n=>{const el=$("#tab-"+n); if(el) el.classList.toggle("hidden", n!==name);});
}
async function api(path, opts={}){
  const headers = Object.assign({"Accept":"application/json"}, opts.body ? {"Content-Type":"application/json"} : {}, token ? {"Authorization":"Bearer "+token} : {});
  const res = await fetch(path, Object.assign({}, opts, {headers}));
  let data = {}; try{data = await res.json();}catch(e){}
  if(res.status===401 || res.status===403 && /session|token/i.test(data.detail||"")){ if(path!=="/api/v1/auth/login") logout(); }
  if(!res.ok) throw new Error(data.detail || ("HTTP "+res.status));
  return data;
}
function logout(){ token=""; me=null; sessionStorage.removeItem("hold_token"); $("#appView").classList.add("hidden"); $("#loginView").classList.remove("hidden"); }
async function login(){
  $("#loginBtn").disabled = true; $("#loginMsg").textContent = "Signing in…";
  try {
    const data = await api("/api/v1/auth/login",{method:"POST",body:JSON.stringify({email:$("#email").value.trim(),password:$("#password").value})});
    token = data.token; me = data.user; sessionStorage.setItem("hold_token", token);
    $("#password").value=""; $("#loginMsg").textContent="";
    await showApp();
  } catch(e){ $("#loginMsg").textContent = e.message; }
  finally { $("#loginBtn").disabled = false; }
}
async function showApp(){
  try { const r = await api("/api/v1/auth/me"); me = r.user; } catch(e){ logout(); return; }
  $("#loginView").classList.add("hidden"); $("#appView").classList.remove("hidden");
  $("#who").textContent = me.email + " • " + me.role;
  await loadAll();
}
async function loadAll(){
  msg("Loading…");
  try {
    await Promise.all([loadSummary(), loadDevices(), loadAlerts(), loadPolicy(), loadMail(), loadAudit()]);
    msg("");
  } catch(e){ msg(e.message); }
}
function deviceTable(devs){
  if(!devs.length) return '<p class="muted">No devices enrolled yet.</p>';
  return '<table><thead><tr><th>Name</th><th>Platform</th><th>OS</th><th>Actor</th><th>Risk</th><th>Last seen</th></tr></thead><tbody>' +
    devs.map(d=>`<tr><td>${esc(d.name||d.device_id)}</td><td>${esc(d.platform)}</td><td>${esc(d.os_version)}</td><td>${esc(d.agent_version)}</td><td><span class="pill ${d.risk_score>=60?'crit':d.risk_score>=25?'high':d.risk_score>0?'medium':'ok'}">${esc(d.risk_score)}</span></td><td>${esc(d.last_seen_at)}</td></tr>`).join("") + '</tbody></table>';
}
async function loadSummary(){
  const r = await api("/api/v1/summary"); const s = r.summary || {};
  const cards = [["Devices", s.devices],["Open alerts", s.open_alerts],["High risk devices", s.high_risk],["Mail scans", s.mail_scans]];
  $("#summaryCards").innerHTML = cards.map(([k,v])=>`<div class="card"><h2>${esc(k)}</h2><div class="big">${esc(v ?? 0)}</div></div>`).join("");
}
async function loadDevices(){
  const r = await api("/api/v1/devices"); const devs = r.devices || [];
  $("#devicesTable").innerHTML = deviceTable(devs);
  $("#overviewDevices").innerHTML = deviceTable(devs.slice(0,5));
}
async function loadAlerts(){
  const r = await api("/api/v1/alerts"); const alerts = r.alerts || [];
  if(!alerts.length){ $("#alertsList").innerHTML = '<p class="muted">No alerts.</p>'; return; }
  $("#alertsList").innerHTML = alerts.map(a=>`<div style="border:1px solid var(--line);border-radius:10px;padding:10px;margin:8px 0">
    <div><span class="pill ${esc(a.severity)}">${esc(a.severity)}</span> <strong>${esc(a.title)}</strong> <span class="muted">${esc(a.status)} • ${esc(a.created_at)}</span></div>
    <div class="muted" style="margin-top:4px">${esc(a.body)}</div>
    ${a.status==="open" ? `<p><button class="small" onclick="resolveAlert('${esc(a.id)}', this)">Resolve</button></p>` : ""}</div>`).join("");
}
async function resolveAlert(id, btn){
  btn.disabled = true;
  try { await api(`/api/v1/alerts/${encodeURIComponent(id)}/resolve`,{method:"POST"}); msg("Alert resolved."); await loadAlerts(); await loadSummary(); }
  catch(e){ msg(e.message); btn.disabled = false; }
}
async function loadPolicy(){
  const r = await api("/api/v1/policy"); const p = r.policy || {}; currentPolicy = p.settings || {};
  $("#policyVersion").textContent = "Version " + (p.version ?? 1) + " • updated " + (p.updated_at || "");
  const editable = me && ["owner","admin"].includes(me.role);
  $("#policySwitches").innerHTML = Object.keys(POLICY_LABELS).map(k=>`<div class="switch"><div><div>${esc(POLICY_LABELS[k])}</div><div class="muted" style="font-size:12px">${esc(k)}</div></div>
    <input type="checkbox" style="width:auto" data-policy="${esc(k)}" ${currentPolicy[k]?"checked":""} ${editable?"":"disabled"}></div>`).join("") +
    `<div class="row" style="margin-top:10px"><div><label>Report interval (minutes, 1–1440)</label><input id="policyInterval" type="number" min="1" max="1440" value="${esc(currentPolicy.report_interval_minutes ?? 60)}" ${editable?"":"disabled"}></div></div>`;
  $("#savePolicyBtn").disabled = !editable;
}
async function savePolicy(){
  if(!currentPolicy) return;
  const settings = {};
  document.querySelectorAll("[data-policy]").forEach(el=>{ settings[el.dataset.policy] = el.checked; });
  settings.report_interval_minutes = parseInt($("#policyInterval").value,10);
  $("#savePolicyBtn").disabled = true; $("#policyMsg").textContent = "Saving…";
  try { const r = await api("/api/v1/policy",{method:"PUT",body:JSON.stringify({settings})}); $("#policyMsg").textContent = "Saved version " + (r.policy.version || "?"); await loadPolicy(); }
  catch(e){ $("#policyMsg").textContent = e.message; $("#savePolicyBtn").disabled = false; }
}
async function createEnroll(){
  $("#createEnrollBtn").disabled = true; $("#enrollOut").innerHTML = "";
  try {
    const body = {label: $("#enrollLabel").value.trim(), expires_minutes: parseInt($("#enrollMinutes").value,10) || 60};
    const r = await api("/api/v1/enrollment-tokens",{method:"POST",body:JSON.stringify(body)});
    $("#enrollOut").innerHTML = `<label>Enrollment token (shown once)</label><div class="tokenbox" id="tokenText">${esc(r.token)}</div><p><button class="ghost small" id="copyToken">Copy token</button> <span class="muted">Expires ${esc(r.expires_at)}</span></p>`;
    $("#copyToken").onclick = async()=>{ try{ await navigator.clipboard.writeText(r.token); msg("Token copied."); }catch(e){ msg("Copy failed. Select and copy it."); } };
    msg("Enrollment token created.");
  } catch(e){ msg(e.message); }
  finally { $("#createEnrollBtn").disabled = false; }
}
async function loadMail(){
  const r = await api("/api/v1/mail/connections"); const cons = r.connections || [];
  if(!cons.length){ $("#mailList").innerHTML = '<p class="muted">No mail connections configured.</p>'; return; }
  $("#mailList").innerHTML = cons.map(c=>`<div style="border:1px solid var(--line);border-radius:10px;padding:10px;margin:8px 0">
    <div><strong>${esc(c.name||c.mailbox||c.id)}</strong> <span class="pill">${esc(c.provider)}</span> <span class="muted">${esc(c.mailbox)}</span></div>
    <div class="muted">Last scan: ${esc(c.last_scan_at || "never")} • quarantine: ${c.quarantine ? "on" : "off"}</div>
    <p><button class="small" onclick="scanMail('${esc(c.id)}', this)">Scan now</button></p></div>`).join("");
}
async function scanMail(id, btn){
  btn.disabled = true; btn.textContent = "Scanning…";
  try { const r = await api(`/api/v1/mail/connections/${encodeURIComponent(id)}/scan`,{method:"POST",body:JSON.stringify({limit:20})}); msg("Scan done: " + (r.scanned ?? r.count ?? 0) + " messages checked."); await loadMail(); await loadSummary(); }
  catch(e){ msg(e.message); btn.disabled = false; btn.textContent = "Scan now"; }
}
async function loadAudit(){
  let r; try { r = await api("/api/v1/audit"); } catch(e){ $("#auditTable").innerHTML = '<p class="muted">' + esc(e.message) + '</p>'; return; }
  const rows = r.audit || [];
  if(!rows.length){ $("#auditTable").innerHTML = '<p class="muted">No audit entries.</p>'; return; }
  $("#auditTable").innerHTML = '<table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th></tr></thead><tbody>' +
    rows.map(a=>`<tr><td>${esc(a.created_at)}</td><td>${esc(a.actor_type)}:${esc(a.actor_id)}</td><td>${esc(a.action)}</td><td>${esc(a.target)}</td></tr>`).join("") + '</tbody></table>';
}
$("#loginBtn").onclick = login;
$("#password").addEventListener("keydown", e=>{ if(e.key==="Enter") login(); });
$("#logoutBtn").onclick = logout;
$("#refreshBtn").onclick = loadAll;
$("#savePolicyBtn").onclick = savePolicy;
$("#createEnrollBtn").onclick = createEnroll;
$("#tabs").addEventListener("click", e=>{ const b = e.target.closest("button[data-tab]"); if(b) setTab(b.dataset.tab); });
if(token) showApp();
</script>
</body>
</html>'''


def attach_dashboard(app: FastAPI, service, settings) -> None:
    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard_home():
        return HTMLResponse(DASHBOARD_HTML, headers={"Cache-Control": "no-store"})

    @app.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
    def dashboard_page():
        return HTMLResponse(DASHBOARD_HTML, headers={"Cache-Control": "no-store"})
