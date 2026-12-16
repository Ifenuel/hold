"""Self-hosted Hold Platform dashboard served by the same FastAPI service."""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

DASHBOARD_HTML = r'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hold Platform — dashboard</title>
<style>
:root{color-scheme:light dark;--bg:#F7F5EF;--panel:#FFFFFF;--panel2:#F3F0E7;--line:#E2DED2;--line2:#C9C4B6;--text:#101217;--muted:#565B66;--dim:#666C78;--blue:#1B2DFF;--blue2:#0D1BC2;--soft-blue:#ECE9FF;--danger:#B42318;--warn:#8A4F00;--ok:#067647;--soft-danger:#FDECEA;--soft-warn:#FFF3DC;--soft-ok:#E7F6EE}
*{box-sizing:border-box}
body{margin:0;font:16px/1.5 'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:var(--bg);color:var(--text);-webkit-font-smoothing:antialiased}
button,input,select,textarea{font:inherit;color:inherit}
button{cursor:pointer}
.hidden{display:none!important}
:focus-visible{outline:2px solid var(--blue);outline-offset:2px;border-radius:6px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:20px;letter-spacing:-.03em}
.mark{width:32px;height:32px;border-radius:9px;background:var(--blue);color:#fff;display:grid;place-items:center;font-weight:700;font-size:17px;box-shadow:0 5px 14px rgba(27,45,255,.22)}
.brand-sub{font-weight:500;color:var(--muted);font-size:14px;margin-left:4px}
.login-wrap{min-height:100vh;display:grid;place-items:center;padding:24px 16px}
.login-card{width:100%;max-width:420px;background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:24px;box-shadow:0 16px 40px rgba(16,18,23,.06)}
.login-card p{margin:6px 0 18px;color:var(--muted);font-size:14px}
label{display:block;font-size:13px;font-weight:600;color:var(--text);margin:12px 0 6px}
input[type=email],input[type=password],input[type=number],input[type=text],select,textarea{width:100%;min-height:46px;background:var(--panel);border:1px solid var(--line2);border-radius:10px;padding:10px 12px;font-size:15px}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--blue);box-shadow:0 0 0 3px rgba(27,45,255,.14)}
button{min-height:44px;background:var(--blue);color:#fff;border:1px solid var(--blue);border-radius:10px;padding:9px 15px;font-size:14px;font-weight:600}
button:hover{background:var(--blue2);border-color:var(--blue2)}
button:disabled{opacity:.55;cursor:not-allowed}
button.ghost{background:var(--panel);color:var(--text);border-color:var(--line2)}
button.ghost:hover{background:var(--panel2);border-color:var(--text)}
button.small{min-height:44px;padding:7px 13px;font-size:13px}
.login-card button[type=submit]{width:100%;min-height:48px;margin-top:6px}
.topbar{position:sticky;top:0;z-index:10;display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;padding:12px max(20px,calc((100% - 1120px)/2 + 16px));border-bottom:1px solid var(--line);background:rgba(247,245,239,.94);backdrop-filter:blur(12px)}
.top-actions{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.who{font-size:13px;color:var(--muted);margin-right:4px;overflow-wrap:anywhere}
main{max-width:1120px;margin:0 auto;padding:20px 16px 64px}
.tabs{display:flex;gap:4px;overflow-x:auto;padding:4px;background:var(--panel);border:1px solid var(--line);border-radius:12px;margin-bottom:14px;-webkit-overflow-scrolling:touch}
.tabs button{flex:0 0 auto;min-height:44px;background:transparent;color:var(--muted);border:1px solid transparent;padding:8px 13px;white-space:nowrap}
.tabs button:hover{background:var(--panel2);color:var(--text);border-color:transparent}
.tabs button.active{background:var(--blue);color:#fff;border-color:var(--blue);box-shadow:0 6px 16px rgba(36,66,245,.28)}
.subhead{font-size:12.5px;color:var(--muted);margin:2px 0 12px}
.chip-row{display:flex;gap:6px;flex-wrap:wrap;margin-top:6px}
.site-chip{font-size:11px;padding:3px 8px;border-radius:7px;border:1px solid var(--line2);color:var(--muted)}
.danger-btn{background:var(--panel);color:var(--danger);border-color:var(--line2)}
.danger-btn:hover{background:var(--soft-danger);border-color:var(--danger)}
.inline-msg{font-size:13px;color:var(--muted);min-height:18px;margin:4px 0 8px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:12px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px}
.card h2{font-size:12.5px;color:var(--muted);margin:0 0 6px;font-weight:600;letter-spacing:.02em;text-transform:uppercase}
.big{font-size:28px;font-weight:700;letter-spacing:-.03em;line-height:1.1}
section{margin:14px 0;background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px}
section h2{font-size:17px;margin:0 0 10px;font-weight:700;letter-spacing:-.01em}
section h3{font-size:15px;margin:0 0 8px;font-weight:600}
p{font-size:14px;line-height:1.55}
.row{display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end}.row>div{flex:1 1 170px;min-width:0}.row .shrink{flex:0 0 auto}
.muted{color:var(--muted)}
.pill{display:inline-block;padding:2px 8px;border-radius:8px;font-size:12px;font-weight:600;background:var(--panel2);color:var(--muted);border:1px solid var(--line)}
.crit,.high{color:var(--danger)}.medium{color:var(--warn)}.low,.info{color:var(--muted)}.ok{color:var(--ok)}
.pill.crit,.pill.high{background:var(--soft-danger);border-color:#E5B4B0}
.pill.medium{background:var(--soft-warn);border-color:#E7CC93}
.pill.low,.pill.info{background:var(--panel2)}
.pill.ok{background:var(--soft-ok);border-color:#A9D9BE}
.item{border:1px solid var(--line);border-radius:12px;padding:12px 14px;margin:10px 0;background:var(--panel)}
.item .head{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.item .body{margin-top:5px;color:var(--muted);font-size:13.5px;overflow-wrap:anywhere}
.item .actions{margin-top:10px}
.switch{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 0;border-bottom:1px solid var(--line);cursor:pointer;min-height:48px}
.switch:last-of-type{border-bottom:0}
.switch input{width:22px;height:22px;accent-color:var(--blue);flex:none}
.switch .sl{flex:1;font-size:14px}
.switch .sk{display:block;font-size:12px;color:var(--dim);margin-top:2px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.tokenbox{background:var(--bg);border:1px dashed var(--line2);padding:12px;border-radius:10px;word-break:break-all;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;margin-top:8px}
.toast{position:fixed;left:50%;bottom:24px;transform:translate(-50%,12px);opacity:0;pointer-events:none;z-index:100;max-width:min(420px,calc(100vw - 28px));padding:11px 15px;border-radius:12px;background:#0D3B26;border:1px solid #2F7B57;color:#E7F8EE;font-size:13.5px;text-align:center;box-shadow:0 14px 36px rgba(16,18,23,.24);transition:opacity .2s,transform .2s}
.toast.show{opacity:1;transform:translate(-50%,0)}
.toast.bad{background:#4A1714;border-color:#A94238;color:#FFE3E0}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:9px 8px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th{color:var(--muted);font-weight:600;font-size:12.5px}
tr:last-child td{border-bottom:0}
@media(max-width:700px){
  body{font-size:15.5px}
  .topbar{padding:10px 14px}
  .brand{font-size:18px}.brand-sub{display:none}
  .mark{width:30px;height:30px;font-size:15px}
  .who{width:100%;order:3;margin:0}
  main{padding:14px 12px 52px}
  .tabs{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));overflow:visible}
  .tabs button{padding:8px 2px;text-align:center;font-size:12.5px}
  section{padding:14px}
  table,thead,tbody,tr,td{display:block;width:100%}
  thead{display:none}
  tr{border:1px solid var(--line);border-radius:12px;padding:10px 12px;margin:10px 0;background:var(--panel)}
  td{border:0;padding:4px 0;display:flex;justify-content:space-between;gap:14px;text-align:right}
  td::before{content:attr(data-label);font-weight:600;color:var(--muted);text-align:left;flex:none}
  .row>div{flex:1 1 100%}
  .row .shrink{flex:1 1 100%}
  .row .shrink button{width:100%}
}
@media(prefers-color-scheme:dark){
  :root{--bg:#0D1626;--panel:#132139;--panel2:#182A46;--line:#263A57;--line2:#3A547A;--text:#F2F6FF;--muted:#B6C4DB;--dim:#93A7C9;--blue:#2442F5;--blue2:#1731CC;--soft-blue:#1D2B52;--danger:#FF948A;--warn:#FFC45C;--ok:#6FE0A6;--soft-danger:#351A18;--soft-warn:#332712;--soft-ok:#122C20}
  .topbar{background:rgba(13,22,38,.94)}
  .toast{background:#0F3A27;border-color:#2F7B57;color:#E7F8EE}
  .toast.bad{background:#4A1714;border-color:#A94238;color:#FFE3E0}
  .pill.crit,.pill.high{border-color:#6A3530}.pill.medium{border-color:#6B5425}.pill.ok{border-color:#2E6B4C}
}
@media(prefers-reduced-motion:reduce){*{transition-duration:.001ms!important}}
</style>
</head>
<body>
<div id="loginView" class="login-wrap">
  <div class="login-card">
    <div class="brand"><span class="mark">H</span><span>Hold <span class="brand-sub">Platform</span></span></div>
    <p>Self-hosted device and mail security console.</p>
    <form id="loginForm">
      <label for="email">Email</label><input id="email" type="email" autocomplete="username" placeholder="owner@company.com" required>
      <label for="password">Password</label><input id="password" type="password" autocomplete="current-password" required>
      <button id="loginBtn" type="submit">Sign in</button>
    </form>
    <div id="loginMsg" class="inline-msg" role="status" aria-live="polite"></div>
  </div>
</div>
<div id="appView" class="hidden">
  <header class="topbar">
    <div class="brand"><span class="mark">H</span><span>Hold <span class="brand-sub">Platform</span></span></div>
    <div class="top-actions">
      <span id="who" class="who"></span>
      <button class="ghost" id="refreshBtn" type="button">Refresh</button>
      <button class="ghost" id="logoutBtn" type="button">Sign out</button>
    </div>
  </header>
  <main>
    <div class="tabs" id="tabs" role="tablist" aria-label="Dashboard sections">
      <button role="tab" data-tab="overview" class="active" aria-selected="true" type="button">Overview</button>
      <button role="tab" data-tab="devices" aria-selected="false" type="button">Devices</button>
      <button role="tab" data-tab="alerts" aria-selected="false" type="button">Alerts</button>
      <button role="tab" data-tab="policy" aria-selected="false" type="button">Policy</button>
      <button role="tab" data-tab="setup" aria-selected="false" type="button">Setup</button>
      <button role="tab" data-tab="integrations" aria-selected="false" type="button">Integrations</button>
      <button role="tab" data-tab="audit" aria-selected="false" type="button">Audit</button>
    </div>
    <div id="msg" class="inline-msg" role="status"></div>
    <div id="tab-overview" role="tabpanel">
      <div class="grid" id="summaryCards"></div>
      <section><h2>Latest devices</h2><div id="overviewDevices" class="muted">Loading…</div></section>
    </div>
    <div id="tab-devices" class="hidden" role="tabpanel"><section><h2>Devices</h2><div id="devicesTable" class="muted">Loading…</div></section></div>
    <div id="tab-alerts" class="hidden" role="tabpanel"><section><h2>Alerts</h2><div id="alertsList" class="muted">Loading…</div></section></div>
    <div id="tab-policy" class="hidden" role="tabpanel">
      <section>
        <h2>Policy</h2>
        <p class="muted" id="policyVersion"></p>
        <div id="policySwitches"></div>
        <p><button id="savePolicyBtn" type="button">Save policy</button></p>
      </section>
    </div>
    <div id="tab-setup" class="hidden" role="tabpanel">
      <section>
        <h2>Create enrollment token</h2>
        <div class="row">
          <div><label for="enrollLabel">Device label (optional)</label><input id="enrollLabel" type="text" maxlength="200" placeholder="Finance laptop"></div>
          <div><label for="enrollMinutes">Expires in minutes (1–10080)</label><input id="enrollMinutes" type="number" min="1" max="10080" value="60"></div>
          <div class="shrink"><button id="createEnrollBtn" type="button">Create token</button></div>
        </div>
        <div id="enrollOut"></div>
        <p class="muted">A token works once. Give it to the agent; the agent exchanges it for a device token.</p>
      </section>
      <section>
        <h2>Mail connections</h2>
        <div id="mailList" class="muted">Loading…</div>
        <p class="muted">Live Microsoft 365 and Google Workspace connections need tenant admin consent. Mock connections are for local tests only and are refused unless the server enables mock mail.</p>
      </section>
    </div>
    <div id="tab-integrations" class="hidden" role="tabpanel">
      <section>
        <h2>Log and telemetry sources</h2>
        <p class="muted">Connect Wazuh, Velociraptor, Suricata, Zeek, OpenSearch or a custom webhook. Events become Hold alerts in the Alerts tab and actions are recorded in the audit log. Each source gets its own token.</p>
        <div class="row">
          <div><label for="intName">Name</label><input id="intName" type="text" maxlength="120" placeholder="Wazuh manager"></div>
          <div><label for="intKind">Source type</label><select id="intKind">
            <option value="wazuh">Wazuh</option><option value="velociraptor">Velociraptor</option>
            <option value="suricata">Suricata (EVE JSON)</option><option value="zeek">Zeek (notice JSON)</option>
            <option value="opensearch">OpenSearch / Elasticsearch pull</option><option value="webhook">Generic webhook</option>
          </select></div>
        </div>
        <div id="osFields" class="row hidden" style="margin-top:10px">
          <div><label for="osUrl">OpenSearch URL</label><input id="osUrl" type="url" placeholder="https://opensearch.company.com:9200"></div>
          <div><label for="osIndex">Index pattern</label><input id="osIndex" type="text" value="logs-*" maxlength="120"></div>
          <div><label for="osQuery">Search query</label><input id="osQuery" type="text" value="*" maxlength="500"></div>
        </div>
        <div id="osAuth" class="row hidden" style="margin-top:10px">
          <div><label for="osUser">Username (optional)</label><input id="osUser" type="text" autocomplete="off" maxlength="200"></div>
          <div><label for="osPass">Password (optional)</label><input id="osPass" type="password" autocomplete="new-password" maxlength="500"></div>
        </div>
        <p><button id="createIntBtn" type="button">Create source</button></p>
        <div id="intOut"></div>
        <p class="muted">Send events to <code>POST /api/v1/integrations/{id}/ingest</code> with header <code>Authorization: Bearer hx_int_...</code>. OpenSearch sources can also be pulled with Scan now.</p>
      </section>
      <section><h2>Connected sources</h2><div id="intList" class="muted">Loading…</div></section>
    </div>
    <div id="tab-audit" class="hidden" role="tabpanel"><section>
      <div class="audit-head" style="display:flex;justify-content:space-between;gap:10px;align-items:flex-start;flex-wrap:wrap">
        <div><h2>Audit log</h2><p class="muted" style="margin:0 0 10px">Latest 200 entries from this organization only.</p></div>
        <button id="backupBtn" class="ghost small" type="button">Download backup JSON</button>
      </div>
      <div id="auditTable" class="muted">Loading…</div>
    </section></div>
  </main>
</div>
<div id="toast" class="toast" role="status" aria-live="polite"></div>
<script>
const $ = (s) => document.querySelector(s);
let token = sessionStorage.getItem("hold_token") || "";
let me = null;
let currentPolicy = null;
let enrollToken = "";
let integrationToken = "";
let toastTimer = null;
const TABS = ["overview","devices","alerts","policy","setup","integrations","audit"];
const POLICY_LABELS = {
  scan_files:"Scan files (SHA-256; local engines)", file_upload:"Allow file upload", clamav:"ClamAV local scan", yara:"YARA local scan",
  check_installed_apps:"Installed app inventory", sms_module:"SMS module (Android optional)", quarantine_mail:"Quarantine risky mail",
  allow_sideload:"Allow sideloaded apps", block_unknown_sources:"Flag unknown sources"
};
function esc(v){return String(v ?? "").replace(/[&<>"']/g, c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function msg(t){$("#msg").textContent=t || "";}
function toast(t, bad){
  const el = $("#toast");
  el.textContent = t || ""; el.classList.toggle("bad", !!bad); el.classList.add("show");
  clearTimeout(toastTimer); toastTimer = setTimeout(()=>el.classList.remove("show"), bad ? 6000 : 3800);
}
function setTab(name){
  document.querySelectorAll("#tabs button").forEach(b=>{ const on = b.dataset.tab===name; b.classList.toggle("active", on); b.setAttribute("aria-selected", on ? "true" : "false"); });
  TABS.forEach(n=>{const el=$("#tab-"+n); if(el) el.classList.toggle("hidden", n!==name);});
}
async function api(path, opts={}){
  const headers = Object.assign({"Accept":"application/json"}, opts.body ? {"Content-Type":"application/json"} : {}, token ? {"Authorization":"Bearer "+token} : {});
  const res = await fetch(path, Object.assign({}, opts, {headers}));
  let data = {}; try{data = await res.json();}catch(e){}
  if(res.status===401 || res.status===403 && /session|token/i.test(data.detail||"")){ if(path!=="/api/v1/auth/login") logout(); }
  if(!res.ok) throw new Error(data.detail || ("HTTP "+res.status));
  return data;
}
function logout(){ token=""; me=null; sessionStorage.removeItem("hold_token"); $("#appView").classList.add("hidden"); $("#loginView").classList.remove("hidden"); $("#loginForm").reset(); }
async function login(){
  const btn = $("#loginBtn"); btn.disabled = true; btn.textContent = "Signing in…"; $("#loginMsg").textContent = "";
  try {
    const data = await api("/api/v1/auth/login",{method:"POST",body:JSON.stringify({email:$("#email").value.trim(),password:$("#password").value})});
    token = data.token; me = data.user; sessionStorage.setItem("hold_token", token);
    $("#password").value=""; $("#loginMsg").textContent="";
    await showApp();
  } catch(e){ $("#loginMsg").textContent = e.message; toast(e.message, true); }
  finally { btn.disabled = false; btn.textContent = "Sign in"; }
}
async function showApp(){
  try { const r = await api("/api/v1/auth/me"); me = r.user; } catch(e){ logout(); return; }
  $("#loginView").classList.add("hidden"); $("#appView").classList.remove("hidden");
  $("#who").textContent = me.email + " · " + me.role;
  await loadAll();
}
function deviceTable(devs){
  if(!devs.length) return '<p class="muted">No devices enrolled yet. Create an enrollment token in Setup, then run the agent on a device.</p>';
  return '<table><thead><tr><th>Name</th><th>Platform</th><th>OS</th><th>Agent</th><th>Risk</th><th>Last seen</th></tr></thead><tbody>' +
    devs.map(d=>`<tr><td data-label="Name">${esc(d.name||d.device_id)}</td><td data-label="Platform">${esc(d.platform)}</td><td data-label="OS">${esc(d.os_version)}</td><td data-label="Agent">${esc(d.agent_version)}</td><td data-label="Risk"><span class="pill ${d.risk_score>=60?'crit':d.risk_score>=25?'high':d.risk_score>0?'medium':'ok'}">${esc(d.risk_score)}</span></td><td data-label="Last seen">${esc(d.last_seen_at)}</td></tr>`).join("") + '</tbody></table>';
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
  if(!alerts.length){ $("#alertsList").innerHTML = '<p class="muted">No alerts. Device and mail findings appear here.</p>'; return; }
  $("#alertsList").innerHTML = alerts.map(a=>`<div class="item">
    <div class="head"><span class="pill ${esc(a.severity)}">${esc(a.severity)}</span><strong>${esc(a.title)}</strong><span class="muted">${esc(a.status)} · ${esc(a.created_at)}</span></div>
    <div class="body">${esc(a.body)}</div>
    ${a.status==="open" ? `<div class="actions"><button class="small" type="button" data-resolve="${esc(a.id)}">Resolve alert</button></div>` : ""}</div>`).join("");
}
async function resolveAlert(id, btn){
  btn.disabled = true; btn.textContent = "Resolving…";
  try { await api(`/api/v1/alerts/${encodeURIComponent(id)}/resolve`,{method:"POST"}); toast("Alert resolved."); await loadAlerts(); await loadSummary(); }
  catch(e){ toast(e.message, true); btn.disabled = false; btn.textContent = "Resolve alert"; }
}
async function loadPolicy(){
  const r = await api("/api/v1/policy"); const p = r.policy || {}; currentPolicy = p.settings || {};
  $("#policyVersion").textContent = "Version " + (p.version ?? 1) + " · updated " + (p.updated_at || "");
  const editable = me && ["owner","admin"].includes(me.role);
  $("#policySwitches").innerHTML = Object.keys(POLICY_LABELS).map(k=>`<label class="switch"><span class="sl">${esc(POLICY_LABELS[k])}<span class="sk">${esc(k)}</span></span>
    <input type="checkbox" data-policy="${esc(k)}" ${currentPolicy[k]?"checked":""} ${editable?"":"disabled"}></label>`).join("") +
    `<div class="row" style="margin-top:10px"><div><label for="policyInterval">Report interval (minutes, 1–1440)</label><input id="policyInterval" type="number" min="1" max="1440" value="${esc(currentPolicy.report_interval_minutes ?? 60)}" ${editable?"":"disabled"}></div></div>`;
  $("#savePolicyBtn").disabled = !editable;
  $("#savePolicyBtn").textContent = editable ? "Save policy" : "Only owners and admins can change policy";
}
async function savePolicy(){
  if(!currentPolicy) return;
  const settings = {};
  document.querySelectorAll("[data-policy]").forEach(el=>{ settings[el.dataset.policy] = el.checked; });
  settings.report_interval_minutes = parseInt($("#policyInterval").value,10);
  const btn = $("#savePolicyBtn"); const old = btn.textContent; btn.disabled = true; btn.textContent = "Saving…";
  try { const r = await api("/api/v1/policy",{method:"PUT",body:JSON.stringify({settings})}); toast("Policy saved as version " + (r.policy.version || "?")); await loadPolicy(); }
  catch(e){ toast(e.message, true); btn.disabled = false; btn.textContent = old; }
}
async function createEnroll(){
  const btn = $("#createEnrollBtn"); btn.disabled = true; btn.textContent = "Creating…"; $("#enrollOut").innerHTML = "";
  try {
    const body = {label: $("#enrollLabel").value.trim(), expires_minutes: parseInt($("#enrollMinutes").value,10) || 60};
    const r = await api("/api/v1/enrollment-tokens",{method:"POST",body:JSON.stringify(body)});
    enrollToken = r.token;
    $("#enrollOut").innerHTML = `<label>Enrollment token (shown once)</label><div class="tokenbox">${esc(r.token)}</div><p><button class="ghost small" type="button" data-copy-token="1">Copy token</button> <span class="muted">Expires ${esc(r.expires_at)}</span></p>`;
    toast("Enrollment token created.");
  } catch(e){ toast(e.message, true); }
  finally { btn.disabled = false; btn.textContent = "Create token"; }
}
async function loadMail(){
  const r = await api("/api/v1/mail/connections"); const cons = r.connections || [];
  if(!cons.length){ $("#mailList").innerHTML = '<p class="muted">No mail connections configured yet.</p>'; return; }
  $("#mailList").innerHTML = cons.map(c=>`<div class="item">
    <div class="head"><strong>${esc(c.name||c.mailbox||c.id)}</strong><span class="pill">${esc(c.provider)}</span><span class="muted">${esc(c.mailbox)}</span></div>
    <div class="body">Last scan: ${esc(c.last_scan_at || "never")} · quarantine: ${c.quarantine ? "on" : "off"}</div>
    <div class="actions"><button class="small" type="button" data-scan-mail="${esc(c.id)}">Scan now</button></div></div>`).join("");
}
async function scanMail(id, btn){
  btn.disabled = true; btn.textContent = "Scanning…";
  try { const r = await api(`/api/v1/mail/connections/${encodeURIComponent(id)}/scan`,{method:"POST",body:JSON.stringify({limit:20})}); toast("Scan done: " + (r.scanned ?? r.count ?? 0) + " messages checked."); await loadMail(); await loadSummary(); }
  catch(e){ toast(e.message, true); btn.disabled = false; btn.textContent = "Scan now"; }
}
async function loadAudit(){
  let r; try { r = await api("/api/v1/audit"); } catch(e){ $("#auditTable").innerHTML = '<p class="muted">' + esc(e.message) + '</p>'; return; }
  const rows = r.audit || [];
  if(!rows.length){ $("#auditTable").innerHTML = '<p class="muted">No audit entries yet.</p>'; return; }
  $("#auditTable").innerHTML = '<table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th></tr></thead><tbody>' +
    rows.map(a=>`<tr><td data-label="Time">${esc(a.created_at)}</td><td data-label="Actor">${esc(a.actor_type)}:${esc(a.actor_id)}</td><td data-label="Action">${esc(a.action)}</td><td data-label="Target">${esc(a.target)}</td></tr>`).join("") + '</tbody></table>';
}
async function loadIntegrations(){
  const r = await api("/api/v1/integrations"); const rows = r.integrations || [];
  if(!rows.length){ $("#intList").innerHTML = '<p class="muted">No sources connected yet.</p>'; return; }
  $("#intList").innerHTML = rows.map(i=>`<div class="item">
    <div class="head"><span class="pill">${esc(i.kind)}</span><strong>${esc(i.name||i.id)}</strong><span class="muted">${esc(i.event_count||0)} events · last ${esc(i.last_event_at||"never")}</span></div>
    <div class="body">${esc(i.last_summary||"No events received yet.")}</div>
    <div class="chip-row"><span class="site-chip">POST /api/v1/integrations/${esc(i.id)}/ingest</span></div>
    <div class="actions">${i.kind==="opensearch"?`<button class="small" type="button" data-scan-int="${esc(i.id)}">Scan now</button> `:""}<button class="small danger-btn" type="button" data-del-int="${esc(i.id)}">Disable</button></div></div>`).join("");
}
async function createIntegration(){
  const kind = $("#intKind").value;
  const body = {name:$("#intName").value.trim(), kind, config:{}};
  if(kind==="opensearch"){
    body.config = {url:$("#osUrl").value.trim(), index:$("#osIndex").value.trim(), query:$("#osQuery").value.trim(), username:$("#osUser").value.trim(), password:$("#osPass").value};
  }
  const btn=$("#createIntBtn"); btn.disabled=true; btn.textContent="Creating…"; $("#intOut").innerHTML="";
  try{
    const r=await api("/api/v1/integrations",{method:"POST",body:JSON.stringify(body)});
    const it=r.integration; integrationToken=it.token;
    $("#intOut").innerHTML=`<label>Integration token for ${esc(it.name||it.kind)} (shown once)</label><div class="tokenbox">${esc(it.token)}</div><p><button class="ghost small" type="button" data-copy-token="integration">Copy token</button> <span class="muted">Send it as Authorization: Bearer on event POSTs.</span></p>`;
    $("#intName").value=""; $("#osPass").value="";
    toast("Integration created."); await loadIntegrations();
  }catch(e){ toast(e.message,true); }
  finally{ btn.disabled=false; btn.textContent="Create source"; }
}
async function scanIntegration(id, btn){
  btn.disabled=true; btn.textContent="Scanning…";
  try{ const r=await api(`/api/v1/integrations/${encodeURIComponent(id)}/scan`,{method:"POST"}); toast("Scan done: "+r.alerts_created+" alert(s) from "+r.received+" event(s)."); await loadIntegrations(); await loadAlerts(); await loadSummary(); await loadAudit(); }
  catch(e){ toast(e.message,true); btn.disabled=false; btn.textContent="Scan now"; }
}
async function disableIntegration(id, btn){
  btn.disabled=true; btn.textContent="Disabling…";
  try{ await api(`/api/v1/integrations/${encodeURIComponent(id)}`,{method:"DELETE"}); toast("Integration disabled."); await loadIntegrations(); await loadAudit(); }
  catch(e){ toast(e.message,true); btn.disabled=false; btn.textContent="Disable"; }
}
async function downloadBackup(){
  const btn=$("#backupBtn"); btn.disabled=true; btn.textContent="Preparing…";
  try{
    const res=await fetch("/api/v1/backup",{headers:{Authorization:"Bearer "+token}});
    if(!res.ok){ let data={}; try{data=await res.json();}catch(e){} throw new Error(data.detail||("HTTP "+res.status)); }
    const blob=await res.blob(); const url=URL.createObjectURL(blob); const a=document.createElement("a");
    a.href=url; a.download="hold-platform-backup.json"; document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
    toast("Backup downloaded."); await loadAudit();
  }catch(e){ toast(e.message,true); }
  finally{ btn.disabled=false; btn.textContent="Download backup JSON"; }
}
async function loadAll(){
  msg("Loading…");
  try { await Promise.all([loadSummary(), loadDevices(), loadAlerts(), loadPolicy(), loadMail(), loadIntegrations(), loadAudit()]); msg(""); }
  catch(e){ msg(e.message); toast(e.message, true); }
}
$("#loginForm").addEventListener("submit", e=>{ e.preventDefault(); login(); });
$("#logoutBtn").onclick = logout;
$("#refreshBtn").onclick = async ()=>{ await loadAll(); toast("Dashboard refreshed."); };
$("#savePolicyBtn").onclick = savePolicy;
$("#createEnrollBtn").onclick = createEnroll;
$("#createIntBtn").onclick = createIntegration;
$("#backupBtn").onclick = downloadBackup;
$("#intKind").addEventListener("change", ()=>{ const os = $("#intKind").value === "opensearch"; $("#osFields").classList.toggle("hidden", !os); $("#osAuth").classList.toggle("hidden", !os); });
$("#tabs").addEventListener("click", e=>{ const b = e.target.closest("button[data-tab]"); if(b) setTab(b.dataset.tab); });
document.addEventListener("click", e=>{
  const r = e.target.closest("[data-resolve]"); if(r){ resolveAlert(r.dataset.resolve, r); return; }
  const s = e.target.closest("[data-scan-mail]"); if(s){ scanMail(s.dataset.scanMail, s); return; }
  const si = e.target.closest("[data-scan-int]"); if(si){ scanIntegration(si.dataset.scanInt, si); return; }
  const di = e.target.closest("[data-del-int]"); if(di){ disableIntegration(di.dataset.delInt, di); return; }
  const c = e.target.closest("[data-copy-token]"); if(c){ if(navigator.clipboard && navigator.clipboard.writeText){ navigator.clipboard.writeText(c.dataset.copyToken==="integration"?integrationToken:enrollToken).then(()=>toast("Token copied."), ()=>toast("Copy failed. Select and copy it.", true)); } else { toast("Select and copy the token.", true); } }
});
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
