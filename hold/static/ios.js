(function () {
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", function () {
      navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(function () {});
    });
  }
  var screens = Array.prototype.slice.call(document.querySelectorAll(".screen[data-screen]"));
  var tabs = Array.prototype.slice.call(document.querySelectorAll(".bottom [data-tab]"));
  var backBtn = document.getElementById("iosBack");
  var currentTab = "gmail";
  var tabHistory = [];
  function tabFromHash() {
    var h = (window.location.hash || "").replace("#", "");
    if (h === "message" || h === "email" || h === "check") return "check";
    if (h === "team" || h === "workspace") return "team";
    return "gmail";
  }
  function showTab(name, push) {
    if (!screens.some(function (s) { return s.getAttribute("data-screen") === name; })) name = "gmail";
    if (push && name !== currentTab) {
      tabHistory.push(currentTab);
      try { window.history.pushState({ tab: name }, "", "#" + name); } catch (e) {}
    }
    currentTab = name;
    screens.forEach(function (s) { s.hidden = s.getAttribute("data-screen") !== name; });
    tabs.forEach(function (t) {
      var on = t.getAttribute("data-tab") === name;
      t.classList.toggle("on", on);
      if (on) t.setAttribute("aria-current", "page"); else t.removeAttribute("aria-current");
    });
    window.scrollTo(0, 0);
  }
  tabs.forEach(function (t) {
    t.addEventListener("click", function () { showTab(t.getAttribute("data-tab"), true); });
  });
  window.addEventListener("popstate", function () { showTab(tabFromHash(), false); });
  if (backBtn) {
    backBtn.addEventListener("click", function () {
      if (tabHistory.length > 0) {
        window.history.back();
        return;
      }
      var same = false;
      try { same = document.referrer && new URL(document.referrer).origin === window.location.origin; } catch (e) {}
      if (same && window.history.length > 1) window.history.back();
      else window.location.href = "/";
    });
  }
  showTab(tabFromHash(), false);

  var toast = document.getElementById("iosToast");
  if (toast) {
    setTimeout(function () { toast.classList.remove("show"); }, 4500);
    toast.addEventListener("click", function () { toast.classList.remove("show"); });
  }
  var helpBtn = document.getElementById("installHelpBtn");
  var helpBox = document.getElementById("installHelp");
  if (helpBtn && helpBox) {
    helpBtn.addEventListener("click", function () {
      var open = helpBox.classList.toggle("show");
      helpBtn.textContent = open ? "Hide install steps" : "How to install on iPhone";
    });
  }
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      if (!window.confirm(form.getAttribute("data-confirm"))) e.preventDefault();
    });
  });
  var form = document.getElementById("emailForm");
  if (form) {
    form.addEventListener("submit", function (e) {
      var file = form.querySelector('input[type="file"]');
      var raw = form.querySelector('textarea[name="raw"]');
      var hasFile = file && file.files && file.files.length > 0;
      var hasText = raw && raw.value.trim().length > 0;
      if (!hasFile && !hasText) {
        e.preventDefault();
        window.alert("Choose an .eml file or paste the full email first.");
      }
    });
  }
  var msgForm = document.getElementById("msgForm");
  if (msgForm) {
    msgForm.addEventListener("submit", function (e) {
      var t = msgForm.querySelector('textarea[name="text"]');
      if (!t || !t.value.trim()) { e.preventDefault(); window.alert("Paste the SMS or call words first."); }
    });
  }
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }
  function renderAlerts(alerts) {
    var list = document.getElementById("gmailAlertList");
    if (!list) return;
    list.textContent = "";
    if (!alerts.length) {
      list.appendChild(el("p", "empty-note", "No alerts yet. New HOLD or CHECK results from Gmail will appear here."));
      return;
    }
    alerts.forEach(function (a) {
      var item = el("div", "alert-item");
      var sev = String(a.severity || "");
      item.appendChild(el("span", "sev" + (sev === "HOLD" ? " hold" : (sev === "OK" ? " ok" : "")), sev));
      item.appendChild(el("strong", "", a.title || ""));
      if (a.body) item.appendChild(el("p", "", a.body));
      var meta = el("div", "alert-meta");
      meta.appendChild(el("span", "", String(a.created_at || "").slice(0, 16) + " UTC"));
      if (a.case_id) {
        var link = el("a", "", "Open report");
        link.href = "/case/" + encodeURIComponent(a.case_id);
        meta.appendChild(link);
      }
      item.appendChild(meta);
      list.appendChild(item);
    });
  }
  if (document.getElementById("gmailAlertList")) {
    window.setInterval(function () {
      fetch("/ios/status", { credentials: "same-origin", headers: { "Accept": "application/json" } })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (s) { if (s && s.ok && s.signed_in) renderAlerts(s.alerts || []); })
        .catch(function () {});
    }, 30000);
  }
})();
