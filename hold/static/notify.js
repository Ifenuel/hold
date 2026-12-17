(function () {
  function dismiss(t) {
    if (!t || t._gone) return;
    t._gone = true;
    clearTimeout(t._timer);
    t.classList.remove('show');
    setTimeout(function () { if (t.parentNode) t.parentNode.removeChild(t); }, 260);
  }
  function show(text, kind) {
    if (!text) return null;
    document.querySelectorAll('.toast').forEach(dismiss);
    var t = document.createElement('div');
    var k = kind === 'err' ? 'err' : (kind === 'warn' ? 'warn' : 'ok');
    t.className = 'toast show' + (k === 'err' ? ' toast-err' : (k === 'warn' ? ' toast-warn' : ''));
    t.setAttribute('role', k === 'err' ? 'alert' : 'status');
    t.setAttribute('aria-live', k === 'err' ? 'assertive' : 'polite');
    t.textContent = text;
    document.body.appendChild(t);
    t.addEventListener('click', function () { dismiss(t); });
    t._timer = setTimeout(function () { dismiss(t); }, k === 'err' ? 6000 : 3600);
    return t;
  }
  window.holdToast = show;
  function boot() {
    document.querySelectorAll('[data-flash]').forEach(function (el) {
      var text = el.getAttribute('data-text') || el.textContent.trim();
      var kind = el.getAttribute('data-kind') || 'ok';
      el.remove();
      if (text) show(text, kind);
    });
    try {
      var u = new URL(window.location.href);
      var changed = false;
      ['msg', 'err', 'error'].forEach(function (k) {
        if (u.searchParams.has(k)) { u.searchParams.delete(k); changed = true; }
      });
      if (changed) {
        var q = u.searchParams.toString();
        window.history.replaceState({}, '', u.pathname + (q ? '?' + q : '') + u.hash);
      }
    } catch (e) {}
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
  document.addEventListener('click', function (e) {
    var b = e.target.closest ? e.target.closest('[data-back]') : null;
    if (!b) return;
    var same = false;
    try {
      var ref = document.referrer ? new URL(document.referrer) : null;
      var curPath = window.location.pathname + window.location.search;
      var refPath = ref ? (ref.pathname + ref.search) : '';
      same = !!(ref && ref.origin === window.location.origin &&
                refPath !== curPath &&
                !ref.pathname.startsWith('/team/alerts/read') &&
                !ref.pathname.startsWith('/team/alerts/state'));
    } catch (err) {}
    if (same && window.history.length > 1) {
      e.preventDefault();
      window.history.back();
    }
  });
})();
