(function () {
  function closeMenus(except) {
    document.querySelectorAll('[data-menu]').forEach(function (m) {
      if (except && m === except) return;
      m.hidden = true;
      document.querySelectorAll('[data-menu-toggle="' + m.id + '"]').forEach(function (btn) {
        btn.setAttribute('aria-expanded', 'false');
      });
    });
    document.querySelectorAll('.nav-more[open]').forEach(function (d) { d.removeAttribute('open'); });
  }
  document.addEventListener('click', function (e) {
    var btn = e.target.closest ? e.target.closest('[data-menu-toggle]') : null;
    if (btn) {
      var menu = document.getElementById(btn.getAttribute('data-menu-toggle'));
      if (!menu) return;
      var open = menu.hidden;
      closeMenus(menu);
      menu.hidden = !open;
      btn.setAttribute('aria-expanded', open ? 'true' : 'false');
      e.preventDefault();
      return;
    }
    var more = e.target.closest ? e.target.closest('.nav-more') : null;
    if (!more) closeMenus();
    var link = e.target.closest ? e.target.closest('[data-menu] a') : null;
    if (link) { closeMenus(); return; }
    if (e.target.closest && e.target.closest('.more-menu a')) {
      var details = e.target.closest('.nav-more');
      if (details) details.removeAttribute('open');
    }
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') closeMenus();
  });
  var toast = document.querySelector('.toast');
  if (toast) {
    requestAnimationFrame(function () { toast.classList.add('show'); });
    setTimeout(function () { toast.classList.remove('show'); }, toast.classList.contains('toast-err') ? 6500 : 4200);
    try {
      var u = new URL(window.location.href);
      if (u.searchParams.has('msg') || u.searchParams.has('err')) {
        u.searchParams.delete('msg'); u.searchParams.delete('err');
        window.history.replaceState({}, '', u.pathname + (u.searchParams.toString() ? '?' + u.searchParams.toString() : '') + u.hash);
      }
    } catch (e) {}
  }
  document.addEventListener('submit', function (e) {
    var f = e.target;
    if (!f || !f.getAttribute) return;
    if (f.getAttribute('data-confirm')) {
      if (!window.confirm(f.getAttribute('data-confirm'))) { e.preventDefault(); return; }
    }
    if (f.getAttribute('data-busy') === 'done') return;
    var btn = f.querySelector('button[type=submit], button:not([type])');
    if (btn && !btn.disabled) {
      f.setAttribute('data-busy', 'done');
      var old = btn.textContent;
      btn.textContent = 'Working…';
      btn.setAttribute('aria-busy', 'true');
      setTimeout(function () {
        btn.disabled = false;
        btn.textContent = old;
        f.removeAttribute('data-busy');
        btn.removeAttribute('aria-busy');
      }, 8000);
    }
  });
  document.addEventListener('click', function (e) {
    var sample = e.target.closest ? e.target.closest('a.sample[href^="/demo/"]') : null;
    if (!sample) return;
    if (sample.getAttribute('data-busy') === '1') { e.preventDefault(); return; }
    sample.setAttribute('data-busy', '1');
    sample.setAttribute('aria-busy', 'true');
    var run = sample.querySelector('.st .run');
    if (run) run.textContent = 'CHECKING…';
    var go = sample.querySelector('.go');
    if (go) go.textContent = 'Running live checks. About 10 seconds…';
  });
  document.addEventListener('click', function (e) {
    var b = e.target.closest ? e.target.closest('[data-copy]') : null;
    if (!b) return;
    var el = document.querySelector(b.getAttribute('data-copy'));
    if (!el) return;
    var done = function () {
      var old = b.textContent;
      b.textContent = 'Copied';
      b.setAttribute('aria-live', 'polite');
      setTimeout(function () { b.textContent = old; }, 1600);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(el.textContent).then(done, done);
    } else { done(); }
  });
})();

(function () {
  document.addEventListener('change', function (e) {
    var sel = e.target.closest ? e.target.closest('select[data-autosubmit]') : null;
    if (sel && sel.form) sel.form.submit();
  });
})();
