(function () {
  function closeMenus(except) {
    document.querySelectorAll('[data-menu]').forEach(function (m) {
      if (except && m === except) return;
      m.hidden = true;
      var btn = document.querySelector('[data-menu-toggle="' + m.id + '"]');
      if (btn) btn.setAttribute('aria-expanded', 'false');
    });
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
    var link = e.target.closest ? e.target.closest('[data-menu] a') : null;
    if (link) { closeMenus(); return; }
    if (!e.target.closest || !e.target.closest('[data-menu]')) closeMenus();
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') closeMenus();
  });
  var toast = document.querySelector('.toast');
  if (toast) {
    requestAnimationFrame(function () { toast.classList.add('show'); });
    setTimeout(function () { toast.classList.remove('show'); }, toast.classList.contains('toast-err') ? 6500 : 4200);
  }
  document.addEventListener('submit', function (e) {
    var f = e.target;
    if (f && f.getAttribute && f.getAttribute('data-confirm')) {
      if (!window.confirm(f.getAttribute('data-confirm'))) e.preventDefault();
    }
  });
  document.addEventListener('click', function (e) {
    var b = e.target.closest ? e.target.closest('[data-copy]') : null;
    if (!b) return;
    var el = document.querySelector(b.getAttribute('data-copy'));
    if (!el || !navigator.clipboard) return;
    navigator.clipboard.writeText(el.textContent).then(function () {
      var old = b.textContent;
      b.textContent = 'Copied';
      setTimeout(function () { b.textContent = old; }, 1600);
    });
  });
})();
