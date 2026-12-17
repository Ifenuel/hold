(function () {
  var active = null;

  function close(activeModal, result) {
    if (!activeModal || activeModal._closed) return;
    activeModal._closed = true;
    clearTimeout(activeModal._timer);
    var wrap = activeModal.wrap;
    wrap.classList.remove('show');
    document.body.classList.remove('modal-open');
    setTimeout(function () {
      if (wrap.parentNode) wrap.parentNode.removeChild(wrap);
    }, 220);
    var resolve = activeModal.resolve;
    activeModal.resolve = null;
    if (active === activeModal) active = null;
    if (activeModal.restore && activeModal.restore.focus) {
      try { activeModal.restore.focus(); } catch (e) {}
    }
    if (resolve) resolve(!!result);
  }

  function openModal(opts) {
    opts = opts || {};
    if (active) close(active, false);
    var kind = opts.kind === 'err' ? 'err' : (opts.kind === 'warn' ? 'warn' : 'ok');
    var title = opts.title || (kind === 'err' ? 'Something went wrong' : (kind === 'warn' ? 'Please confirm' : 'Done'));
    var text = opts.text || '';
    var confirmText = opts.confirmText || 'OK';
    var cancelText = opts.cancelText || '';
    var isConfirm = !!opts.confirm;
    var restore = document.activeElement;

    var wrap = document.createElement('div');
    wrap.className = 'hold-modal hold-modal-' + (kind === 'ok' ? 'done' : kind);
    wrap.innerHTML =
      '<div class="hold-modal-backdrop" data-modal-close></div>' +
      '<div class="hold-modal-card" role="dialog" aria-modal="true" aria-labelledby="hold-modal-title" aria-describedby="hold-modal-text">' +
        '<button type="button" class="hold-modal-x" data-modal-close aria-label="Close popup">&times;</button>' +
        '<div class="hold-modal-mark" aria-hidden="true"><span></span></div>' +
        '<div class="hold-modal-title" id="hold-modal-title"></div>' +
        '<p class="hold-modal-text" id="hold-modal-text"></p>' +
        '<div class="hold-modal-links"></div>' +
        '<div class="hold-modal-actions">' +
          (isConfirm ? '<button type="button" class="btn hold-modal-cancel" data-modal-close></button>' : '') +
          '<button type="button" class="btn primary hold-modal-ok"></button>' +
        '</div>' +
      '</div>';
    wrap.querySelector('.hold-modal-title').textContent = title;
    wrap.querySelector('.hold-modal-text').textContent = text;
    wrap.querySelector('.hold-modal-mark span').textContent = kind === 'err' ? '!' : (kind === 'warn' ? '?' : '✓');
    wrap.querySelector('.hold-modal-ok').textContent = confirmText;
    var cancelBtn = wrap.querySelector('.hold-modal-cancel');
    if (cancelBtn) cancelBtn.textContent = cancelText || 'Cancel';
    var linksBox = wrap.querySelector('.hold-modal-links');
    var links = opts.links || [];
    if (links.length) {
      links.forEach(function (item) {
        if (!item || !item.href) return;
        var a = document.createElement('a');
        a.className = 'btn small primary hold-modal-link';
        a.href = item.href;
        a.textContent = item.label || 'Open';
        if (item.newTab) { a.target = '_blank'; a.rel = 'noopener'; }
        linksBox.appendChild(a);
      });
    } else {
      linksBox.remove();
    }

    var modal = { wrap: wrap, kind: kind, resolve: null, restore: restore, _closed: false, _timer: null };
    if (isConfirm) {
      modal.resolve = opts.onResult || null;
    } else {
      modal.resolve = null;
    }

    document.body.appendChild(wrap);
    document.body.classList.add('modal-open');
    active = modal;
    requestAnimationFrame(function () { wrap.classList.add('show'); });
    var okBtn = wrap.querySelector('.hold-modal-ok');
    setTimeout(function () { try { okBtn.focus(); } catch (e) {} }, 40);

    wrap.addEventListener('click', function (e) {
      if (e.target.closest && e.target.closest('[data-modal-close]')) {
        close(modal, false);
      }
    });
    wrap.querySelector('.hold-modal-ok').addEventListener('click', function () {
      close(modal, true);
    });

    document.addEventListener('keydown', function onKey(e) {
      if (modal._closed) { document.removeEventListener('keydown', onKey); return; }
      if (e.key === 'Escape') { e.preventDefault(); close(modal, false); }
      if (e.key === 'Tab') {
        var focusables = wrap.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])');
        if (!focusables.length) return;
        var first = focusables[0], last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
    });

    if (!isConfirm && opts.autoClose !== false) {
      modal._timer = setTimeout(function () { close(modal, true); }, kind === 'err' ? 8000 : 4200);
    }
    if (isConfirm && opts.onResult) {
      var orig = modal.resolve;
      modal.resolve = function (result) {
        orig(!!result);
      };
    }
    return new Promise(function (resolve) {
      if (isConfirm) {
        var previous = modal.resolve;
        modal.resolve = function (result) {
          if (previous) previous(result);
          resolve(!!result);
        };
      } else {
        modal.resolve = function () { resolve(true); };
      }
    });
  }

  function show(text, kind, opts) {
    if (!text) return null;
    opts = opts || {};
    opts.kind = kind || opts.kind || 'ok';
    opts.text = text;
    return openModal(opts);
  }

  window.holdToast = show;
  window.holdDialog = openModal;

  function boot() {
    document.querySelectorAll('[data-flash]').forEach(function (el) {
      var text = el.getAttribute('data-text') || el.textContent.trim();
      var kind = el.getAttribute('data-kind') || 'ok';
      var links = [];
      if (el.getAttribute('data-report-url')) {
        links.push({ href: el.getAttribute('data-report-url'), label: 'Open full report' });
      }
      if (el.getAttribute('data-pdf-url')) {
        links.push({ href: el.getAttribute('data-pdf-url'), label: 'Open PDF', newTab: true });
      }
      var opts = {};
      if (el.getAttribute('data-title')) opts.title = el.getAttribute('data-title');
      if (links.length) opts.links = links;
      if (el.getAttribute('data-autoclose') === 'false') opts.autoClose = false;
      el.remove();
      if (text) show(text, kind === 'err' ? 'err' : kind, opts);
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

  document.addEventListener('submit', function (e) {
    var f = e.target;
    if (!f || !f.getAttribute) return;
    var msg = f.getAttribute('data-confirm');
    if (!msg) return;
    if (f.getAttribute('data-confirmed') === '1') {
      f.removeAttribute('data-confirmed');
      return;
    }
    e.preventDefault();
    e.stopImmediatePropagation();
    openModal({
      kind: 'warn', title: 'Please confirm', text: msg, confirm: true,
      confirmText: 'Yes, continue', cancelText: 'Cancel'
    }).then(function (ok) {
      if (ok) {
        f.setAttribute('data-confirmed', '1');
        HTMLFormElement.prototype.submit.call(f);
      }
    });
  }, true);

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
