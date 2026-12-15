(function () {
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  // Header border on scroll
  var hd = document.querySelector('.hd');
  function onScroll() { if (hd) hd.classList.toggle('scrolled', window.scrollY > 8); }
  window.addEventListener('scroll', onScroll, { passive: true });
  onScroll();

  // Mobile menu: opens directly under the menu button
  var menuBtn = document.querySelector('[data-menu-toggle]');
  var menu = menuBtn ? document.getElementById(menuBtn.getAttribute('data-menu-toggle')) : null;
  function closeMenu() {
    if (!menu || !menuBtn) return;
    menu.hidden = true;
    menuBtn.setAttribute('aria-expanded', 'false');
  }
  if (menuBtn && menu) {
    menuBtn.addEventListener('click', function (e) {
      e.preventDefault();
      var open = menu.hidden;
      menu.hidden = !open;
      menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
    document.addEventListener('click', function (e) {
      if (!menu.hidden && menu && menuBtn && !menu.contains(e.target) && !menuBtn.contains(e.target)) closeMenu();
    });
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeMenu(); });
    menu.querySelectorAll('a').forEach(function (a) { a.addEventListener('click', closeMenu); });
  }

  // Reveal on scroll
  var reveals = [].slice.call(document.querySelectorAll('.reveal'));
  if (reduce || !('IntersectionObserver' in window)) {
    reveals.forEach(function (el) { el.classList.add('in'); });
  } else {
    var ro = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting) { en.target.classList.add('in'); ro.unobserve(en.target); }
      });
    }, { threshold: 0.12, rootMargin: '0px 0px -40px 0px' });
    reveals.forEach(function (el) { ro.observe(el); });
  }

  // Hero prompt: small typing loop
  var typed = document.querySelector('[data-typed]');
  if (typed) {
    var full = typed.getAttribute('data-typed');
    if (reduce) {
      typed.textContent = full;
    } else {
      var i = 0;
      var type = function () {
        i = Math.min(i + 1, full.length);
        typed.textContent = full.slice(0, i);
        if (i < full.length) setTimeout(type, 22 + Math.random() * 28);
      };
      setTimeout(type, 480);
    }
  }

  // Copy prompt
  var copyBtn = document.querySelector('[data-copy-prompt]');
  if (copyBtn) {
    copyBtn.addEventListener('click', function () {
      var text = copyBtn.getAttribute('data-copy-prompt');
      var done = function () {
        var old = copyBtn.textContent;
        copyBtn.textContent = 'Copied';
        copyBtn.classList.add('copied');
        copyBtn.setAttribute('aria-live', 'polite');
        setTimeout(function () { copyBtn.textContent = old; copyBtn.classList.remove('copied'); }, 1600);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, done);
      } else { done(); }
    });
  }

  // File scan demo
  var scanSteps = [].slice.call(document.querySelectorAll('.scan-step'));
  var progress = document.querySelector('[data-scan-progress]');
  var verdict = document.querySelector('[data-scan-verdict]');
  var replayBtn = document.querySelector('[data-scan-replay]');
  var scanBusy = false;
  var scanTimers = [];
  function clearScan() {
    scanTimers.forEach(clearTimeout); scanTimers = [];
    scanSteps.forEach(function (s) { s.classList.remove('on', 'done', 'is-alert'); });
    if (progress) progress.style.width = '0';
    if (verdict) verdict.classList.remove('on');
  }
  function playScan() {
    if (!scanSteps.length) return;
    clearScan();
    scanBusy = true;
    if (replayBtn) { replayBtn.disabled = true; replayBtn.textContent = 'Scanning...'; }
    var marks = ['✓', '✓', '✓', '!'];
    var delays = [220, 780, 1340, 1960];
    scanSteps.forEach(function (step, idx) {
      var t = setTimeout(function () {
        step.classList.add('on');
        var isAlert = step.hasAttribute('data-danger');
        step.classList.add(isAlert ? 'is-alert' : 'done');
        var mark = step.querySelector('.mark');
        if (mark) mark.textContent = isAlert ? '!' : '✓';
        if (progress) progress.style.width = Math.round(((idx + 1) / scanSteps.length) * 100) + '%';
        if (idx === scanSteps.length - 1) {
          var t2 = setTimeout(function () {
            if (verdict) verdict.classList.add('on');
            scanBusy = false;
            if (replayBtn) { replayBtn.disabled = false; replayBtn.textContent = 'Replay scan'; }
          }, 380);
          scanTimers.push(t2);
        }
      }, reduce ? 0 : delays[idx] || (idx * 650));
      scanTimers.push(t);
    });
  }
  if (replayBtn) {
    replayBtn.addEventListener('click', function () { if (!scanBusy) playScan(); });
  }
  if (scanSteps.length) {
    if (reduce || !('IntersectionObserver' in window)) {
      scanSteps.forEach(function (s, idx) {
        s.classList.add('on'); s.classList.add(s.hasAttribute('data-danger') ? 'is-alert' : 'done');
        var m = s.querySelector('.mark'); if (m) m.textContent = s.hasAttribute('data-danger') ? '!' : '✓';
        if (progress) progress.style.width = '100%';
      });
      if (verdict) verdict.classList.add('on');
      if (replayBtn) replayBtn.textContent = 'Replay scan';
    } else {
      var so = new IntersectionObserver(function (entries) {
        entries.forEach(function (en) {
          if (en.isIntersecting) { playScan(); so.disconnect(); }
        });
      }, { threshold: 0.4 });
      so.observe(document.querySelector('.scan-card'));
    }
  }

  // Tabs
  var tabButtons = [].slice.call(document.querySelectorAll('.tab-btn'));
  tabButtons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var id = btn.getAttribute('data-tab');
      tabButtons.forEach(function (b) {
        var selected = b === btn;
        b.setAttribute('aria-selected', selected ? 'true' : 'false');
        b.setAttribute('tabindex', selected ? '0' : '-1');
      });
      document.querySelectorAll('.tab-pane').forEach(function (p) {
        p.classList.toggle('on', p.getAttribute('data-pane') === id);
      });
    });
    btn.addEventListener('keydown', function (e) {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
      e.preventDefault();
      var idx = tabButtons.indexOf(btn);
      var next = tabButtons[(idx + (e.key === 'ArrowDown' ? 1 : tabButtons.length - 1)) % tabButtons.length];
      next.focus(); next.click();
    });
  });

  // Email check form: clear message near the form, and a busy state while checks run
  var checkForm = document.querySelector('form[action="/check"]');
  if (checkForm) {
    var rawBox = checkForm.querySelector('#raw');
    var fileBox = checkForm.querySelector('#file');
    var checkBtn = checkForm.querySelector('button[type="submit"]');
    checkForm.addEventListener('submit', function (e) {
      var hasFile = fileBox && fileBox.files && fileBox.files.length > 0;
      var hasText = rawBox && rawBox.value.trim().length > 0;
      var err = document.getElementById('check-error');
      if (!hasFile && !hasText) {
        e.preventDefault();
        if (err) {
          err.textContent = 'Add an email file or paste the email first.';
          err.hidden = false;
          err.scrollIntoView({ block: 'center', behavior: 'smooth' });
        }
        return;
      }
      if (err) err.hidden = true;
      if (checkBtn) {
        checkBtn.disabled = true;
        checkBtn.setAttribute('aria-busy', 'true');
        checkBtn.innerHTML = 'Checking the email…';
      }
    });
  }
})();

