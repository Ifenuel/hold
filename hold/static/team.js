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
