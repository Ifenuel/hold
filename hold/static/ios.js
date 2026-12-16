(function () {
  var year = document.getElementById("year");
  if (year) year.textContent = String(new Date().getFullYear());
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", function () {
      navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(function () {});
    });
  }
  var helpBtn = document.getElementById("installHelpBtn");
  var helpBox = document.getElementById("installHelp");
  if (helpBtn && helpBox) {
    helpBtn.addEventListener("click", function () {
      var open = helpBox.classList.toggle("show");
      helpBtn.textContent = open ? "Hide install steps" : "How to install on iPhone";
    });
  }
  var form = document.getElementById("emailForm");
  if (form) {
    form.addEventListener("submit", function (e) {
      var file = form.querySelector('input[type="file"]');
      var raw = form.querySelector('textarea[name="raw"]');
      var hasFile = file && file.files && file.files.length > 0;
      var hasText = raw && raw.value.trim().length > 0;
      if (!hasFile && !hasText) {
        e.preventDefault();
        alert("Choose an .eml file or paste the full email first.");
      }
    });
  }
  var msgForm = document.getElementById("msgForm");
  if (msgForm) {
    msgForm.addEventListener("submit", function (e) {
      var t = msgForm.querySelector('textarea[name="text"]');
      if (!t || !t.value.trim()) { e.preventDefault(); alert("Paste the SMS or call words first."); }
    });
  }
})();
