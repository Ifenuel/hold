(function () {
  var root = document.querySelector("[data-film]");
  if (!root) return;
  var stage = root.querySelector(".desk-stage");
  var cursor = root.querySelector(".desk-cursor");
  var caption = root.querySelector("[data-caption]");
  var price = root.querySelector("[data-price]");
  var figure = root.querySelector("[data-price-figure]");
  var note = root.querySelector("[data-price-note]");
  var reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var playing = !reduced;
  var timer = 0;
  var step = 0;
  var prices = {
    desk: ["NGN 150,000", "1,000 email checks a day"],
    finance: ["NGN 400,000", "10,000 email checks a day"]
  };
  var script = [
    { pane: "mail", hot: "hold", caption: "The link says PDF. The file is an installer.", hold: 2400 },
    { pane: "files", hot: "filehold", caption: "A script, a buried program, or macros. Hold does not open it.", hold: 2300 },
    { pane: "bank", hot: "mismatch", caption: "They typed one name. The bank returned another.", hold: 2500 },
    { pane: "supplier", hot: "changed", caption: "The saved account changed. Call the number you already have.", hold: 2400 },
    { pane: "pay", hot: "token", caption: "The bank name matches. The debit token works once.", hold: 2400 },
    { pane: "proof", hot: "hash", caption: "The original email stays. Each step locks the one before it.", hold: 2300 },
    { pane: "sms", hot: "sms-hold", caption: "A text that is not from the bank stays HOLD.", hold: 2200 },
    { pane: "domain", hot: "age", caption: "Registered this week. That is not your supplier.", hold: 2200 },
    { pane: "device", hot: "sideload", caption: "The phone flags the text before anyone taps it.", hold: 2200 },
    { pane: "clinic", hot: "chart", caption: "A ransom or a new account stays HOLD. Do not pay.", hold: 2300 },
    { pane: "vault", hot: "key", caption: "The chart is encrypted. The key is not in the database.", hold: 2300 },
    { pane: "team", hot: "code", caption: "A password is not enough. Five wrong tries lock the desk.", hold: 2300 },
    { pane: "price", hot: "finance", caption: "Desk is NGN 150,000. Finance is NGN 400,000.", hold: 2600, plan: "finance" }
  ];

  function show(name) {
    root.querySelectorAll(".slip").forEach(function (el) {
      el.classList.toggle("on", el.getAttribute("data-pane") === name);
    });
  }

  function setPlan(id) {
    if (!price || !prices[id]) return;
    price.setAttribute("data-price", id);
    if (figure) figure.textContent = prices[id][0];
    if (note) note.textContent = prices[id][1];
  }

  function moveTo(name) {
    var el = root.querySelector('.slip.on [data-hot="' + name + '"]') || root.querySelector('[data-hot="' + name + '"]');
    if (!el || !cursor || !stage) return;
    var a = stage.getBoundingClientRect();
    var b = el.getBoundingClientRect();
    var x = b.left - a.left + Math.min(b.width * 0.72, b.width - 12);
    var y = b.top - a.top + b.height * 0.55;
    cursor.style.transform = "translate(" + x + "px," + y + "px)";
    cursor.classList.remove("tap");
    void cursor.offsetWidth;
    cursor.classList.add("tap");
  }

  function go(i) {
    step = (i + script.length) % script.length;
    var beat = script[step];
    show(beat.pane);
    if (caption) caption.textContent = beat.caption;
    if (beat.pane === "price") setPlan(beat.plan || "desk");
    root.querySelectorAll("[data-chapter]").forEach(function (b) {
      var on = b.getAttribute("data-chapter") === beat.pane;
      b.setAttribute("aria-current", on ? "true" : "false");
    });
    requestAnimationFrame(function () { moveTo(beat.hot); });
  }

  function arm() {
    clearTimeout(timer);
    if (!playing) return;
    timer = setTimeout(function () {
      go(step + 1);
      arm();
    }, script[step].hold);
  }

  root.querySelectorAll("[data-chapter]").forEach(function (b) {
    b.addEventListener("click", function () {
      var name = b.getAttribute("data-chapter");
      var idx = 0;
      script.forEach(function (row, n) {
        if (row.pane === name) idx = n;
      });
      playing = false;
      clearTimeout(timer);
      var pause = root.querySelector("[data-pause]");
      if (pause) {
        pause.textContent = "Play";
        pause.setAttribute("aria-pressed", "true");
      }
      go(idx);
    });
  });

  var pause = root.querySelector("[data-pause]");
  if (pause) {
    pause.addEventListener("click", function () {
      playing = !playing;
      pause.textContent = playing ? "Pause" : "Play";
      pause.setAttribute("aria-pressed", playing ? "false" : "true");
      if (playing) arm();
      else clearTimeout(timer);
    });
  }

  root.querySelectorAll("[data-set-price]").forEach(function (b) {
    b.addEventListener("click", function () {
      setPlan(b.getAttribute("data-set-price"));
    });
  });

  setPlan("desk");
  go(0);
  if (playing) arm();
})();
