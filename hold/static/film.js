(function () {
  var root = document.querySelector("[data-film]");
  if (!root) return;
  var stack = root.querySelector(".board-stack");
  var cursor = root.querySelector(".board-cursor");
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
    { pane: "mail", hot: "hold", caption: "The link says PDF. The file is an installer.", hold: 2800 },
    { pane: "mail", hot: "filehold", caption: "A script, a buried program, or macros. Nothing is opened.", hold: 2600 },
    { pane: "money", hot: "mismatch", caption: "They typed one name. The bank returned another.", hold: 3000 },
    { pane: "money", hot: "changed", caption: "The saved account changed. Call the number you already have.", hold: 2600 },
    { pane: "money", hot: "token", caption: "The names match. The debit token works once.", hold: 2600 },
    { pane: "rest", hot: "sms-hold", caption: "A text that is not from the bank stays HOLD.", hold: 2200 },
    { pane: "rest", hot: "age", caption: "Registered this week. That is not your supplier.", hold: 2200 },
    { pane: "rest", hot: "chart", caption: "A ransom or a new account stays HOLD. Do not pay.", hold: 2200 },
    { pane: "rest", hot: "key", caption: "The chart is encrypted. The key is not in the database.", hold: 2400 },
    { pane: "rest", hot: "finance", caption: "Desk is NGN 150,000. Finance is NGN 400,000.", hold: 2800, plan: "finance" }
  ];

  function fit() {
    var el = root.querySelector(".frame.on");
    if (!el || !stack) return;
    stack.style.height = el.offsetHeight + "px";
  }

  function show(name) {
    root.querySelectorAll(".frame").forEach(function (el) {
      el.classList.toggle("on", el.getAttribute("data-pane") === name);
    });
    fit();
  }

  function setPlan(id) {
    if (!price || !prices[id]) return;
    price.setAttribute("data-price", id);
    if (figure) figure.textContent = prices[id][0];
    if (note) note.textContent = prices[id][1];
  }

  function moveTo(name) {
    var el = root.querySelector('.frame.on [data-hot="' + name + '"]');
    if (!el || !cursor || !stack) return;
    var a = stack.getBoundingClientRect();
    var b = el.getBoundingClientRect();
    var x = b.left - a.left + Math.min(b.width * 0.62, b.width - 16);
    var y = b.top - a.top + Math.min(28, b.height * 0.45);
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
    if (beat.plan) setPlan(beat.plan);
    else if (beat.pane !== "rest") setPlan("desk");
    root.querySelectorAll("[data-chapter]").forEach(function (b) {
      b.setAttribute("aria-current", b.getAttribute("data-chapter") === beat.pane ? "true" : "false");
    });
    requestAnimationFrame(function () { moveTo(beat.hot); fit(); });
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
      var idx = script.findIndex(function (row) { return row.pane === name; });
      if (idx < 0) idx = 0;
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

  window.addEventListener("resize", fit);
  setPlan("desk");
  go(0);
  if (playing) arm();
})();
