(function () {
  var root = document.querySelector("[data-film]");
  if (!root) return;
  var card = root.querySelector(".film-card");
  var cursor = root.querySelector(".film-cursor");
  var caption = root.querySelector("[data-caption]");
  var price = root.querySelector("[data-price]");
  var figure = root.querySelector("[data-price-figure]");
  var note = root.querySelector("[data-price-note]");
  var reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var playing = !reduced;
  var timer = 0;
  var step = 0;
  var prices = {
    desk: ["₦150,000", "1,000 email checks a day"],
    finance: ["₦400,000", "10,000 email checks a day"]
  };
  var script = [
    { pane: "menu", hot: "mail", caption: "One desk. The mail, the account, the payment.", hold: 1100 },
    { pane: "mail", hot: "hold", caption: "The link says PDF. The file is an installer.", hold: 2500 },
    { pane: "menu", hot: "bank", caption: "Next, the name on the account.", hold: 800 },
    { pane: "bank", hot: "mismatch", caption: "They typed one name. The bank returned another.", hold: 2700 },
    { pane: "menu", hot: "pay", caption: "Money does not leave on a typed name.", hold: 800 },
    { pane: "pay", hot: "token", caption: "The bank name matches. The debit token works once.", hold: 2700 },
    { pane: "menu", hot: "team", caption: "Who is allowed to release a payment.", hold: 800 },
    { pane: "team", hot: "code", caption: "A password is not enough. Five wrong tries lock the desk.", hold: 2500 },
    { pane: "menu", hot: "proof", caption: "What you keep if the bank asks.", hold: 800 },
    { pane: "proof", hot: "hash", caption: "The original email stays. Each step locks the one before it.", hold: 2500 },
    { pane: "menu", hot: "price", caption: "What a company pays for the month.", hold: 800 },
    { pane: "price", hot: "finance", caption: "Desk is ₦150,000. Finance is ₦400,000.", hold: 2800, plan: "finance" }
  ];

  function show(name) {
    root.querySelectorAll("[data-pane]").forEach(function (el) {
      if (el.getAttribute("data-pane") === "menu") return;
      el.classList.toggle("on", el.getAttribute("data-pane") === name);
    });
  }

  function setPlan(id) {
    if (!price) return;
    price.setAttribute("data-price", id);
    if (figure) figure.textContent = prices[id][0];
    if (note) note.textContent = prices[id][1];
  }

  function moveTo(name) {
    var el = root.querySelector('[data-hot="' + name + '"]');
    if (!el || !cursor) return;
    var a = card.getBoundingClientRect();
    var b = el.getBoundingClientRect();
    var x = b.left - a.left + Math.min(b.width * 0.72, b.width - 8);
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
      b.setAttribute("aria-current", b.getAttribute("data-chapter") === beat.pane ? "true" : "false");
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
        if (row.pane === name && row.pane !== "menu") idx = n;
      });
      playing = false;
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
