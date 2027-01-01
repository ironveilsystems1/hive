/* player.js -- plays one recording inside its own frame (2.18). The page around it hands
 * the events over; this one may not ask anything of anybody (its header says so), and the
 * recorded page sits in a second frame in which no script runs. */
(function () {
  "use strict";
  var $ = function (i) { return document.getElementById(i); }, rep = null, total = 0, w = 1280, hgt = 800, on = true, speeds = [1, 2, 4, 8], at = 0, skip = true, marks = [];
  function clock(ms) { var s = Math.max(0, Math.floor(ms / 1000)); return Math.floor(s / 60) + ":" + ("0" + s % 60).slice(-2); }
  function tell(o) { window.parent.postMessage(Object.assign({ from: "player" }, o), location.origin); }
  function say(t) { $("say").textContent = t; $("say").hidden = !t; }
  function fit() {
    var box = $("stage").querySelector(".replayer-wrapper"), s = $("stage");
    if (!box) return;
    var k = Math.min(s.clientWidth / w, s.clientHeight / hgt, 1.5);
    box.style.transform = "translate(" + Math.max(0, (s.clientWidth - w * k) / 2) + "px," + Math.max(0, (s.clientHeight - hgt * k) / 2) + "px) scale(" + k + ")";
  }
  function show() {
    if (!rep) return;
    var t = Math.min(total, Math.max(0, rep.getCurrentTime()));
    $("done").style.width = (total ? 100 * t / total : 0) + "%";
    $("time").textContent = clock(t) + " / " + clock(total);
    $("track").setAttribute("aria-valuenow", total ? Math.round(100 * t / total) : 0);
    $("track").setAttribute("aria-valuetext", clock(t) + " of " + clock(total));
    var n = -1; marks.forEach(function (m, i) { if (m <= t + 50) n = i; });
    if (n !== show.last) { show.last = n; tell({ page: n }); }
  }
  function run(yes, t) { on = yes; if (yes) rep.play(t); else rep.pause(t); $("play").textContent = yes ? "Pause" : "Play"; $("play").setAttribute("aria-label", yes ? "Pause" : "Play"); show(); }
  function go(t) { run(on, Math.min(total, Math.max(0, t))); }
  function start(ev) {
    // Privacy blockers refuse a file by its name; rrweb.js was one until 2.23.
    if (!window.rrweb) { say("The player did not load. An ad or privacy blocker in this browser may have stopped it: allow the Hive's address in it and load the page again."); return; }
    var first = ev[0].timestamp, full = ev.findIndex(function (e) { return e.type === 2; });
    if (full < 0 || ev.length < 2) { say("This recording has no page in it: the visitor left too soon."); return; }
    try {
      rep = new window.rrweb.Replayer(ev, { root: $("stage"), skipInactive: skip, showWarning: false, showDebug: false, triggerFocus: false, mouseTail: { duration: 600, lineCap: "round", lineWidth: 3, strokeStyle: "#dd9c3f" }, insertStyleRules: [] });
    } catch (e) { say("This recording cannot be played."); return; }
    total = rep.getMetaData().totalTime;
    // The pages in it, by path only.
    var pages = [];
    ev.forEach(function (e) {
      var u = e.type === 4 ? e.data && e.data.href : e.type === 5 && e.data && e.data.tag === "url-change" ? e.data.payload && e.data.payload.url : null, p;
      if (!u) return;
      try { p = new URL(String(u)).pathname; } catch (x) { return; }
      if (pages.length && pages[pages.length - 1].path === p) return;
      pages.push({ path: p.slice(0, 200), at: e.timestamp - first });
    });
    marks = pages.map(function (p) { return p.at; });
    marks.slice(1).forEach(function (m) { var i = document.createElement("b"); i.style.left = 100 * m / Math.max(1, total) + "%"; $("track").appendChild(i); });
    rep.on("resize", function (d) { if (d && d.width > 0 && d.height > 0) { w = d.width; hgt = d.height; fit(); } });
    rep.on("finish", function () { on = false; $("play").textContent = "Again"; $("play").setAttribute("aria-label", "Play again"); show(); });
    say(""); $("bar").hidden = false;
    var m = ev.find(function (e) { return e.type === 4; }); if (m && m.data) { w = m.data.width || w; hgt = m.data.height || hgt; }
    run(true, 0); fit(); tell({ pages: pages, total: total });
    setInterval(show, 200);
  }
  $("bar").hidden = true;
  $("play").addEventListener("click", function () { if (rep.getCurrentTime() >= total - 100) run(true, 0); else run(!on, rep.getCurrentTime()); });
  $("speed").addEventListener("click", function () { at = (at + 1) % speeds.length; rep.setConfig({ speed: speeds[at] }); this.textContent = speeds[at] + "×"; });
  $("skip").addEventListener("click", function () { skip = !skip; rep.setConfig({ skipInactive: skip }); this.setAttribute("aria-pressed", String(skip)); });
  $("track").addEventListener("click", function (e) { var b = this.getBoundingClientRect(); go(total * (e.clientX - b.left) / b.width); });
  $("track").addEventListener("keydown", function (e) { var d = { ArrowRight: 5000, ArrowLeft: -5000, Home: -1e12, End: 1e12 }[e.key]; if (d) { e.preventDefault(); go(rep.getCurrentTime() + d); } });
  document.addEventListener("keydown", function (e) { if (e.key === " " && rep && !/^(BUTTON|INPUT)$/.test(e.target.tagName)) { e.preventDefault(); $("play").click(); } });
  window.addEventListener("resize", fit);
  window.addEventListener("message", function (e) {
    if (e.origin !== location.origin || e.source !== window.parent || !e.data || typeof e.data !== "object") return;
    if (Array.isArray(e.data.events) && !rep) start(e.data.events);
    else if (typeof e.data.go === "number" && rep) { on = true; go(e.data.go); }
  });
  tell({ ready: true });
})();
