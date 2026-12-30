/* attacks.js -- the attack map (2.0): a canvas, the last hours played as a film,
 * and anything new drawn the moment it arrives. Nothing here is fetched from
 * elsewhere; map.js holds the land. Text from attackers never reaches the canvas.
 */
(function () {
  "use strict";
  var M = window.HIVE_MAP, TAU = Math.PI * 2;
  var KINDS = [
    { id: "login", name: "Password guessing", rgb: "255,152,48", re: /bf|brute|login|password|user-enum|xmlrpc/i },
    { id: "exploit", name: "Known hole tried", rgb: "242,73,92", re: /cve|vpatch|exploit|backdoor|sqli|xss|log4|traversal|rce|shell|generic/i },
    { id: "probe", name: "Looking for a way in", rgb: "87,148,242", re: /prob|scan|sensitive|crawl|admin|wordpress|404|403/i },
    { id: "bot", name: "Bad bot", rgb: "184,119,217", re: /bot|agent|spam|http-dos|ddos|flood/i },
    { id: "other", name: "Other", rgb: "150,160,170", re: /./ }
  ];
  function kindOf(what) {
    var w = String(what || "").replace(/^.*\//, "");
    if (/bad-user-agent|bad-bot/i.test(w)) return KINDS[3];
    if (/cve/i.test(w)) return KINDS[1];
    for (var i = 0; i < KINDS.length; i++) if (KINDS[i].re.test(w)) return KINDS[i];
    return KINDS[4];
  }
  // Natural Earth projection (Savric, Patterson, Jenny 2011), as in tools/make-map.mjs.
  function project(lon, lat) {
    var l = lon * Math.PI / 180, p = lat * Math.PI / 180, p2 = p * p, p4 = p2 * p2;
    return [M.cx + M.k * l * (0.8707 - 0.131979 * p2 + p4 * (-0.013791 + p4 * (0.003971 * p2 - 0.001529 * p4))),
      M.cy - M.k * p * (1.007226 + p2 * (0.015085 + p4 * (-0.044475 + 0.028874 * p2 - 0.005916 * p4)))];
  }
  function dots(rows, step, x0, y0) {
    var out = [];
    rows.forEach(function (row, r) {
      var c = 0;
      if (!row) return;
      row.split(",").forEach(function (run) {
        var m = /^([A-Z-]{2})?(\d+)$/.exec(run), n = +m[2];
        if (m[1]) for (var i = 0; i < n; i++) out.push([x0 + (c + i) * step + (r % 2) * step / 2, y0 + r * step * 0.866, m[1]]);
        c += n;
      });
    });
    return out;
  }
  var DOTS = dots(M.rows, M.step, M.step / 2, M.step / 2), US = window.HIVE_MAP_US, USDOTS;

  // The same land on white paper, for the report (2.11): darker, the more came from there.
  function still(canvas, countries) {
    var by = {}, max = 1, w = canvas.clientWidth || 440, q = 3, s = w / M.w, g = canvas.getContext("2d");
    countries.forEach(function (c) { if (c[0]) { by[c[0]] = c[1]; max = Math.max(max, c[1]); } });
    canvas.width = w * q; canvas.height = Math.round(M.h * s) * q; canvas.style.aspectRatio = canvas.width + " / " + canvas.height;
    g.setTransform(q, 0, 0, q, 0, 0); g.fillStyle = "#fff"; g.fillRect(0, 0, w, M.h * s);
    DOTS.forEach(function (d) {
      var n = by[d[2]] || 0, k = n ? 0.2 + 0.8 * Math.log(1 + n) / Math.log(1 + max) : 0;
      g.fillStyle = n ? "rgb(" + Math.round(236 - 84 * k) + "," + Math.round(204 - 118 * k) + "," + Math.round(150 - 138 * k) + ")" : "#dcdad4";
      g.beginPath(); g.arc(d[0] * s, d[1] * s, M.step * s * (n ? 0.44 : 0.33), 0, TAU); g.fill();
    });
  }
  // events: [{t, x, y, cn, kind}] in order of time; from, to: the period in seconds.
  function HiveMap(canvas, opt) {
    var g = canvas.getContext("2d"), land = document.createElement("canvas"), lg = land.getContext("2d");
    var W = 0, H = 0, S = 1, dpr = 1, raf = 0, last = 0, dead = false;
    var ev = [], from = 0, to = 1, head = 0, next = 0, hold = 0, arcs = [], rings = [], marks = {}, heat = {}, hmax = 1, over = "";
    // Each location of the fleet, the default one first: it can be missing (2.10).
    var homes = (opt.places || []).map(function (p) { return p ? { at: project(p.lon, p.lat), name: p.name } : null; });
    var still = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var LOOP = 100;    // seconds for the whole period
    // opt.us: the United States by state instead of the world by country (2.18).
    var V = opt.us ? US : { x: 0, y: 0, w: M.w, h: M.h, step: M.step }, D = opt.us ? USDOTS || (USDOTS = dots(US.rows, US.step, US.x, US.y)) : DOTS;

    function size() {
      var w = canvas.clientWidth, h = canvas.clientHeight;
      dpr = Math.min(2, window.devicePixelRatio || 1);
      if (!w || (w === W && h === H && land.width)) return;
      W = w; H = h; canvas.width = w * dpr; canvas.height = h * dpr; land.width = w * dpr; land.height = h * dpr;
      S = Math.min(w / V.w, h / V.h);
      paintLand();
    }
    function X(x) { return (W - V.w * S) / 2 + (x - V.x) * S; }
    function Y(y) { return (H - V.h * S) / 2 + (y - V.y) * S; }
    function paintLand() {
      lg.setTransform(dpr, 0, 0, dpr, 0, 0); lg.clearRect(0, 0, W, H);
      var rad = Math.max(0.7, V.step * S * 0.31);
      D.forEach(function (d) {
        var n = heat[d[2]] || 0, k = n ? 0.25 + 0.75 * Math.log(1 + n) / Math.log(1 + hmax) : 0;
        lg.fillStyle = d[2] === over ? "rgba(255,255,255,.85)" : k ? "rgba(" + Math.round(118 + 108 * k) + "," + Math.round(112 + 50 * k) + "," + Math.round(100 - 38 * k) + "," + (0.3 + 0.36 * k) + ")" : "rgba(128,121,108,.3)";
        lg.beginPath(); lg.arc(X(d[0]), Y(d[1]), rad, 0, TAU); lg.fill();
      });
    }
    function launch(e, fresh) {
      var key = where(e), m = marks[key] || (marks[key] = { x: e.x, y: e.y, n: 0, kind: e.kind, hot: 0 });
      m.n++; m.kind = e.kind; m.hot = 1;
      var hm = homes[e.place || 0], home = hm && hm.at;
      if (home && arcs.length < 90) arcs.push({ to: home, x: e.x, y: e.y, k: e.kind, t: 0, v: fresh ? 0.55 : 0.75 + Math.random() * 0.35, fresh: fresh, bend: 0.18 + Math.random() * 0.12 });
      else if (!home) rings.push({ x: e.x, y: e.y, k: e.kind, t: 0, r: 16 });
      if (opt.onshow) opt.onshow(e, fresh);
    }
    function along(a, t) {
      var home = a.to, mx = (a.x + home[0]) / 2, d = Math.hypot(a.x - home[0], a.y - home[1]), my = (a.y + home[1]) / 2 - d * a.bend - 8, u = 1 - t;
      return [X(u * u * a.x + 2 * u * t * mx + t * t * home[0]), Y(u * u * a.y + 2 * u * t * my + t * t * home[1])];
    }
    function frame(now) {
      if (dead) return;
      raf = requestAnimationFrame(frame);
      if (document.hidden) { last = now; return; }
      var dt = Math.min(0.1, (now - last) / 1000 || 0); last = now;
      size();
      if (hold > 0) { hold -= dt; if (hold <= 0) rewind(); }
      else if (ev.length) {
        head += dt / LOOP * (to - from);
        var burst = 0;
        while (next < ev.length && ev[next].t <= head) { if (burst++ < 6) launch(ev[next], false); else count(ev[next]); next++; }
        if (head >= to) { head = to; hold = 6; }
        if (opt.onhead) opt.onhead(head);
      }
      draw(dt, now);
    }
    function where(e) { var q = opt.us ? 1.5 : 4; return Math.round(e.x / q) + ":" + Math.round(e.y / q); }
    function count(e) { var key = where(e), m = marks[key] || (marks[key] = { x: e.x, y: e.y, n: 0, kind: e.kind, hot: 0 }); m.n++; }
    function rewind() { head = from; next = 0; marks = {}; if (opt.onrewind) opt.onrewind(); }
    function draw(dt, now) {
      g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, W, H);
      g.drawImage(land, 0, 0, W, H);
      Object.keys(marks).forEach(function (k) {
        var m = marks[k], r = (1.6 + Math.log(1 + m.n) * 1.5) * Math.max(0.7, Math.min(1.5, S)), x = X(m.x), y = Y(m.y);
        m.hot = Math.max(0, m.hot - dt * 0.9);
        var gr = g.createRadialGradient(x, y, 0, x, y, r * (3 + 2 * m.hot));
        gr.addColorStop(0, "rgba(" + m.kind.rgb + "," + (0.26 + 0.6 * m.hot) + ")"); gr.addColorStop(1, "rgba(" + m.kind.rgb + ",0)");
        g.fillStyle = gr; g.beginPath(); g.arc(x, y, r * (3 + 2 * m.hot), 0, TAU); g.fill();
        g.fillStyle = "rgba(" + m.kind.rgb + "," + (0.6 + 0.4 * m.hot) + ")"; g.beginPath(); g.arc(x, y, r * 0.62, 0, TAU); g.fill();
      });
      g.globalCompositeOperation = "lighter";
      g.lineCap = "round";
      arcs = arcs.filter(function (a) {
        a.t += dt * a.v;
        var hd = Math.min(1, a.t), tl = Math.max(0, a.t - 0.38), n = 22, p = along(a, tl), q;
        for (var i = 1; i <= n && tl < 1; i++) {
          q = along(a, tl + (hd - tl) * i / n);
          g.strokeStyle = "rgba(" + a.k.rgb + "," + (Math.pow(i / n, 1.7) * (a.fresh ? 1 : 0.8)) + ")"; g.lineWidth = (a.fresh ? 2.6 : 1.5) * (0.4 + 0.6 * i / n);
          g.beginPath(); g.moveTo(p[0], p[1]); g.lineTo(q[0], q[1]); g.stroke(); p = q;
        }
        if (a.t < 1) { g.fillStyle = "rgba(255,255,255,.95)"; g.beginPath(); g.arc(p[0], p[1], a.fresh ? 2.4 : 1.6, 0, TAU); g.fill(); }
        else if (!a.hit) { a.hit = 1; rings.push({ x: a.to[0], y: a.to[1], k: a.k, t: 0, r: a.fresh ? 34 : 17 }); }
        return a.t < 1.38;
      });
      rings = rings.filter(function (r) {
        r.t += dt * 1.3;
        g.strokeStyle = "rgba(" + r.k.rgb + "," + Math.max(0, 0.8 * (1 - r.t)) + ")"; g.lineWidth = 1.5;
        g.beginPath(); g.arc(X(r.x), Y(r.y), 3 + r.r * (1 - Math.pow(1 - Math.min(1, r.t), 3)), 0, TAU); g.stroke();
        return r.t < 1;
      });
      g.globalCompositeOperation = "source-over";
      var named = [];
      homes.forEach(function (o) {
        if (!o) return;
        var home = o.at, hx = X(home[0]), hy = Y(home[1]), b = 0.5 + 0.5 * Math.sin(now / 700);
        g.fillStyle = "rgba(186,117,23," + (0.14 + 0.1 * b) + ")"; hex(hx, hy, 11 + 2 * b); g.fill();
        g.fillStyle = "#dd9c3f"; hex(hx, hy, 5); g.fill();
        if (o.name) {
          // Two places close together: the second name goes under the first.
          var ty = hy + 4;
          while (named.some(function (p) { return Math.abs(p[0] - hx) < 90 && Math.abs(p[1] - ty) < 13; })) ty += 13;
          named.push([hx, ty]);
          g.font = "600 11px system-ui, sans-serif"; g.fillStyle = "rgba(0,0,0,.7)"; g.fillText(o.name, hx + 13, ty + 1); g.fillStyle = "#f5e3b0"; g.fillText(o.name, hx + 12, ty);
        }
      });
    }
    function hex(x, y, r) { g.beginPath(); for (var i = 0; i < 6; i++) g.lineTo(x + r * Math.sin(i * TAU / 6), y - r * Math.cos(i * TAU / 6)); g.closePath(); }
    function at(px, py) {
      var x = (px - (W - V.w * S) / 2) / S + V.x, y = (py - (H - V.h * S) / 2) / S + V.y, best = "", bd = 60 * V.step * V.step / (M.step * M.step);
      D.forEach(function (d) { var q = (d[0] - x) * (d[0] - x) + (d[1] - y) * (d[1] - y); if (q < bd) { bd = q; best = d[2]; } });
      return best === "--" ? "" : best;
    }
    canvas.addEventListener("mousemove", function (m) {
      var b = canvas.getBoundingClientRect(), c = at(m.clientX - b.left, m.clientY - b.top);
      if (c !== over) { over = c; paintLand(); if (still) draw(0, 0); }
      if (opt.onhover) opt.onhover(c, m.clientX - b.left, m.clientY - b.top);
    });
    canvas.addEventListener("mouseleave", function () { if (over) { over = ""; paintLand(); } if (opt.onhover) opt.onhover(""); });

    return {
      set: function (list, a, b, countries) {
        ev = list; from = a; to = Math.max(b, a + 1); heat = {}; hmax = 1; arcs = []; rings = [];
        countries.forEach(function (c) { if (c[0]) { heat[c[0]] = c[1]; hmax = Math.max(hmax, c[1]); } });
        rewind(); hold = 0; size(); if (W) paintLand();
        if (still) { ev.forEach(count); if (opt.onhead) opt.onhead(to); draw(0, 0); }
      },
      fresh: function (list) { list.forEach(function (e, i) { setTimeout(function () { if (!dead) { if (still) { count(e); draw(0, 0); if (opt.onshow) opt.onshow(e, true); } else launch(e, true); } }, i * 350); }); },
      seek: function (f) { if (still) return; rewind(); head = from + f * (to - from); while (next < ev.length && ev[next].t <= head) count(ev[next++]); hold = 0; },
      start: function () { size(); if (still) { window.addEventListener("resize", function () { if (!dead) { size(); draw(0, 0); } }); draw(0, 0); } else raf = requestAnimationFrame(frame); },
      stop: function () { dead = true; cancelAnimationFrame(raf); },
      place: function (e) {   // where to draw an alert: its own place, or the middle of its country
        if (e.lat || e.lon) return project(e.lon, e.lat);
        var m = M.mid[e.cn]; return m ? project(m[0], m[1]) : null;
      }
    };
  }
  window.HIVE_ATTACKS = { Map: HiveMap, still: still, KINDS: KINDS, kindOf: kindOf };
})();
