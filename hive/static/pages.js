/* pages.js -- the pages added in 2.0: attacks and blocks, flaws, Wazuh, library.
 * Same rule as app.js: createElement and textContent only. What is shown here was
 * partly written by attackers. */
window.HIVE_PAGES = function (k) {
  "use strict";
  var h = k.h, api = k.api, table = k.table, kv = k.kv, ago = k.ago, svg = k.svg, A = window.HIVE_ATTACKS;
  var names = null;
  try { names = new Intl.DisplayNames(["en"], { type: "region" }); } catch (e) { /* codes then */ }
  function country(c) { if (!c) return "Unknown"; try { return (names && names.of(c)) || c; } catch (e) { return c; } }
  function num(n) { return Number(n || 0).toLocaleString("en-US"); }
  function clock(t) { var d = new Date(t * 1000); return d.toLocaleDateString([], { weekday: "short" }) + " " + d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false }); }
  function short(w) { return String(w || "").replace(/^crowdsecurity\//, ""); }
  function left(s) { s = Math.max(0, s); return s > 86400 * 2 ? Math.round(s / 86400) + " d" : s > 5400 ? Math.round(s / 3600) + " h" : Math.max(1, Math.round(s / 60)) + " min"; }
  function kpi(v, l, cls) { return h("div", { class: "kpi " + (cls || "") }, h("div", { class: "v", text: typeof v === "number" ? num(v) : v }), h("div", { class: "l", text: l })); }
  function seg(items, cur, label, pick) {
    var s = h("div", { class: "seg", role: "group", "aria-label": label });
    items.forEach(function (i) { s.appendChild(h("button", { type: "button", class: i[0] === cur ? "on" : "", "aria-pressed": i[0] === cur ? "true" : "false", text: i[1], onclick: function () { pick(i[0]); } })); });
    return s;
  }
  function bars(rows, label, click, cur) {
    if (!rows.length) return h("p", { class: "empty", text: "Nothing in this time." });
    var max = rows[0][1] || 1, el = h("div", { class: "rank" });
    rows.forEach(function (r) {
      var b = h("i"); b.style.width = Math.max(1, 100 * r[1] / max) + "%";
      el.appendChild(h(click ? "button" : "div", { class: "rank-row" + (cur && cur === r[0] ? " on" : ""), type: click ? "button" : null, onclick: click ? function () { click(r[0]); } : null },
        b, h("span", { class: "name", title: label(r[0]), text: label(r[0]) }), h("span", { class: "n", text: num(r[1]) })));
    });
    return el;
  }

  // ── Attacks and blocks ─────────────────────────────────────────────────────
  var hours = 24, site = "";
  function attacks() {
    Promise.all([api("/api/v1/attacks?hours=" + hours), api("/api/v1/blocks")]).then(function (r) {
      var d = r[0], bl = r[1], seq = d.seq, now = d.now;
      k.chrome(true, null);
      var canvas = h("canvas", { class: "map-canvas", role: "img", "aria-label": "World map of the attacks; the lists below hold the same numbers" });
      var tip = h("div", { class: "map-tip", hidden: true }), feed = h("ol", { class: "feed", "aria-label": "Attacks, newest first" });
      var clk = h("span", { class: "map-clock" }), state = h("span", { class: "muted", text: "" }), play = h("div", { class: "playhead" });
      var hist = h("div", { class: "hist", title: "Click to jump" });
      var hm = Math.max.apply(null, d.bars) || 1;
      d.bars.forEach(function (n) { var b = h("i", { title: num(n) }); b.style.height = (n ? Math.max(6, 100 * Math.sqrt(n / hm)) : 0) + "%"; hist.appendChild(b); });
      hist.appendChild(play);
      var from = now - hours * 3600, map;

      function row(e, fresh) {
        var li = h("li", { class: fresh ? "fresh" : "" }, h("i", { class: "dot" }), h("span", { class: "mono", text: e.ip }), h("span", { class: "cn", title: country(e.cn), text: e.cn || "??" }),
          h("span", { class: "what", title: short(e.what), text: short(e.what) + (e.site ? "  →  " + e.site : "") }));
        li.firstChild.style.background = "rgb(" + e.kind.rgb + ")";
        feed.insertBefore(li, feed.firstChild);
        while (feed.children.length > 15) feed.removeChild(feed.lastChild);
      }
      function parse(list) {
        return list.map(function (a) {
          var e = { t: a[0], ip: a[1], cn: a[2], lat: a[3], lon: a[4], net: a[5], what: a[6], site: a[7], hits: a[8], blocked: a[9], kind: A.kindOf(a[6]) };
          var p = map.place(e); e.x = p ? p[0] : null; e.y = p ? p[1] : null; return e;
        }).reverse().filter(function (e) { return !site || e.site === site; });
      }
      map = A.Map(canvas, { home: d.home,
        onshow: row, onrewind: function () { k.clear(feed); },
        onhead: function (t) { clk.textContent = clock(t); play.style.left = (100 * (t - from) / (now - from)) + "%"; },
        onhover: function (c, x, y) {
          tip.hidden = !c; if (!c) return;
          var n = (d.countries.filter(function (q) { return q[0] === c; })[0] || [0, 0])[1];
          tip.textContent = country(c) + ": " + (n ? num(n) + (n === 1 ? " attack" : " attacks") : "none"); tip.style.left = x + "px"; tip.style.top = y + "px";
        } });
      hist.addEventListener("click", function (m) { var b = hist.getBoundingClientRect(); map.seek(Math.min(1, Math.max(0, (m.clientX - b.left) / b.width))); });
      var wall = h("section", { class: "map-panel" }, canvas, tip,
        h("div", { class: "map-top" },
          h("div", { class: "big" }, h("b", { text: num(d.total.attacks) }), h("span", { text: "attacks" })),
          h("div", { class: "big" }, h("b", { text: num(d.total.ips) }), h("span", { text: "addresses" })),
          h("div", { class: "big" }, h("b", { text: num(d.countries.filter(function (c) { return c[0]; }).length) }), h("span", { text: "countries" })),
          h("div", { class: "big hot" }, h("b", { text: num(bl.total) }), h("span", { text: "blocked now" }))),
        h("div", { class: "map-feed" }, feed),
        h("div", { class: "map-bottom" },
          h("div", { class: "map-legend" }, A.KINDS.map(function (q) { var i = h("i"); i.style.background = "rgb(" + q.rgb + ")"; return h("span", null, i, q.name); })),
          h("div", { class: "map-time" }, clk, state), hist));
      function told(t) { state.textContent = t; }
      told(d.events.length ? (d.total.attacks > d.events.length ? "replaying the newest " + num(d.events.length) : "replaying") + (site ? " on " + site : "") + "; new ones appear as they arrive" : "nothing in this time");

      var q = h("input", { type: "search", placeholder: "Address, country, network or reason", "aria-label": "Filter blocks" }), tb = h("div"), most = 25;
      function blocks() {
        k.clear(tb);
        var f = q.value.trim().toLowerCase(), rows = bl.blocks.filter(function (b) { return !f || (b.ip + " " + country(b.cn) + " " + b.cn + " " + b.net + " " + b.why).toLowerCase().indexOf(f) >= 0; });
        tb.appendChild(table(["Address", "Country", "Network", "Why", "By", "Ends in"], rows.slice(0, most).map(function (b) {
          return [b.ip, h("span", { text: country(b.cn) }), h("span", { text: b.net }), h("span", { text: short(b.why) }), h("span", { class: "muted", text: b.origin === "cscli" ? "a person" : b.origin }), left(b.until - now)];
        }), bl.nodes.length ? (f ? "No block matches." : "Nobody is blocked right now.") : "No VM has sent its blocks yet (WASP 10.80 and later)."));
        if (rows.length > most) tb.appendChild(h("button", { type: "button", class: "btn ghost gap", text: "Show " + (rows.length > 500 ? "the first 500 of " : "all ") + num(rows.length), onclick: function () { most = 500; blocks(); } }));
      }
      q.addEventListener("input", blocks); blocks();

      k.show([
        h("div", { class: "page-head" }, h("h1", { text: "Attacks" }), h("div", { class: "toolbar tight" },
          seg([[1, "1 hour"], [24, "24 hours"], [168, "7 days"], [720, "30 days"]], hours, "Period", function (v) { hours = v; k.route(); }),
          site ? h("button", { type: "button", class: "btn ghost", text: "Only " + site + "  ✕", onclick: function () { site = ""; k.route(); } }) : null,
          h("button", { type: "button", class: "btn ghost", text: "Full screen", onclick: function () { if (document.fullscreenElement) document.exitFullscreen(); else if (wall.requestFullscreen) wall.requestFullscreen(); } }))),
        wall,
        // No attacks and "could not look" must not look the same.
        d.blind && d.blind.length ? h("p", { class: "note meh", text: "Not in the picture: " + d.blind.map(function (b) { return b[0] + " (" + ({ silent: "no recent report", failed: "cannot ask its CrowdSec", cut: "more than it could send" }[b[1]] || b[1]) + ")"; }).join(", ") + "." }) : null,
        h("div", { class: "grid four" },
          k.panel("From", "span-3", bars(d.countries.slice(0, 10), country)),
          k.panel("What they tried", "span-3", bars(d.kinds.slice(0, 10), short)),
          k.panel("On which site", "span-3", bars(d.sites.slice(0, 10), function (s) { return s || "no site named"; }, function (s) { if (s) { site = site === s ? "" : s; k.route(); } }, site)),
          k.panel("Through which network", "span-3", bars(d.networks.slice(0, 10), function (s) { return s || "Unknown"; }))),
        h("section", { class: "panel gap" }, h("div", { class: "page-head" }, h("h2", { text: "Blocked now: " + num(bl.total) }), q), tb,
          h("p", { class: "note", text: "What your own CrowdSec blocks. The community list it also uses is not shown: tens of thousands of addresses that have not attacked you." }))
      ]);
      map.start(); map.set(parse(d.events), from, now, site ? [] : d.countries);
      if (window.ResizeObserver) new ResizeObserver(function () { /* the next frame measures */ }).observe(canvas);
      var poll = setInterval(function () {
        if (document.hidden) return;
        api("/api/v1/attacks?hours=1&after=" + seq).then(function (x) { seq = x.seq; map.fresh(parse(x.events).filter(function (e) { return e.x !== null; }).slice(-25)); k.stamp(); }).catch(function () { /* the next one */ });
      }, 15000), again = setTimeout(function () { if (!document.fullscreenElement) k.route(); }, 15 * 60000);
      k.cleanup(function () { clearInterval(poll); clearTimeout(again); map.stop(); });
    }).catch(k.fail);
  }

  // ── Flaws, per site ────────────────────────────────────────────────────────
  var by = "site", sev = "all", sq = "";
  var RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  function cve(id) { return /^CVE-\d{4}-\d{4,}$/.test(id || "") ? h("a", { class: "mono link", href: "https://www.cve.org/CVERecord?id=" + id, target: "_blank", rel: "noopener noreferrer", text: id }) : h("span", { class: "muted", text: id || "no number yet" }); }
  function vulns() {
    api("/api/v1/vulns").then(function (d) {
      k.chrome(true, null);
      var box = h("div"), S = {}, c = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }, ex = 0;
      d.sites.forEach(function (s) { S[s.node] = s; });
      d.findings.forEach(function (f) { c[f.severity] = (c[f.severity] || 0) + 1; if (f.exploited) ex++; });
      var q = h("input", { type: "search", placeholder: "CVE, plugin or site", value: sq, "aria-label": "Filter" });
      function nm(n) { return (S[n] && S[n].domain) || n; }
      function draw() {
        k.clear(box);
        var f = sq.toLowerCase(), rows = d.findings.filter(function (x) {
          return (sev === "all" || (sev === "ch" ? RANK[x.severity] < 2 : x.exploited)) && (!f || (x.cve + " " + x.component + " " + x.title + " " + nm(x.node) + " " + x.node).toLowerCase().indexOf(f) >= 0);
        }).sort(function (a, b) { return (b.exploited - a.exploited) || (RANK[a.severity] - RANK[b.severity]) || a.component.localeCompare(b.component); });
        function line(x) { return [k.sevSpan(x.severity), cve(x.cve), h("div", null, h("b", { text: x.component }), x.exploited ? h("span", { class: "tag bad", text: "used in attacks now" }) : null, x.title ? h("div", { class: "note", text: x.title }) : null)]; }
        function fix(x) { return x.fix ? h("span", { class: "good mono", text: x.fix }) : h("span", { class: "muted", text: x.where === "WordPress" ? "not named" : "none yet" }); }
        if (by === "cve") {
          var g = {}; rows.forEach(function (x) { var key = (x.cve || x.title) + "|" + x.component.replace(/ [\d.r-]+$/, ""); (g[key] = g[key] || { x: x, on: {} }).on[x.node] = 1; });
          box.appendChild(h("div", { class: "panel" }, table(["Severity", "CVE", "In", "Fixed in", "Sites"], Object.keys(g).map(function (key) {
            return line(g[key].x).concat([fix(g[key].x), h("div", { class: "tags" }, Object.keys(g[key].on).map(function (n) { return h("a", { class: "tag", href: "#/node/" + encodeURIComponent(n), text: nm(n) }); }))]);
          }), "No known flaw matches.")));
          return;
        }
        var clean = [];
        d.sites.forEach(function (s) {
          var mine = rows.filter(function (x) { return x.node === s.node; });
          if (!mine.length && (f || sev !== "all")) return;
          var old = !s.at || d.now - s.at > 48 * 3600;
          if (!mine.length && !old && s.result === "complete" && s.host_at) { clean.push(s); return; }
          var wp = mine.filter(function (x) { return x.where === "WordPress"; }), srv = mine.filter(function (x) { return x.where !== "WordPress"; });
          box.appendChild(h("section", { class: "panel gap" },
            h("div", { class: "page-head" }, h("h1", null, h("a", { href: "#/node/" + encodeURIComponent(s.node), text: s.domain || s.node })),
              h("span", { class: old || s.result !== "complete" ? "bad" : "muted", text: s.at ? (s.result === "complete" ? "" : "scan " + s.result + ", ") + "scanned " + ago(s.at) : s.result === "never" ? "waiting for its first report" : "not scanned yet; the scan runs daily" })),
            h("h2", { text: "WordPress, plugins and themes" }), table(["Severity", "CVE", "In", "Fixed in"], wp.map(function (x) { return line(x).concat([fix(x)]); }), "No known flaw in what is installed."),
            h("h2", { class: "sub", text: "The server under it" + (s.host_at ? ", scanned " + ago(s.host_at) : "") }),
            table(["Severity", "CVE", "In", "Fixed in", "Part"], srv.map(function (x) { return line(x).concat([fix(x), h("span", { class: "muted", text: x.where })]); }), s.host_at ? "No high or critical flaw with a fix." : "Not reported (WASP 10.80 and later).")));
        });
        if (clean.length) box.appendChild(k.panel("Nothing known on these", "gap", h("div", { class: "tags" }, clean.map(function (s) {
          return h("a", { class: "tag big-tag", href: "#/node/" + encodeURIComponent(s.node) }, h("span", { class: "good", text: "✓ " }), (s.domain || s.node) + "  ", h("span", { class: "muted", text: ago(s.at) }));
        }))));
        if (!box.firstChild) box.appendChild(h("p", { class: "empty", text: "Nothing matches." }));
      }
      q.addEventListener("input", function () { sq = q.value; draw(); });
      draw();
      k.show([h("div", { class: "page-head" }, h("h1", { text: "Known flaws" })),
        h("div", { class: "kpis" }, kpi(ex, "Used in attacks now", ex ? "critical" : "zero"), kpi(c.CRITICAL, "Critical", c.CRITICAL ? "critical" : "zero"), kpi(c.HIGH, "High", c.HIGH ? "warning" : "zero"), kpi((c.MEDIUM || 0) + (c.LOW || 0), "Medium and low", ""), kpi(d.sites.length, "Sites", "")),
        h("div", { class: "toolbar" }, q, seg([["site", "By site"], ["cve", "By flaw"]], by, "Group", function (v) { by = v; vulns(); }),
          seg([["all", "All"], ["ch", "Critical and high"], ["ex", "Used in attacks"]], sev, "Severity", function (v) { sev = v; vulns(); })), box]);
      k.schedule(function () { if (document.activeElement !== q) vulns(); });
    }).catch(k.fail);
  }

  // ── Wazuh ──────────────────────────────────────────────────────────────────
  function wazuh() {
    api("/api/v1/wazuh").then(function (d) {
      k.chrome(true, { wazuh: d.status });
      var st = d.status, v = d.view, head = h("div", { class: "page-head" }, h("h1", { text: "Wazuh" }), d.dashboard ? h("a", { class: "btn ghost", href: d.dashboard, target: "_blank", rel: "noopener noreferrer", text: "Open the SIEM ↗" }) : null);
      if (!st.configured) { k.show([head, h("div", { class: "panel" }, h("p", { class: "muted", text: "No Wazuh manager is set on this Hive. On the manager: siem-hive.sh setup; it prints what to put in hive.conf." }))]); return; }
      if (!v) { k.show([head, h("div", { class: "panel" }, h("p", { class: st.ok === false ? "error" : "muted", text: st.ok === false ? "The manager does not answer: " + st.error : "Asking the manager…" }))]); k.schedule(wazuh, 5000); return; }
      var act = v.agents.filter(function (a) { return a.status === "active"; }).length, t = { low: 0, mid: 0, high: 0 }, max = 1;
      v.hours.forEach(function (x) { t.low += x.low; t.mid += x.mid; t.high += x.high; max = Math.max(max, x.low + x.mid + x.high); });
      var W = 1400, H = 170, bw = W / 24, s = svg("svg", { viewBox: "0 0 " + W + " " + (H + 18), class: "hours", role: "img", "aria-label": "Alerts for each of the last 24 hours" });
      v.hours.forEach(function (x, i) {
        var y = H, n = i + 24 - v.hours.length;
        [["low", "h-low"], ["mid", "h-mid"], ["high", "h-high"]].forEach(function (p) {
          if (!x[p[0]]) return;
          var hh = Math.max(2, (H - 6) * x[p[0]] / max); y -= hh;
          var rc = svg("rect", { x: n * bw + 3, y: y, width: bw - 6, height: Math.max(1, hh - 1), class: p[1] }), ti = svg("title", {}); ti.textContent = x.hour + ":00  " + num(x[p[0]]); rc.appendChild(ti); s.appendChild(rc);
        });
        if (n % 3 === 0) { var tx = svg("text", { x: n * bw + bw / 2, y: H + 14, "text-anchor": "middle" }); tx.textContent = (x.hour < 10 ? "0" : "") + x.hour + ":00"; s.appendChild(tx); }
      });
      function lvl(n) { return h("span", { class: n >= 10 ? "sev-c" : n >= 7 ? "sev-h" : "muted", text: String(n) }); }
      k.show([head,
        st.ok === false ? h("p", { class: "error", text: "The last question was not answered (" + st.error + "). This is from " + ago(v.at) + "." }) : null,
        h("div", { class: "kpis" }, kpi(act + " / " + v.agents.length, "Machines reporting", act < v.agents.length ? "warning" : "ok"), kpi(t.high, "Serious alerts, 24 h", t.high ? "critical" : "zero"), kpi(t.mid, "Alerts to look at", t.mid ? "warning" : "zero"), kpi(t.low, "For the record", "")),
        k.panel("Alerts by hour", "below", v.stats_error ? h("p", { class: "meh", text: "The manager gave no counters: " + v.stats_error }) :
          h("div", null, s, h("div", { class: "legend" }, h("span", null, h("i", { class: "sw h-high" }), "serious, level 10 and up"), h("span", null, h("i", { class: "sw h-mid" }), "level 7 to 9"), h("span", null, h("i", { class: "sw h-low" }), "level 3 to 6")))),
        h("div", { class: "grid" },
          k.panel("Machines", "span-6", table(["Name", "Status", "System", "Group", "Last file change"], v.agents.map(function (a) {
            return [h("b", { text: a.name }), k.pill(a.status === "active" ? "ok" : a.status === "never_connected" ? "never" : "critical", a.status === "active" ? "active" : String(a.status).replace(/_/g, " ")), h("span", { text: a.os || "–" }), h("span", { class: "muted", text: a.groups.filter(function (x) { return x !== "default"; }).join(", ") }), h("span", { class: "muted", text: a.last_file ? String(a.last_file).replace("T", " ").slice(0, 16) : "–" })];
          }))),
          k.panel("Rules that fired, today and yesterday", "span-6", table(["Level", "Times", "What", "Rule"], v.rules.slice(0, 18).map(function (r) { return [lvl(r.level), num(r.count), h("span", { text: r.text || "–" }), h("span", { class: "muted mono", text: String(r.id) })]; }), "None.")),
          k.panel("Files that changed last", "span-12", table(["When (UTC)", "Machine", "File"], v.files.slice(0, 20).map(function (f) { return [String(f.date).replace("T", " ").slice(0, 16), h("span", { text: f.agent }), f.file]; }), "None known."))),
        h("p", { class: "note", text: "Read-only, asked every few minutes; last answer " + ago(v.at) + ". The alerts themselves are in the SIEM." })
      ]);
      k.schedule(wazuh);
    }).catch(k.fail);
  }

  // ── Library ────────────────────────────────────────────────────────────────
  function libraryPage(said) {
    api("/api/v1/library").then(function (d) {
      k.chrome(true, null);
      if (!d.enabled) return k.show([h("h1", { text: "Library" }), h("p", { class: "muted", text: "Switched off on this Hive (LIBRARY=0 in hive.conf)." })]);
      var admin = k.me().role === "admin", file = null, sigF = null, msg = h("p", { class: said && said.bad ? "error" : "good", role: "status", text: said ? said.text : "" }), notes = h("ul", { class: "notes" });
      if (said && said.notes) said.notes.forEach(function (n) { notes.appendChild(h("li", { text: n })); });
      var pick = h("input", { type: "file", multiple: true, accept: ".zip,.minisig", class: "sr", id: "lib-file" }), what = h("div", { class: "drop-what" });
      var code = h("input", { inputmode: "numeric", maxlength: "6", autocomplete: "one-time-code", placeholder: "000000", "aria-label": "Authenticator code", class: "code" }), go = h("button", { class: "btn", type: "submit", text: "Upload" }), bar = h("i");
      var all = h("input", { type: "checkbox", checked: true }), boxes = d.nodes.map(function (n) { return h("input", { type: "checkbox", value: n, disabled: true }); });
      all.addEventListener("change", function () { boxes.forEach(function (b) { b.disabled = all.checked; }); });
      function chosen(list) {
        Array.prototype.forEach.call(list, function (f) { if (/\.minisig$/i.test(f.name)) sigF = f; else if (/\.zip$/i.test(f.name)) file = f; });
        k.clear(what);
        what.appendChild(h("b", { text: file ? file.name : "Drop a theme or plugin zip here" }));
        what.appendChild(h("span", { class: "muted", text: file ? (file.size / 1048576).toFixed(1) + " MB, " + (sigF ? "with " + sigF.name : "no signature") : "and its .minisig, if you signed it. Or click to choose." }));
      }
      chosen([]);
      var drop = h("label", { class: "drop", "for": "lib-file" }, what, pick);
      pick.addEventListener("change", function () { chosen(pick.files); });
      ["dragover", "dragleave", "drop"].forEach(function (n) { drop.addEventListener(n, function (e) { e.preventDefault(); drop.classList.toggle("over", n === "dragover"); if (n === "drop") chosen(e.dataTransfer.files); }); });
      function bad(t) { msg.className = "error"; msg.textContent = t; go.disabled = false; bar.style.width = "0"; }
      function ticket() { return api("/api/v1/library/ticket", { method: "POST", body: { totp: code.value.trim() } }).then(function (j) { code.value = ""; return j.ticket; }); }
      function send(tk, sig) {
        var x = new XMLHttpRequest(), list = all.checked ? [] : boxes.filter(function (b) { return b.checked; }).map(function (b) { return b.value; });
        x.open("POST", "/api/v1/library/upload"); x.setRequestHeader("X-Hive-Ticket", tk); x.setRequestHeader("X-Hive-Nodes", JSON.stringify(list)); x.setRequestHeader("Content-Type", "application/octet-stream");
        if (sig) x.setRequestHeader("X-Hive-Signature", btoa(unescape(encodeURIComponent(sig))));
        x.upload.onprogress = function (e) { bar.style.width = (100 * e.loaded / e.total) + "%"; };
        x.onerror = function () { bad("The upload did not get through."); };
        x.onload = function () {
          var j = {}; try { j = JSON.parse(x.responseText); } catch (e) { /* below */ }
          if (x.status !== 200) return bad(j.error ? "Not accepted: " + j.error + "." : "Not accepted (" + x.status + ").");
          libraryPage({ text: j.name + " " + j.version + " is in the library.", notes: j.notes_total ? ["Worth a look before a site installs it:"].concat(j.notes) : [] });
        };
        x.send(file);
      }
      var form = h("form", { class: "panel up", onsubmit: function (e) {
        e.preventDefault(); msg.textContent = ""; k.clear(notes);
        if (!file) return bad("Choose a zip first.");
        if (file.size > d.max_mb * 1048576) return bad("Larger than " + d.max_mb + " MB, the limit here.");
        if (!all.checked && !boxes.some(function (b) { return b.checked; })) return bad("Tick at least one site, or all sites.");
        if (!/^\d{6}$/.test(code.value.trim())) return bad("The six digits from your authenticator app are needed for each upload.");
        go.disabled = true;
        (sigF ? sigF.text() : Promise.resolve("")).then(function (sig) { return ticket().then(function (t) { send(t, sig); }); }).catch(function (er) { bad(er.message); });
      } }, h("h2", { text: "Add a theme or plugin" }), drop,
        h("fieldset", null, h("legend", { text: "Which sites may fetch it" }), h("label", { class: "ck" }, all, "All sites"), d.nodes.map(function (n, i) { return h("label", { class: "ck" }, boxes[i], n); })),
        h("div", { class: "row" }, h("label", { class: "code-l" }, "Authenticator code", code), go), h("div", { class: "prog" }, bar), msg, notes);
      function remove(p) {
        var c = code.value.trim();
        if (!/^\d{6}$/.test(c)) { bad("To remove " + p.slug + " " + p.version + ": type the code from your authenticator app here, then press its Remove again. Sites that have it keep it."); code.focus(); return; }
        api("/api/v1/library/ticket", { method: "POST", body: { totp: c } }).then(function (j) { return api("/api/v1/library/remove", { method: "POST", body: { sha256: p.sha256 }, ticket: j.ticket }); })
          .then(function () { libraryPage({ text: "Removed." }); }).catch(function (e) { libraryPage({ bad: true, text: e.message }); });
      }
      var SIG = { good: ["ok", "signed"], unchecked: ["operator", "signed, not checked here"], none: ["warning", "not signed"] };
      k.show([h("div", { class: "page-head" }, h("h1", { text: "Library" })),
        h("div", { class: "grid" },
          h("div", { class: admin ? "span-8" : "span-12" }, h("section", { class: "panel" }, h("h2", { text: "Kept here" }), table(["Name", "Version", "Kind", "Signature", "For", "Fetched by", ""], d.packages.map(function (p) {
            return [h("div", null, h("b", { text: p.name || p.slug }), h("div", { class: "note mono", title: p.sha256, text: p.slug + "  ·  " + (p.size / 1048576).toFixed(1) + " MB  ·  added " + ago(p.at) + " by " + p.by }),
              p.notes.length ? h("details", { class: "note" }, h("summary", { class: "meh", text: p.notes.length === 1 ? "One thing to look at" : p.notes.length + " things to look at" }), p.notes.map(function (n) { return h("div", { text: n }); })) : null),
              p.version || "?", h("span", { text: p.kind }), k.pill(SIG[p.signature][0], SIG[p.signature][1]), h("span", { class: "muted", text: p.nodes ? p.nodes.join(", ") : "all sites" }),
              h("span", { class: "muted", text: p.fetched.length ? p.fetched.map(function (f) { return f[0] + ", " + ago(f[1]); }).join("; ") : "nobody yet" }), admin ? h("button", { type: "button", class: "btn ghost", text: "Remove", onclick: function () { remove(p); } }) : null];
          }), "Empty. Paid themes and a client's own plugins go here; the ones on WordPress.org do not need it."))),
          admin ? h("div", { class: "span-4" }, form) : null),
        h("section", { class: "panel gap how" }, h("h2", { text: "On the site's VM" }),
          h("pre", { text: "doas wasp-library.sh list\ndoas wasp-library.sh install NAME" }),
          h("p", { text: "This Hive cannot install anything: somebody on the VM asks for it. The VM does not trust this Hive either. It takes a package only if it is signed with your key, or if you type the SHA-256 that your own computer shows for the file. It then looks for malware, keeps the version it replaces, and puts that back if the site stops answering." }))]);
    }).catch(k.fail);
  }

  // ── Users (2.2) ────────────────────────────────────────────────────────────
  var MISSING = { password: "a password", totp: "an authenticator" };
  function until(t) { return new Date(t * 1000).toLocaleString([], { weekday: "short", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }); }
  function users(done) {
    api("/api/v1/users").then(function (d) {
      k.chrome(true, null);
      var msg = h("p", { class: done && done.bad ? "error" : "good", role: "status", text: done && done.text || "" });
      var code = h("input", { inputmode: "numeric", maxlength: "6", autocomplete: "one-time-code", placeholder: "000000", "aria-label": "Your authenticator code", class: "code" });
      function bad(t) { msg.className = "error"; msg.textContent = t; }
      function act(what, body, said) {
        var c = code.value.trim();
        if (!/^\d{6}$/.test(c)) { bad("Type the six digits from your own authenticator app first; each change needs a fresh code."); code.focus(); return; }
        api("/api/v1/users/ticket", { method: "POST", body: { totp: c } })
          .then(function (j) { return api("/api/v1/users/" + what, { method: "POST", body: body, ticket: j.ticket }); })
          .then(function (j) {
            if (j.setup_code && j.name === d.me) return handover(j, true);
            users(j.setup_code ? { handover: j } : { text: said });
          }).catch(function (e) { code.value = ""; bad(e.message.charAt(0).toUpperCase() + e.message.slice(1) + "."); });
      }
      var name = h("input", { maxlength: "32", autocomplete: "off", spellcheck: "false", required: true, "aria-label": "User name" });
      var role = h("select", { "aria-label": "Role" }, h("option", { value: "viewer", text: "Viewer: sees everything, changes nothing" }), h("option", { value: "admin", text: "Administrator: users and the library too" }));
      var form = h("form", { class: "panel up", onsubmit: function (e) { e.preventDefault(); act("add", { name: name.value.trim(), role: role.value }); } },
        h("h2", { text: "Add a user" }), h("label", { class: "code-l" }, "User name", name), h("label", { class: "code-l" }, "May do", role),
        h("p", { class: "note", text: "You get a setup code to pass on. With it they choose their own password and set up their own authenticator, before they see anything here." }),
        h("button", { class: "btn", type: "submit", text: "Add" }));
      var STATE = { active: ["ok", "active"], waiting: ["warning", "waiting for setup"], expired: ["critical", "setup code expired"], disabled: ["never", "disabled"] };
      function menu(u) {
        var self = u.name === d.me, s = h("select", { "aria-label": "Change " + u.name });
        [["", "Change…"], ["totp", "Require a new authenticator"], ["password", "Require a new password"], ["both", "Require both, new"]]
          .concat(self ? [] : [[u.role === "admin" ? "viewer" : "admin", u.role === "admin" ? "Make a viewer" : "Make an administrator"], u.state === "disabled" ? ["enable", "Enable"] : ["disable", "Disable"], ["remove", "Remove"]])
          .forEach(function (o) { s.appendChild(h("option", { value: o[0], text: o[1] })); });
        s.addEventListener("change", function () {
          var v = s.value; s.value = "";
          if (v === "totp" || v === "password" || v === "both") act("reset", { name: u.name, what: v });
          else if (v === "admin" || v === "viewer") act("role", { name: u.name, role: v }, u.name + " is now " + (v === "admin" ? "an administrator." : "a viewer."));
          else if (v) act(v, { name: u.name }, u.name + { enable: " can sign in again.", disable: " is disabled, and signed out everywhere.", remove: " is removed, and signed out everywhere." }[v]);
        });
        return s;
      }
      k.show([h("div", { class: "page-head" }, h("h1", { text: "Users" }), h("label", { class: "code-l inline" }, "Your authenticator code, for each change", code)), msg,
        done && done.handover ? card(done.handover) : null,
        h("div", { class: "grid" },
          h("div", { class: "span-8" }, h("section", { class: "panel" }, table(["Name", "Role", "State", "Last sign-in", "Signed in", ""], d.users.map(function (u) {
            return [h("div", null, h("b", { text: u.name }), u.name === d.me ? h("span", { class: "muted", text: "  you" }) : null), u.role === "admin" ? "administrator" : "viewer",
              h("div", null, k.pill(STATE[u.state][0], STATE[u.state][1]), u.needs.length && u.state !== "disabled" ? h("div", { class: "note", text: "still to set: " + u.needs.map(function (n) { return MISSING[n]; }).join(" and ") + (u.state === "waiting" ? ", before " + until(u.setup_until) : "") }) : null),
              h("span", { class: "muted", text: ago(u.last_login) }), h("span", { class: "muted", text: u.sessions ? (u.sessions === 1 ? "1 place" : u.sessions + " places") : "no" }), menu(u)];
          })))),
          h("div", { class: "span-4" }, form)),
        h("section", { class: "panel gap" }, h("h2", { text: "What happened last" }), table(["When", "Who", "What", "", "From"], d.log.map(function (l) {
          return [h("span", { class: "muted", text: clock(l.at) }), l.actor || "", String(l.action).replace(/-/g, " "), h("span", { class: "muted", text: l.detail || "" }), h("span", { class: "muted mono", text: l.ip || "console" })];
        }), "Nothing yet."))]);
    }).catch(k.fail);
  }
  function card(j) {
    var addr = location.origin + "/#/setup", b = h("button", { type: "button", class: "btn ghost", text: "Copy the code", onclick: function () {
      if (navigator.clipboard) navigator.clipboard.writeText(j.setup_code).then(function () { b.textContent = "Copied"; });
    } });
    return h("section", { class: "panel setup-code", role: "status" }, h("h2", { text: "Setup code for " + j.name }), h("div", { class: "row" }, h("code", { text: j.setup_code }), b),
      h("p", { text: "Shown once. It works once, until " + until(j.until) + ". They open " + addr + " and type their name and this code. Send the code another way than the address, or read it to them." }));
  }
  function handover(j) {      // you reset yourself: you are signed out already
    k.chrome(false);
    k.show(h("section", { class: "login" }, h("div", { class: "login-wide" }, card(j), h("button", { type: "button", class: "btn", text: "Set it up now", onclick: function () { setup(j.name, j.setup_code); } }))));
  }
  function qr(rows) {
    var n = rows.length, px = 5, q = 4, c = h("canvas", { width: (n + 2 * q) * px, height: (n + 2 * q) * px, class: "qr", role: "img", "aria-label": "QR code for your authenticator app" }), g = c.getContext("2d");
    g.fillStyle = "#fff"; g.fillRect(0, 0, c.width, c.height); g.fillStyle = "#000";
    rows.forEach(function (r, y) { for (var x = 0; x < n; x++) if (r[x] === "1") g.fillRect((x + q) * px, (y + q) * px, px, px); });
    return c;
  }
  function setup(user, given) {
    k.chrome(false);
    var err = h("p", { class: "error", role: "alert" }), u = h("input", { name: "user", autocomplete: "username", required: true, value: user || "" }), c = h("input", { name: "code", autocomplete: "off", spellcheck: "false", required: true, class: "mono", placeholder: "XXXXX-XXXXX-XXXXX-XXXXX", value: given || "" });
    function say(e) { err.textContent = e.message.charAt(0).toUpperCase() + e.message.slice(1) + "."; }
    k.show(h("section", { class: "login" }, h("form", { id: "setup-form", class: "panel login-panel", onsubmit: function (e) {
      e.preventDefault(); err.textContent = "";
      api("/api/v1/setup/start", { method: "POST", body: { user: u.value.trim(), code: c.value } }).then(function (j) { step2(u.value.trim(), c.value, j); }).catch(say);
    } }, h("h1", { text: "Set up your sign-in" }), h("p", { class: "muted", text: "For a new account, or after a reset. An administrator gives you the code." }),
      h("label", null, "User", u), h("label", null, "Setup code", c), h("button", { class: "btn", type: "submit", text: "Continue" }), err, h("button", { class: "btn ghost", type: "button", text: "Back to sign-in", onclick: k.login }))));
    (user ? given ? c : c : u).focus();
  }
  function step2(user, code, j) {
    var np = j.needs.indexOf("password") >= 0, nt = j.needs.indexOf("totp") >= 0, err = h("p", { class: "error", role: "alert" }), go = h("button", { class: "btn", type: "submit", text: "Save and sign in" });
    var hid = h("input", { name: "username", autocomplete: "username", value: user, class: "sr", tabindex: "-1", "aria-hidden": "true" }), p1 = h("input", { type: "password", autocomplete: np ? "new-password" : "current-password", required: true }), p2 = h("input", { type: "password", autocomplete: "new-password", required: true });
    var t = h("input", { inputmode: "numeric", pattern: "[0-9]{6}", maxlength: "6", autocomplete: "one-time-code", required: true });
    k.show(h("section", { class: "login" }, h("form", { id: "setup-form", class: "panel login-panel", onsubmit: function (e) {
      e.preventDefault(); err.textContent = "";
      if (np && p1.value.length < j.min) { err.textContent = "The password needs " + j.min + " characters or more."; return; }
      if (np && p1.value !== p2.value) { err.textContent = "The two passwords are not the same."; return; }
      go.disabled = true;
      api("/api/v1/setup/finish", { method: "POST", body: { user: user, code: code, password: p1.value, totp: t.value.trim() } })
        .then(function (r) { k.signedIn(r); if (location.hash === "#/" || !location.hash) k.route(); else location.hash = "#/"; })
        .catch(function (x) { go.disabled = false; t.value = ""; err.textContent = x.message.charAt(0).toUpperCase() + x.message.slice(1) + "."; });
    } }, h("h1", { text: "Hello, " + user }), hid,
      np ? [h("label", null, "New password, " + j.min + " characters or more", p1), h("label", null, "The same again", p2)] : h("label", null, "Your password", p1),
      nt ? h("div", { class: "enroll" }, h("p", { text: "Scan this with an authenticator app (Aegis, 2FAS, 1Password, Google Authenticator):" }), j.qr ? qr(j.qr) : null,
        h("details", { open: !j.qr }, h("summary", { text: "Cannot scan it?" }), h("p", { class: "mono key", text: j.secret.replace(/(.{4})/g, "$1 ").trim() }), h("p", { class: "note", text: "Type this key into the app: time-based, 6 digits." }))) : null,
      h("label", null, nt ? "The six digits it shows now" : "Authenticator code", t), go, err)));
    p1.focus();
  }
  return { users: function () { users(); }, setup: setup, attacks: attacks, vulns: vulns, wazuh: wazuh, library: function () { libraryPage(); } };
};
