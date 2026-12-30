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
  function clock(t) { var d = new Date(t * 1000); return d.toLocaleDateString([], hours > 168 ? { month: "short", day: "2-digit" } : { weekday: "short" }) + " " + d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false }); }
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

  // ── The attack log: one by one, as far back as the Hive has them ────────────
  var lq = "";
  function logPanel(kept) {
    var body = h("tbody"), more = h("button", { type: "button", class: "btn ghost gap", text: "Older", hidden: true }), head = h("h2", { text: "Attack log" }), next = "", ask = 0, t = null;
    var q = h("input", { type: "search", placeholder: "Address, country code, network, site or scenario", value: lq, "aria-label": "Search the log" }), csv = h("a", { class: "btn ghost", text: "Download as CSV", download: "" });
    function arg() { return "hours=" + hours + "&site=" + encodeURIComponent(site) + "&q=" + encodeURIComponent(lq); }
    function load(older) {
      var mine = ++ask; more.disabled = true; csv.setAttribute("href", "/api/v1/attacks.csv?" + arg());
      api("/api/v1/attacks/log?" + arg() + (older ? "&before=" + next : "")).then(function (d) {
        if (mine !== ask) return;
        if (!older) k.clear(body);
        head.textContent = "Attack log: " + num(d.total);
        d.rows.forEach(function (a) {
          body.appendChild(h("tr", null, h("td", { class: "mono", text: new Date(a[0] * 1000).toLocaleString([], { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false }) }), h("td", { class: "mono", text: a[1] }),
            h("td", { text: country(a[2]) }), h("td", { text: a[3] }), h("td", { text: a[4] }), h("td", { text: short(a[5]) }), h("td", { class: "mono", text: num(a[6]) }), h("td", a[7] === 2 ? { class: "good", text: "refused", title: "The web firewall refused this request. The site never got it." } : a[7] ? { class: "good", text: "banned", title: "The address was banned: nothing more from it gets in." } : { class: "muted", text: "seen", title: "Noted, too little for a ban by itself." })));
        });
        if (!body.firstChild) body.appendChild(h("tr", null, h("td", { class: "muted", colspan: "8", text: "Nothing in this time." })));
        next = d.next; more.hidden = !next; more.disabled = false;
      }).catch(function () { more.disabled = false; });
    }
    q.addEventListener("input", function () { lq = q.value; clearTimeout(t); t = setTimeout(function () { load(false); }, 250); });
    more.addEventListener("click", function () { load(true); });
    load(false);
    return h("section", { class: "panel gap" }, h("div", { class: "page-head" }, head, h("div", { class: "toolbar tight" }, q, csv)),
      h("div", { class: "tbl-wrap" }, h("table", { class: "log" }, h("thead", null, h("tr", null, ["Time", "Address", "Country", "Network", "Site", "What", "Events", ""].map(function (x) { return h("th", { text: x }); }))), body)), more,
      kept ? h("p", { class: "note", text: (kept.since ? "The oldest one here is from " + new Date(kept.since * 1000).toLocaleDateString([], { year: "numeric", month: "long", day: "numeric" }) + ". " : "") + "The Hive keeps attacks for " + num(kept.days) + " days, whatever CrowdSec or its website still has." }) : null);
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
          var e = { t: a[0], ip: a[1], cn: a[2], lat: a[3], lon: a[4], net: a[5], what: a[6], site: a[7], hits: a[8], blocked: a[9], place: a[10], kind: A.kindOf(a[6]) };
          var p = map.place(e); e.x = p ? p[0] : null; e.y = p ? p[1] : null; return e;
        }).reverse().filter(function (e) { return !site || e.site === site; });
      }
      map = A.Map(canvas, { places: d.places,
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
          seg([[1, "1 hour"], [24, "24 hours"], [168, "7 days"], [720, "30 days"], [2160, "90 days"], [8760, "1 year"]], hours, "Period", function (v) { hours = v; k.route(); }),
          site ? h("button", { type: "button", class: "btn ghost", text: "Only " + site + "  ✕", onclick: function () { site = ""; k.route(); } }) : null,
          h("button", { type: "button", class: "btn ghost", text: "Full screen", onclick: function () { if (document.fullscreenElement) document.exitFullscreen(); else if (wall.requestFullscreen) wall.requestFullscreen(); } }))),
        wall,
        // No attacks and "could not look" must not look the same.
        d.blind && d.blind.length ? h("p", { class: "note meh", text: "Not in the picture: " + d.blind.map(function (b) { return b[0] + " (" + ({ silent: "no recent report", failed: "cannot ask its CrowdSec", cut: "more than it could send" }[b[1]] || b[1]) + ")"; }).join(", ") + "." }) : null,
        d.landed ? k.panel("Which location", "gap-b", bars(d.landed, function (s) { return s || "no location named"; })) : null,
        h("div", { class: "grid four" },
          k.panel("From", "span-3", bars(d.countries.slice(0, 10), country)),
          k.panel("What they tried", "span-3", bars(d.kinds.slice(0, 10), short)),
          k.panel("On which site", "span-3", bars(d.sites.slice(0, 10), function (s) { return s || "no site named"; }, function (s) { if (s) { site = site === s ? "" : s; k.route(); } }, site)),
          k.panel("Through which network", "span-3", bars(d.networks.slice(0, 10), function (s) { return s || "Unknown"; }))),
        logPanel(d.kept),
        h("section", { class: "panel gap" }, h("div", { class: "page-head" }, h("h2", { text: "Blocked now: " + num(bl.total) }), q), tb,
          h("p", { class: "note", text: "What your own CrowdSec blocks. The community list it also uses is not shown: tens of thousands of addresses that have not attacked you." }))
      ]);
      map.start(); map.set(parse(d.events), from, now, site ? [] : d.countries);
      // Only the newest are replayed: start where they do, not in the empty time before.
      if (d.total.attacks > d.events.length && d.events.length) map.seek((d.events[d.events.length - 1][0] - from) / (now - from));
      if (window.ResizeObserver) new ResizeObserver(function () { /* the next frame measures */ }).observe(canvas);
      var poll = setInterval(function () {
        if (document.hidden) return;
        api("/api/v1/attacks?hours=1&after=" + seq).then(function (x) { seq = x.seq; map.fresh(parse(x.events).filter(function (e) { return e.x !== null; }).slice(-25)); k.stamp(); }).catch(function () { /* the next one */ });
      }, 15000), again = setTimeout(function () { if (!document.fullscreenElement) k.route(); }, 15 * 60000);
      k.cleanup(function () { clearInterval(poll); clearTimeout(again); map.stop(); });
    }).catch(k.fail);
  }

  // ── The sites as an outside checker sees them (2.12) ──────────────────────
  var OG = [["connection", "The connection", "Set at the proxy"], ["headers", "Headers", "WASP sends them; the proxy must pass them on"], ["page", "The page", "WASP, WordPress or a plugin"], ["domain", "The domain", "Set at the DNS provider"], ["mail", "Mail", "Set at the DNS provider"]];
  var OS = { fix: ["✗", "bad", "worth fixing"], weak: ["!", "meh", "could be better"], unknown: ["·", "muted", "no answer"], pass: ["✓", "good", "in order"] }, OR = { fix: 0, weak: 1, unknown: 2, pass: 3 };
  function mark(s) { return h("span", { class: "omark " + OS[s][1], role: "img", "aria-label": OS[s][2], text: OS[s][0] }); }
  function outsidePanel(o) {
    if (!o) return h("p", { class: "muted", text: "Not looked at yet. WASP 10.86 and later does it every day; on the VM: doas wasp-outside.sh check" });
    var known = o.items.filter(function (i) { return i.state !== "unknown"; }), good = known.filter(function (i) { return i.state === "pass"; });
    return h("div", null, h("p", { class: "muted", text: good.length + " of " + known.length + " in order, looked at " + ago(o.at) + ". Reported by the VM about itself, not checked by the Hive. The same things sites like web-check.xyz look at." }),
      h("div", { class: "ogrid" }, OG.map(function (g) {
        var l = o.items.filter(function (i) { return i.group === g[0]; }).sort(function (a, b) { return OR[a.state] - OR[b.state]; });
        if (!l.length) return null;
        return h("div", null, h("h3", { text: g[1] }), h("ul", { class: "olist" }, l.map(function (i) {
          return h("li", null, mark(i.state), h("div", null, i.what, i.state !== "pass" && i.do ? h("div", { class: "note", text: i.do }) : null));
        })));
      })));
  }
  function certsPanel(c) {
    if (!c.on) return null;
    return k.panel("Certificates for your domains", "gap", c.news.length ? h("ul", { class: "olist wide" }, c.news.map(function (n) {
      return h("li", null, mark("weak"), h("div", null, h("b", { text: n.by + " issued a certificate for " + n.domain }), h("div", { class: "note", text: "First seen " + ago(n.at) + " for " + n.names.join(", ") + ". Nobody has seen this issuer here before. If you did not change your proxy, host or a service that uses the name, find out who asked for it." })));
    })) : h("p", { class: "muted", text: c.looked ? "No new issuer in the last 30 days, on " + num(c.looked) + (c.looked === 1 ? " domain." : " domains.") : "The first round is still going: one domain every ten minutes." }));
  }
  var oby = "point";
  function outside() {
    api("/api/v1/outside").then(function (d) {
      k.chrome(true, null);
      var S = {}, looked = d.sites.filter(function (s) { return s.at; }), none = d.sites.filter(function (s) { return !s.at; }), body;
      d.sites.forEach(function (s) { S[s.node] = s; });
      function nm(n) { return (S[n] && (S[n].label || S[n].domain)) || n; }
      function to(n) { return "#/node/" + encodeURIComponent(n); }
      function all(st) { return d.points.filter(function (p) { return p.state === st; }); }
      if (oby === "point") {
        body = OG.map(function (g) {
          var l = d.points.filter(function (p) { return p.group === g[0]; }).sort(function (a, b) { return OR[a.state] - OR[b.state] || b.on.length - a.on.length; });
          if (!l.length) return null;
          return h("section", { class: "panel gap" }, h("div", { class: "page-head" }, h("h1", { text: g[1] }), h("span", { class: "muted", text: g[2] })), h("ul", { class: "olist wide" }, l.map(function (p) {
            // The same point often reads the same on every site: said once then.
            var same = p.on.every(function (o) { return o.what === p.on[0].what; }), sameDo = p.on.every(function (o) { return o.do === p.on[0].do; });
            return h("li", null, mark(p.state), h("div", null, h("b", { text: same ? p.on[0].what : p.on.length + " sites, each in its own way" }), sameDo && p.on[0].do ? h("div", { class: "note", text: p.on[0].do }) : null,
              same && sameDo ? h("div", { class: "tags" }, p.on.map(function (o) { return h("a", { class: "tag", href: to(o.node), text: nm(o.node) }); })) :
                h("ul", { class: "oeach" }, p.on.map(function (o) { return h("li", null, h("a", { href: to(o.node), text: nm(o.node) }), same ? null : ": " + o.what, !sameDo && o.do ? h("div", { class: "note", text: o.do }) : null); }))));
          })));
        });
        if (!d.points.length && looked.length) body = h("p", { class: "empty", text: "Everything is in order on all of them." });
      } else {
        body = h("div", { class: "panel gap" }, table(["Site", "Client", "In order", "Worth fixing", "Could be better", "No answer", "Looked at"], looked.slice().sort(function (a, b) { return b.fix - a.fix || b.weak - a.weak || nm(a.node).localeCompare(nm(b.node)); }).map(function (s) {
          return [h("a", { href: to(s.node), text: nm(s.node) }), h("span", { text: s.client || "–" }), h("span", { class: "mono", text: s.pass + " of " + (s.pass + s.fix + s.weak) }), h("span", { class: "mono " + (s.fix ? "bad" : "muted"), text: s.fix }), h("span", { class: "mono " + (s.weak ? "meh" : "muted"), text: s.weak }), h("span", { class: "mono muted", text: s.unknown }), h("span", { class: d.now - s.at > 3 * 86400 ? "bad" : "muted", text: ago(s.at) })];
        }), "No site has looked yet."));
      }
      k.show([h("div", { class: "page-head" }, h("h1", { text: "From outside" })),
        h("p", { class: "note", text: "What a stranger's checker, such as web-check.xyz, says about your sites. Each VM looks at its own site once a day and reports it; the Hive has not checked it, and a VM that was broken into can say anything. A good grade means a tidy front door; it says nothing about an old plugin, which is under Flaws." }),
        h("div", { class: "kpis" }, kpi(all("fix").length, "Kinds of thing to fix", all("fix").length ? "warning" : "zero"), kpi(all("weak").length, "Could be better", ""), kpi(looked.length, "Sites looked at", ""), kpi(none.length, "Not yet", none.length ? "stale" : "zero")),
        h("div", { class: "toolbar" }, seg([["point", "By point"], ["site", "By site"]], oby, "Group", function (v) { oby = v; outside(); })), body,
        certsPanel(d.certs || {}),
        none.length ? k.panel("Not looked at yet: WASP 10.86 and later does it", "gap", h("div", { class: "tags" }, none.map(function (s) { return h("a", { class: "tag", href: to(s.node), text: nm(s.node) }); }))) : null]);
      k.schedule(outside);
    }).catch(k.fail);
  }

  // ── Flaws, per site ────────────────────────────────────────────────────────
  var by = "site", sev = "all", sq = "";
  var RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  function cve(id) { return /^CVE-\d{4}-\d{4,}$/.test(id || "") ? h("a", { class: "mono link", href: "https://www.cve.org/CVERecord?id=" + id, target: "_blank", rel: "noopener noreferrer", text: id }) : h("span", { class: "muted", text: id || "no number yet" }); }
  function vulns() {
    api("/api/v1/vulns").then(function (d) {
      k.chrome(true, null);
      // The server sends each flaw once, with the sites it is on (2.10).
      var c = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }, ex = 0, na = 0, all = 0, diff = d.findings.length;
      d.findings.forEach(function (f) { all += f.nodes.length; if (f.na) { na++; return; } c[f.severity] = (c[f.severity] || 0) + 1; if (f.exploited) ex++; });
      d.findings = [].concat.apply([], d.findings.map(function (f) { return f.nodes.map(function (n) { return Object.assign({}, f, { node: n, nodes: undefined }); }); }));
      var box = h("div"), S = {};
      d.sites.forEach(function (s) { S[s.node] = s; });
      var q = h("input", { type: "search", placeholder: "CVE, plugin or site", value: sq, "aria-label": "Filter" });
      function nm(n) { return (S[n] && (S[n].label || S[n].domain)) || n; }
      function draw() {
        k.clear(box);
        var f = sq.toLowerCase(), rows = d.findings.filter(function (x) {
          return (sev === "all" || (sev === "na" ? x.na : !x.na && (sev === "ch" ? RANK[x.severity] < 2 : x.exploited))) && (!f || (x.cve + " " + x.component + " " + x.title + " " + nm(x.node) + " " + x.node).toLowerCase().indexOf(f) >= 0);
        }).sort(function (a, b) { return (!!a.na - !!b.na) || (b.exploited - a.exploited) || (RANK[a.severity] - RANK[b.severity]) || a.component.localeCompare(b.component); });
        // A flaw nobody can use on that VM keeps its place in the list, last, with the reason.
        function line(x, told) { return [x.na ? h("span", { class: "muted", text: x.severity.toLowerCase() }) : k.sevSpan(x.severity), cve(x.cve), h("div", null, h("b", { text: x.component }), x.exploited ? h("span", { class: "tag bad", text: "used in attacks now" }) : null, x.na && !told ? h("span", { class: "tag ok", text: "not affected" }) : null, x.title || (x.na && !told) ? h("div", { class: "note", text: x.na || x.title }) : null)]; }
        function fix(x) { return x.fix ? h("span", { class: "good mono", text: x.fix }) : h("span", { class: "muted", text: x.where === "WordPress" ? "not named" : "none yet" }); }
        function part(l, none) { return table(["Severity", "CVE", "In", "Fixed in", "Part"], l.map(function (x) { return line(x, true).concat([fix(x), h("span", { class: "muted", text: x.where })]); }), none); }
        function offs(off) {
          return Object.keys(off).map(function (w) {
            return h("details", sev === "na" ? { class: "off", open: "" } : { class: "off" }, h("summary", null, h("span", { class: "tag ok", text: "not affected" }), num(off[w].length) + (off[w].length === 1 ? " flaw in " : " flaws in ") + off[w][0].where, h("div", { class: "note", text: w })), part(off[w]));
          });
        }
        function sitesOf(l) {
          var tags = function () { return h("div", { class: "tags" }, l.map(function (n) { return h("a", { class: "tag", href: "#/node/" + encodeURIComponent(n), text: nm(n) }); })); };
          return l.length <= 6 ? tags() : h("details", { class: "off" }, h("summary", null, l.length === d.sites.length ? "All " + num(l.length) + " sites" : num(l.length) + " of " + num(d.sites.length) + " sites"), tags());
        }
        if (by === "cve") {
          var g = {}; rows.forEach(function (x) { var key = (x.na ? "~" : "") + (x.cve || x.title) + "|" + x.component.replace(/ [\d.r-]+$/, ""); (g[key] = g[key] || { x: x, on: {} }).on[x.node] = 1; });
          box.appendChild(h("div", { class: "panel" }, table(["Severity", "CVE", "In", "Fixed in", "Sites"], Object.keys(g).map(function (key) {
            return line(g[key].x).concat([fix(g[key].x), sitesOf(Object.keys(g[key].on))]);
          }), "No known flaw matches.")));
          return;
        }
        // What several servers have in common, once for all of them: every VM runs the
        // same images, and 100 sites were 112 screens of the same 23 lines (2.10).
        var clean = [], only = [], common = {}, on = {}, shared = {}, mineOf = {};
        rows.forEach(function (x) {
          (mineOf[x.node] = mineOf[x.node] || []).push(x);
          if (x.where === "WordPress") return;
          var key = [x.where, x.cve, x.component, x.na || ""].join("|"); x.key = key; (on[key] = on[key] || { x: x, nodes: [] }).nodes.push(x.node);
        });
        if (d.sites.length > 2) Object.keys(on).forEach(function (key) {
          if (on[key].nodes.length < 3) return;
          shared[key] = 1; var set = on[key].nodes.slice().sort().join(" "); (common[set] = common[set] || { nodes: on[key].nodes, l: [] }).l.push(on[key].x);
        });
        Object.keys(common).sort(function (a, b) { return common[b].nodes.length - common[a].nodes.length || common[b].l.length - common[a].l.length; }).forEach(function (set) {
          var g = common[set], hot = g.l.filter(function (x) { return !x.na; }), off = {};
          g.l.forEach(function (x) { if (x.na) (off[x.na] = off[x.na] || []).push(x); });
          box.appendChild(h("section", { class: "panel gap" },
            h("div", { class: "page-head" }, h("h1", { text: "The servers under " + (g.nodes.length === d.sites.length ? "all " : "") + num(g.nodes.length) + " sites" }), h("span", { class: "muted", text: "the same on each, listed once" })),
            sitesOf(g.nodes), hot.length ? part(hot) : sev === "na" ? null : h("p", { class: "muted", text: "No high or critical flaw that anybody could use." }), offs(off)));
        });
        d.sites.forEach(function (s) {
          var all = mineOf[s.node] || [], mine = all.filter(function (x) { return !shared[x.key]; }), hid = all.length - mine.length;
          if (!mine.length && hid) { only.push(s); return; }
          if (!mine.length && (f || sev !== "all")) return;
          var old = !s.at || d.now - s.at > 48 * 3600;
          if (!mine.length && !old && s.result === "complete" && s.host_at) { clean.push(s); return; }
          var wp = mine.filter(function (x) { return x.where === "WordPress"; }), srv = mine.filter(function (x) { return x.where !== "WordPress"; });
          var hot = srv.filter(function (x) { return !x.na; }), off = {};
          srv.forEach(function (x) { if (x.na) (off[x.na] = off[x.na] || []).push(x); });
          box.appendChild(h("section", { class: "panel gap" },
            h("div", { class: "page-head" }, h("h1", null, h("a", { href: "#/node/" + encodeURIComponent(s.node), text: s.label || s.domain || s.node })),
              h("span", { class: old || s.result !== "complete" ? "bad" : "muted", text: s.at ? (s.result === "complete" ? "" : "scan " + s.result + ", ") + "scanned " + ago(s.at) : s.result === "never" ? "waiting for its first report" : "not scanned yet; the scan runs daily" })),
            h("h2", { text: "WordPress, plugins and themes" }), table(["Severity", "CVE", "In", "Fixed in"], wp.map(function (x) { return line(x).concat([fix(x)]); }), "No known flaw in what is installed."),
            h("h2", { class: "sub", text: "The server under it" + (s.host_at ? ", scanned " + ago(s.host_at) : "") }),
            srv.length && !hot.length ? (sev === "na" ? null : h("p", { class: "muted", text: "No high or critical flaw that anybody could use." })) :
              part(hot, hid ? "Only what is listed above for several sites." : s.host_at ? "No high or critical flaw with a fix." : "Not reported (WASP 10.80 and later)."),
            offs(off)));
        });
        // A scan that is late or did not finish is said out loud; the rest is one line.
        function old(s) { return !s.at || d.now - s.at > 48 * 3600 || s.result !== "complete"; }
        function tags(l) { return h("div", { class: "tags" }, l.map(function (s) {
          return h("a", { class: "tag big-tag", href: "#/node/" + encodeURIComponent(s.node) }, (s.label || s.domain || s.node) + "  ", h("span", { class: old(s) ? "bad" : "muted", text: (s.result === "complete" ? "" : "scan " + s.result + ", ") + (s.at ? ago(s.at) : "not scanned") }));
        })); }
        if (only.length) {
          var late = only.filter(old), fine = only.filter(function (s) { return !old(s); });
          box.appendChild(k.panel("Nothing of their own, only what is listed above", "gap", h("div", null, late.length ? tags(late) : null,
            fine.length > 12 ? h("details", { class: "off" }, h("summary", null, num(fine.length) + " sites, each scanned in the last two days"), tags(fine)) : tags(fine))));
        }
        if (clean.length) box.appendChild(k.panel("Nothing known on these", "gap", h("div", { class: "tags" }, clean.map(function (s) {
          return h("a", { class: "tag big-tag", href: "#/node/" + encodeURIComponent(s.node) }, h("span", { class: "good", text: "✓ " }), (s.label || s.domain || s.node) + "  ", h("span", { class: "muted", text: ago(s.at) }));
        }))));
        if (!box.firstChild) box.appendChild(h("p", { class: "empty", text: "Nothing matches." }));
      }
      q.addEventListener("input", function () { sq = q.value; draw(); });
      draw();
      k.show([h("div", { class: "page-head" }, h("h1", { text: "Known flaws" })),
        h("div", { class: "kpis" }, kpi(ex, "Used in attacks now", ex ? "critical" : "zero"), kpi(c.CRITICAL, "Critical", c.CRITICAL ? "critical" : "zero"), kpi(c.HIGH, "High", c.HIGH ? "warning" : "zero"), kpi((c.MEDIUM || 0) + (c.LOW || 0), "Medium and low", ""), kpi(na, "Not affected", ""), kpi(d.sites.length, "Sites", "")),
        all > diff ? h("p", { class: "note", text: "Each flaw is counted once. Counted again on every site it is on, they are " + num(all) + "." }) : null,
        na ? h("p", { class: "note", text: "Not affected: the program with the flaw is there, but nothing can reach it on that VM. Each VM checks its own reason at every daily scan; if it no longer holds, the flaw counts again." }) : null,
        h("div", { class: "toolbar" }, q, seg([["site", "By site"], ["cve", "By flaw"]], by, "Group", function (v) { by = v; vulns(); }),
          seg([["all", "All"], ["ch", "Critical and high"], ["ex", "Used in attacks"], ["na", "Not affected"]], sev, "Severity", function (v) { sev = v; vulns(); })), box]);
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
      var admin = k.me().role === "admin", queue = [], sigs = {}, busy = false, msg = h("p", { class: said && said.bad ? "error" : "good", role: "status", text: said ? said.text : "" }), notes = h("ul", { class: "notes" });
      if (said && said.notes) said.notes.forEach(function (n) { notes.appendChild(h("li", { text: n })); });
      var pick = h("input", { type: "file", multiple: true, accept: ".zip,.minisig", class: "sr", id: "lib-file" }), what = h("div", { class: "drop-what" });
      var code = h("input", { inputmode: "numeric", maxlength: "6", autocomplete: "one-time-code", placeholder: "000000", "aria-label": "Authenticator code", class: "code" }), go = h("button", { class: "btn", type: "submit", text: "Upload" }), bar = h("i");
      var all = h("input", { type: "checkbox", checked: true }), boxes = d.nodes.map(function (n) { return h("input", { type: "checkbox", value: n, disabled: true }); });
      all.addEventListener("change", function () { boxes.forEach(function (b) { b.disabled = all.checked; }); });
      var qbox = h("ul", { class: "queue" }), signbox = h("div");
      function hex(buf) { return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ("0" + b.toString(16)).slice(-2); }).join(""); }
      function sigOf(f) { return sigs[f.name.toLowerCase() + ".minisig"]; }
      function chosen(list) {
        Array.prototype.forEach.call(list, function (f) {
          if (/\.minisig$/i.test(f.name)) sigs[f.name.toLowerCase()] = f;
          else if (/\.zip$/i.test(f.name) && !queue.some(function (q) { return q.f.name === f.name && q.f.size === f.size; })) queue.push({ f: f, sha: "", say: "", cls: "muted" });
        });
        queue.forEach(function (q) {
          if (q.sha || q.asked) return;
          q.asked = true;
          // Worked out here, from the file on this computer, before anything is sent.
          q.f.arrayBuffer().then(function (b) { return crypto.subtle.digest("SHA-256", b); }).then(function (d) { q.sha = hex(d); drawQ(); }).catch(function () { q.say = "This browser could not read it."; q.cls = "bad"; q.dead = true; drawQ(); });
        });
        drawQ();
      }
      function shaLine(v) {
        return h("div", { class: "sha" }, h("code", { text: v }), h("button", { type: "button", class: "btn ghost", text: "Copy", onclick: function (e) { var b = e.target; navigator.clipboard.writeText(v).then(function () { b.textContent = "Copied"; setTimeout(function () { b.textContent = "Copy"; }, 1500); }); } }));
      }
      function drawQ() {
        k.clear(what); k.clear(qbox);
        what.appendChild(h("b", { text: queue.length ? "Drop more, or click to add" : "Drop theme and plugin zips here" }));
        what.appendChild(h("span", { class: "muted", text: "Several at once is fine, with their .minisig files if you signed them." }));
        queue.forEach(function (q, i) {
          qbox.appendChild(h("li", null, h("div", { class: "q-top" }, h("b", { text: q.f.name }), h("span", { class: "muted", text: (q.f.size / 1048576).toFixed(1) + " MB, " + (sigOf(q.f) ? "with its signature" : "not signed") }),
            busy || q.done ? null : h("button", { type: "button", class: "btn ghost", "aria-label": "Take " + q.f.name + " off the list", text: "✕", onclick: function () { queue.splice(i, 1); drawQ(); } })),
            q.sha ? shaLine(q.sha) : q.dead ? null : h("div", { class: "muted", text: "Working out its SHA-256…" }), q.say ? h("div", { class: q.cls, text: q.say }) : null));
        });
        // The command with the names of the files chosen, ready to copy (2.6).
        k.clear(signbox);
        var un = queue.filter(function (q) { return !q.done && !q.dead && !sigOf(q.f); }).map(function (q) { return /^[\w .()+-]+$/.test(q.f.name) && q.f.name[0] !== "-" ? '"' + q.f.name + '"' : "FILE.zip"; });
        if (un.length) {
          var cmd = "minisign -S -s library.key -m " + un.filter(function (x, i) { return un.indexOf(x) === i; }).join(" ");
          signbox.appendChild(h("details", { class: "note sign" }, h("summary", { text: un.length === 1 ? "Sign it first? Then no site asks for its SHA-256" : "Sign them first? Then no site asks for a SHA-256" }),
            h("p", { text: "On your own computer, in the folder with the zip and your library.key:" }), shaLine(cmd),
            h("p", { text: "Then drop the new .minisig here as well. No key yet? The steps are at the bottom of this page." }),
            h("button", { type: "button", class: "btn ghost", text: "Show me the steps", onclick: function () { var t = document.getElementById("how-sign"); if (t) { t.scrollIntoView(); t.focus(); } } })));
        }
        var n = queue.filter(function (q) { return !q.done; }).length;
        go.textContent = n > 1 ? "Upload " + n + " files" : "Upload"; go.disabled = busy;
      }
      chosen([]);
      var drop = h("label", { class: "drop", "for": "lib-file" }, what, pick);
      pick.addEventListener("change", function () { chosen(pick.files); pick.value = ""; });
      ["dragover", "dragleave", "drop"].forEach(function (n) { drop.addEventListener(n, function (e) { e.preventDefault(); drop.classList.toggle("over", n === "dragover"); if (n === "drop") chosen(e.dataTransfer.files); }); });
      function bad(t) { msg.className = "error"; msg.textContent = t; busy = false; bar.style.width = "0"; drawQ(); }
      function send(q, tk, sig) {
        return new Promise(function (ok) {
          var x = new XMLHttpRequest(), list = all.checked ? [] : boxes.filter(function (b) { return b.checked; }).map(function (b) { return b.value; });
          function end(good, t) { q.done = good; q.cls = good ? "good" : "bad"; q.say = t; drawQ(); ok(good); }
          x.open("POST", "/api/v1/library/upload"); x.setRequestHeader("X-Hive-Ticket", tk); x.setRequestHeader("X-Hive-Nodes", JSON.stringify(list)); x.setRequestHeader("Content-Type", "application/octet-stream");
          if (sig) x.setRequestHeader("X-Hive-Signature", btoa(unescape(encodeURIComponent(sig))));
          x.upload.onprogress = function (e) { bar.style.width = (100 * e.loaded / e.total) + "%"; };
          x.onerror = function () { end(false, "The upload did not get through."); };
          x.onload = function () {
            var j = {}; try { j = JSON.parse(x.responseText); } catch (e) { /* below */ }
            if (x.status !== 200) return end(false, j.error ? "Not accepted: " + j.error + "." : "Not accepted (" + x.status + ").");
            (j.notes || []).forEach(function (n) { notes.appendChild(h("li", { text: j.name + ": " + n })); });
            end(true, j.name + " " + j.version + " is in the library.");
          };
          q.say = "Sending…"; q.cls = "muted"; drawQ(); x.send(q.f);
        });
      }
      var form = h("form", { class: "panel up", onsubmit: function (e) {
        e.preventDefault(); msg.textContent = ""; k.clear(notes);
        var todo = queue.filter(function (q) { return !q.done && !q.dead; });
        if (!todo.length) return bad("Choose a zip first.");
        if (todo.length > 20) return bad("Up to 20 at a time.");
        var big = todo.filter(function (q) { return q.f.size > d.max_mb * 1048576; })[0];
        if (big) return bad(big.f.name + " is larger than " + d.max_mb + " MB, the limit here.");
        if (todo.some(function (q) { return !q.sha; })) return bad("One moment: the SHA-256 is still being worked out.");
        if (!all.checked && !boxes.some(function (b) { return b.checked; })) return bad("Tick at least one site, or all sites.");
        if (!/^\d{6}$/.test(code.value.trim())) return bad("The six digits from your authenticator app are needed. One code covers all the files in the list.");
        busy = true; drawQ();
        api("/api/v1/library/ticket", { method: "POST", body: { totp: code.value.trim(), files: todo.map(function (q) { return q.sha; }) } }).then(function (j) {
          code.value = "";
          // One after the other; one that is refused does not stop the rest.
          return todo.reduce(function (p, q) { return p.then(function (n) { var sf = sigOf(q.f); return (sf ? sf.text() : Promise.resolve("")).then(function (sig) { return send(q, j.ticket, sig); }).then(function (good) { return n + (good ? 1 : 0); }); }); }, Promise.resolve(0));
        }).then(function (n) {
          var t = n + " of " + todo.length + (todo.length === 1 ? " file" : " files") + " added.";
          if (n < todo.length) { bad(t + " What went wrong is under each file above; the others are safe."); return; }
          libraryPage({ text: t, notes: Array.prototype.map.call(notes.children, function (l) { return l.textContent; }) });
        }).catch(function (er) { bad(er.message.charAt(0).toUpperCase() + er.message.slice(1) + "."); });
      } }, h("h2", { text: "Add themes and plugins" }), drop, qbox, signbox,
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
              h("details", { class: "note" }, h("summary", { text: "SHA-256" }), shaLine(p.sha256)), p.notes.length ? h("details", { class: "note" }, h("summary", { class: "meh", text: p.notes.length === 1 ? "One thing to look at" : p.notes.length + " things to look at" }), p.notes.map(function (n) { return h("div", { text: n }); })) : null),
              p.version || "?", h("span", { text: p.kind }), k.pill(SIG[p.signature][0], SIG[p.signature][1]), h("span", { class: "muted", text: p.nodes ? p.nodes.join(", ") : "all sites" }),
              h("span", { class: "muted", text: p.fetched.length ? p.fetched.map(function (f) { return f[0] + ", " + ago(f[1]); }).join("; ") : "nobody yet" }), admin ? h("button", { type: "button", class: "btn ghost", text: "Remove", onclick: function () { remove(p); } }) : null];
          }), "Empty. Paid themes and a client's own plugins go here; the ones on WordPress.org do not need it."))),
          admin ? h("div", { class: "span-4" }, form) : null),
        h("section", { class: "panel gap how" }, h("h2", { text: "On the site's VM" }),
          h("pre", { text: "doas wasp-library.sh list\ndoas wasp-library.sh install NAME                              # signed\ndoas wasp-library.sh install NAME --sha256 THE-64-CHARACTERS   # not signed" }),
          h("p", { text: "This Hive cannot install anything: somebody on the VM asks for it. The VM does not trust this Hive either, because whoever controls the files every site installs controls every site. So it wants one of two proofs from you." }),
          h("h3", { text: "The SHA-256, for a file or two" }),
          h("p", { text: "It is the fingerprint of the file. Take it from the zip on your own computer, just after you downloaded it from the vendor:" }),
          h("pre", { text: "Windows (PowerShell)   Get-FileHash .\\elementor-pro.zip\nMac                    shasum -a 256 elementor-pro.zip\nLinux                  sha256sum elementor-pro.zip" }),
          h("p", { text: "This page shows it too, before the upload and in the list. That is handy to compare with. But a Hive that was broken into could show any number, so what you type on the VM should be the one from your computer." }),
          h("h3", { id: "how-sign", tabindex: "-1", text: "Your signature, for many sites" }),
          h("p", { text: "You may sign what somebody else made. It does not say you wrote it: it says this is the file you got from the vendor. Sign it once on your computer, upload both files, and no site asks for the 64 characters again." }),
          h("ol", { class: "steps" },
            h("li", null, h("b", { text: "Get minisign, once, on your own computer." }), " It is a small free program. Not on this Hive and not on a site's VM.",
              h("pre", { text: "Windows (PowerShell)   winget install jedisct1.minisign\nMac (Homebrew)         brew install minisign\nDebian, Ubuntu         sudo apt install minisign" })),
            h("li", null, h("b", { text: "Make your key, once." }), " It asks for a password: choose a long one and keep it in your password manager.",
              h("pre", { text: "minisign -G -p library.pub -s library.key" }),
              "library.key is the secret half. Keep a copy somewhere safe, and never upload or send it: whoever has it and the password can sign files your sites accept. library.pub may be seen by anybody."),
            h("li", null, h("b", { text: "Tell each site's VM your public key, once." }), " It is the second line of library.pub, and begins with RW.",
              h("pre", { text: "doas wasp-library.sh key RW..." })),
            h("li", null, h("b", { text: "Sign the zip you downloaded from the vendor." }), " Only one you got from the vendor's own site, with your own account. Never a \"nulled\" copy: your signature is what the sites go by.",
              h("pre", { text: "minisign -S -s library.key -m elementor-pro.zip" }),
              "That makes elementor-pro.zip.minisig beside it. A new version of the plugin is a new file: sign that one too."),
            h("li", null, h("b", { text: "Drop both files above and upload." }), " The list then says \"signed\". A zip that is already here without a signature: upload the same zip again, with its .minisig."),
            h("li", null, h("b", { text: "Install it on the site's VM, by name." }), " The VM checks the signature itself, against the key from step 3.",
              h("pre", { text: "doas wasp-library.sh install elementor-pro" }))),
          h("h3", { text: "Does the vendor publish it?" }),
          h("p", { text: "Seldom. WordPress.org publishes them for its own plugins, which do not need this library. Most paid ones have none: look in your account there or ask their support. If the vendor names one, compare it with yours before you upload." }))]);
    }).catch(k.fail);
  }

  // ── Users (2.2) ────────────────────────────────────────────────────────────
  var MISSING = { password: "a password", totp: "an authenticator" };
  function until(t) { return new Date(t * 1000).toLocaleString([], { weekday: "short", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }); }
  // Settings: two pages behind one name in the menu (2.13).
  function tabs(cur) { return seg([["users", "Users"], ["settings", "Outside services"], ["accounts", "Visitors and Connect"]], cur, "Settings", function (v) { location.hash = "#/" + v; }); }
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
      // Which clients an account of a client sees (2.11): nothing until one is ticked.
      function chooser(given) {
        var box = h("fieldset", { class: "picks" }, h("legend", { text: "Sees only the sites of" }), d.clients.length ? d.clients.map(function (c) { return h("label", null, h("input", { type: "checkbox", value: c, checked: given.indexOf(c) >= 0 }), " " + c); }) : h("p", { class: "note", text: "No VM has a client's name yet: hive-admin enroll NODE --client NAME." }));
        return { el: box, get: function () { return Array.from(box.querySelectorAll("input:checked")).map(function (i) { return i.value; }); } };
      }
      var picks = chooser([]), editing = h("div");
      function edit(u) {
        var ch = chooser(u.clients || []);
        k.clear(editing); editing.appendChild(h("form", { class: "panel up gap-b", onsubmit: function (e) { e.preventDefault(); act("role", { name: u.name, role: "client", clients: ch.get() }, u.name + " sees " + (ch.get().join(", ") || "nothing") + " from now on."); } },
          h("h2", { text: "What " + u.name + " sees" }), ch.el, h("button", { class: "btn", type: "submit", text: "Save" }), " ", h("button", { class: "btn ghost", type: "button", text: "Cancel", onclick: function () { k.clear(editing); } })));
        editing.scrollIntoView({ block: "center" });
      }
      var role = h("select", { "aria-label": "Role", onchange: function () { picks.el.hidden = role.value !== "client"; } }, h("option", { value: "client", text: "Client: sees only the sites you choose" }), h("option", { value: "viewer", text: "Viewer: sees everything, changes nothing" }), h("option", { value: "admin", text: "Administrator: users and the library too" }));
      var form = h("form", { class: "panel up", onsubmit: function (e) { e.preventDefault(); act("add", { name: name.value.trim(), role: role.value, clients: role.value === "client" ? picks.get() : [] }); } },
        h("h2", { text: "Add a user" }), h("label", { class: "code-l" }, "User name", name), h("label", { class: "code-l" }, "May do", role), picks.el,
        h("p", { class: "note", text: "You get a setup code to pass on. With it they choose their own password and set up their own authenticator, before they see anything here." }),
        h("button", { class: "btn", type: "submit", text: "Add" }));
      var STATE = { active: ["ok", "active"], waiting: ["warning", "waiting for setup"], expired: ["critical", "setup code expired"], disabled: ["never", "disabled"] };
      function menu(u) {
        var self = u.name === d.me, s = h("select", { "aria-label": "Change " + u.name });
        [["", "Change…"], ["totp", "Require a new authenticator"], ["password", "Require a new password"], ["both", "Require both, new"]]
          .concat(self ? [] : [["client", u.role === "client" ? "Choose what they see…" : "Make a client's account…"]].concat(u.role === "viewer" ? [] : [["viewer", "Make a viewer"]], u.role === "admin" ? [] : [["admin", "Make an administrator"]], [u.state === "disabled" ? ["enable", "Enable"] : ["disable", "Disable"], ["remove", "Remove"]]))
          .forEach(function (o) { s.appendChild(h("option", { value: o[0], text: o[1] })); });
        s.addEventListener("change", function () {
          var v = s.value; s.value = "";
          if (v === "totp" || v === "password" || v === "both") act("reset", { name: u.name, what: v });
          else if (v === "client") edit(u);
          else if (v === "admin" || v === "viewer") act("role", { name: u.name, role: v }, u.name + " is now " + (v === "admin" ? "an administrator." : "a viewer."));
          else if (v) act(v, { name: u.name }, u.name + { enable: " can sign in again.", disable: " is disabled, and signed out everywhere.", remove: " is removed, and signed out everywhere." }[v]);
        });
        return s;
      }
      k.show([tabs("users"), h("div", { class: "page-head" }, h("h1", { text: "Users" }), h("label", { class: "code-l inline" }, "Your authenticator code, for each change", code)), msg,
        done && done.handover ? card(done.handover) : null, editing,
        h("div", { class: "grid" },
          h("div", { class: "span-8" }, h("section", { class: "panel" }, table(["Name", "Role", "State", "Last sign-in", "Signed in", ""], d.users.map(function (u) {
            return [h("div", null, h("b", { text: u.name }), u.name === d.me ? h("span", { class: "muted", text: "  you" }) : null), u.role === "admin" ? "administrator" : u.role === "client" ? h("div", null, "client", h("div", { class: "note" + (u.clients.length ? "" : " meh"), text: u.clients.join(", ") || "sees nothing yet" })) : "viewer",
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
  k.num = num; k.country = country; k.short = short; k.seg = seg; k.tabs = tabs;
  var look = window.HIVE_LOOKUP(k), seen = k.visitors = window.HIVE_VISITORS(k);
  return { visitors: seen.page, accounts: seen.accounts, trafficPanel: seen.site, connectPanel: seen.connect, lookup: look.page, settings: look.settings, report: window.HIVE_REPORT(k), users: function () { users(); }, setup: setup, attacks: attacks, vulns: vulns, outside: outside, outsidePanel: outsidePanel, wazuh: wazuh, library: function () { libraryPage(); } };
};
