/* visitors.js -- who came and what they searched for, and the way to a VM (2.17).
 * createElement and textContent only: search words and page names are strangers' text. */
window.HIVE_VISITORS = function (k) {
  "use strict";
  var h = k.h, svg = k.svg, api = k.api, kv = k.kv, num = k.num, ago = k.ago, span = 30, by = "umami";
  var SRC = { umami: { name: "Visitors", a: "visitors", b: "pages seen", ta: "Visitors", tb: "Pages seen", from: "Umami" }, google: { name: "Google", a: "clicks", b: "times shown", ta: "Clicks", tb: "Shown", from: "Google Search Console" } };
  function day(t) { return new Date(t * 1000).toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" }); }
  function up(s) { return s.charAt(0).toUpperCase() + s.slice(1); }
  function name(s) { return s.label || s.domain || s.node; }

  // Up or down against as many days before. No colour of alarm: fewer visitors is no fault.
  function change(x) {
    if (!x || !x.now) return h("span", { class: "muted", text: "–" });
    if (!x.before || !x.before[0]) return h("span", { class: "muted", title: "Nothing to compare with yet", text: "–" });
    var c = Math.round(100 * (x.now[0] - x.before[0]) / x.before[0]);
    return h("span", { class: c >= 5 ? "good" : c <= -5 ? "meh" : "muted", title: num(x.before[0]) + " in as many days before", text: (c > 0 ? "+" : "") + c + "%" });
  }
  /** One bar a day. A day nobody counted is a gap with a line, not a zero. */
  function bars(x, i, label, small) {
    var n = x.days.length, W = small ? 150 : 720, H = small ? 26 : 120, max = Math.max.apply(null, x.days.map(function (d) { return d ? d[i] : 0; }).concat(1)), bw = W / n;
    var el = svg("svg", { viewBox: "0 0 " + W + " " + (H + (small ? 0 : 18)), class: "vbars" + (small ? " small" : ""), role: "img", "aria-label": label + ", day by day, at most " + num(max) });
    x.days.forEach(function (d, j) {
      var v = d ? d[i] : 0, hh = v ? Math.max(1.5, H * v / max) : 0, r = svg("rect", { x: (j * bw + bw * 0.1).toFixed(2), y: (d ? H - hh : H - 1).toFixed(2), width: (bw * 0.8).toFixed(2), height: (d ? hh : 1).toFixed(2), class: d ? "" : "none" });
      if (!small) { var t = svg("title", {}); t.textContent = day(x.first + j * 86400) + ": " + (d ? num(v) : "not counted"); r.appendChild(t); }
      el.appendChild(r);
    });
    if (!small) [0, Math.floor(n / 2), n - 1].forEach(function (j, q) { var t = svg("text", { x: q === 2 ? W : q ? W / 2 : 0, y: H + 14, "text-anchor": ["start", "middle", "end"][q] }); t.textContent = day(x.first + j * 86400); el.appendChild(t); });
    return el;
  }
  function list(title, rows, none, tail) {
    var max = rows.length ? Math.max(rows[0][1], 1) : 1;
    return h("div", null, h("h3", { text: title }), rows.length ? h("ol", { class: "vlist" }, rows.map(function (r) { var i = h("i"); i.style.width = Math.max(1, 100 * r[1] / max) + "%"; return h("li", null, h("span", { title: r[0], text: r[0] }), h("b", { text: num(r[1]) }), tail ? h("small", { text: tail(r) }) : null, i); })) : h("p", { class: "muted", text: none }));
  }

  // ── On a site's own page ───────────────────────────────────────────────────
  function sitePanel(t) {
    var u = t.umami, g = t.google, out = [];
    if (!u && !g) return h("p", { class: "muted" }, "Not counted for this site. ", k.me().role === "admin" ? h("a", { class: "link", href: "#/accounts", text: "Connect Umami or Google Search Console" }) : null);
    [["umami", u], ["google", g]].forEach(function (p) {
      var x = p[1], s = SRC[p[0]], T = x && x.top || {};
      if (!x) return;
      var head = h("div", { class: "vhead" }, h("h3", { text: p[0] === "umami" ? "Visitors" : "Found on Google" }), x.now ? h("p", null, h("b", { text: num(x.now[0]) }), " " + s.a + " ", change(x), h("span", { class: "muted", text: "  " + num(x.now[1]) + " " + s.b + (p[0] === "google" && x.now[2] ? ", on average in place " + x.now[2] : "") })) : null);
      out.push(h("section", { class: "vpart" }, head, x.error ? h("p", { class: "meh", text: "The last try failed: " + x.error }) : null, x.now ? bars(x, 0, s.ta) : h("p", { class: "muted", text: "No numbers from these days." }),
        p[0] === "umami" ? h("div", { class: "ogrid" }, list("Pages", T.pages || [], "None yet."), list("Came from", T.from || [], "Typed the address, or it was not said."), list("Countries", (T.countries || []).map(function (c) { return [k.country(c[0]), c[1]]; }), "None yet."))
          : h("div", { class: "ogrid two" }, list("Searched for", T.words || [], "Too few searches: Google keeps those to itself.", function (r) { return "shown " + num(r[2]) + " times, place " + r[3]; }), list("Pages found", T.pages || [], "None yet.", function (r) { return "shown " + num(r[2]) + " times, place " + r[3]; })),
        x.replays ? h("p", { class: "toolbar" }, h("a", { class: "btn ghost small", href: "#/visitors/recordings/" + encodeURIComponent(x.replays), text: "Watch recordings" }), x.heat ? h("a", { class: "btn ghost small", href: x.heat, target: "_blank", rel: "noopener noreferrer", text: "Heatmaps in Umami" }) : null) : null,
        h("p", { class: "note", text: s.from + (x.at ? ", asked " + ago(x.at) : "") + ". The lists are of the last 30 days." + (p[0] === "umami" ? " Visitors are counted for each day: somebody who comes on two days counts twice." : " Google is two to three days behind.") })));
    });
    return h("div", { class: "vparts" }, out);
  }

  // ── Where they are (2.18) ──────────────────────────────────────────────────
  // The middle of each state and province: Umami says no more than that, and here nothing finer is kept.
  var A = window.HIVE_ATTACKS, REGION = {}, hours = 24, view = "world";
  ("US-AL:Alabama:-86.8:32.8|US-AK:Alaska:-152:64|US-AZ:Arizona:-111.7:34.3|US-AR:Arkansas:-92.4:34.8|US-CA:California:-119.5:37.2|US-CO:Colorado:-105.5:39|US-CT:Connecticut:-72.7:41.6|US-DE:Delaware:-75.5:39|" +
   "US-DC:Washington DC:-77:38.9|US-FL:Florida:-81.7:28.5|US-GA:Georgia:-83.4:32.7|US-HI:Hawaii:-156.5:20.5|US-ID:Idaho:-114.5:44.2|US-IL:Illinois:-89.2:40|US-IN:Indiana:-86.3:39.9|US-IA:Iowa:-93.5:42|US-KS:Kansas:-98.4:38.5|" +
   "US-KY:Kentucky:-85.3:37.5|US-LA:Louisiana:-92:31|US-ME:Maine:-69.2:45.4|US-MD:Maryland:-76.8:39.1|US-MA:Massachusetts:-71.8:42.3|US-MI:Michigan:-84.7:44.2|US-MN:Minnesota:-94.3:46.3|US-MS:Mississippi:-89.7:32.7|" +
   "US-MO:Missouri:-92.5:38.4|US-MT:Montana:-109.6:47|US-NE:Nebraska:-99.8:41.5|US-NV:Nevada:-116.6:39.3|US-NH:New Hampshire:-71.6:43.7|US-NJ:New Jersey:-74.7:40.2|US-NM:New Mexico:-106.1:34.4|US-NY:New York:-75.5:42.9|" +
   "US-NC:North Carolina:-79.4:35.6|US-ND:North Dakota:-100.5:47.4|US-OH:Ohio:-82.8:40.3|US-OK:Oklahoma:-97.5:35.6|US-OR:Oregon:-120.5:43.9|US-PA:Pennsylvania:-77.8:40.9|US-PR:Puerto Rico:-66.4:18.2|US-RI:Rhode Island:-71.5:41.7|" +
   "US-SC:South Carolina:-80.9:33.9|US-SD:South Dakota:-100.2:44.4|US-TN:Tennessee:-86.4:35.8|US-TX:Texas:-99.3:31.5|US-UT:Utah:-111.7:39.3|US-VT:Vermont:-72.7:44.1|US-VA:Virginia:-78.8:37.5|US-WA:Washington:-120.4:47.4|" +
   "US-WV:West Virginia:-80.6:38.6|US-WI:Wisconsin:-89.7:44.6|US-WY:Wyoming:-107.5:43|CA-AB:Alberta:-114.5:54.5|CA-BC:British Columbia:-124.7:54|CA-MB:Manitoba:-97.5:54|CA-NB:New Brunswick:-66.4:46.6|" +
   "CA-NL:Newfoundland:-57:52|CA-NS:Nova Scotia:-63.2:45|CA-ON:Ontario:-84.5:48.5|CA-PE:Prince Edward Island:-63.2:46.3|CA-QC:Quebec:-72.5:49|CA-SK:Saskatchewan:-106:54").split("|").forEach(function (x) { var p = x.split(":"); REGION[p[0]] = { name: p[1], lon: +p[2], lat: +p[3] }; });
  var KIND = { computer: { name: "Computer", rgb: "87,148,242" }, phone: { name: "Phone", rgb: "86,196,136" }, tablet: { name: "Tablet", rgb: "214,122,196" }, other: { name: "Other", rgb: "150,160,170" } };
  function where(cn, rg) { return REGION[rg] ? REGION[rg].name : cn ? k.country(cn) : "Not known"; }

  function mapWall(d) {
    var canvas = h("canvas", { class: "map-canvas", role: "img", "aria-label": "World map of the visitors; the lists below hold the same numbers" }), tip = h("div", { class: "map-tip", hidden: true });
    var feed = h("ol", { class: "feed visits", "aria-label": "Visitors, newest first" }), clk = h("span", { class: "map-clock" }), play = h("div", { class: "playhead" }), hist = h("div", { class: "hist", title: "Click to jump" });
    var now = d.now, from = now - d.hours * 3600, hm = Math.max.apply(null, d.bars) || 1, map, had = {}, big = h("b", { text: num(d.total) });
    var heat = view === "us" ? d.regions.filter(function (r) { return /^US-/.test(r[0]); }).map(function (r) { return [r[0].slice(3), r[1]]; }) : d.countries;
    var step = Math.ceil(d.bars.length / 186), sums = [];
    d.bars.forEach(function (n, i) { var j = Math.floor(i / step); sums[j] = (sums[j] || 0) + n; });
    hm = Math.max.apply(null, sums) || 1;
    sums.forEach(function (n) { var b = h("i", { title: num(n) }); b.style.height = (n ? Math.max(6, 100 * n / hm) : 0) + "%"; hist.appendChild(b); });
    hist.appendChild(play);
    function row(e, fresh) {
      var li = h("li", { class: fresh ? "fresh" : "" }, h("i", { class: "dot" }), h("span", { class: "mono", text: where(e.cn, e.rg) }), h("span", { class: "cn", title: k.country(e.cn), text: e.cn || "??" }), h("span", { class: "what", text: e.site }));
      li.firstChild.style.background = "rgb(" + e.kind.rgb + ")";
      feed.insertBefore(li, feed.firstChild);
      while (feed.children.length > 15) feed.removeChild(feed.lastChild);
    }
    // One mark for each visitor. The hour is counted; where in the hour is not known, so they are spread over it.
    function marks(events, onlyNew) {
      var by = {}, out = [];
      events.forEach(function (r) {
        var key = r.join("|").replace(/\|\d+\|(\d+)$/, "|$1"), n = r[4] - (onlyNew ? had[key] || 0 : 0), s = d.sites[r[5]] || ["", 0], p = REGION[r[2]] || { lat: 0, lon: 0 };
        had[key] = r[4];
        for (var i = 0; i < Math.min(n, 40); i++) {
          var q = ((i * 37 + r[0] * 13 + r[5] * 7) % 100) / 100 - 0.5, z = ((i * 61 + r[0] * 29) % 100) / 100 - 0.5;
          var at = map.place({ lat: p.lat ? p.lat + z * 1.6 : 0, lon: p.lon ? p.lon + q * 2 : 0, cn: r[1] });
          if (view === "us" && (!/^US-/.test(r[2]) || /^US-(AK|HI|PR)$/.test(r[2]))) continue;
          if (at) (by[r[0]] = by[r[0]] || []).push({ cn: r[1], rg: r[2], kind: KIND[r[3]] || KIND.other, site: s[0], place: s[1], x: at[0], y: at[1], o: (q + z + 1) * 50 % 1 });
        }
      });
      Object.keys(by).forEach(function (hr) {
        var l = by[hr].sort(function (a, b) { return a.o - b.o; }), end = Math.min(3600, now - hr * 3600);
        l.forEach(function (e, i) { e.t = hr * 3600 + end * (i + 0.5) / l.length; out.push(e); });
      });
      return out.sort(function (a, b) { return a.t - b.t; });
    }
    map = A.Map(canvas, { places: d.places, us: view === "us", onshow: row, onrewind: function () { k.clear(feed); },
      onhead: function (t) { clk.textContent = new Date(Math.floor(t / 3600) * 3600000).toLocaleString([], d.hours > 24 ? { weekday: "short", month: "short", day: "numeric", hour: "numeric" } : { hour: "numeric", minute: "2-digit" }); play.style.left = (100 * (t - from) / (now - from)) + "%"; },
      onhover: function (c, x, y) {
        tip.hidden = !c; if (!c) return;
        var n = (heat.filter(function (q) { return q[0] === c; })[0] || [0, 0])[1];
        tip.textContent = (view === "us" ? where("US", "US-" + c) : k.country(c)) + ": " + (n ? num(n) + (n === 1 ? " visitor" : " visitors") : "nobody"); tip.style.left = x + "px"; tip.style.top = y + "px";
      } });
    hist.addEventListener("click", function (m) { var b = hist.getBoundingClientRect(); map.seek(Math.min(1, Math.max(0, (m.clientX - b.left) / b.width))); });
    function big1(b, t) { return h("div", { class: "big" }, b, h("span", { text: t })); }
    var wall = h("section", { class: "map-panel" }, canvas, tip,
      h("div", { class: "map-top" }, big1(big, "visitors"), big1(h("b", { text: num(d.countries.filter(function (c) { return c[0]; }).length) }), "countries"), big1(h("b", { text: num(d.regions.filter(function (c) { return /^US-/.test(c[0]); }).length) }), "US states"), big1(h("b", { text: num(d.sites.length) }), d.sites.length === 1 ? "site" : "sites")),
      h("div", { class: "map-feed" }, feed),
      h("div", { class: "map-bottom" }, h("div", { class: "map-legend" }, ["computer", "phone", "tablet"].map(function (q) { var i = h("i"); i.style.background = "rgb(" + KIND[q].rgb + ")"; return h("span", null, i, KIND[q].name); })),
        h("div", { class: "map-time" }, clk, h("span", { class: "muted", text: d.total ? "replaying; new ones appear as they come" : "nobody in this time" })), hist));
    return { el: wall, start: function () {
      map.start(); map.set(marks(d.events), from, now, heat);
      var poll = setInterval(function () {
        if (document.hidden) return;
        api("/api/v1/visitors/map?hours=2").then(function (x) {
          var names = {}; d.sites.forEach(function (s, i) { names[s[2]] = i; });
          var l = x.events.map(function (r) { var s = x.sites[r[5]]; if (names[s[2]] === undefined) { names[s[2]] = d.sites.length; d.sites.push(s); } return r.slice(0, 5).concat(names[s[2]]); });
          var fresh = marks(l.filter(function (r) { return r[0] >= Math.floor(d.now / 3600) - 1; }), true);
          if (fresh.length) { d.total += fresh.length; big.textContent = num(d.total); map.fresh(fresh.slice(-25)); }
          k.stamp();
        }).catch(function () { /* the next one */ });
      }, 30000);
      k.cleanup(function () { clearInterval(poll); map.stop(); });
    } };
  }
  function tops(d) {
    return h("div", { class: "panel" }, h("div", { class: "ogrid" }, list("States and provinces", d.regions.slice(0, 10).map(function (r) { return [where(r[0].slice(0, 2), r[0]) + (REGION[r[0]] ? "" : ", " + r[0].slice(3)), r[1]]; }), "None yet."),
      list("Countries", d.countries.slice(0, 10).map(function (c) { return [where(c[0]), c[1]]; }), "None yet."), list("Sites", d.by_site.slice(0, 10), "None yet.")));
  }

  // ── Recordings of visitors who agreed (2.18) ───────────────────────────────
  function mins(s) { return Math.floor(s / 60) + ":" + ("0" + s % 60).slice(-2); }
  function recTop(admin) { return h("div", { class: "page-head" }, h("h1", { text: "Visitors" }), admin ? h("a", { class: "btn ghost", href: "#/accounts", text: "Accounts" }) : null); }
  function kinds(now) { return k.seg([["umami", "Visitors"], ["google", "Found on Google"]].concat(k.me().role === "client" ? [] : [["rec", "Recordings"]]), now, "What", function (v) { if (v === "rec") { location.hash = "#/visitors/recordings"; return; } by = v; if (location.hash === "#/visitors") page(); else location.hash = "#/visitors"; }); }
  function recordings(node) {
    api("/api/v1/replays" + (node ? "/" + encodeURIComponent(node) : "")).then(function (d) {
      k.chrome(true, null);
      var pick = h("select", { "aria-label": "Site" }, h("option", { value: "", text: "All sites" }), d.sites.map(function (s) { return h("option", { value: s[0], text: s[1], selected: s[0] === node }); }));
      pick.addEventListener("change", function () { location.hash = "#/visitors/recordings" + (pick.value ? "/" + encodeURIComponent(pick.value) : ""); });
      var rows = d.list.map(function (r) {
        var to = "#/visitors/recordings/" + encodeURIComponent(r.node) + "/" + r.id;
        return h("tr", { class: "go", onclick: function (e) { if (!e.target.closest("a")) location.hash = to; } }, h("td", null, h("a", { href: to }, h("b", { text: new Date(r.at * 1000).toLocaleString([], { weekday: "short", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) }))),
          h("td", { text: r.site }), h("td", { class: "mono", text: mins(r.secs) }), h("td", { text: r.cn ? k.country(r.cn) : "–" }), h("td", { text: (KIND[r.device] || KIND.other).name }), h("td", { class: "mono opt", text: num(r.events) }));
      });
      k.show([recTop(k.me().role === "admin"), h("div", { class: "toolbar" }, kinds("rec"), d.sites.length > 1 ? pick : null),
        d.error ? h("p", { class: "meh", text: "Not all could be asked: " + d.error }) : null,
        rows.length ? h("div", { class: "panel tbl-wrap" }, h("table", { class: "dense stack" }, h("thead", null, h("tr", null, ["When", "Site", "Length", "From", "On a", "Actions"].map(function (t, i) { return h("th", { class: i === 5 ? "opt" : "", text: t }); }))), h("tbody", null, rows)))
          : h("div", { class: "panel" }, h("p", { text: d.on ? "No recordings yet." : "There is no Umami connected yet." }), h("p", { class: "note" }, "Recordings are off until you switch them on for a site: ", h("code", { text: "doas stats-admin replay <domain> on" }), " where Umami runs, and ", h("code", { text: "doas wasp-site.sh analytics replay on" }), " on the site's VM.")),
        h("p", { class: "note", text: "Only visitors who said yes. What they typed is not in it. Recordings are deleted after 30 days; the Hive keeps none, and notes in the log who watched which. Clients' accounts do not see this page." })]);
      k.schedule(function () { recordings(node); }, 300000);
    }).catch(k.fail);
  }
  function watch(node, id) {
    k.chrome(true, null);
    var frame = h("iframe", { class: "film", src: "/api/v1/player/" + encodeURIComponent(node), title: "The recording" }), list = h("ol", { class: "film-pages", "aria-label": "Pages in this recording" }), head = h("h1", { text: "Recording" }), events = null, ready = false, items = [];
    k.show([h("p", null, h("a", { class: "link", href: "#/visitors/recordings/" + encodeURIComponent(node), text: "All recordings of this site" })), h("div", { class: "page-head" }, head,
      h("button", { type: "button", class: "btn ghost", text: "Full screen", onclick: function () { if (frame.requestFullscreen) frame.requestFullscreen(); } })),
      h("div", { class: "film-wrap" }, frame, h("div", { class: "panel" }, h("h3", { text: "Pages" }), list)),
      h("p", { class: "note", text: "What was typed is not recorded. Pictures come from the site as it is today, so one that is gone since is missing here." })]);
    function hand() { if (ready && events) { frame.contentWindow.postMessage({ events: events }, location.origin); events = null; } }
    function heard(e) {
      if (e.origin !== location.origin || e.source !== frame.contentWindow || !e.data || e.data.from !== "player") return;
      if (e.data.ready) { ready = true; hand(); }
      if (Array.isArray(e.data.pages)) {
        k.clear(list); items = [];
        e.data.pages.slice(0, 200).forEach(function (p) {
          var b = h("button", { type: "button", onclick: function () { frame.contentWindow.postMessage({ go: Number(p.at) }, location.origin); } }, h("span", { class: "mono", text: mins(Math.floor(p.at / 1000)) }), h("span", { text: String(p.path), title: String(p.path) }));
          items.push(b); list.appendChild(h("li", null, b));
        });
      }
      if (typeof e.data.page === "number") items.forEach(function (b, i) { if (i === e.data.page) b.setAttribute("aria-current", "true"); else b.removeAttribute("aria-current"); });
    }
    window.addEventListener("message", heard);
    k.schedule(function () {}, 1 << 30);
    k.cleanup(function () { window.removeEventListener("message", heard); });
    api("/api/v1/replays/" + encodeURIComponent(node) + "/" + id).then(function (d) {
      head.textContent = d.label + ", " + new Date(d.events[0].timestamp).toLocaleString([], { month: "long", day: "numeric", hour: "numeric", minute: "2-digit" });
      events = d.events; hand();
    }).catch(k.fail);
  }

  // ── All sites ──────────────────────────────────────────────────────────────
  function page() {
    var m0 = /^#\/visitors\/recordings(?:\/([^/]+))?(?:\/([0-9a-f-]{36}))?$/.exec(location.hash);
    if (m0 && k.me().role !== "client") return m0[2] ? watch(decodeURIComponent(m0[1]), m0[2]) : recordings(m0[1] ? decodeURIComponent(m0[1]) : "");
    var wantMap = by === "umami";
    Promise.all([api("/api/v1/visitors?days=" + span), wantMap ? api("/api/v1/visitors/map?hours=" + hours) : null]).then(function (both) {
      var d = both[0], m = both[1], wall = null;
      k.chrome(true, null);
      var admin = k.me().role === "admin", on = [d.umami ? "umami" : null, d.google ? "google" : null].filter(Boolean);
      var top = h("div", { class: "page-head" }, h("h1", { text: "Visitors" }), admin && on.length ? h("a", { class: "btn ghost", href: "#/accounts", text: "Accounts" }) : null);
      var have = d.sites.filter(function (s) { return s.traffic.umami || s.traffic.google; });
      if (!have.length) {
        k.show([top, h("div", { class: "panel" }, h("p", { text: on.length ? "Nothing has come in yet. The Hive asks a few times a day; the first round takes some minutes." : "Nobody counts visitors here yet." }),
          admin ? h("p", null, on.length ? "See what each service says under " : "Give the Hive an account that may read, under ", h("a", { class: "link", href: "#/accounts", text: "Settings, Visitors and Connect" }), ".") : null)]);
        return k.schedule(page);
      }
      if (!have.some(function (s) { return s.traffic[by]; })) by = by === "umami" ? "google" : "umami";
      var s = SRC[by], rows = d.sites.slice().sort(function (a, b) { var x = a.traffic[by], y = b.traffic[by]; return (y && y.now ? y.now[0] : -1) - (x && x.now ? x.now[0] : -1) || name(a).localeCompare(name(b)); });
      function sum(i, w) { return rows.reduce(function (n, r) { var x = r.traffic[by]; return n + (x && x[w] ? x[w][i] : 0); }, 0); }
      if (m && m.on && by === "umami") wall = mapWall(m);
      k.show([top, wall ? h("div", { class: "toolbar" }, k.seg([[24, "24 hours"], [168, "7 days"], [720, "30 days"]], hours, "Period of the map", function (v) { hours = Number(v); page(); }), k.seg([["world", "World"], ["us", "United States"]], view, "Part of the world", function (v) { view = v; page(); }), h("button", { type: "button", class: "btn ghost", text: "Full screen", onclick: function () { if (document.fullscreenElement) document.exitFullscreen(); else if (wall.el.requestFullscreen) wall.el.requestFullscreen(); } })) : null,
        wall ? wall.el : null, wall ? tops(m) : null,
        wall ? h("p", { class: "note", text: (m.error ? "The last try failed: " + m.error + ". " : "") + (view === "us" ? "Visitors from Alaska, Hawaii and other countries are on the world map only. " : "") + "A mark is a visitor in one hour, drawn in the middle of his state, or of his country. Where in the hour is spread evenly: only the hour is counted, and nobody's address comes here." }) : null,
        h("div", { class: "toolbar" }, kinds(by), k.seg([[30, "30 days"], [365, "1 year"]], span, "Period", function (v) { span = Number(v); page(); })),
        h("p", { class: "vsum" }, h("b", { text: num(sum(0, "now")) }), " " + s.a + " and ", h("b", { text: num(sum(1, "now")) }), " " + s.b + (rows.length > 1 ? " on all sites together" : "") + (span === 365 ? " in the last year." : " in the last 30 days.")),
        h("div", { class: "panel tbl-wrap" }, h("table", { class: "dense stack" }, h("thead", null, h("tr", null, ["Site", s.ta, "Change", s.tb, by === "google" ? "Average place" : "Pages each", "Day by day"].map(function (t, i) { return h("th", { class: i === 3 || i === 4 ? "opt" : "", text: t }); }))),
          h("tbody", null, rows.map(function (r) {
            var x = r.traffic[by], n = x && x.now, to = "#/node/" + encodeURIComponent(r.node);
            return h("tr", { class: "go", onclick: function (e) { if (!e.target.closest("a")) location.hash = to; } }, h("td", null, h("a", { href: to }, h("b", { text: name(r) })), r.client && r.client !== name(r) ? h("div", { class: "note", text: r.client }) : null),
              h("td", { class: "mono", text: n ? num(n[0]) : "not counted" }), h("td", { class: "mono" }, change(x)), h("td", { class: "mono opt", text: n ? num(n[1]) : "–" }), h("td", { class: "mono opt", text: !n ? "–" : by === "google" ? n[2] || "–" : n[0] ? (n[1] / n[0]).toFixed(1) : "–" }), h("td", null, n ? bars(x, 0, s.ta, true) : "–"));
          })))),
        h("p", { class: "note", text: by === "umami" ? "Counted by Umami in the visitor's browser, without cookies. Who blocks it is not counted, and most bots are not either. Somebody who comes on two days counts twice." : "From Google Search Console, two to three days behind. Place 1 is the first result." })]);
      if (wall) wall.start();
      k.schedule(function () { if (document.fullscreenElement) return; page(); }, 900000);
    }).catch(k.fail);
  }

  // ── The way to a VM ────────────────────────────────────────────────────────
  function copy(text) {
    var b = h("button", { type: "button", class: "btn ghost small", text: "Copy", onclick: function () { if (navigator.clipboard) navigator.clipboard.writeText(text).then(function () { b.textContent = "Copied"; }); } });
    return h("div", { class: "cmd" }, h("code", { text: text }), b);
  }
  function first(x) {
    var pub = "ssh-keygen -t ed25519 -f " + x.key + ' -C "' + x.key.slice(6) + '"';
    return h("details", { class: "firstssh" }, h("summary", { text: "The first time? Step by step" }), h("ol", null,
      h("li", null, "Open a terminal. On Windows it is called Terminal or PowerShell, on a Mac Terminal. SSH is already in it."),
      h("li", null, "Make a key for this site. It asks for a passphrase: choose one, and keep it in your password manager.", copy(pub)),
      h("li", null, "Show the public half and give that line to an administrator, who adds it on the VM. The other file, without .pub, is yours alone: never send it.", copy("cat " + x.key + ".pub")),
      h("li", null, "Connect with the line above. The first time it shows a fingerprint and asks if you are sure. Ask the administrator what it should be, then type yes."),
      h("li", null, "You are in when the line begins with the VM's name. Type ", h("code", { text: "doas wasp-menu.sh" }), " for the menu, and ", h("code", { text: "exit" }), " to leave."),
      h("li", null, "“Permission denied (publickey)” means the VM does not know your key yet. No answer at all means you are not on the network it accepts: connect the VPN first.")));
  }
  // Warpgate does not open (2.20): what people really run into, in the order to try it.
  function shut(g) {
    var bare = /^[\d.]+$|:/.test(g.name), line = (g.ip || "ADDRESS") + " " + g.name;
    return h("details", { class: "firstssh" }, h("summary", { text: "It does not open, or signs me out again?" }), h("ol", null,
      h("li", null, "Connect the VPN first. Warpgate answers inside only."),
      bare ? null : h("li", null, "Open it by its name, ", h("b", { text: g.name }), ", never by its IP address. By the address it takes your password and shows the sign-in page again."),
      bare ? null : h("li", null, "The browser says it cannot find the site? Then this computer does not know the name. Add it by hand, once" + (g.ip ? "." : ". Ask an administrator for ADDRESS.") + " On Linux and Mac, in a terminal:", copy('echo "' + line + '" | sudo tee -a /etc/hosts'),
        "On Windows, in PowerShell started as administrator:", copy('Add-Content "$env:windir\\System32\\drivers\\etc\\hosts" "' + line + '"'), "Then close the browser completely and open it again."),
      h("li", null, "A warning about the certificate is expected the first time if Warpgate uses its own. Only go on when the name in the address line is right."),
      h("li", null, "Wrong password or no code? Your account in Warpgate is not the one of the Hive. An administrator of Warpgate can set a new password.")));
  }
  function connectPanel(d, again) {
    var x = d.connect, admin = k.me().role === "admin", box = h("div", { class: "connect" });
    function show() {
      k.clear(box);
      if (x.gate) box.appendChild(h("div", { class: "gate" }, h("a", { class: "btn", href: x.gate.url, target: "_blank", rel: "noopener noreferrer", text: "Open Warpgate" }), h("p", null, "Sign in there with your own name and code, then choose ", h("b", { text: x.target }), ". The session is recorded. Or from a terminal:"), copy(x.gate.line), shut(x.gate)));
      if (x.line) { box.appendChild(h("p", { text: x.gate ? "Straight to it, if Warpgate is down:" : "In a terminal:" })); box.appendChild(copy(x.line)); }
      else box.appendChild(h("p", { class: "muted", text: "Nobody has said yet which user this VM lets in." + (admin ? " It is the name that was chosen when the VM was installed." : " An administrator can.") }));
      if (x.line) box.appendChild(first(x));
      box.appendChild(h("div", { class: "toolbar tight" }, admin ? h("button", { type: "button", class: "btn ghost small", text: x.user ? "Change" : "Say which user", onclick: edit }) : null, h("a", { class: "btn ghost small", href: "/api/v1/ssh-config", download: "", text: "SSH config for all sites" })));
      box.appendChild(h("p", { class: "note", text: "Only text: the Hive has no key to this VM and does not connect to it." }));
    }
    function edit() {
      k.schedule(function () {}, 1 << 30);        // no refresh while somebody types
      function f(n, v, p, m) { return h("input", { name: n, value: v, placeholder: p, maxlength: m || 63, autocomplete: "off", spellcheck: "false" }); }
      var u = f("user", x.user, "the VM's user", 32), a = f("host", x.own_host, x.host || "address", 253), p = h("input", { type: "number", min: "1", max: "65535", value: x.port }), t = f("target", x.own_target, d.node), c = h("input", { class: "code", inputmode: "numeric", maxlength: "6", autocomplete: "one-time-code", placeholder: "000000" }), err = h("p", { class: "error", role: "alert" });
      k.clear(box);
      box.appendChild(h("form", { class: "cform", onsubmit: function (e) {
        e.preventDefault(); err.textContent = "";
        if (!/^\d{6}$/.test(c.value.trim())) { err.textContent = "Type the six digits from your authenticator app."; c.focus(); return; }
        ticket(c.value.trim(), "node", { node: d.node, user: u.value, host: a.value, port: Number(p.value), target: t.value }).then(again).catch(function (e) { c.value = ""; err.textContent = up(e.message) + "."; });
      } }, h("label", null, "User", u), h("label", null, "Address, if not " + (d.source_ip || "the one it reports from"), a), h("label", null, "Port", p), h("label", null, "Its name in Warpgate, if not " + d.node, t), h("label", null, "Your authenticator code", c), h("div", { class: "toolbar tight" }, h("button", { class: "btn", type: "submit", text: "Save" }), h("button", { class: "btn ghost", type: "button", text: "Cancel", onclick: again })), err));
      u.focus();
    }
    show();
    return box;
  }
  function ticket(code, what, body) {
    return api("/api/v1/users/ticket", { method: "POST", body: { totp: code } }).then(function (j) { return api("/api/v1/traffic/" + what, { method: "POST", body: body, ticket: j.ticket }); });
  }

  // ── Settings: the accounts ─────────────────────────────────────────────────
  function accounts(said) {
    api("/api/v1/traffic").then(function (d) {
      k.chrome(true, null);
      var code = h("input", { inputmode: "numeric", maxlength: "6", autocomplete: "one-time-code", placeholder: "000000", "aria-label": "Your authenticator code", class: "code" });
      var msg = h("p", { class: "good", role: "status", text: said || "" });
      function bad(t) { msg.className = "error"; msg.textContent = t; msg.scrollIntoView({ block: "nearest" }); }
      function save(what, label, body) {
        var c = code.value.trim();
        if (!/^\d{6}$/.test(c)) { bad("Type the six digits from your authenticator app first; each change needs a fresh code."); code.focus(); return; }
        ticket(c, what, body).then(function () { accounts(label + ": saved." + (body.on ? " The Hive is asking now; look again in a minute." : "")); }).catch(function (e) { code.value = ""; bad(label + ": " + e.message + "."); });
      }
      function state(s, what) {
        if (!s.on) return h("p", { class: "note", text: "Off." });
        return h("div", null, s.error ? h("p", { class: "meh", text: up(s.error) + "." }) : null, h("p", { class: "note", text: s.at ? "Asked " + ago(s.at) + ". " + s.matched + (s.matched === 1 ? " site" : " sites") + " with numbers." : "Being asked." }),
          s.without.length ? h("p", { class: "note", text: "Not there: " + s.without.join(", ") + "." }) : null,
          s.unmatched.length ? h("p", { class: "note", text: "There, but not a site of this Hive: " + s.unmatched.join(", ") + "." }) : null);
      }
      function boxState(b) {
        var old = d.now && b.at && d.now - b.at > 7 * 3600, all = b.parts.length && b.parts.every(function (p) { return p.running; });
        return h("div", { class: "note" }, k.pill(all && !old ? "ok" : "warn", all && !old ? "running" : "look at it"), " " + b.parts.map(function (p) { return p.name + " " + p.version + (p.running ? "" : " (stopped)"); }).join(", ") + (b.memory ? ". Memory " + num(b.memory[0]) + " of " + num(b.memory[1]) + " MB" : "") + (b.disk ? ", disk " + Math.round(b.disk[0] / 1024) + " of " + Math.round(b.disk[1] / 1024) + " GB" : "") + ".");
      }
      function link(u, t) { return h("a", { href: u, target: "_blank", rel: "noopener noreferrer", text: t }); }
      function box(v, t) { return h("input", { type: t || "text", value: v || "", autocomplete: "off", spellcheck: "false", maxlength: "300" }); }
      var U = d.umami, G = d.google, W = d.connect;
      var uon = h("input", { type: "checkbox", checked: U.on }), own = h("input", { type: "radio", name: "uk", checked: U.kind !== "cloud" }), cl = h("input", { type: "radio", name: "uk", checked: U.kind === "cloud" }), url = box(U.url), usr = box(U.user), sec = box("", "password"), pin = box(U.pin), forg = h("input", { type: "checkbox" });
      url.placeholder = "https://umami.example.com"; sec.placeholder = U.stored ? "one is stored; type to replace it" : ""; usr.placeholder = "a view-only user"; pin.placeholder = "only for a counter made by this installer";
      var ownF = h("div", { hidden: U.kind === "cloud" }, h("label", { class: "code-l" }, "Its address", url), h("label", { class: "code-l" }, "User", usr), h("label", { class: "code-l" }, "Pin of its certificate", pin)), secL = h("span", { text: U.kind === "cloud" ? "API key" : "Password" });
      [own, cl].forEach(function (r) { r.addEventListener("change", function () { ownF.hidden = cl.checked; secL.textContent = cl.checked ? "API key" : "Password"; }); });
      var gon = h("input", { type: "checkbox", checked: G.on }), json = h("textarea", { rows: "5", spellcheck: "false", autocomplete: "off", maxlength: "12000", placeholder: G.stored ? "a key is stored; paste a new file to replace it" : '{ "type": "service_account", …' }), gforg = h("input", { type: "checkbox" });
      var wu = box(W.url), wp = h("input", { type: "number", min: "1", max: "65535", value: W.ssh_port }); wu.placeholder = "https://gate.example.com"; var wi = box(W.ip); wi.placeholder = "10.0.0.5";
      function card(title, on, form, body) { return h("form", { class: "panel up svc", onsubmit: function (e) { e.preventDefault(); form(); } }, h("div", { class: "page-head" }, h("h2", { text: title }), k.pill(on ? "ok" : "never", on ? "on" : "off")), body, h("button", { class: "btn", type: "submit", text: "Save" })); }
      k.show([k.tabs("accounts"), h("div", { class: "page-head" }, h("h1", { text: "Visitors and Connect" }), h("label", { class: "code-l inline" }, "Your authenticator code, for each change", code)), msg,
        h("p", { class: "note", text: "The Hive only reads. Passwords and keys stay on this server and are never shown again. Give it accounts that can do nothing but look." }),
        h("div", { class: "svcs" },
          card("Umami", U.on, function () { save("umami", "Umami", { on: uon.checked, kind: cl.checked ? "cloud" : "own", url: url.value.trim(), user: usr.value.trim(), pin: pin.value.trim(), secret: sec.value, forget: forg.checked }); }, [
            h("p", { text: "How many people came, which pages they saw, where they came from." }), state(U), U.on && U.box ? boxState(U.box) : null,
            h("label", { class: "tick" }, uon, " Switched on"), h("fieldset", { class: "picks" }, h("legend", { text: "Where it runs" }), h("label", { class: "tick" }, own, " On a server of ours"), h("label", { class: "tick" }, cl, " Umami Cloud")),
            ownF, h("label", { class: "code-l" }, secL, sec), U.stored ? h("label", { class: "tick" }, forg, " Remove this account") : null,
            h("p", { class: "note" }, "Made by this installer? On that VM, ", h("code", { text: "doas stats-admin login hive" }), " shows what to type here. Its public name says “404 Not Found” to people, on purpose; its own pages open by its inside address. Any other Umami: make a team, move the websites into it, and add a user with the role View only. A website is matched by its domain. Each site needs Umami switched on: ", h("code", { text: "wasp-site.sh analytics" }), ".")]),
          card("Google Search Console", G.on, function () { save("google", "Google Search Console", { on: gon.checked, secret: json.value.trim(), forget: gforg.checked }); }, [
            h("p", { text: "What people searched for when Google showed the site, how often they clicked, and in which place it stood. Free." }), state(G), G.mail ? h("p", { class: "note" }, "Account: ", h("span", { class: "mono", text: G.mail })) : null,
            h("label", { class: "tick" }, gon, " Switched on"), h("label", { class: "code-l" }, "The key file, all of it", json), G.stored ? h("label", { class: "tick" }, gforg, " Remove this account") : null,
            h("ol", { class: "note steps-s" }, h("li", null, "In ", link("https://console.cloud.google.com/apis/library/searchconsole.googleapis.com", "Google Cloud"), " switch on the Search Console API."), h("li", null, "Make a ", link("https://console.cloud.google.com/iam-admin/serviceaccounts", "service account"), ", without any role, and a key of the type JSON."), h("li", null, "In ", link("https://search.google.com/search-console/users", "Search Console"), ", for each site, add its e-mail address as a user with the permission Restricted."))]),
          card("Warpgate", !!W.url, function () { save("warpgate", "Warpgate", { url: wu.value.trim(), ssh_port: Number(wp.value), ip: wi.value.trim() }); }, [
            h("p", { text: "A door of its own for SSH and Windows desktops, with a sign-in, a second factor and a recording. Each site's page then has a button to it." }),
            h("label", { class: "code-l" }, "Its address, by name; empty for none", wu), h("label", { class: "code-l" }, "Its inside IP address, for people whose computer does not find the name", wi), h("label", { class: "code-l" }, "Its port for SSH", wp),
            h("details", { class: "firstssh" }, h("summary", { text: "Setting it up, step by step" }), h("ol", { class: "note" },
              h("li", null, "Let its name lead to its inside address, straight to the VM. Not through your website proxy: SSH does not go through there, and a proxy open to the internet has no business near the keys to your sites."),
              h("li", null, "Put the name into the DNS your people use: in OPNsense, Services, Unbound DNS, Overrides. A public record alone is often not enough, because many routers and firewalls hide a name that leads to an inside address."),
              h("li", null, "First password: on its VM ", h("code", { text: "doas gate-admin login" }), ", or on the Proxmox host, where copy and paste work, ", h("code", { text: "qm guest exec VMID -- gate-admin login" }), "."),
              h("li", null, "Open it by its name and sign in as admin. By the IP address it takes the password and shows the sign-in page again."),
              h("li", null, "Click your name at the top, change the password, and add an authenticator app under One-time passwords. Then make the code required for everybody: Config, Authentication, MFA enforcement, Require. In this order, or nobody gets in. Without that the password alone still opens it. Do both before you add the first site."),
              h("li", null, "Then the sites: ", link("https://github.com/ironveilsystems1/hive/blob/main/docs/BOXES.md#gateway", "the manual"), "."))),
            h("p", { class: "note" }, "The Hive only links there. It has no account in Warpgate and no key to any VM. ", link("https://warpgate.null.page/", "About Warpgate"))])),
        h("p", null, h("button", { type: "button", class: "btn ghost", text: "Ask again now", onclick: function () { api("/api/v1/traffic/now", { method: "POST", body: {} }).then(function () { accounts("Asking; look again in a minute."); }).catch(function (e) { bad(up(e.message) + "."); }); } }))]);
    }).catch(k.fail);
  }

  // ── In the report for a client ─────────────────────────────────────────────
  function reportRows(d) { return d.sites.filter(function (s) { return s.traffic && (s.traffic.umami || s.traffic.google); }); }
  function reportPart(d) {
    var l = reportRows(d);
    if (!l.length) return null;
    var hasU = l.some(function (s) { return s.traffic.umami; }), hasG = l.some(function (s) { return s.traffic.google; }), late = l.some(function (s) { return ["umami", "google"].some(function (q) { var x = s.traffic[q]; return x && x.since > d.from + 86400 * 3; }); });
    function ch(x) { if (!x || !x.before || !x.before[0]) return null; var c = Math.round(100 * (x.now[0] - x.before[0]) / x.before[0]); return h("small", { text: (c > 0 ? "+" : "") + c + "% against the time before" }); }
    return h("section", null, h("h2", { text: "Visitors" }), h("table", null, h("thead", null, h("tr", null, [h("th", { text: "Website" })].concat(hasU ? [h("th", { text: "Visitors" }), h("th", { text: "Pages seen" })] : [], hasG ? [h("th", { text: "Clicks from Google" }), h("th", { text: "Shown on Google" }), h("th", { text: "Average place" })] : []))),
      h("tbody", null, l.map(function (s) { var u = s.traffic.umami, g = s.traffic.google; return h("tr", null, [h("td", null, h("b", { text: s.label || s.domain }))].concat(hasU ? [h("td", { class: "r-n1" }, u ? num(u.now[0]) : "–", ch(u)), h("td", { class: "r-n1", text: u ? num(u.now[1]) : "–" })] : [], hasG ? [h("td", { class: "r-n1" }, g ? num(g.now[0]) : "–", ch(g)), h("td", { class: "r-n1", text: g ? num(g.now[1]) : "–" }), h("td", { class: "r-n1", text: g && g.now[2] ? g.now[2] : "–" })] : [])); }))),
      h("p", { class: "r-note", text: (hasU ? "Visitors are counted for each day, without cookies: somebody who comes on two days counts twice. " : "") + (hasG ? "Google's numbers are two to three days behind. " : "") + (late ? "On some websites counting began during this period." : "") }));
  }
  return { page: page, site: sitePanel, connect: connectPanel, accounts: function () { accounts(); }, report: reportPart };
};
