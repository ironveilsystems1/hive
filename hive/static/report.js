/* report.js -- a report on a period, for a client or for yourself (2.11). Chosen
 * on the page, counted by the server, printed by the browser: "Save as PDF" is
 * the browser's own, so nothing of it leaves for a third party. Same rule as
 * app.js: createElement and textContent only. */
window.HIVE_REPORT = function (k) {
  "use strict";
  var h = k.h, api = k.api, svg = k.svg, A = window.HIVE_ATTACKS;
  var num = k.num, country = k.country, short = k.short;
  var MON = { month: "long", year: "numeric" }, DAY = { month: "short", day: "numeric" }, FULL = { year: "numeric", month: "long", day: "numeric" };
  function day(t, o) { return new Date(t * 1000).toLocaleDateString("en-US", o || DAY); }
  function sec(d) { return Math.floor(d.getTime() / 1000); }
  function pct(a, b) { return b ? Math.round(100 * a / b) + "%" : "–"; }
  function s(n, one, many) { return num(n) + " " + (n === 1 ? one : many || one + "s"); }

  // What is asked for lives in the address, so a report can be kept as a bookmark.
  function asked() {
    var o = { p: "30", client: "", site: "", q: "", from: "", to: "", ips: "" };
    (location.hash.split("?")[1] || "").split("&").forEach(function (x) { var i = x.indexOf("="), n = x.slice(0, i); if (n in o) try { o[n] = decodeURIComponent(x.slice(i + 1)); } catch (e) { /* left out */ } });
    return o;
  }
  function span(o) {
    var now = new Date(), a, b = now, m;
    if ((m = /^(\d{4})-(\d\d)$/.exec(o.p))) {
      a = new Date(+m[1], m[2] - 1, 1); b = new Date(+m[1], +m[2], 1);
      return { from: sec(a), to: Math.min(sec(b), sec(now)), title: a.toLocaleDateString("en-US", MON) + (b > now ? ", so far" : "") };
    }
    if (o.p === "own" && /^\d{4}-\d\d-\d\d$/.test(o.from) && /^\d{4}-\d\d-\d\d$/.test(o.to)) {
      a = new Date(o.from + "T00:00:00"); b = new Date(o.to + "T00:00:00"); b.setDate(b.getDate() + 1);
      return { from: sec(a), to: Math.min(sec(b), sec(now)), title: day(sec(a), FULL) + " to " + day(sec(b) - 1, FULL) };
    }
    a = new Date(now); a.setDate(a.getDate() - 30);
    return { from: sec(a), to: sec(now), title: "The last 30 days" };
  }
  function query(o, sp) {
    return "from=" + sp.from + "&to=" + sp.to + "&client=" + encodeURIComponent(o.client) + "&site=" + encodeURIComponent(o.site) + "&q=" + encodeURIComponent(o.q);
  }

  // ── Pictures ───────────────────────────────────────────────────────────────
  function daily(d) {
    var W = 720, H = 150, n = d.bars.length, max = Math.max.apply(null, d.bars.concat(1)), bw = W / n, el = svg("svg", { viewBox: "0 0 " + W + " " + (H + 34), class: "r-daily", role: "img", "aria-label": "Attacks each day" });
    function text(x, y, t, a, c) { var e = svg("text", { x: x.toFixed(1), y: y, "text-anchor": a || "middle", class: c || "" }); e.textContent = t; el.appendChild(e); }
    [0.5, 1].forEach(function (f) { el.appendChild(svg("line", { x1: 0, x2: W, y1: (H + 16 - H * f).toFixed(1), y2: (H + 16 - H * f).toFixed(1), class: "r-grid" })); });
    var top = d.bars.indexOf(max);
    d.bars.forEach(function (v, i) {
      var hh = v ? Math.max(2, H * v / max) : 0, r = svg("rect", { x: (i * bw + bw * 0.12).toFixed(1), y: (H + 16 - hh).toFixed(1), width: (bw * 0.76).toFixed(1), height: hh.toFixed(1), rx: Math.min(2, bw / 5).toFixed(1), class: i === top ? "r-top" : "" }), t = svg("title", {});
      t.textContent = day(d.from + i * 86400 + 3600) + ": " + num(v); r.appendChild(t); el.appendChild(r);
    });
    if (d.total.n) text(Math.min(W - 24, Math.max(24, (top + 0.5) * bw)), 11, num(max), "middle", "r-peak");
    var step = Math.max(1, Math.ceil(n / 8));
    for (var i = 0; i < n; i += step) {
      var x = (i + 0.5) * bw, edge = i && x > W - 24;
      text(edge ? W : x, H + 30, day(d.from + i * 86400 + 3600), edge ? "end" : i ? "middle" : "start");
    }
    return el;
  }
  function bars(rows, label, total) {
    if (!rows.length) return h("p", { class: "r-note", text: "None." });
    var max = rows[0][1] || 1;
    return h("div", { class: "r-bars" }, rows.map(function (r) {
      var i = h("i"); i.style.width = Math.max(1, 100 * r[1] / max) + "%";
      return h("div", null, h("span", { text: label(r[0]) }), h("div", { class: "r-track" }, i), h("b", { text: num(r[1]) }), h("small", { text: pct(r[1], total) }));
    }));
  }
  var DAYS = { 0: ["r-c", "critical"], 1: ["r-w", "something to look at"], 2: ["r-o", "healthy"] };
  function strip(d, x) {
    var by = {}, el = h("div", { class: "r-strip" });
    x.days.forEach(function (e) { by[e[0]] = e; });
    for (var i = d.day0; i <= d.day1; i++) { var e = by[i]; el.appendChild(h("i", { class: e ? DAYS[e[1]][0] : "r-n", title: day(i * 86400 + 43200) + ": " + (e ? DAYS[e[1]][1] : "no report") })); }
    return el;
  }

  // ── The paper ──────────────────────────────────────────────────────────────
  function kinds(d) {
    var by = {};
    d.kinds.forEach(function (r) { var q = A.kindOf(r[0]).name; by[q] = (by[q] || 0) + r[1]; });
    return Object.keys(by).map(function (n) { return [n, by[n]]; }).sort(function (a, b) { return b[1] - a[1]; });
  }
  var MEANS = { "Password guessing": "guessing the way in to the login page", "Known hole tried": "trying holes that are known in other software", "Looking for a way in": "looking for forgotten files and weak plugins", "Bad bot": "programs that copy or overload the site", "Other": "other unwanted visits" };
  function words(d, ks) {
    var t = d.total, out = [], one = d.sites.length === 1;
    if (!t.n) {
      out.push(d.since && d.since < d.to ? "No attack was recorded in this period" + (d.q || d.site ? " for what was asked." : ".") : "The Hive holds no attacks from this period: it began to keep them later.");
    } else {
      out.push((one ? "The website was" : "The " + num(d.sites.length) + " websites were") + " attacked " + s(t.n, "time") + ", from " + s(t.ips, "address", "addresses") + (t.lands ? " in " + s(t.lands, "country", "countries") : "") + ".");
      if (ks.length) out.push("Most of it (" + pct(ks[0][1], t.n) + ") was " + MEANS[ks[0][0]] + ".");
      out.push(t.stopped === t.n ? "Every one of these visitors was refused or banned." : num(t.stopped) + " of them (" + pct(t.stopped, t.n) + ") ended with the visitor refused or banned; the others were noted, and did not reach the point where a ban follows.");
      if (d.before) {
        var c = Math.round(100 * (t.n - d.before) / d.before);
        out.push(Math.abs(c) < 5 ? "That is about as many as in the same time before." : "That is " + Math.abs(c) + "% " + (c > 0 ? "more" : "fewer") + " than in the same time before (" + num(d.before) + ").");
      }
    }
    var known = 0, good = 0, mal = 0;
    d.sites.forEach(function (x) { known += x.days.length; good += x.days.filter(function (e) { return e[1] === 2; }).length; if (x.malware) mal++; });
    if (known) out.push((one ? "The server" : "The servers") + " reported healthy on " + (good === known ? "every day that was recorded" : num(good) + " of " + s(known, "recorded day")) + "." + (mal ? "" : " No scan found critical malware."));
    if (mal) out.push(s(mal, "site") + " had a critical malware finding in this period; the table shows the day.");
    return out;
  }
  function flaws(x) {
    if (!x.last) return h("span", { class: "r-note", text: "–" });
    var a = x.first[0] + x.first[1], b = x.last[0] + x.last[1];
    return h("span", null, h("b", { class: b ? "r-bad" : "r-good", text: num(b) }), a !== b ? h("small", { text: " (was " + num(a) + ")" }) : null);
  }
  function low(x) { var m = null; Object.keys(x.scores || {}).forEach(function (f) { var v = x.scores[f]; if (v !== null && (m === null || v < m)) m = v; }); return m; }
  function paper(d, sp, o) {
    var ks = kinds(d), cs = d.countries.filter(function (c) { return c[0]; }), map = h("canvas", { class: "r-map", role: "img", "aria-label": "Where the attacks came from; the list beside it holds the numbers" });
    var who = d.client || (d.sites.length === 1 && (d.sites[0].client || d.sites[0].domain)) || "All clients";
    function fig(v, l) { return h("div", null, h("b", { text: v }), h("span", { text: l })); }
    var el = h("article", { class: "paper" },
      h("header", { class: "r-head" }, h("img", { src: "/favicon.svg", alt: "", width: "44", height: "44" }), h("div", null, h("small", { text: "IRONVEIL  ·  WASP Hive" }), h("h1", { text: "Website security report" }), h("p", { text: who + (d.site ? "  ·  " + d.site : "") })),
        h("div", { class: "r-when" }, h("b", { text: sp.title }), h("span", { text: day(d.from) + " – " + day(d.to - 1, { month: "short", day: "numeric", year: "numeric" }) }), d.q ? h("span", { text: "only attacks with: " + d.q }) : null)),
      h("section", { class: "r-sum" }, words(d, ks).map(function (t) { return h("p", { text: t }); })),
      h("section", { class: "r-figs" }, fig(num(d.total.n), "attacks"), fig(d.total.n ? pct(d.total.stopped, d.total.n) : "–", "refused or banned"), fig(num(d.total.ips), "addresses"), fig(num(d.total.lands), "countries"), fig(num(d.sites.length), d.sites.length === 1 ? "website" : "websites")),
      h("section", null, h("h2", { text: "Attacks each day" }), daily(d)),
      d.total.n ? h("section", { class: "r-two" }, h("div", { class: "r-wide" }, h("h2", { text: "Where they came from" }), map, h("p", { class: "r-note", text: "Where the address is, which need not be where the attacker sits." })), h("div", null, h("h2", { text: "Countries" }), bars(cs.slice(0, 8), country, d.total.n))) : null,
      d.total.n ? h("section", { class: "r-two" }, h("div", null, h("h2", { text: "What they tried" }), bars(ks, String, d.total.n)), h("div", null, h("h2", { text: "Through which network" }), bars(d.networks.slice(0, 6), function (x) { return x || "Unknown"; }, d.total.n))) : null,
      k.visitors.report(d),
      h("section", null, h("h2", { text: "The websites" }), h("table", null, h("thead", null, h("tr", null, ["Website", "Attacks", "Health, day by day", "Open flaws", "Now", "Lowest score"].map(function (t) { return h("th", { text: t }); }))),
        h("tbody", null, d.sites.slice().sort(function (a, b) { return b.attacks - a.attacks; }).map(function (x) {
          var l = low(x);
          return h("tr", null, h("td", null, h("b", { text: x.label || x.domain || x.node }), !d.client && x.client ? h("small", { text: x.client }) : null), h("td", { class: "r-n1", text: num(x.attacks) }), h("td", null, strip(d, x)), h("td", null, flaws(x)),
            h("td", { text: { ok: "healthy", stale: "no recent report", never: "never reported" }[x.state] || x.state }), h("td", { text: l === null ? "–" : l + "%" }));
        }))),
        h("p", { class: "r-note" }, h("i", { class: "r-key r-o" }), "healthy  ", h("i", { class: "r-key r-w" }), "something to look at  ", h("i", { class: "r-key r-c" }), "critical  ", h("i", { class: "r-key r-n" }), "no report. The worst moment of a day gives it its colour. Open flaws: critical and high ones in WordPress, its plugins and themes, at the end of the period.")),
      o.ips === "1" && d.addresses.length ? h("section", null, h("h2", { text: "Most active addresses" }), h("table", null, h("thead", null, h("tr", null, ["Address", "Country", "Network", "Attacks"].map(function (t) { return h("th", { text: t }); }))), h("tbody", null, d.addresses.map(function (r) {
        return h("tr", null, h("td", { class: "r-mono", text: r[0] }), h("td", { text: country(r[1]) }), h("td", { text: r[2] || "Unknown" }), h("td", { class: "r-n1", text: num(r[3]) }));
      }))), h("p", { class: "r-note", text: "Privacy law may count addresses as personal data. Leave this list out of a report that travels." })) : null,
      h("section", { class: "r-how" }, h("h2", { text: "How to read this" }),
        h("p", { text: "An attack is an alert from CrowdSec, which watches each website's visitors: often many requests from one address. Health, flaws and scores are what each server reported about itself. A score counts technical evidence for a framework (" + d.frameworks.map(function (f) { return f[1]; }).join(", ") + "); it is not a certificate, and it is today's." }),
        d.since > d.from ? h("p", { text: "The Hive has attacks from " + day(d.since, FULL) + " on. Days before that are empty because nothing was kept, not because nothing happened." }) : null),
      h("footer", null, "Made " + new Date(d.now * 1000).toLocaleString("en-US", { dateStyle: "long", timeStyle: "short" }) + " by WASP Hive"));
    return { el: el, draw: function () { if (d.total.n) A.still(map, d.countries); } };
  }

  // ── The page ───────────────────────────────────────────────────────────────
  function page() {
    var o = asked(), title = document.title;
    k.cleanup(function () { document.title = title; });
    api("/api/v1/fleet").then(function (f) {
      k.chrome(true, f);
      var clients = Array.from(new Set(f.nodes.map(function (n) { return n.client; }).filter(Boolean))).sort(), err = h("p", { class: "error", role: "alert" }), out = h("div", { class: "report" });
      function pick(label, items, cur) { return h("select", { "aria-label": label }, items.map(function (i) { return h("option", { value: i[0], text: i[1], selected: i[0] === cur }); })); }
      var per = [["30", "Last 30 days"]], m = new Date(); m.setDate(1);
      for (var i = 0; i < 13; i++) { per.push([m.getFullYear() + "-" + ("0" + (m.getMonth() + 1)).slice(-2), m.toLocaleDateString("en-US", MON)]); m.setMonth(m.getMonth() - 1); }
      per.push(["own", "From … to …"]);
      if (clients.indexOf(o.client) < 0) o.client = clients.length === 1 && k.me().role === "client" ? clients[0] : "";
      var p = pick("Period", per, o.p), a = h("input", { type: "date", value: o.from, "aria-label": "From" }), b = h("input", { type: "date", value: o.to, "aria-label": "To" }), dates = h("span", { class: "r-dates", hidden: o.p !== "own" }, a, " to ", b);
      var c = pick("Client", [["", "All clients"]].concat(clients.map(function (x) { return [x, x]; })), o.client), w = h("span");
      var q = h("input", { type: "search", value: o.q, placeholder: "Only attacks with… (country code, network, reason)", "aria-label": "Only attacks with these words" }), ip = h("input", { type: "checkbox", checked: o.ips === "1" });
      var csv = h("a", { class: "btn ghost", text: "Its attacks as CSV", download: "" }), pdf = h("button", { type: "button", class: "btn", text: "Print or save as PDF", disabled: true, onclick: function () { window.print(); } });
      function site(e) { return String(e.domain || "").toLowerCase().replace(/^www\./, ""); }
      function sites() {
        k.clear(w); var l = f.nodes.filter(function (n) { return site(n) && (!c.value || n.client === c.value); }).map(site).sort().filter(function (x, i, z) { return z.indexOf(x) === i; });
        if (l.indexOf(o.site) < 0) o.site = "";
        var e = pick("Website", [["", "All websites"]].concat(l.map(function (x) { return [x, x]; })), o.site); e.addEventListener("change", function () { o.site = e.value; go(); }); w.appendChild(e);
      }
      var mine = 0;
      function go() {
        o.p = p.value; o.client = c.value; o.q = q.value.trim(); o.ips = ip.checked ? "1" : ""; o.from = a.value; o.to = b.value; dates.hidden = o.p !== "own"; err.textContent = "";
        if (o.p === "own" && !(o.from && o.to && o.from <= o.to)) { err.textContent = "Choose the first and the last day."; return; }
        history.replaceState(null, "", "#/report?" + Object.keys(o).filter(function (x) { return o[x]; }).map(function (x) { return x + "=" + encodeURIComponent(o[x]); }).join("&"));
        var sp = span(o), n = ++mine; pdf.disabled = true; csv.setAttribute("href", "/api/v1/attacks.csv?" + query(o, sp));
        api("/api/v1/monthly?" + query(o, sp)).then(function (d) {
          if (n !== mine) return;
          var pp = paper(d, sp, o); k.clear(out); out.appendChild(pp.el); pp.draw(); pdf.disabled = false;
          document.title = ("Security report " + (d.site || d.client || "all clients") + " " + (o.p === "30" ? "last 30 days" : o.p === "own" ? o.from + " to " + o.to : o.p)).replace(/[^\w .-]/g, "");
        }).catch(function (e) { if (e.message !== "login" && n === mine) { k.clear(out); err.textContent = "Could not make it: " + e.message; } });
      }
      var t = null;
      [p, a, b, ip].forEach(function (e) { e.addEventListener("change", go); }); c.addEventListener("change", function () { sites(); go(); });
      q.addEventListener("input", function () { clearTimeout(t); t = setTimeout(go, 350); });
      sites();
      k.show([h("div", { class: "page-head r-bar" }, h("h1", { text: "Report" }), h("div", { class: "toolbar tight" }, pdf, csv, k.me().role === "admin" ? h("a", { class: "btn ghost", href: "/api/v1/audit.csv", download: "", text: "Sign-ins and changes as CSV" }) : null)),
        h("div", { class: "toolbar r-bar" }, p, dates, clients.length > 1 ? c : null, w, q, h("label", { class: "r-check" }, ip, " list the addresses")), err, out]);
      go();
    }).catch(k.fail);
  }
  return page;
};
