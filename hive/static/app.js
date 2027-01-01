/* WASP Hive dashboard.
 *
 * Every value shown here came from a VM's report or a Wazuh manager, so none
 * of it is trusted: the page is built with createElement and textContent only,
 * never innerHTML, and the server's CSP forbids inline script besides. A node
 * that reports "<img onerror=…>" as its hostname gets that text displayed.
 */
(function () {
  "use strict";

  var REFRESH_MS = 60000;
  var FW_SHORT = { cis8: "CIS", pci4: "PCI", hipaa: "HIPAA", soc2: "SOC 2", csf2: "CSF" };
  var STATUS_SYM = { pass: "✓", partial: "½", fail: "✗", unknown: "?", operator: "O", exempt: "E" };
  var app = document.getElementById("app");
  var timer = null;
  var state = { client: "", q: "", filter: "all", fw: "cis8", nodeFw: "cis8", view: "", cview: "", days: "30" };
  var BIG = 20; // from this many sites on, pages open with a summary

  try {
    var saved = JSON.parse(localStorage.getItem("hive-view") || "{}");
    if (saved && typeof saved === "object") {
      ["client", "filter", "fw", "nodeFw", "view", "cview", "days"].forEach(function (k) { if (typeof saved[k] === "string") state[k] = saved[k]; });
    }
  } catch (e) { /* storage unavailable: defaults */ }
  function remember() {
    try { localStorage.setItem("hive-view", JSON.stringify({ client: state.client, filter: state.filter, fw: state.fw, nodeFw: state.nodeFw, view: state.view, cview: state.cview, days: state.days })); }
    catch (e) { /* ignore */ }
  }

  // ── DOM helpers ──────────────────────────────────────────────────────────
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (k === "class") el.className = v;
        else if (k === "text") el.textContent = v;
        else if (k.slice(0, 2) === "on") el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? "" : String(v));
      });
    }
    for (var i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }
  function add(el, c) {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) { c.forEach(function (x) { add(el, x); }); return; }
    el.appendChild(typeof c === "object" ? c : document.createTextNode(String(c)));
  }
  function svg(tag, attrs) {
    var el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.keys(attrs || {}).forEach(function (k) { el.setAttribute(k, attrs[k]); });
    return el;
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }
  function show(node) { clear(app); add(app, node); }

  // ── Formatting ───────────────────────────────────────────────────────────
  function ago(epoch, now) {
    if (!epoch) return "never";
    var s = Math.max(0, (now || Date.now() / 1000) - epoch);
    if (s < 90) return Math.round(s) + "s ago";
    if (s < 5400) return Math.round(s / 60) + " min ago";
    if (s < 172800) return Math.round(s / 3600) + " h ago";
    return Math.round(s / 86400) + " d ago";
  }
  function when(epoch) { return epoch ? new Date(epoch * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC" : "never"; }
  function untilText(epoch) {
    var s = epoch - Date.now() / 1000;
    return s <= 0 ? "closing" : Math.ceil(s / 60) + " min left";
  }
  function dur(sec) {
    sec = Number(sec) || 0;
    var d = Math.floor(sec / 86400), hr = Math.floor((sec % 86400) / 3600);
    return d ? d + "d " + hr + "h" : hr + "h " + Math.floor((sec % 3600) / 60) + "m";
  }
  function stateLabel(s) { return { ok: "healthy", warning: "warning", critical: "critical", stale: "stale", never: "never reported" }[s] || s; }
  function pill(cls, text) { return h("span", { class: "pill " + cls, text: text || cls }); }
  function okText(v, good, bad) { return v ? h("span", { class: "good", text: good || "yes" }) : h("span", { class: "bad", text: bad || "no" }); }
  function scoreClass(n) { return n === null || n === undefined ? "" : n >= 85 ? "hi" : n >= 60 ? "mid" : "lo"; }

  // ── API ──────────────────────────────────────────────────────────────────
  // A page that was left does not draw over the one that is open now: its answer
  // comes too late and goes nowhere.
  var visit = 0;
  function api(path, opts) {
    opts = opts || {};
    var mine = visit, gone = function () { return !opts.method && mine !== visit; }, never = function () { return new Promise(function () {}); };
    return fetch(path, {
      method: opts.method || "GET",
      credentials: "same-origin",
      headers: Object.assign({}, opts.body ? { "Content-Type": "application/json" } : {}, opts.ticket ? { "X-Hive-Ticket": opts.ticket } : {}),
      body: opts.body ? JSON.stringify(opts.body) : undefined
    }).then(function (r) {
      if (r.status === 401 && path !== "/api/v1/login" && path.indexOf("/api/v1/setup/") !== 0) { loginView(); throw new Error("login"); }
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (gone()) return never();
        if (!r.ok) { var e = new Error(j.error || ("HTTP " + r.status)); e.status = r.status; throw e; }
        return j;
      });
    });
  }
  function fail(err) {
    if (err && err.message === "login") return;
    show(h("div", { class: "panel" }, h("p", { class: "error", text: "Could not load: " + (err && err.message || err) })));
  }

  // ── Chrome ───────────────────────────────────────────────────────────────
  function chrome(on, data) {
    document.getElementById("nav").hidden = !on;
    document.getElementById("topright").hidden = !on;
    if (!on) return;
    var route = (/^#\/(compliance|attacks|flaws|outside|visitors|accounts|wazuh|library|users|settings|lookup|report)/.exec(location.hash) || [0, "fleet"])[1];
    document.querySelectorAll("#nav a").forEach(function (a) { a.classList.toggle("on", a.getAttribute("data-nav") === (route === "settings" || route === "accounts" ? "users" : route)); });
    stamp();
    if (data && data.wazuh) {
      var w = data.wazuh, chip = document.getElementById("wazuh-chip");
      chip.className = "chip";
      if (!w.configured) { chip.textContent = "Wazuh: not configured"; }
      else if (w.ok) { chip.textContent = "Wazuh: " + (w.matched || 0) + "/" + (w.agents || 0) + " agents" + (w.pinned ? "" : " (unpinned)"); chip.classList.add(w.pinned ? "ok" : "bad"); }
      else if (w.ok === false) { chip.textContent = "Wazuh: error"; chip.title = w.error || ""; chip.classList.add("bad"); }
      else { chip.textContent = "Wazuh: connecting"; }
    }
  }

  function stamp() { document.getElementById("refreshed").textContent = "updated " + new Date().toLocaleTimeString(); }

  function schedule(fn, ms) {
    if (timer) clearTimeout(timer);
    timer = setTimeout(function () { if (!document.hidden) fn(); else schedule(fn); }, ms || REFRESH_MS);
  }
  // What a page leaves running (the map) is stopped when another one opens.
  var undo = [];
  function cleanup(fn) { undo.push(fn); }
  function leave() { undo.splice(0).forEach(function (f) { f(); }); if (timer) clearTimeout(timer); }

  // ── Login ────────────────────────────────────────────────────────────────
  var me = { user: "", role: "viewer" };
  function signedIn(j) {
    me = { user: j.user || "", role: j.role || "viewer" };
    document.getElementById("who").textContent = me.user;
    document.getElementById("nav-users").hidden = me.role !== "admin";
    // A client's account sees its own sites; what is ours to run is not in its menu (2.11).
    ["wazuh", "library", "lookup"].forEach(function (x) { document.querySelector('#nav a[data-nav="' + x + '"]').hidden = me.role === "client"; });
    document.getElementById("wazuh-chip").hidden = me.role === "client";
  }
  function loginView() {
    leave();
    chrome(false);
    var tpl = document.getElementById("login-tpl").content.cloneNode(true);
    show(tpl);
    if (location.hash.indexOf("#/setup") === 0) { pages.setup(""); return; }
    var form = document.getElementById("login-form"), errEl = document.getElementById("login-error");
    form.elements.user.focus();
    document.getElementById("have-code").addEventListener("click", function () { pages.setup(form.elements.user.value.trim()); });
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      errEl.textContent = "";
      api("/api/v1/login", { method: "POST", body: {
        user: form.elements.user.value, password: form.elements.password.value, totp: form.elements.totp.value.trim() } })
        .then(function (j) { form.reset(); signedIn(j); route(); })
        .catch(function (e) {
          errEl.textContent = e.status === 429 ? e.message : "Sign-in failed. Check the password and use a fresh code.";
          form.elements.totp.value = "";
        });
    });
  }

  // ── Fleet ────────────────────────────────────────────────────────────────
  function fleetView() {
    api("/api/v1/fleet").then(function (d) {
      chrome(true, d);
      var nodes = d.nodes || [];
      var clients = Array.from(new Set(nodes.map(function (n) { return n.client || ""; }))).sort();
      if (state.client && clients.indexOf(state.client) < 0) state.client = "";

      var count = { ok: 0, warning: 0, critical: 0, stale: 0, never: 0 }, vulnCH = 0, malC = 0, bans = 0;
      nodes.forEach(function (n) {
        count[n.state] = (count[n.state] || 0) + 1;
        if (n.vulns) vulnCH += (n.vulns.CRITICAL || 0) + (n.vulns.HIGH || 0);
        if (n.malware) malC += n.malware.CRITICAL || 0;
        if (n.crowdsec) bans += n.crowdsec.decisions || 0;
      });
      function kpi(v, label, cls) { return h("div", { class: "kpi " + (v === 0 && cls !== "ok" ? "zero" : cls || "") }, h("div", { class: "v", text: v }), h("div", { class: "l", text: label })); }

      var tilesEl = h("div"), mapEl = h("div"), named = clients.filter(Boolean).length;
      // Tiles are for a few sites. Many open as a list of clients, trouble first (2.10).
      var view = state.view || (nodes.length > BIG ? (named > 1 ? "clients" : "list") : "tiles");
      var search = h("input", { type: "search", placeholder: "Filter by name, domain or client", value: state.q, "aria-label": "Filter nodes" });
      var clientSel = h("select", { "aria-label": "Client" }, h("option", { value: "", text: "All clients" }),
        clients.filter(Boolean).map(function (c) { return h("option", { value: c, text: c, selected: c === state.client }); }));
      var seg = h("div", { class: "seg", role: "group", "aria-label": "Show" });
      [["all", "All"], ["attention", "Needs attention"], ["ok", "Healthy"]].forEach(function (f) {
        add(seg, h("button", { type: "button", class: state.filter === f[0] ? "on" : "", text: f[1], onclick: function () {
          state.filter = f[0]; remember();
          seg.querySelectorAll("button").forEach(function (b) { b.classList.toggle("on", b === this); }, this);
          draw();
        } }));
      });
      search.addEventListener("input", function () { state.q = search.value; draw(); });
      clientSel.addEventListener("change", function () { state.client = clientSel.value; remember(); draw(); });

      var how = h("div", { class: "seg", role: "group", "aria-label": "Layout" });
      [["tiles", "Tiles"], ["clients", "Clients"], ["list", "Sites"]].forEach(function (f) {
        add(how, h("button", { type: "button", class: view === f[0] ? "on" : "", text: f[1], onclick: function () {
          state.view = view = f[0]; remember();
          how.querySelectorAll("button").forEach(function (b) { b.classList.toggle("on", b === this); }, this);
          draw();
        } }));
      });

      function draw() {
        clear(tilesEl); clear(mapEl);
        var q = state.q.toLowerCase();
        var shown = nodes.filter(function (n) {
          if (state.client && (n.client || "") !== state.client) return false;
          if (state.filter === "attention" && n.state === "ok") return false;
          if (state.filter === "ok" && n.state !== "ok") return false;
          if (q && (n.node + " " + (n.label || "") + " " + (n.client || "") + " " + (n.domain || "")).toLowerCase().indexOf(q) < 0) return false;
          return true;
        });
        shown.sort(function (a, b) { return (RANK[a.state] - RANK[b.state]) || (a.label || a.node).localeCompare(b.label || b.node); });
        tilesEl.className = view === "tiles" ? "tiles" : "";
        if (nodes.length > 12 && shown.length) add(mapEl, comb(shown, named > 1));
        if (!shown.length) add(tilesEl, h("p", { class: "empty", text: nodes.length ? "No node matches." : "No nodes enrolled yet. On this VM: hive-admin enroll <node>" }));
        else if (view === "clients") add(tilesEl, clientList(shown, d.generated_at));
        else if (view === "list") add(tilesEl, h("div", { class: "panel" }, siteList(shown, d.generated_at, true)));
        else shown.forEach(function (n) { add(tilesEl, tile(n, d.generated_at)); });
      }
      draw();

      show([
        h("div", { class: "kpis" },
          kpi(nodes.length, "Nodes", ""), kpi(count.ok, "Healthy", "ok"), kpi(count.warning, "Warning", "warning"),
          kpi(count.critical, "Critical", "critical"), kpi(count.stale + count.never, "Stale / silent", "stale"),
          kpi(vulnCH, "Critical + high vulns", "critical"), kpi(malC, "Malware critical", "critical"),
          kpi(bans, "Active bans", "")),
        h("div", { class: "toolbar" }, search, clientSel, seg, how),
        mapEl, tilesEl
      ]);
      schedule(fleetView);
    }).catch(fail);
  }

  // ── Many sites (2.10) ─────────────────────────────────────────────────────
  var RANK = { critical: 0, warning: 1, stale: 2, never: 3, ok: 4 };
  var MARK = { critical: "✕", warning: "!", stale: "…", never: "–", ok: "" };
  function name(n) { return n.label || n.domain || n.node; }
  function to(n) { return "#/node/" + encodeURIComponent(n.node); }
  /** Why a site is not healthy, the worst first. */
  function why(n) {
    var o = [], v = n.vulns || {}, m = n.malware || {}, cs = n.crowdsec || {};
    if (n.state === "never") return ["never reported"];
    if (n.state === "stale") o.push("no report for " + ago(1, 1 + (n.age_minutes || 0) * 60).replace(" ago", ""));
    if (m.CRITICAL) o.push("malware: " + m.CRITICAL + " critical");
    if (n.integrity === "fail") o.push("WASP's own files changed");
    if (v.CRITICAL) o.push(v.CRITICAL + " critical flaw" + (v.CRITICAL > 1 ? "s" : ""));
    if (n.health && !/^(OK|HEALTHY)\b/i.test(n.health)) o.push(n.health);
    if (n.checksums === "fail") o.push("WordPress or plugin files changed");
    if (m.HIGH) o.push("malware scan: " + m.HIGH + " to look at");
    if (v.HIGH) o.push(v.HIGH + " high flaw" + (v.HIGH > 1 ? "s" : ""));
    if (n.links_bad) o.push(n.links_bad + " link(s) to remove");
    if (cs.lapi_ok === false) o.push("CrowdSec cannot be reached");
    if (cs.appsec && !cs.appsec_listening) o.push("web firewall not listening");
    if (n.vuln_result === "incomplete") o.push("last flaw scan incomplete");
    if (n.seo_indexing === "discouraged") o.push("hidden from search engines");
    return o;
  }
  /** One hexagon a site, together by client. Shape and mark say it too, not colour alone. */
  function comb(list, grouped) {
    var by = {}, count = {}, R = list.length > 250 ? 9 : 13, W = R * Math.sqrt(3);
    list.forEach(function (n) { var c = grouped ? n.client || "No client named" : ""; (by[c] = by[c] || []).push(n); count[n.state] = (count[n.state] || 0) + 1; });
    var worst = function (l) { return Math.min.apply(null, l.map(function (n) { return RANK[n.state]; })); };
    var box = h("div", { class: "combs" });
    Object.keys(by).sort(function (a, b) { return worst(by[a]) - worst(by[b]) || a.localeCompare(b); }).forEach(function (c) {
      var l = by[c], cols = grouped ? Math.max(2, Math.ceil(Math.sqrt(l.length * 1.8))) : Math.max(4, Math.min(l.length, 40)), rows = Math.ceil(l.length / cols);
      var w = (Math.min(cols, l.length) + (rows > 1 ? 0.5 : 0)) * W + 4, hh = (rows - 1) * R * 1.5 + 2 * R + 4;
      var s = svg("svg", { viewBox: "0 0 " + w.toFixed(1) + " " + hh.toFixed(1), width: w.toFixed(0), height: hh.toFixed(0), role: "group", "aria-label": (c || "All sites") + ": " + l.length + " sites" });
      l.forEach(function (n, i) {
        var y = Math.floor(i / cols), x = 2 + W / 2 + (i % cols) * W + (y % 2 ? W / 2 : 0), yy = 2 + R + y * R * 1.5, p = "";
        for (var a = 0; a < 6; a++) p += (a ? "L" : "M") + (x + (R - 1) * Math.sin(a * Math.PI / 3)).toFixed(1) + " " + (yy - (R - 1) * Math.cos(a * Math.PI / 3)).toFixed(1);
        var g = svg("a", { href: to(n), class: "hex " + n.state, tabindex: "-1" }), t = svg("title", {}), r = why(n);
        t.textContent = name(n) + "\n" + stateLabel(n.state) + (r.length ? ": " + r.join(", ") : "");
        g.appendChild(t); g.appendChild(svg("path", { d: p + "Z" }));
        if (MARK[n.state] && R > 10) { var m = svg("text", { x: x.toFixed(1), y: (yy + 4).toFixed(1), "text-anchor": "middle" }); m.textContent = MARK[n.state]; g.appendChild(m); }
        s.appendChild(g);
      });
      box.appendChild(h("div", { class: "comb" }, s, grouped ? h("div", { class: "comb-name", title: c, text: c }) : null));
    });
    return h("section", { class: "panel comb-panel" }, box, h("div", { class: "legend" }, ["critical", "warning", "stale", "never", "ok"].filter(function (k) { return count[k]; }).map(function (k) {
      return h("span", null, h("i", { class: "sw hx " + k }), stateLabel(k) + " " + count[k]);
    })));
  }
  function low(l) {
    var x = null; l.forEach(function (n) { Object.keys(n.compliance || {}).forEach(function (k) { var v = n.compliance[k]; if (v !== null && v !== undefined && (x === null || v < x)) x = v; }); }); return x;
  }
  function score(x) { return h("span", { class: "mono " + ({ hi: "good", mid: "meh", lo: "bad" }[scoreClass(x)] || "muted"), text: x === null || x === undefined ? "–" : x + "%" }); }
  function sum(l, f) { return l.reduce(function (a, n) { return a + (f(n) || 0); }, 0); }
  function chm(l) {
    var c = sum(l, function (n) { return (n.vulns || {}).CRITICAL; }), hi = sum(l, function (n) { return (n.vulns || {}).HIGH; });
    return h("span", { class: "mono" }, h("span", { class: c ? "sev-c" : "muted", text: c }), " / ", h("span", { class: hi ? "sev-h" : "muted", text: hi }));
  }
  function grid(cols, rows, stack) {
    return h("div", { class: "tbl-wrap" }, h("table", { class: "dense" + (stack ? " stack" : "") }, h("thead", null, h("tr", null, cols.map(function (c) { return h("th", { class: c[1] || "", text: c[0] }); }))), h("tbody", null, rows)));
  }
  function siteList(l, now, withClient) {
    return grid([["Site"], withClient ? ["Client", "opt"] : null, ["State"], ["Why"], ["Flaws C / H", "opt"], ["Bans", "opt"], ["Lowest score", "opt"], ["WASP", "opt"], ["Report", "opt"]].filter(Boolean), l.map(function (n) {
      var r = why(n);
      return h("tr", { class: "go", onclick: function (e) { if (!e.target.closest("a")) location.hash = to(n); } },
        h("td", null, h("a", { href: to(n) }, h("b", { text: name(n) })), name(n) !== n.node ? h("div", { class: "note", text: n.label && n.domain ? n.domain + ", " + n.node : n.node }) : null),
        withClient ? h("td", { class: "opt", text: n.client || "–" }) : null,
        h("td", null, pill(n.state, stateLabel(n.state))),
        h("td", { class: r.length ? "" : "muted", text: r.length ? r.join(", ") : "–" }),
        h("td", { class: "opt" }, chm([n])), h("td", { class: "opt mono", text: (n.crowdsec || {}).decisions || 0 }), h("td", { class: "opt" }, score(low([n]))),
        h("td", { class: "opt mono", text: n.release || "?" }), h("td", { class: "opt muted", text: n.state === "never" ? "never" : ago(now - (n.age_minutes || 0) * 60, now) }));
    }), true);
  }
  var opened = {};
  function clientList(l, now) {
    var by = {};
    l.forEach(function (n) { var c = n.client || ""; (by[c] = by[c] || []).push(n); });
    // l is sorted, the worst first: so is each client's list, and its first site is its worst.
    var names = Object.keys(by).sort(function (a, b) { return (RANK[by[a][0].state] - RANK[by[b][0].state]) || (by[b].filter(function (n) { return n.state !== "ok"; }).length - by[a].filter(function (n) { return n.state !== "ok"; }).length) || a.localeCompare(b); });
    var rows = [];
    names.forEach(function (c) {
      var s = by[c], bad = s.filter(function (n) { return n.state !== "ok"; }), inner = h("tr", { class: "inner", hidden: !opened[c] });
      function fill() { if (!inner.firstChild) add(inner, h("td", { colspan: "7" }, siteList(s, now, false))); }
      if (opened[c]) fill();
      var b = h("button", { type: "button", class: "open", "aria-expanded": opened[c] ? "true" : "false", onclick: function (e) { e.stopPropagation(); flip(); } }, h("i", { class: "tri" }), h("b", { text: c || "No client named" }));
      function flip() { opened[c] = !opened[c]; fill(); inner.hidden = !opened[c]; b.setAttribute("aria-expanded", opened[c] ? "true" : "false"); }
      rows.push(h("tr", { class: "go client", onclick: flip },
        h("td", null, b), h("td", { class: "mono", text: s.length }), h("td", null, pill(s[0].state, bad.length ? bad.length + " " + (bad.length === 1 ? stateLabel(s[0].state) : "need a look") : "all healthy")),
        h("td", { class: bad.length ? "" : "muted" }, bad.length ? bad.slice(0, 2).map(function (n) { return h("div", null, h("a", { href: to(n), text: name(n) }), h("span", { class: "muted", text: "  " + why(n).slice(0, 2).join(", ") })); }).concat(bad.length > 2 ? h("div", { class: "note", text: "and " + (bad.length - 2) + " more" }) : []) : "–"),
        h("td", { class: "opt" }, chm(s)), h("td", { class: "opt mono", text: sum(s, function (n) { return (n.crowdsec || {}).decisions; }) }), h("td", { class: "opt" }, score(low(s)))), inner);
    });
    return h("div", { class: "panel" }, grid([["Client"], ["Sites"], ["State"], ["What needs a look"], ["Flaws C / H", "opt"], ["Bans", "opt"], ["Lowest score", "opt"]], rows, true));
  }

  function tile(n, now) {
    var go = function () { location.hash = "#/node/" + encodeURIComponent(n.node); };
    var t = h("div", { class: "tile " + n.state, tabindex: "0", role: "link", "aria-label": (n.label || n.node) + ", " + stateLabel(n.state),
      onclick: go, onkeydown: function (e) { if (e.key === "Enter") go(); } });
    add(t, h("div", { class: "tile-head" },
      h("div", { class: "tile-name", title: n.label ? n.label + " (" + n.node + ")" : n.node, text: n.label || n.node }),
      pill(n.state, stateLabel(n.state))));
    add(t, h("div", { class: "tile-sub muted" },
      (n.label ? n.node + " · " : "") + (n.client && n.client !== n.label ? n.client + " · " : "") + (n.state === "never" ? "never reported" :
        "WASP " + (n.release || "?") + " · WP " + ((n.versions && n.versions.wordpress) || "?") + " · " + ago(now - (n.age_minutes || 0) * 60, now))));
    if (n.state === "never") return t;
    var v = n.vulns || {}, m = n.malware || {}, cs = n.crowdsec || {};
    add(t, h("div", { class: "stats" },
      h("div", { class: "stat" }, h("div", { class: "l", text: "Vulns C/H/M" }),
        h("div", { class: "v" }, h("span", { class: v.CRITICAL ? "sev-c" : "muted", text: v.CRITICAL || 0 }), "/",
          h("span", { class: v.HIGH ? "sev-h" : "muted", text: v.HIGH || 0 }), "/",
          h("span", { class: v.MEDIUM ? "sev-m" : "muted", text: v.MEDIUM || 0 }),
          n.vuln_result === "incomplete" ? h("span", { class: "meh", title: "Last scan incomplete", text: " !" }) : null)),
      h("div", { class: "stat" }, h("div", { class: "l", text: "Malware" }),
        h("div", { class: "v" }, (m.CRITICAL || m.HIGH) ?
          h("span", { class: m.CRITICAL ? "sev-c" : "sev-h", text: (m.CRITICAL || 0) + "C " + (m.HIGH || 0) + "H" }) :
          h("span", { class: "good", text: "clean" }))),
      h("div", { class: "stat" }, h("div", { class: "l", text: "Integrity" }),
        h("div", { class: "v" }, h("span", { class: n.integrity === "pass" && n.checksums !== "fail" ? "good" : n.integrity === "fail" || n.checksums === "fail" ? "bad" : "muted",
          text: n.integrity === "fail" || n.checksums === "fail" ? "FAIL" : n.integrity === "pass" ? "pass" : n.integrity || "?" }))),
      h("div", { class: "stat" }, h("div", { class: "l", text: "Bans / 24h" }),
        h("div", { class: "v" }, h("span", { class: cs.lapi_ok === false ? "bad" : "", title: cs.lapi_ok === false ? "LAPI unreachable" : "",
          text: (cs.decisions || 0) + " / " + (cs.alerts_24h || 0) })))));
    // The reason, when it is none of the four numbers above.
    if (n.health && !/^(OK|HEALTHY)\b/i.test(n.health)) add(t, h("div", { class: "tile-sub " + (n.state === "critical" ? "bad" : "meh"), text: n.health }));
    // 10.34: links on this site's pages that now lead somewhere they should not.
    if (n.links_bad) add(t, h("div", { class: "tile-sub bad", text: n.links_bad + " link(s) to other sites need removing" }));
    // 10.39: "discourage search engines" left on hides the site from Google.
    if (n.seo_indexing === "discouraged") add(t, h("div", { class: "tile-sub bad", text: "Hidden from search engines (Settings › Reading)" }));
    var cb = h("div", { class: "cbars" });
    Object.keys(FW_SHORT).forEach(function (k) {
      var sc = n.compliance ? n.compliance[k] : null;
      if (sc === undefined) return;
      var bar = h("i", { class: scoreClass(sc) }); bar.style.width = (sc || 0) + "%";
      add(cb, [h("span", { class: "muted", text: FW_SHORT[k] }), h("div", { class: "cbar" }, bar), h("span", { class: "n", text: sc === null ? "–" : sc + "%" })]);
    });
    add(t, cb);
    return t;
  }

  // ── Node ─────────────────────────────────────────────────────────────────
  /** Its name, and for an administrator the way to change it (2.14). */
  function nodeHead(d) {
    var st = d.summary ? d.summary.state : "never", box = h("div", { class: "node-head" });
    function plain() {
      var pencil = svg("svg", { viewBox: "0 0 16 16", width: "14", height: "14", "aria-hidden": "true" });
      pencil.appendChild(svg("path", { d: "M11.2 1.8l3 3L5.4 13.6l-3.9.9.9-3.9zM9.4 3.6l3 3" }));
      clear(box); add(box, [h("h1", { text: d.label || d.node }), pill(st, stateLabel(st)), me.role === "admin" ? h("button", { type: "button", class: "btn name-btn", title: "The name shown for this site everywhere in the Hive", onclick: edit }, pencil, d.label ? "Rename" : "Give it a name") : null]);
    }
    function edit() {
      if (timer) clearTimeout(timer);      // the page does not refresh under your fingers
      var i = h("input", { type: "text", maxlength: "60", value: d.label || "", placeholder: d.node, "aria-label": "Name shown for " + d.node }), err = h("p", { class: "error", role: "alert" });
      function save(v) { api("/api/v1/node-name", { method: "POST", body: { node: d.node, label: v } }).then(function () { nodeView(d.node); }).catch(function (e) { err.textContent = e.message.charAt(0).toUpperCase() + e.message.slice(1) + "."; }); }
      clear(box);
      add(box, h("form", { class: "toolbar rename", onsubmit: function (e) { e.preventDefault(); save(i.value); } }, i, h("button", { class: "btn", type: "submit", text: "Save" }),
        d.label ? h("button", { class: "btn ghost", type: "button", text: "Back to " + d.node, onclick: function () { save(""); } }) : null,
        h("button", { class: "btn ghost", type: "button", text: "Cancel", onclick: function () { nodeView(d.node); } }), err,
        h("p", { class: "note", text: "Only what is shown here changes, for everybody who sees this site, its client too. The VM stays " + d.node + "." })));
      i.focus(); i.select();
    }
    plain();
    return box;
  }
  function nodeView(name) {
    api("/api/v1/node/" + encodeURIComponent(name) + (state.days === "365" ? "?days=365" : "")).then(function (d) {
      chrome(true, { wazuh: d.wazuh_status });
      var head = [h("a", { class: "back", href: "#/", text: "← Fleet" }),
        nodeHead(d)];
      if (d.state === "never") {
        show([head, h("div", { class: "panel" }, h("p", { class: "muted", text: "Enrolled but never reported. On the VM: doas wasp-hive-report.sh status" })), d.connect ? panel("Connect", "gap", pages.connectPanel(d, function () { nodeView(name); })) : null]);
        return schedule(function () { nodeView(name); });
      }
      var r = d.report || {}, s = d.summary || {};
      head.push(h("div", { class: "meta muted" },
        [d.label ? d.node : null, d.client, r.domain, r.hostname === d.node ? null : r.hostname, "WASP " + (r.wasp_release || "?"), d.source_ip ? "from " + d.source_ip : null, "last report " + ago(d.received_at)]
          .filter(Boolean).join(" · ")));

      show([head, h("div", { class: "grid" },
        panel("Health", "span-4", healthPanel(r)),
        panel("Versions", "span-4", kv([["WordPress", (r.versions || {}).wordpress], ["PHP", (r.versions || {}).php], ["MariaDB", (r.versions || {}).mariadb], ["WASP", r.wasp_release]])),
        panel("Backups", "span-4", backupPanel(r.backups || {})),
        panel(d.history_days === 365 ? "Last year" : "Last 30 days", "span-12", h("div", null, h("div", { class: "seg small", role: "group", "aria-label": "Period" }, [["30", "30 days"], ["365", "1 year"]].map(function (x) {
          return h("button", { type: "button", class: String(d.history_days || 30) === x[0] ? "on" : "", text: x[1], onclick: function () { state.days = x[0]; remember(); nodeView(name); } });
        })), sparks(d.history || []))),
        panel("Visitors", d.connect ? "span-8" : "span-12", pages.trafficPanel(d.traffic || {})),
        d.connect ? panel("Connect", "span-4", pages.connectPanel(d, function () { nodeView(name); })) : null,
        panel("Vulnerabilities", "span-8", vulnPanel(r.vulns || {})),
        panel("CrowdSec", "span-4", crowdsecPanel(r.crowdsec || {})),
        panel("Malware", "span-6", malwarePanel(r.malware || {})),
        panel("Integrity", "span-3", integrityPanel(r.integrity || {})),
        panel("Egress open now", "span-3", egressPanel((r.egress || {}).temporary || [])),
        panel("Links to other sites", "span-12", linksPanel(d.links || {}, d.linkcheck_status || {})),
        panel("From outside: what a site checker would say", "span-12", pages.outsidePanel(d.outside)),
        panel("Search engines", "span-12", seoPanel(r.seo || {})),
        me.role === "client" ? null : panel("Wazuh", "span-12", wazuhPanel(d)),
        panel("Compliance evidence", "span-12", compliancePanel(d.compliance || {})),
        panel("Controls reported", "span-12", controlsPanel(r.controls || {}))
      )]);
      schedule(function () { nodeView(name); });
    }).catch(fail);
  }

  function panel(title, span, body) { return h("section", { class: "panel " + span }, h("h2", { text: title }), body); }
  function kv(rows) {
    var g = h("div", { class: "kv" });
    rows.forEach(function (r) { add(g, [h("div", { class: "k", text: r[0] }), h("div", { class: "v" }, r[1] === undefined || r[1] === null || r[1] === "" ? "–" : r[1])]); });
    return g;
  }
  function table(cols, rows, emptyText) {
    if (!rows.length) return h("p", { class: "empty", text: emptyText || "None." });
    return h("div", { class: "tbl-wrap" }, h("table", null,
      h("thead", null, h("tr", null, cols.map(function (c) { return h("th", { text: c }); }))),
      h("tbody", null, rows.map(function (r) { return h("tr", null, r.map(function (c) { return c instanceof Node ? h("td", null, c) : h("td", { class: "mono", text: c === undefined || c === null ? "" : c }); })); }))));
  }
  function sevSpan(sev) { return h("span", { class: { CRITICAL: "sev-c", HIGH: "sev-h", MEDIUM: "sev-m", SUSPICIOUS: "sev-m" }[sev] || "sev-l", text: sev }); }

  function healthPanel(r) {
    var hl = r.health || {}, rc = hl.check_rc;
    return kv([["Check", h("span", { class: rc === 0 ? "good" : rc === 1 ? "meh" : "bad", text: hl.check || "?" })],
      ["Disk used", (hl.disk_used_pct || 0) + "%"], ["Uptime", dur(hl.uptime_s)], ["Reported", when(r.sent_at)]]);
  }
  function backupPanel(b) {
    var now = Date.now() / 1000;
    function fresh(t) { return h("span", { class: t && now - t < 36 * 3600 ? "good" : "bad", text: ago(t) }); }
    return kv([["Local DB dump", fresh(b.local_at)],
      ["Off-VM", b.offsite_configured ? fresh(b.offsite_at) : h("span", { class: "meh", text: b.offsite_via === "proxmox" ? "Proxmox, not off-site" : "not configured" })],
      ["Made by", b.offsite_via === "proxmox" ? "Proxmox backup, seen by the VM" : b.offsite_hypervisor ? "the hypervisor (recorded)" : "this VM"],
      ["Off-VM error", b.offsite_error ? h("span", { class: "bad", text: "last run failed" }) : "none"]]);
  }
  function vulnPanel(v) {
    var f = v.findings || [];
    var top = kv([["Last scan", h("span", { class: v.at && Date.now() / 1000 - v.at < 48 * 3600 ? "" : "bad", text: ago(v.at) })],
      ["Result", h("span", { class: v.result === "complete" ? "good" : "bad", text: v.result || "unknown" })],
      ["Sources", v.sources || "–"]]);
    return [top, h("div", { class: "spacer" }), table(["Severity", "Component", "Vulnerability", "CVE"],
      f.map(function (x) {
        // 10.29: on CISA's list of vulnerabilities exploited in the wild.
        var c = x.exploited ? h("span", { class: "bad", text: x.component + " — actively exploited" }) : x.component;
        return [sevSpan(x.severity), c, x.title, x.cve];
      }), "No known vulnerability in installed versions.")];
  }
  function malwarePanel(m) {
    var f = m.findings || [];
    return [kv([["Last scan", ago(m.at)]]), table(["Severity", "Finding", "Detail"],
      f.map(function (x) { return [sevSpan(x.severity), x.finding, x.detail]; }), "No findings on the last live-site scan.")];
  }
  function integrityPanel(i) {
    var tCls = i.tooling === "pass" ? "good" : i.tooling === "fail" ? "bad" : "meh";
    return kv([["WASP tooling", h("span", { class: tCls, text: i.tooling || "?" })],
      ["Modified", i.tooling_modified || 0],
      ["Core/plugins", h("span", { class: i.checksums === "pass" ? "good" : i.checksums === "fail" ? "bad" : "meh", text: i.checksums || "?" })],
      ["Checked", ago(i.checksums_at)], ["Files changed", i.checksums_modified || 0]]);
  }
  function crowdsecPanel(c) {
    var top = kv([["Mode", c.mode === "upstream" ? "upstream (bans at the proxy)" : "local bouncer"],
      ["LAPI", okText(c.lapi_ok, "connected", "unreachable")],
      ["Bouncer", c.bouncer === "active" ? h("span", { class: "good", text: "active" }) : c.bouncer === "n/a" ? "n/a" : h("span", { class: "bad", text: c.bouncer || "?" })],
      ["Active bans", c.decisions || 0], ["Alerts 24h", c.alerts_24h || 0],
      ["AppSec (WAF)", appsecText(c.appsec)]]);
    var sc = c.top_scenarios || [];
    if (!sc.length) return top;
    var max = Math.max.apply(null, sc.map(function (x) { return x.count || 0; })) || 1;
    var bars = h("div", { class: "hbars" });
    sc.forEach(function (x) {
      var b = h("i"); b.style.width = (100 * (x.count || 0) / max) + "%";
      add(bars, [h("div", { class: "name", title: x.scenario, text: String(x.scenario).replace(/^crowdsecurity\//, "") }), h("div", { class: "hbar" }, b), h("div", { class: "mono", text: x.count })]);
    });
    return [top, h("h2", { class: "sub", text: "Top scenarios, 24h" }), bars];
  }
  function appsecText(a) {
    if (!a) return h("span", { class: "muted", text: "not reported" });
    if (!a.enabled) return h("span", { class: "muted", text: "off — logs only" });
    if (!a.listening) return h("span", { class: "bad", text: "ON but not listening — uninspected" });
    var t = "on · " + (a.blocked_24h || 0) + " blocked 24h · " + (a.mem_mb || 0) + " MB";
    if (a.watchdog_restarts_24h) t += " · " + a.watchdog_restarts_24h + " restart(s)";
    if (a.failure_action === "ban") t += " · fail-closed";
    return h("span", { class: a.watchdog_restarts_24h ? "meh" : "good", text: t });
  }
  function egressPanel(t) {
    if (!t.length) return h("p", { class: "good", text: "Nothing temporary. Only the permanent allowlist." });
    return table(["Domain", "Tag", "Closes"], t.map(function (x) { return [x.domain, x.tag, untilText(x.until)]; }));
  }
  function controlsPanel(c) {
    var labels = [["mfa_enforce", "MFA enforced"], ["admin_ip_restricted", "wp-admin IP-restricted"], ["login_slug", "Login slug moved"],
      ["egress_proxy", "Egress proxy"], ["restrict_egress", "VM egress restricted"], ["geoip", "GeoIP"], ["clamav", "ClamAV"],
      ["wordfence_feed", "Wordfence feed"], ["wpvulnerability", "WPVulnerability"], ["smtp_alerts", "Alert e-mail"], ["heartbeat", "Heartbeat"]];
    var g = h("div", { class: "kv" });
    var optional = { geoip: 1, clamav: 1 };   // off is a choice, not a gap
    labels.forEach(function (l) {
      add(g, [h("div", { class: "k", text: l[1] }), h("div", { class: "v" },
        optional[l[0]] && !c[l[0]] ? h("span", { class: "muted", text: "off (optional)" }) : okText(c[l[0]], "on", "off"))]);
    });
    add(g, [h("div", { class: "k", text: "Profile" }), h("div", { class: "v", text: c.deployment_profile || "?" }),
      h("div", { class: "k", text: "Release signature" }), h("div", { class: "v" }, h("span", { class: c.release_signature === "verified" ? "good" : "bad", text: c.release_signature || "?" }))]);
    return g;
  }

  function sparks(hist) {
    var wrap = h("div", { class: "sparks" });
    if (hist.length < 2) { add(wrap, h("p", { class: "empty", text: "Trends appear after a few hours of reports." })); return wrap; }
    [["vuln", "Known vulnerabilities"], ["malware", "Malware C+H"], ["decisions", "Active bans"], ["alerts", "CrowdSec alerts / 24h"], ["disk", "Disk used %"]]
      .forEach(function (k) {
        var pts = hist.map(function (p) { return [p.t, Number(p[k[0]]) || 0]; });
        var t0 = pts[0][0], t1 = pts[pts.length - 1][0] || t0 + 1, vmax = Math.max.apply(null, pts.map(function (p) { return p[1]; }));
        if (k[0] === "disk") vmax = 100; else vmax = Math.max(vmax, 1);
        var W = 300, H = 44;
        var coords = pts.map(function (p) { return ((p[0] - t0) / Math.max(1, t1 - t0) * W).toFixed(1) + "," + (H - 2 - p[1] / vmax * (H - 4)).toFixed(1); });
        var s = svg("svg", { viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "none", role: "img", "aria-label": k[1] + " trend" });
        s.appendChild(svg("path", { d: "M0," + H + " L" + coords.join(" L") + " L" + W + "," + H + " Z" }));
        s.appendChild(svg("polyline", { points: coords.join(" ") }));
        add(wrap, h("div", { class: "spark" }, h("div", { class: "top-line" }, h("span", { text: k[1] }), h("b", { text: pts[pts.length - 1][1] + (k[0] === "disk" ? "%" : "") })), s));
      });
    return wrap;
  }

  // 10.34: where the links on this site's pages lead now (linkcheck.py).
  function seoPanel(s) {
    if (!s.at) return h("p", { class: "muted", text: "Not checked yet. On the VM: doas wasp-seo.sh check" });
    var idx = s.indexing === "public" ? h("span", { class: "good", text: "allowed" }) :
      s.indexing === "discouraged" ? h("span", { class: "bad", text: "DISCOURAGED: hidden from Google (doas wasp-seo.sh indexing on)" }) :
      h("span", { class: "meh", text: s.indexing || "?" });
    return kv([["Indexing", idx], ["Checked", ago(s.at)],
      ["SEO plugin", s.plugin === "none" ? "none (WASP)" : (s.plugin || "?")],
      ["Pages", s.pages || 0], ["Without a description", s.missing_desc || 0],
      ["Titles shared", s.dup_titles || 0], ["Kept out on purpose", s.noindex || 0],
      ["Business details", s.business || "?"], ["Redirects (Apache)", s.redirects || 0],
      ["Left in an old plugin", s.old_redirects ? h("span", { class: "meh", text: s.old_redirects + " (wasp-seo.sh switch)" }) : 0]]);
  }
  function linksPanel(l, st) {
    if (!l.enabled) return h("p", { class: "muted", text: "Not checked: add LINKCHECK=1 to /etc/wasp-hive/hive.conf and restart the Hive to see where this site's links to other sites lead now." });
    if (!l.inventory_at) return h("p", { class: "muted", text: "No list of this site's links yet. The VM sends it once a day (WASP 10.34 and later); on the VM: doas wp-links.sh destinations" });
    var top = kv([["Sites linked to", l.domains], ["Checked", l.checked + (l.pending ? " (" + l.pending + " waiting)" : "")],
      ["Family filter", st.family_filter === false ? h("span", { class: "meh", text: "not reachable from the Hive" }) : st.family_filter ? h("span", { class: "good", text: "in use" }) : "–"],
      ["List from the VM", ago(l.inventory_at)]]);
    var rows = (l.bad || []).map(function (x) { return [h("span", { class: "bad", text: "remove" }), x]; })
      .concat((l.look || []).map(function (x) { return [h("span", { class: "meh", text: "look" }), x]; }));
    return [top, h("div", { class: "spacer" }), table(["", "Site", "Linked as", "Why", "On the VM"],
      rows.map(function (r) {
        var x = r[1];
        return [r[0], me.role === "client" ? x.domain : h("a", { class: "mono link", href: "#/lookup/" + encodeURIComponent(x.domain), title: "Look into it", text: x.domain }), (x.text ? "\u201c" + x.text + "\u201d" : "") + (x.where ? " on " + x.where : ""),
          (x.reasons || []).join("; ") + (x.title ? " — its page now: \u201c" + x.title + "\u201d" : ""),
          "wp-links.sh clean --links " + x.domain];
      }), "Every checked link leads where it should.")];
  }
  function wazuhPanel(d) {
    var st = d.wazuh_status || {};
    if (!st.configured) return h("p", { class: "muted", text: "No Wazuh manager configured on this Hive. WASP's own file-integrity and malware checks are shown above; set WAZUH_URL in hive.conf to add the manager's view." });
    var w = d.wazuh;
    if (!w) return h("p", { class: "meh", text: "The manager has no agent named " + d.node + ". Install the Wazuh agent on the VM with this name to see it here." });
    var a = w.agent || {};
    var out = [kv([["Agent", a.id + " · " + (a.version || "?")],
      ["Status", h("span", { class: a.status === "active" ? "good" : "bad", text: a.status || "?" })],
      ["Last keep-alive", a.lastKeepAlive || "–"], ["Polled", ago(d.wazuh_at)],
      ["Manager link", st.pinned ? "certificate pinned" : h("span", { class: "bad", text: "NOT pinned (encrypted, unauthenticated)" })]])];
    var sca = w.sca || [];
    out.push(h("h2", { class: "sub", text: "Configuration assessment (SCA)" }));
    if (sca.length) {
      out.push(table(["Policy", "Pass", "Fail", "N/A", "Score", "Scanned"], sca.map(function (p) {
        return [p.name || p.policy_id, p.pass, h("span", { class: p.fail ? "bad" : "", text: p.fail }), p.invalid, (p.score === undefined ? "" : p.score + "%"), p.end_scan || ""];
      })));
    } else out.push(h("p", { class: "empty", text: w.sca_error ? "SCA unavailable: " + w.sca_error : "No SCA results." }));
    var fim = w.fim || [];
    out.push(h("h2", { class: "sub", text: "File integrity (most recent)" }));
    if (fim.length) {
      out.push(table(["File", "Changes", "Size", "Modified", "Seen"], fim.map(function (f) { return [f.file, f.changes, f.size, f.mtime, f.date]; })));
    } else out.push(h("p", { class: "empty", text: w.fim_error ? "FIM unavailable: " + w.fim_error : "No file-integrity events." }));
    return out;
  }

  function evidenceList(row) {
    var ul = h("ul", { class: "ev" });
    (row.evidence || []).forEach(function (e) {
      add(ul, h("li", null, h("span", { class: e.ok === true ? "ok" : e.ok === false ? "no" : "unk", text: e.ok === true ? "✓" : e.ok === false ? "✗" : "?" }),
        h("span", { text: e.title + " — " + e.observed })));
    });
    return ul;
  }

  function compliancePanel(ev) {
    var ids = Object.keys(ev);
    if (!ids.length) return h("p", { class: "empty", text: "No compliance data." });
    if (ids.indexOf(state.nodeFw) < 0) state.nodeFw = ids[0];
    var body = h("div");
    var tabs = h("div", { class: "tabs", role: "tablist" });
    ids.forEach(function (id) {
      add(tabs, h("button", { type: "button", role: "tab", class: id === state.nodeFw ? "on" : "", "aria-selected": id === state.nodeFw ? "true" : "false",
        onclick: function () { state.nodeFw = id; remember(); tabs.querySelectorAll("button").forEach(function (b) { b.classList.toggle("on", b === this); b.setAttribute("aria-selected", b === this); }, this); draw(); } },
        ev[id].name, h("span", { class: "score " + scoreClass(ev[id].score), text: ev[id].score === null ? "" : ev[id].score + "%" })));
    });
    function draw() {
      clear(body);
      var fw = ev[state.nodeFw], t = fw.tally;
      add(body, h("div", { class: "tally" }, ["pass", "partial", "fail", "unknown", "operator", "exempt"].map(function (k) { return pill(k, k + " " + (t[k] || 0)); })));
      add(body, table(["Control", "Status", "Evidence / reason"], fw.controls.map(function (c) {
        var detail = c.status === "operator" || c.status === "exempt" ? h("div", { class: "reason", text: c.reason || "" }) :
          h("div", null, evidenceList(c), c.note ? h("div", { class: "note", text: c.note }) : null);
        return [h("div", null, h("b", { class: "mono", text: c.id }), " ", c.title), pill(c.status), detail];
      })));
    }
    draw();
    return [tabs, body];
  }

  // ── Compliance matrix ────────────────────────────────────────────────────
  /** The lowest score each client (or site) has in each framework, the lowest first. */
  function scoreTable(fws, fleet, byClient) {
    var by = {};
    fleet.forEach(function (n) { var c = byClient ? n.client || "" : n.node; (by[c] = by[c] || []).push(n); });
    function least(l, id) { var x = null; l.forEach(function (n) { var v = (n.compliance || {})[id]; if (v !== null && v !== undefined && (x === null || v < x)) x = v; }); return x; }
    var keys = Object.keys(by).sort(function (a, b) { var x = low(by[a]), y = low(by[b]); return (x === null ? 101 : x) - (y === null ? 101 : y) || a.localeCompare(b); });
    return h("div", { class: "panel" }, h("p", { class: "note", text: byClient ? "The lowest score among each client's sites. Open a client to see every control." : "The lowest first. Open a site to see its evidence." }),
      grid([[byClient ? "Client" : "Site"]].concat(byClient ? [["Sites", "opt"]] : [], fws.map(function (f) { return [FW_SHORT[f.id] || f.name]; })), keys.map(function (c) {
        var l = by[c], open = function () { if (!byClient) { location.hash = to(l[0]); return; } if (!c) { state.cview = "table"; } state.client = c; remember(); complianceView(); };
        return h("tr", { class: "go", onclick: open }, h("td", null, h("button", { type: "button", class: "open" }, h("b", { text: byClient ? c || "No client named" : name(l[0]) }))),
          byClient ? h("td", { class: "mono opt", text: l.length }) : null, fws.map(function (f) { return h("td", null, score(least(l, f.id))); }));
      })));
  }
  function complianceView() {
    Promise.all([api("/api/v1/frameworks"), api("/api/v1/fleet")]).then(function (got) {
      var list = got[0].frameworks || [], fleet = got[1].nodes || [];
      var clients = Array.from(new Set(fleet.map(function (n) { return n.client || ""; }))).filter(Boolean).sort();
      if (state.client && clients.indexOf(state.client) < 0) state.client = "";
      if (!list.some(function (f) { return f.id === state.fw; })) state.fw = list.length ? list[0].id : "";
      // One client at a time, or everybody: the same choice as on the Fleet page, and seen here (2.10).
      var pickC = h("select", { "aria-label": "Client" }, h("option", { value: "", text: "All clients" }), clients.map(function (c) { return h("option", { value: c, text: c, selected: c === state.client }); }));
      pickC.addEventListener("change", function () { state.client = pickC.value; remember(); complianceView(); });
      var many = fleet.length > BIG && !state.client, mode = many ? state.cview || "scores" : "";
      var bar = h("div", { class: "toolbar" }, clients.length > 1 ? pickC : null, many ? h("div", { class: "seg", role: "group", "aria-label": "Layout" }, [["scores", "Scores"], ["table", "Every control"]].map(function (x) {
        return h("button", { type: "button", class: mode === x[0] ? "on" : "", text: x[1], onclick: function () { state.cview = x[0]; remember(); complianceView(); } });
      })) : null);
      if (mode === "scores") {
        chrome(true, got[1]);
        show([h("h1", { text: "Compliance" }), h("p", { class: "disclaimer", text: got[0].disclaimer || "A pass means a WASP VM reported the technical evidence for a control. It does not mean the site, the client or the MSP is compliant." }), bar, scoreTable(list, fleet, clients.length > 1)]);
        return schedule(complianceView);
      }
      return api("/api/v1/compliance/" + encodeURIComponent(state.fw) + (state.client ? "?client=" + encodeURIComponent(state.client) : "")).then(function (d) {
        chrome(true, null);
        var tabs = h("div", { class: "tabs", role: "tablist" }, list.map(function (f) {
          return h("button", { type: "button", role: "tab", class: f.id === state.fw ? "on" : "", "aria-selected": f.id === state.fw ? "true" : "false",
            text: f.name, onclick: function () { state.fw = f.id; remember(); complianceView(); } });
        }));
        var fw = d.framework, nodes = d.nodes || [];
        var thead = h("tr", null, h("th", { text: "Control" }), nodes.map(function (n) {
          // Upright while there is room; many sites are turned on their side.
          return h("th", { class: "node" + (nodes.length > 8 ? " tall" : ""), title: (n.client ? n.client + " / " : "") + (n.label ? n.label + " / " : "") + n.node },
            h("a", { href: "#/node/" + encodeURIComponent(n.node) }, h("b", null, String(name(n)).split(/(?=\.)/).map(function (x, i) { return [i ? h("wbr") : null, x]; })), n.domain && n.domain !== n.node ? h("small", { text: n.node }) : null));
        }));
        var scoreRow = h("tr", { class: "scope-row" }, h("td", null, h("b", { text: "Score" })), nodes.map(function (n) {
          return h("td", { class: "cell mono", text: n.score === null || n.score === undefined ? "–" : n.score });
        }));
        var rows = fw.controls.map(function (c, i) {
          var label = h("td", { class: "ctl" }, h("span", { class: "id", text: c.id }), c.title,
            c.note ? h("div", { class: "note", text: c.note }) : null);
          if (c.status === "operator" || c.status === "exempt") {
            return h("tr", null, label, h("td", { class: "span", colspan: String(Math.max(1, nodes.length)) }, pill(c.status), " ", c.reason || ""));
          }
          return h("tr", null, label, nodes.map(function (n) {
            var st = (n.statuses || [])[i] || "unknown";
            return h("td", { class: "cell " + st, title: name(n) + ": " + st + "\n" + (c.checks || []).map(function (k) { return "• " + (d.checks[k] || k); }).join("\n"), text: STATUS_SYM[st] || "?" });
          }));
        });
        show([
          h("h1", { text: "Compliance" }),
          h("p", { class: "disclaimer", text: d.disclaimer }),
          bar.firstChild ? bar : null,
          tabs,
          fw.scope ? h("p", { class: "muted", text: "Scope: " + fw.scope }) : null,
          nodes.length ? h("div", { class: "panel tbl-wrap" }, h("table", { class: "matrix" }, h("thead", null, thead), h("tbody", null, scoreRow, rows))) :
            h("p", { class: "empty", text: "No nodes." }),
          h("div", { class: "legend" }, [["pass", "evidence present"], ["partial", "some evidence"], ["fail", "evidence says no"], ["unknown", "not reported (older WASP)"],
            ["operator", "MSP's process, not a VM's"], ["exempt", "does not apply to a WASP VM"]].map(function (l) {
            return h("span", null, h("b", { text: STATUS_SYM[l[0]] }), l[0] + " — " + l[1]);
          }))
        ]);
        schedule(complianceView);
      });
    }).catch(fail);
  }

  // ── Router ───────────────────────────────────────────────────────────────
  var pages = window.HIVE_PAGES({ h: h, svg: svg, api: api, clear: clear, show: show, fail: fail, chrome: chrome, stamp: stamp, schedule: schedule, cleanup: cleanup,
    me: function () { return me; }, signedIn: signedIn, login: function () { loginView(); }, route: function () { route(); }, panel: panel, table: table, kv: kv, pill: pill, sevSpan: sevSpan, ago: ago });
  function route() {
    visit++; leave();
    var hsh = location.hash || "#/";
    var m = hsh.match(/^#\/node\/(.+)$/);
    show(h("div", { class: "loading", text: "Loading…" }));
    if (m) return nodeView(decodeURIComponent(m[1]));
    if (hsh.indexOf("#/compliance") === 0) return complianceView();
    if (hsh.indexOf("#/attacks") === 0) return pages.attacks();
    if (hsh.indexOf("#/flaws") === 0) return pages.vulns();
    if (hsh.indexOf("#/outside") === 0) return pages.outside();
    if (hsh.indexOf("#/visitors") === 0) return pages.visitors();
    if (hsh.indexOf("#/accounts") === 0) return pages.accounts();
    if (hsh.indexOf("#/wazuh") === 0) return pages.wazuh();
    if (hsh.indexOf("#/library") === 0) return pages.library();
    if (hsh.indexOf("#/report") === 0) return pages.report();
    if (hsh.indexOf("#/users") === 0) return pages.users();
    if (hsh.indexOf("#/settings") === 0) return pages.settings();
    if (hsh.indexOf("#/lookup") === 0) return pages.lookup(decodeURIComponent(hsh.slice(9)));
    return fleetView();
  }
  window.addEventListener("hashchange", function () { if (me.user) route(); else loginView(); });
  document.addEventListener("visibilitychange", function () { if (!document.hidden && !document.getElementById("login-form") && !document.querySelector(".map-panel, .report, form.up, .setup-code, #setup-form")) route(); });
  document.getElementById("logout").addEventListener("click", function () {
    me = { user: "", role: "viewer" };
    api("/api/v1/logout", { method: "POST", body: {} }).then(loginView, loginView);
  });
  api("/api/v1/me").then(function (j) { signedIn(j); route(); }).catch(function () { /* login shown */ });
})();
