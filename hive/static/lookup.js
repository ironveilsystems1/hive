/* lookup.js -- look into an address, and the settings of the services that are asked (2.13).
 * createElement and textContent only: a page's title was written by whoever we suspect. */
window.HIVE_LOOKUP = function (k) {
  "use strict";
  var h = k.h, api = k.api, kv = k.kv, ago = k.ago, turn = 0;
  var PER = { month: "this month", day: "today", hour: "this hour" }, EACH = { month: "a month", day: "a day", hour: "an hour" };
  function n(v) { return Number(v || 0).toLocaleString("en-US"); }
  function when(t) { return new Date(t * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }); }
  function day(t) { return t ? new Date(t * 1000).toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" }) : ""; }
  function up(s) { return s.charAt(0).toUpperCase() + s.slice(1); }

  // ── The page ───────────────────────────────────────────────────────────────
  function page(text, scope) {
    var mine = ++turn;
    scope = scope || "site";
    (text ? api("/api/v1/lookup/read", { method: "POST", body: { d: text, scope: scope } }) : api("/api/v1/lookup")).then(function (d) {
      if (mine !== turn) return;
      // The address line, and so the browser's history, gets the name only (2.16).
      if (d.target) { history.replaceState(null, "", "#/lookup/" + encodeURIComponent(d.target.host)); if (!d.target.link) text = d.target.host; }
      draw(d, text, "");
    }).catch(function (e) {
      if (mine !== turn || e.message === "login") return;
      if (e.status !== 400) return k.fail(e);
      api("/api/v1/lookup").then(function (d) { draw(d, text, up(e.message) + "."); }).catch(k.fail);
    });
  }
  function draw(d, text, err) {
    var mine = turn;
    k.chrome(true, null);
    var q = h("input", { type: "search", value: text || "", maxlength: "4000", placeholder: "example.com, 203.0.113.7 or a whole link", "aria-label": "Domain, address or link", autocomplete: "off", spellcheck: "false" });
    var form = h("form", { class: "toolbar look", onsubmit: function (e) { e.preventDefault(); var v = q.value.trim(); if (!v) return q.focus(); page(v); } }, q, h("button", { class: "btn", type: "submit", text: "Look into it" }));
    var top = [h("div", { class: "page-head" }, h("h1", { text: "Look up" })), form, err ? h("p", { class: "error", role: "alert", text: err }) : null];
    if (!d.enabled) { k.show(top.concat(h("div", { class: "panel" }, h("p", { text: "Off. This Hive may not ask the internet: add LINKCHECK=1 to /etc/wasp-hive/hive.conf and restart it." })))); return; }
    if (!d.target) {
      k.show(top.concat([h("p", { class: "note", text: "Paste a link as it came, also one from Outlook Safe Links or Proofpoint, or written hxxp://bad[.]com. The Hive opens it, you do not have to." }),
        d.recent && d.recent.length ? k.panel("Looked at before", "gap", h("div", { class: "tags" }, d.recent.map(function (r) { return h("a", { class: "tag big-tag", href: "#/lookup/" + encodeURIComponent(r.host) }, r.host + "  ", h("span", { class: "muted", text: ago(r.at) })); }))) : null]));
      if (!text) q.focus();
      return;
    }
    var t = d.target, own = h("div"), others = h("div", { class: "lookers" });
    var copy = h("button", { type: "button", class: "btn ghost", text: "Copy for a mail", title: "Written so that nobody can click it", onclick: function () { if (navigator.clipboard) navigator.clipboard.writeText(t.safe).then(function () { copy.textContent = "Copied"; }); } });
    function askOwn() {
      k.clear(own); own.appendChild(k.panel("What the Hive finds by itself", "gap", h("p", { class: "loading", text: "Looking: the page, the registry, DNS, the list of phishing sites…" })));
      api("/api/v1/lookup/own", { method: "POST", body: { d: text, scope: t.scope } }).then(function (r) { if (mine === turn) showOwn(r); }).catch(function (e) {
        if (mine !== turn || e.message === "login") return;
        k.clear(own); own.appendChild(k.panel("What the Hive finds by itself", "gap", h("div", null, h("p", { class: "error", text: up(e.message) + "." }), h("button", { type: "button", class: "btn ghost", text: "Try again", onclick: askOwn }))));
      });
    }
    function showOwn(r) { k.clear(own); own.appendChild(ownPanel(t, r, d.list, askOwn)); }
    function drawOthers() { k.clear(others); d.services.forEach(function (s) { if (s.kinds.indexOf(t.kind) >= 0) others.appendChild(service(s)); }); }
    // 2.16: the site, unless somebody chooses more and has read what that means.
    function howMuch() {
      var go = h("button", { type: "button", class: "btn", hidden: true }), warn = h("p", { class: "meh", role: "status" });
      var W = { page: "The Hive opens this page, and whoever you ask is told its address. Parts that look like a token, a number or a person are left out, but nobody can know them all: read it first.",
        whole: "Whoever has the link to a password reset, an invitation or a private file can use it. The Hive opens it, which can already use it up, and whoever you ask gets all of it. A private scan at urlscan.io is hidden from the public, not from urlscan.io." };
      function one(v, label, url) {
        var r = h("input", { type: "radio", name: "much", value: v, checked: t.scope === v });
        r.addEventListener("change", function () {
          if (v === "site") return page(text, "site");
          warn.textContent = W[v]; go.hidden = false; go.textContent = v === "page" ? "Look at this page" : "I know. Use the whole path"; go.onclick = function () { page(text, v); };
        });
        return h("label", { class: "tick" }, r, " " + label + " ", h("span", { class: "mono", text: url }));
      }
      return h("fieldset", { class: "picks much" }, h("legend", { text: "How much of the link" }), one("site", "Only the site:", t.site),
        t.page !== t.site ? one("page", t.cut ? "The page, without what looks private:" : "The page:", t.page + (t.cut ? "\u2026" : "")) : null,
        t.cut ? one("whole", "The whole path, as it is:", t.whole) : null, warn, go);
    }
    function service(s) {
      var f = d.found[s.id], b = h("button", { type: "button", class: "btn ghost", text: f ? "Ask again" : "Ask", disabled: !s.open || !d.admin });
      var msg = h("p", { class: "error", role: "status" });
      b.addEventListener("click", function () {
        b.disabled = true; msg.textContent = ""; b.textContent = "Asking…";
        api("/api/v1/lookup/" + s.id, { method: "POST", body: { d: text, scope: t.scope } }).then(function (r) {
          if (mine !== turn) return;
          d.found[s.id] = r; d.services = r.services; drawOthers();
        }).catch(function (e) { if (mine !== turn || e.message === "login") return; msg.textContent = up(e.message) + "."; b.textContent = "Ask"; b.disabled = false; refresh(); });
      });
      function refresh() { api("/api/v1/lookup").then(function (x) { if (mine !== turn) return; d.services = x.services; var now = x.services.filter(function (y) { return y.id === s.id; })[0]; b.disabled = !now.open || !d.admin; count.textContent = left(now); }).catch(function () {}); }
      function left(x) {
        if (!x.on) return "Off. " + (d.admin ? "Switch it on under Settings, Outside services." : "An administrator can switch it on.");
        var u = n(x.used) + " of " + n(x.limit) + " used " + PER[x.period];
        if (!x.open) return u + ". Closed until " + when(x.back) + ".";
        return u + (x.paying ? ". The free ones are used up: each costs money now, $" + x.cost.toFixed(2) + " so far." : ".");
      }
      var count = h("p", { class: "note" + (s.on && (!s.open || s.paying) ? " meh" : ""), text: left(s) });
      return h("section", { class: "panel looker" + (s.on ? "" : " off") }, h("div", { class: "page-head" }, h("h2", { text: s.name }), s.on ? b : null),
        f ? result(s.id, f) : h("p", { class: "muted", text: s.says }), msg, count, s.on && !d.admin ? h("p", { class: "note", text: "Only an administrator can ask: it uses up the account." }) : null);
    }
    function result(sid, f) {
      var b = f.body, out = [h("p", { class: b.bad ? "bad verdict" : "verdict" }, b.bad ? "✗ " : "", b.line)];
      if (b.facts && b.facts.length) out.push(kv(b.facts));
      if (b.shot) { var i = h("img", { class: "shot", alt: "Picture of the page, taken by urlscan.io", loading: "lazy", src: "/api/v1/lookup/shot/" + b.uuid }); i.addEventListener("error", function () { i.remove(); }); out.push(i); }
      out.push(h("p", { class: "note", text: "Asked " + ago(f.at) + " by " + f.by + (b.scope && b.scope !== "site" ? ", about one page of it" : ", about the site") + "." }));
      if (b.wait) wait(b.uuid, 0);
      return h("div", null, out);
    }
    var waiting = {};
    function wait(uid, tries) {
      if (tries === 0 && waiting[uid]) return;
      waiting[uid] = 1;
      if (tries > 30) return;
      setTimeout(function () {
        if (mine !== turn || location.hash.indexOf("#/lookup/") !== 0) return;
        api("/api/v1/lookup/scan/" + uid).then(function (r) { if (r.wait) return wait(uid, tries + 1); if (mine !== turn) return; d.found.urlscan = r; drawOthers(); }).catch(function () { wait(uid, tries + 1); });
      }, tries ? 5000 : 10000);
    }
    k.show(top.concat([
      h("section", { class: "panel" }, h("div", { class: "page-head" }, h("h1", { class: "mono host", text: t.host }), copy),
        t.undone.length ? h("p", { class: "note", text: "Taken out of: " + t.undone.join(", ") + "." }) : null,
        t.link ? howMuch() : null,
        h("p", { class: "note" }, "What is looked at, and all that is sent to anybody: ", h("span", { class: "mono", text: t.url }), t.dropped ? ". The part after the ? or #, and any password, was cut off: it can be somebody's private token." : ""),
        ours(d)), own,
      h("h2", { class: "sub gap", text: "Ask somebody else" }), others]));
    drawOthers();
    if (d.found.own && Date.now() / 1000 - d.found.own.at < 6 * 3600 && t.scope === "site" && d.found.own.url === t.url) showOwn(d.found.own); else askOwn();
  }
  function ours(d) {
    if (d.attacks) return h("p", { class: "bad" }, "It attacked your sites " + n(d.attacks.n) + " times, last " + ago(d.attacks.last) + ": " + d.attacks.what.map(k.short).join(", ") + (d.attacks.sites.length ? ". On " + d.attacks.sites.join(", ") : "") + ".");
    if (!d.ours.length) return h("p", { class: "muted", text: d.target.kind === "ip" ? "Your sites have not been attacked from it." : "None of your sites links to it." });
    return h("div", null, h("p", { text: "Your sites link to it:" }), h("ul", { class: "oeach" }, d.ours.map(function (o) { return h("li", null, h("a", { href: "#/node/" + encodeURIComponent(o.node), text: o.label || o.node }), (o.where ? ", on " + o.where : "") + (o.text ? ", as “" + o.text + "”" : "")); })));
  }
  function nets(l) { return h("div", null, l.map(function (x) { return h("div", null, h("span", { class: "mono", text: x.ip }), " " + [x.name || x.asn, x.country, x.ptr].filter(Boolean).join(", ")); })); }
  function ownPanel(t, f, list, again) {
    var b = f.body, LV = { bad: ["bad", "Stay away from it"], look: ["meh", "Be careful"], ok: ["good", "Nothing bad found. That is no proof that it is good"], unknown: ["muted", "Could not be judged"] };
    var foot = h("p", { class: "note" }, "Looked " + ago(f.at) + ". ", h("button", { type: "button", class: "link-btn", text: "Look again", onclick: again }));
    if (t.kind === "ip") return k.panel("What the Hive finds by itself", "gap", h("div", null, kv([["Network", nets(b.network)], ["Range", (b.network[0] || {}).prefix], ["Tor exit", b.tor === null ? "not known for IPv6" : b.tor ? h("span", { class: "meh", text: "yes: anybody can be behind it" }) : "no"]]), foot));
    var v = LV[b.level] || LV.unknown;
    return k.panel("What the Hive finds by itself", "gap", h("div", null, h("p", { class: "verdict " + v[0], text: v[1] }),
      b.why.length ? h("ul", { class: "oeach" }, b.why.map(function (w) { return h("li", { text: up(w) }); })) : null,
      h("div", { class: "own-grid" }, kv([
        ["Registered", b.registered_at ? day(b.registered_at) + " (" + (b.age_days < 60 ? b.age_days + " days ago" : b.age_days < 730 ? Math.round(b.age_days / 30) + " months ago" : Math.floor(b.age_days / 365) + " years ago") + ")" : b.rdap === "none" ? h("span", { class: "bad", text: "not registered" }) : "the registry does not say"],
        ["Until", day(b.expires_at)], ["Registrar", b.registrar], ["Nameservers", b.nameservers.slice(0, 4).join(", ")], ["Hosted at", b.network.length ? nets(b.network) : ""]]),
      kv([["Leads to", b.tls_error ? h("span", { class: "meh", text: "certificate not verified: " + b.tls_error }) : b.final_url ? h("span", { class: "mono", text: b.final_url + (b.http ? " (" + b.http + ")" : "") }) : b.error], ["Over plain http", b.unverified ? h("div", null, h("span", { class: "mono", text: b.unverified.final_url }), b.unverified.title ? ", “" + b.unverified.title + "”" : "", h("div", { class: "note meh", text: "Not verified: anybody on the way can change this" })) : "no answer"], ["By way of", b.redirects.length ? b.redirects.length + (b.redirects.length === 1 ? " redirect" : " redirects") : "no redirect"], ["Its title", b.title],
        ["Cloudflare's filter", { clean: "not blocked", adult: h("span", { class: "bad", text: "blocked as adult" }), malware: h("span", { class: "bad", text: "blocked as malware or phishing" }) }[b.family] || "no answer"],
        ["Phishing list", b.phish_list === null ? "not here yet" + (list.phish_error ? ": " + list.phish_error : "") : b.phish_list ? h("span", { class: "bad", text: "on it" }) : "not on it (list of " + day(list.phish_at) + ")"],
        ["Takes mail", b.mx.length ? b.mx.map(function (m) { return m.replace(/^\d+\s+/, ""); }).slice(0, 3).join(", ") : "no"], ["Mail protection", (b.spf.length ? "SPF" : "no SPF") + ", " + (b.dmarc.length === 1 ? "DMARC" : b.dmarc.length ? "two DMARC records, which counts as none" : "no DMARC")]].filter(function (r) { return b.tls_error || r[0] !== "Over plain http"; }))), foot));
  }

  // ── Settings: which services, whose key, how far ────────────────────────────
  function settings(said) {
    api("/api/v1/services").then(function (d) {
      k.chrome(true, null);
      var code = h("input", { inputmode: "numeric", maxlength: "6", autocomplete: "one-time-code", placeholder: "000000", "aria-label": "Your authenticator code", class: "code" });
      var msg = h("p", { class: "good", role: "status", text: said || "" });
      function bad(t) { msg.className = "error"; msg.textContent = t; msg.scrollIntoView({ block: "nearest" }); }
      function card(s) {
        var on = h("input", { type: "checkbox", checked: s.on }), paid = h("input", { type: "checkbox", checked: s.paid }), terms = h("input", { type: "checkbox", checked: s.agreed }), forget = h("input", { type: "checkbox" });
        var key = h("input", { type: "password", autocomplete: "off", maxlength: "300", placeholder: s.has_key ? "a key is stored; type to replace it" : s.keyless ? "not needed" : "paste it here" });
        var max = h("input", { type: "number", min: "1", max: s.price ? s.max_usd : "1000000", step: "1", value: s.max || (s.price ? 5 : ""), disabled: !s.paid });
        paid.addEventListener("change", function () { max.disabled = !paid.checked; if (paid.checked) max.focus(); });
        var link = function (u, t) { return h("a", { href: u, target: "_blank", rel: "noopener noreferrer", text: t }); };
        return h("form", { class: "panel up svc", onsubmit: function (e) {
          e.preventDefault(); var c = code.value.trim();
          if (!/^\d{6}$/.test(c)) { bad("Type the six digits from your authenticator app first; each change needs a fresh code."); code.focus(); return; }
          var body = { on: on.checked, paid: paid.checked, terms: terms.checked, max: Number(max.value) || 0, forget: forget.checked };
          if (key.value.trim()) body.key = key.value.trim();
          api("/api/v1/users/ticket", { method: "POST", body: { totp: c } }).then(function (j) { return api("/api/v1/services/" + s.id, { method: "POST", body: body, ticket: j.ticket }); })
            .then(function () { settings(s.name + " is " + (body.on ? "on" : "off") + (body.on && body.paid && s.price ? ", and may cost up to $" + body.max + " a month." : ".")); })
            .catch(function (x) { code.value = ""; bad(s.name + ": " + x.message + "."); });
        } },
          h("div", { class: "page-head" }, h("h2", { text: s.name }), k.pill(s.on ? "ok" : "never", s.on ? "on" : "off")),
          h("p", { text: s.says }), h("p", { class: "note", text: n(s.used) + " of " + n(s.limit) + " used " + PER[s.period] + ". " + s.note }),
          h("label", { class: "tick" }, on, " Switched on"),
          h("label", { class: "code-l" }, "Key", key), h("p", { class: "note" }, link(s.key_at, s.keyless ? "About the service" : "Get a key"), s.has_key ? h("label", { class: "tick inl" }, forget, " Remove the stored key") : null),
          s.terms ? h("label", { class: "tick" }, terms, " " + s.terms + ". ", link(s.prices, "Their terms")) : null,
          h("fieldset", { class: "picks" }, h("legend", { text: s.price ? "When the " + n(s.free) + " free ones are used up" : "If you pay for a plan" }),
            h("label", { class: "tick" }, paid, s.price ? " Go on. This costs money: $" + s.price.toFixed(2) + " for each 1,000 more, on your bill from Google" : " I have a paid plan"),
            h("label", { class: "code-l" }, s.price ? "Stop when it has cost this many dollars in a month" : "It allows this many " + EACH[s.period], max),
            h("p", { class: "note" }, s.price ? "Unticked, the button closes at " + n(s.free) + ", so nothing is billed, unless something else of yours uses Web Risk on the same Google account. " : "Unticked, the button closes at " + n(s.free) + " " + EACH[s.period] + ". ", link(s.prices, "Their prices"), s.price ? " (read in December 2026; theirs count)." : ".")),
          h("button", { class: "btn", type: "submit", text: "Save" }));
      }
      k.show([k.tabs("settings"), h("div", { class: "page-head" }, h("h1", { text: "Outside services" }), h("label", { class: "code-l inline" }, "Your authenticator code, for each change", code)), msg,
        d.enabled ? null : h("p", { class: "meh", text: "The Hive may not ask the internet yet: LINKCHECK=1 in hive.conf." }),
        h("p", { class: "note", text: "None is needed: Look up works without them. They are asked only when an administrator presses the button, and are told the site only, unless you choose more of a link. A key is stored on this server only, and never shown again." }),
        h("div", { class: "svcs" }, d.services.map(card))]);
    }).catch(k.fail);
  }
  return { page: page, settings: function () { settings(); } };
};
