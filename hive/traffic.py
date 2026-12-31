"""traffic.py -- who visits, what they searched for, and how to get to a VM (Hive 2.17).

VISITORS: from Umami, your own or their cloud. SEARCH: from Google Search
Console, with a service account that may read and nothing else. Both are off
until an administrator gives an account. The Hive asks them a few times a day
and keeps one line a day for each site; no visitor, address or cookie comes
here, only counts.

CONNECT: the line to type to get to a VM, and a link to a bastion (Warpgate) if
there is one. Text only. The Hive holds no key and no password to any VM, and
starts nothing on one.
"""
import base64
import calendar
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import ssl
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import linkcheck
from lookup import Refused, public_path

DAY = 86400
EVERY = 6 * 3600                # ask each service this often
MAP_EVERY = 600                 # the visitor map; every minute while somebody looks at it
MAP_DAYS = 31
DEVICES = {"desktop": "computer", "laptop": "computer", "mobile": "phone", "tablet": "tablet"}
CLOUD = "https://api.umami.is/v1"
G_TOKEN = "https://oauth2.googleapis.com/token"
G_API = "https://www.googleapis.com/webmasters/v3/sites"
G_SCOPE = "https://www.googleapis.com/auth/webmasters.readonly"
ID_RE = re.compile(r"^[0-9A-Za-z-]{8,64}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
PIN_RE = re.compile(r"^[0-9a-f]{64}$")
TARGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS traffic (          -- 2.17. umami: visitors, pages seen. google: clicks, times shown, place
  domain TEXT NOT NULL, source TEXT NOT NULL, day INTEGER NOT NULL, a INTEGER NOT NULL, b INTEGER NOT NULL, c REAL NOT NULL DEFAULT 0,
  PRIMARY KEY (domain, source, day));
CREATE TABLE IF NOT EXISTS traffic_top (
  domain TEXT NOT NULL, source TEXT NOT NULL, at INTEGER NOT NULL, body TEXT NOT NULL, error TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (domain, source));
CREATE TABLE IF NOT EXISTS connect (          -- 2.17: how to get to a VM. No key, no password
  node TEXT PRIMARY KEY, user TEXT NOT NULL DEFAULT '', host TEXT NOT NULL DEFAULT '', port INTEGER NOT NULL DEFAULT 22,
  target TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS traffic_place (    -- 2.18: how many, in which hour, from where, on what. Never who
  domain TEXT NOT NULL, hour INTEGER NOT NULL, cn TEXT NOT NULL, region TEXT NOT NULL, device TEXT NOT NULL, n INTEGER NOT NULL,
  PRIMARY KEY (domain, hour, cn, region, device)) WITHOUT ROWID;
"""


# ── A signature for Google, without a library ────────────────────────────────
def _der(b, i=0):
    """One ASN.1 element -> (tag, content, where the next one starts)."""
    tag, n, i = b[i], b[i + 1], i + 2
    if n & 0x80:
        k = n & 0x7f
        if not 0 < k <= 4:
            raise ValueError("length")
        n, i = int.from_bytes(b[i:i + k], "big"), i + k
    if i + n > len(b):
        raise ValueError("short")
    return tag, b[i:i + n], i + n


def rsa_key(pem):
    """(n, e, d) of an unencrypted RSA key in PKCS#8, the form Google hands out."""
    m = re.search(r"-----BEGIN PRIVATE KEY-----([A-Za-z0-9+/=\s]+)-----END PRIVATE KEY-----", pem)
    if not m:
        raise ValueError("no private key")
    _, seq, _ = _der(base64.b64decode(re.sub(r"\s", "", m.group(1)), validate=True))
    _, _, i = _der(seq)                     # version
    _, alg, i = _der(seq, i)
    if b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" not in alg:
        raise ValueError("not RSA")
    _, inner, _ = _der(_der(seq, i)[1])
    out, i = [], 0
    for _ in range(4):                      # version, n, e, d
        tag, v, i = _der(inner, i)
        if tag != 2:
            raise ValueError("not a number")
        out.append(int.from_bytes(v, "big"))
    n, e, d = out[1:]
    if n.bit_length() < 2048 or pow(pow(2, e, n), d, n) != 2:
        raise ValueError("key")
    return n, e, d


def rs256(key, msg):
    n, e, d = key
    size = (n.bit_length() + 7) // 8
    t = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(msg).digest()
    m = int.from_bytes(b"\x00\x01" + b"\xff" * (size - len(t) - 3) + b"\x00" + t, "big")
    return pow(m, d, n).to_bytes(size, "big")


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def bare(domain):
    d = str(domain or "").strip().lower()
    d = re.sub(r"^https?://", "", d).split("/")[0].split(":")[0].rstrip(".")
    return d[4:] if d.startswith("www.") else d


def _num(v):
    """Umami 2 wrote {"value": 5, "prev": 4}, Umami 3 writes 5."""
    if isinstance(v, dict):
        v = v.get("value")
    try:
        return max(0, int(float(v)))
    except (TypeError, ValueError, OverflowError):
        return 0


def _day(x):
    """The day in "2026-12-01T00:00:00Z" or "2026-12-01 00:00:00", as a number."""
    m = re.match(r"^(\d{4})-(\d\d)-(\d\d)", str(x or ""))
    try:
        return calendar.timegm((int(m[1]), int(m[2]), int(m[3]), 0, 0, 0)) // DAY if m else None
    except (ValueError, OverflowError):
        return None


def _ymd(day):
    return time.strftime("%Y-%m-%d", time.gmtime(day * DAY))


def _text(v, n=200):
    return "".join(ch for ch in str(v if v is not None else "") if ch.isprintable())[:n]


def _page(p):
    """A page's path without what follows ? and without what could be a secret."""
    p = urllib.parse.urlsplit(str(p or "")).path or "/"
    short, cut = public_path(p)
    return _text(short, 160) + ("…" if cut else "")


RID_RE = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
GONE = {"script", "iframe", "frame", "frameset", "object", "embed", "applet", "base", "portal", "fencedframe"}
RUNS = re.compile(r"^[\s\x00-\x20]*(?:javascript|vbscript|data\s*:\s*text/html)", re.I)


def _when(v):
    try:
        return calendar.timegm(time.strptime(str(v)[:19], "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        return 0


def harmless(events):
    """Takes out of a recording whatever could run or load another page. The player's
    frame lets nothing run either; this is so that it does not depend on that alone."""
    # A frame inside the page is reported in a message of its own. The frame is taken out
    # below, and the player would put what was in it in place of the whole page (2.22).
    events = [e for e in events if not (e.get("type") == 3 and isinstance(e.get("data"), dict) and e["data"].get("isAttachIframe"))]
    for e in events:
        d = e.get("data")
        if e.get("type") == 3 and isinstance(d, dict) and isinstance(d.get("adds"), list):
            d["adds"] = [a for a in d["adds"] if not (isinstance(a, dict) and isinstance(a.get("node"), dict) and a["node"].get("type") == 0)]
    todo = list(events)
    while todo:                                   # no recursion: how deep it goes is the stranger's choice
        x = todo.pop()
        if isinstance(x, list):
            todo.extend(v for v in x if isinstance(v, (dict, list)))
            continue
        if str(x.get("tagName") or "").lower().split(":")[-1] in GONE:
            x["tagName"], x["attributes"], x["childNodes"] = "div", {}, []
        a = x.get("attributes")
        if isinstance(a, dict):
            for k in list(a):
                if k.lower().startswith("on") or k.lower() in ("srcdoc", "action", "formaction", "ping", "http-equiv", "is") or isinstance(a[k], str) and RUNS.match(a[k]):
                    del a[k]
        todo.extend(v for v in x.values() if isinstance(v, (dict, list)))
    return events


class Traffic:
    def __init__(self, cfg, store, ask=None):
        self.cfg, self.store = cfg, store
        self.ask = ask or self._ask
        self.file = os.path.join(cfg["DATA_DIR"], "traffic.json")
        self.lock, self.busy, self.wake = threading.Lock(), threading.Lock(), threading.Event()
        self.token = {}
        self.known, self.map_at, self.map_seen, self.map_error = {}, 0, 0, ""
        self.film = threading.Lock()
        self.status = {s: {"at": 0, "error": "", "matched": 0, "unmatched": [], "without": []} for s in ("umami", "google")}
        with store.conn() as c:
            c.executescript(SCHEMA)

    # ── Settings ──────────────────────────────────────────────────────────
    def settings(self):
        try:
            with open(self.file, encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, ValueError):
            d = {}
        return d if isinstance(d, dict) else {}

    def _write(self, d):
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(self.file))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:     # mkstemp: 0600
                json.dump(d, fh)
            os.replace(tmp, self.file)
        except BaseException:
            os.unlink(tmp)
            raise

    @staticmethod
    def _url(v, what, plain_inside=False):
        """https://host[:port], nothing after it. http only to a private address."""
        try:
            u = urllib.parse.urlsplit(str(v or "").strip())
            host, port = u.hostname or "", u.port
        except ValueError:
            raise Refused("%s: that is not an address" % what) from None
        if u.scheme not in ("http", "https") or not (HOST_RE.match(host) or ":" in host) or u.username or u.password or u.query or u.fragment:
            raise Refused("%s: write it as https://name.example.com" % what)
        if u.scheme == "http":
            try:
                inside = plain_inside and ipaddress.ip_address(host).is_private
            except ValueError:
                inside = False
            if not inside:
                raise Refused("%s: https only%s" % (what, "; http is for a private address, inside your own network" if plain_inside else ""))
        if u.path.rstrip("/") not in ("", "/api") and what == "Umami":
            raise Refused("Umami: only the start of the address, without a page")
        return "%s://%s%s" % (u.scheme, "[%s]" % host if ":" in host else host.lower(), ":%d" % port if port else "")

    def save(self, sid, given):
        with self.lock:
            all_ = self.settings()
            cur = dict(all_.get(sid) or {})
            if given.get("forget") is True:
                cur = {}
            elif sid == "umami":
                kind = "cloud" if given.get("kind") == "cloud" else "own"
                url = CLOUD if kind == "cloud" else self._url(given.get("url"), "Umami", True) if given.get("url") else cur.get("url", "")
                user = _text(given.get("user"), 100).strip()
                pin = str(cur.get("pin", "") if given.get("pin") is None else given["pin"]).replace(":", "").strip().lower() if kind == "own" else ""
                if pin and not (PIN_RE.match(pin) and url.startswith("https://")):
                    raise Refused("the pin: 64 letters and digits, for an address with https (doas stats-admin login hive)")
                # A stored password is for the server it was typed for, not for a new address or another certificate.
                if cur and (cur.get("kind"), cur.get("url"), cur.get("user"), cur.get("pin", "")) != (kind, url, user if kind == "own" else "", pin):
                    cur.pop("secret", None)
                cur.update(kind=kind, url=url, user=user if kind == "own" else "", pin=pin)
                if given.get("secret"):
                    s = str(given["secret"])
                    if not 1 <= len(s) <= 300 or not s.isprintable():
                        raise Refused("that does not look like a %s" % ("key" if kind == "cloud" else "password"))
                    cur["secret"] = s.strip() if kind == "cloud" else s
            elif given.get("secret"):
                try:
                    j = json.loads(str(given["secret"]))
                    mail, pem = str(j["client_email"]), str(j["private_key"])
                    if j.get("type") != "service_account" or not re.fullmatch(r"[a-z0-9.-]{1,100}@[a-z0-9.-]{1,120}\.gserviceaccount\.com", mail):
                        raise ValueError
                    rsa_key(pem)
                except (ValueError, KeyError, TypeError, IndexError):
                    raise Refused("that is not the key file of a Google service account: paste the whole JSON file") from None
                cur.update(mail=mail, pem=pem, kid=_text(j.get("private_key_id"), 80))
            cur["on"] = given.get("on") is True and given.get("forget") is not True
            if cur["on"] and not (cur.get("pem") if sid == "google" else cur.get("secret") and cur.get("url") and (cur.get("user") or cur["kind"] == "cloud")):
                raise Refused("it needs %s first" % ("the key file" if sid == "google" else "an address, a user and a password" if cur.get("kind") != "cloud" else "a key"))
            all_[sid] = cur
            self._write(all_)
            self.token.pop(sid, None)
            self.status[sid].update(at=0, error="")
        self.wake.set()
        return cur

    def public(self):
        """What the settings page may see: no password, no key."""
        s = self.settings()
        u, g, w = s.get("umami") or {}, s.get("google") or {}, s.get("connect") or {}
        return {"umami": dict(self.status["umami"], on=bool(u.get("on")), kind=u.get("kind", "own"), url="" if u.get("kind") == "cloud" else u.get("url", ""),
                              user=u.get("user", ""), pin=u.get("pin", ""), stored=bool(u.get("secret"))),
                "google": dict(self.status["google"], on=bool(g.get("on")), mail=g.get("mail", ""), stored=bool(g.get("pem"))),
                "connect": {"url": w.get("url", ""), "ssh_port": w.get("ssh_port", 2222), "ip": w.get("ip", "")}}

    def on(self, sid):
        return bool((self.settings().get(sid) or {}).get("on"))

    # ── The wire ──────────────────────────────────────────────────────────
    class _Stay(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):      # a password is not carried to another address
            return None

    def _pin(self, url):
        """The fingerprint this address has to show, or "". """
        u = self.settings().get("umami") or {}
        return u.get("pin", "") if u.get("kind") == "own" and u.get("url") and url.startswith(u["url"] + "/") else ""

    def _ask(self, method, url, headers=None, body=None, timeout=30):
        """-> (status, bytes)."""
        pin, more = self._pin(url), []
        if pin:                                   # our own counter: its one certificate, and no other
            class Pinned(http.client.HTTPSConnection):
                def connect(self):
                    super().connect()
                    if not hmac.compare_digest(hashlib.sha256(self.sock.getpeercert(True) or b"").hexdigest(), pin):
                        self.close()              # before a password is sent
                        raise ssl.SSLError("PIN")

            class Handler(urllib.request.HTTPSHandler):
                def https_open(self, req):
                    ctx = ssl.create_default_context()
                    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                    return self.do_open(Pinned, req, context=ctx)
            more = [Handler]
        req = urllib.request.Request(url, data=body, method=method, headers=dict({"User-Agent": linkcheck.UA, "Accept": "application/json"}, **(headers or {})))
        try:
            with urllib.request.build_opener(self._Stay, *more).open(req, timeout=timeout) as r:
                return r.status, r.read((24 if "/replays/" in url else 8) * 1024 * 1024)
        except urllib.error.HTTPError as e:
            return e.code, e.read(65536)
        except (OSError, ValueError) as e:
            why = "it does not show the certificate of the pin" if pin and "PIN" in str(e) else "its certificate is not trusted" if "CERTIFICATE_VERIFY" in str(e) else e.__class__.__name__
            raise Refused("no answer from %s (%s)" % (urllib.parse.urlsplit(url).hostname, why)) from None

    def _json(self, who, method, url, headers=None, body=None):
        code, raw = self.ask(method, url, headers, body)
        try:
            d = json.loads(raw.decode("utf-8", "replace")) if raw.strip() else None
        except (ValueError, RecursionError):
            d = None
        if code in (401, 403):
            why = ""
            if who == "Google" and isinstance(d, dict) and isinstance(d.get("error"), dict):
                why = ": " + _text(d["error"].get("message"), 200)
            raise Refused("%s refuses the account (HTTP %d)%s" % (who, code, why))
        if code >= 500 or code == 429 or 300 <= code < 400:
            raise Refused("%s answered HTTP %d" % (who, code))
        return code, d

    # ── Umami ─────────────────────────────────────────────────────────────
    def _umami(self, path, q=None):
        cur = self.settings().get("umami") or {}
        base = CLOUD if cur.get("kind") == "cloud" else cur["url"] + "/api"
        if cur.get("kind") == "cloud":
            head = {"x-umami-api-key": cur["secret"]}
        else:
            tok, until = self.token.get("umami") or ("", 0)
            if until < time.time():
                code, d = self._json("Umami", "POST", base + "/auth/login", {"Content-Type": "application/json"},
                                     json.dumps({"username": cur["user"], "password": cur["secret"]}).encode())
                tok = str((d or {}).get("token") or "") if isinstance(d, dict) else ""
                if code != 200 or not re.fullmatch(r"[\x21-\x7e]{8,4000}", tok):
                    raise Refused("Umami did not sign the Hive in (HTTP %d)" % code)
                self.token["umami"] = (tok, time.time() + 3000)
            head = {"Authorization": "Bearer " + tok}
        return self._json("Umami", "GET", base + path + ("?" + urllib.parse.urlencode(q) if q else ""), head)

    def box(self):
        """How our own counter is: the VM made by install-stats.sh says so. None for any other Umami."""
        cur = self.settings().get("umami") or {}
        if cur.get("kind") != "own" or not cur.get("pin"):
            return None
        try:
            code, d = self._json("Umami", "GET", cur["url"] + "/box-state.json")
            if code != 200 or not isinstance(d, dict):
                return None
            two = lambda v: [_num(x) for x in v[:2]] if isinstance(v, list) and len(v) == 2 else None      # noqa: E731
            return {"at": _num(d.get("at")), "memory": two(d.get("memory")), "disk": two(d.get("disk")),
                    "parts": [{"name": _text(x.get("name"), 30), "version": _text(x.get("version"), 20), "running": x.get("running") is True}
                              for x in (d.get("parts") or [])[:5] if isinstance(x, dict)]}
        except (Refused, AttributeError, TypeError, ValueError):
            return None

    def own_page(self, domain):
        """Umami's own page with the heatmaps of a site, for whoever has a sign-in there."""
        cur = self.settings().get("umami") or {}
        return "%s/websites/%s/heatmaps" % (cur["url"], self.known[domain]) if cur.get("kind") == "own" and cur.get("url") and domain in self.known else ""

    # ── Recordings (2.18) ─────────────────────────────────────────────────
    # Asked for while somebody looks, and not kept: there is one place that deletes them.
    def replays(self, domain, now, most=50):
        """The newest recordings of a site: when, how long, from where, on what."""
        wid = self.known.get(domain)
        if not wid or not self.on("umami"):
            return []
        code, d = self._umami("/websites/%s/replays" % wid, {"startAt": int(now - 31 * DAY) * 1000, "endAt": int(now + 60) * 1000, "pageSize": most})
        rows = d.get("data") if isinstance(d, dict) else None
        if code != 200 or not isinstance(rows, list):
            raise Refused("Umami: no recordings (HTTP %d)" % code)
        out = []
        for r in rows[:most]:
            if isinstance(r, dict) and RID_RE.match(str(r.get("id") or "")):
                cn = str(r.get("country") or "")
                out.append({"id": r["id"], "at": _when(r.get("startedAt")), "secs": _num(r.get("duration")) // 1000, "cn": cn if re.fullmatch("[A-Z]{2}", cn) else "",
                            "device": DEVICES.get(str(r.get("device") or ""), "other"), "browser": _text(r.get("browser"), 20), "events": _num(r.get("eventCount"))})
        return out

    def replay(self, domain, rid):
        """One recording, made harmless. It is a web page built from what a stranger's browser sent."""
        wid = self.known.get(domain)
        if not wid or not self.on("umami") or not RID_RE.match(rid):
            raise Refused("there is no such recording")
        with self.film:                           # one at a time: a long one is large in memory
            code, d = self._umami("/websites/%s/replays/%s" % (wid, rid))
        ev = d.get("events") if isinstance(d, dict) else None
        if code != 200 or not isinstance(ev, list) or not ev:
            raise Refused("there is no such recording: deleted, or too long to show")
        ev = [e for e in ev if isinstance(e, dict) and isinstance(e.get("type"), int) and isinstance(e.get("timestamp"), (int, float))]
        for e in ev:                              # what follows a ? can be a key to an account
            x = e.get("data") if e["type"] == 4 else (e.get("data") or {}).get("payload") if e["type"] == 5 and isinstance(e.get("data"), dict) else None
            if isinstance(x, dict):
                for k in ("href", "url"):
                    if k in x:
                        x[k] = re.split(r"[?#]", str(x[k]))[0][:500]
        return harmless(ev)

    def umami_sites(self):
        out = {}
        for page in range(1, 21):
            code, d = self._umami("/websites", {"includeTeams": "true", "pageSize": 100, "page": page})
            rows = d.get("data") if isinstance(d, dict) else d
            if code != 200 or not isinstance(rows, list):
                raise Refused("Umami did not list its websites (HTTP %d)" % code)
            for w in rows:
                if isinstance(w, dict) and ID_RE.match(str(w.get("id") or "")) and bare(w.get("domain")):
                    out.setdefault(bare(w["domain"]), str(w["id"]))
            if len(rows) < 100:
                break
        return out

    def umami_site(self, domain, wid, now):
        with self.store.conn() as c:
            have = c.execute("SELECT MAX(day) FROM traffic WHERE domain=? AND source='umami'", (domain,)).fetchone()[0]
            was = c.execute("SELECT body FROM traffic_top WHERE domain=? AND source='umami'", (domain,)).fetchone()
        today = int(now) // DAY
        # Until 2.22 the first question was for a year. Umami answers more than seven months by
        # the month, and a month's visits stood on its first day. So: half a year at a time, and
        # once more from the start where the old numbers are.
        daily = bool(was and '"daily"' in was["body"])
        first = max(today - 365, have - 2) if have and daily else today - 365
        days, a = {}, first
        while a <= today:
            b = min(a + 180, today)
            code, d = self._umami("/websites/%s/pageviews" % wid, {"startAt": a * DAY * 1000, "endAt": min((b + 1) * DAY - 1, int(now)) * 1000, "unit": "day", "timezone": "UTC"})
            if code != 200 or not isinstance(d, dict):
                raise Refused("Umami: no numbers (HTTP %d)" % code)
            for k, i in (("sessions", 0), ("pageviews", 1)):
                for r in d.get(k) or []:
                    x = _day(r.get("x")) if isinstance(r, dict) else None
                    if x is not None and a <= x <= b:
                        days.setdefault(x, [0, 0])[i] = _num(r.get("y"))
            a = b + 1
        if not daily:
            with self.store.lock, self.store.conn() as c:
                c.execute("DELETE FROM traffic WHERE domain=? AND source='umami' AND day>=?", (domain, first))
        month = {"startAt": (today - 29) * DAY * 1000, "endAt": int(now) * 1000}
        _, s = self._umami("/websites/%s/stats" % wid, month)
        s = s if isinstance(s, dict) else {}
        top = {"visitors": _num(s.get("visitors")), "views": _num(s.get("pageviews")), "visits": _num(s.get("visits")), "bounces": _num(s.get("bounces")), "daily": 1}
        for key, types, clean in (("pages", ("path", "url"), _page), ("from", ("referrer",), lambda v: _text(bare(v), 100)),
                                  ("countries", ("country",), lambda v: v if re.fullmatch("[A-Z]{2}", str(v)) else ""), ("devices", ("device",), lambda v: v if re.fullmatch("[a-z ]{1,20}", str(v)) else "")):
            top[key] = []
            for t in types:             # "url" is what Umami 2 called it
                code, rows = self._umami("/websites/%s/metrics" % wid, dict(month, type=t, limit=10))
                if code == 200 and isinstance(rows, list):
                    add = {}
                    for r in rows[:50]:
                        if isinstance(r, dict) and clean(r.get("x")):
                            add[clean(r["x"])] = add.get(clean(r["x"]), 0) + _num(r.get("y"))
                    top[key] = sorted(([a, b] for a, b in add.items()), key=lambda x: -x[1])[:10]
                    break
        self._keep(domain, "umami", now, [(x, v[0], v[1], 0) for x, v in days.items()], top)

    # ── Where visitors are (2.18) ─────────────────────────────────────────
    def place_hour(self, domain, wid, hour):
        """One hour of one site, counted here: who it was is dropped with the answer."""
        got = {}
        for page in range(1, 11):
            code, d = self._umami("/websites/%s/sessions" % wid, {"startAt": hour * 3600000, "endAt": hour * 3600000 + 3599999, "page": page, "pageSize": 500})
            rows = d.get("data") if isinstance(d, dict) else None
            if code != 200 or not isinstance(rows, list):
                raise Refused("Umami: no places (HTTP %d)" % code)
            for x in rows:
                if not isinstance(x, dict):
                    continue
                cn, rg = str(x.get("country") or ""), str(x.get("region") or "")
                cn = cn if re.fullmatch("[A-Z]{2}", cn) else ""
                k = (cn, rg if cn and re.fullmatch(cn + "-[A-Z0-9]{1,3}", rg) else "", DEVICES.get(str(x.get("device") or ""), "other"))
                got[k] = got.get(k, 0) + 1
            if len(rows) < 500:
                break
        with self.store.lock, self.store.conn() as c:
            c.execute("DELETE FROM traffic_place WHERE domain=? AND hour=?", (domain, hour))
            c.executemany("INSERT INTO traffic_place VALUES (?,?,?,?,?,?)", [(domain, hour) + k + (n,) for k, n in got.items()])

    def step_map(self, now=None):
        """This hour and the last one again, and at first what is missing of the last two days."""
        now = int(now or time.time())
        if not self.on("umami") or not self.known:
            return
        with self.busy:
            ours, this, self.map_error = set(self.fleet()), now // 3600, ""
            for domain, wid in sorted(self.known.items()):
                if domain not in ours:
                    continue
                with self.store.conn() as c:
                    last = c.execute("SELECT MAX(hour) FROM traffic_place WHERE domain=?", (domain,)).fetchone()[0] or 0
                try:
                    for hour in range(max(this - 47, min(last, this - 1)), this + 1):
                        self.place_hour(domain, wid, hour)
                except (Refused, AttributeError, KeyError, TypeError, ValueError) as e:
                    self.map_error = str(e)[:200] if isinstance(e, Refused) else "an answer the Hive does not understand"
            with self.store.lock, self.store.conn() as c:
                c.execute("DELETE FROM traffic_place WHERE hour<?", (this - MAP_DAYS * 24,))
            self.map_at = now

    def places(self, c, domains, now, hours):
        """Counts for these domains, newest hour first: [[hour, cn, region, device, n, domain]]."""
        self.map_seen = time.time()
        if time.time() - self.map_at > 60:
            self.wake.set()
        if not domains:
            return []
        return [list(r) for r in c.execute("SELECT hour, cn, region, device, n, domain FROM traffic_place WHERE hour>? AND domain IN (%s) ORDER BY hour DESC, n DESC"
                                           % ",".join("?" * len(domains)), [int(now) // 3600 - hours] + list(domains))]

    # ── Google ────────────────────────────────────────────────────────────
    def _google(self, method, url, body=None):
        tok, until = self.token.get("google") or ("", 0)
        now = int(time.time())
        if until < now:
            cur = self.settings().get("google") or {}
            say = {"alg": "RS256", "typ": "JWT"}
            if cur.get("kid"):
                say["kid"] = cur["kid"]
            msg = ".".join(_b64(json.dumps(x).encode()) for x in (say, {"iss": cur["mail"], "scope": G_SCOPE, "aud": G_TOKEN, "iat": now - 30, "exp": now + 3000}))
            jwt = msg + "." + _b64(rs256(rsa_key(cur["pem"]), msg.encode()))
            # Always Google's own address: the key file names one too, and a file can be made up.
            code, d = self._json("Google", "POST", G_TOKEN, {"Content-Type": "application/x-www-form-urlencoded"},
                                 urllib.parse.urlencode({"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": jwt}).encode())
            tok = str(d.get("access_token") or "") if isinstance(d, dict) else ""
            if code != 200 or not re.fullmatch(r"[\x21-\x7e]{20,4000}", tok):
                raise Refused("Google did not accept the key: %s" % (_text((d or {}).get("error_description"), 160) if isinstance(d, dict) else "HTTP %d" % code))
            self.token["google"] = (tok, now + 3000)
        return self._json("Google", method, url, {"Authorization": "Bearer " + tok, "Content-Type": "application/json"}, json.dumps(body).encode() if body is not None else None)

    def google_sites(self):
        code, d = self._google("GET", G_API)
        if code != 200 or not isinstance(d, dict):
            raise Refused("Google did not list its properties (HTTP %d)" % code)
        return [str(s.get("siteUrl")) for s in d.get("siteEntry") or [] if isinstance(s, dict) and s.get("permissionLevel") != "siteUnverifiedUser"]

    @staticmethod
    def google_match(domain, props):
        """The property for a site -> (property, filter or None). One for the whole
        domain is best; then one for the address; then the parent domain's, narrowed."""
        if "sc-domain:" + domain in props:
            return "sc-domain:" + domain, None
        for p in ("https://www.%s/" % domain, "https://%s/" % domain, "http://www.%s/" % domain, "http://%s/" % domain):
            if p in props:
                return p, None
        parent = "sc-domain:" + linkcheck.registrable(domain)
        return (parent, "://%s/" % domain) if parent in props else (None, None)

    def google_site(self, domain, prop, only, now):
        url = "%s/%s/searchAnalytics/query" % (G_API, urllib.parse.quote(prop, safe=""))
        today = int(now) // DAY
        with self.store.conn() as c:
            have = c.execute("SELECT MAX(day) FROM traffic WHERE domain=? AND source='google'", (domain,)).fetchone()[0]

        def rows(dim, first, limit):
            q = {"startDate": _ymd(first), "endDate": _ymd(today), "dimensions": [dim], "rowLimit": limit}
            if only:
                q["dimensionFilterGroups"] = [{"filters": [{"dimension": "page", "operator": "contains", "expression": only}]}]
            code, d = self._google("POST", url, q)
            if code != 200:
                raise Refused("Google: no numbers for %s (HTTP %d)" % (prop, code))
            return [r for r in (d or {}).get("rows") or [] if isinstance(r, dict) and isinstance(r.get("keys"), list) and r["keys"]]

        def place(r):
            try:
                return round(min(1000.0, max(0.0, float(r.get("position") or 0))), 1)
            except (TypeError, ValueError):
                return 0.0
        days = [(_day(r["keys"][0]), _num(r.get("clicks")), _num(r.get("impressions")), place(r))
                for r in rows("date", max(today - 365, have - 5) if have else today - 365, 1000)]
        top = {"words": [[_text(r["keys"][0], 120), _num(r.get("clicks")), _num(r.get("impressions")), place(r)] for r in rows("query", today - 30, 15)],
               "pages": [[_page(r["keys"][0]), _num(r.get("clicks")), _num(r.get("impressions")), place(r)] for r in rows("page", today - 30, 10)], "property": prop}
        self._keep(domain, "google", now, [d for d in days if d[0] is not None], top)

    # ── What is kept ──────────────────────────────────────────────────────
    def _keep(self, domain, source, now, days, top):
        with self.store.lock, self.store.conn() as c:
            c.executemany("INSERT OR REPLACE INTO traffic VALUES (?,?,?,?,?,?)", [(domain, source, d, a, b, p) for d, a, b, p in days])
            c.execute("INSERT OR REPLACE INTO traffic_top VALUES (?,?,?,?,'')", (domain, source, int(now), json.dumps(top)))
            c.execute("DELETE FROM traffic WHERE day<?", (int(now) // DAY - 800,))

    def fleet(self):
        """The domains of the sites that report here."""
        out = set()
        with self.store.conn() as c:
            for r in c.execute("SELECT r.body FROM reports r JOIN nodes n ON n.name=r.node WHERE n.revoked=0 AND r.received_at="
                               "(SELECT MAX(received_at) FROM reports x WHERE x.node=r.node)"):
                try:
                    d = bare(json.loads(r["body"]).get("domain"))
                except (ValueError, AttributeError):
                    continue
                if HOST_RE.match(d or "-"):
                    out.add(d)
        return sorted(out)

    def step(self, sid, now=None):
        """Everything new from one service. One site that fails does not stop the others."""
        now, st = now or time.time(), self.status[sid]
        if not self.on(sid):
            return
        with self.busy:
            try:
                ours, bad = self.fleet(), []
                if sid == "umami":
                    st["box"] = self.box()
                    known = self.known = self.umami_sites()
                    todo = [(d, (known[d],)) for d in ours if d in known]
                    st["unmatched"] = sorted(d for d in known if d not in ours)[:100]
                else:
                    props = self.google_sites()
                    todo = [(d, m) for d, m in ((d, self.google_match(d, props)) for d in ours) if m[0]]
                    used = {m[0] for _, m in todo}
                    st["unmatched"] = sorted(_text(p, 253) for p in props if p not in used)[:100]
                st["without"] = [d for d in ours if d not in {t[0] for t in todo}]
                for d, args in todo:
                    try:
                        (self.umami_site if sid == "umami" else self.google_site)(d, *args, now)
                    except (Refused, AttributeError, KeyError, TypeError, ValueError) as e:
                        why = str(e) if isinstance(e, Refused) else "an answer the Hive does not understand"
                        bad.append("%s: %s" % (d, why))
                        with self.store.lock, self.store.conn() as c:
                            c.execute("INSERT INTO traffic_top VALUES (?,?,0,'{}',?) ON CONFLICT(domain, source) DO UPDATE SET error=excluded.error", (d, sid, why[:300]))
                st.update(matched=len(todo), error="; ".join(bad)[:400], at=int(now))
            except Refused as e:
                st.update(error=str(e)[:400], at=int(now))
            except (AttributeError, KeyError, TypeError, ValueError):
                st.update(error="an answer the Hive does not understand", at=int(now))

    def run(self):
        while True:
            for sid in ("umami", "google"):
                st = self.status[sid]
                if self.on(sid) and time.time() - st["at"] > (EVERY if not st["error"] else 1800):
                    try:
                        self.step(sid)
                    except Exception as e:  # noqa: BLE001 -- shown on the settings page; the next round tries again
                        st.update(error=e.__class__.__name__, at=int(time.time()))
            watched = time.time() - self.map_seen < 120
            if self.on("umami") and time.time() - self.map_at > (55 if watched else MAP_EVERY):
                try:
                    if not self.known:
                        self.known = self.umami_sites()
                    self.step_map()
                except Exception as e:  # noqa: BLE001 -- the map says so
                    self.map_error, self.map_at = str(e)[:200] if isinstance(e, Refused) else e.__class__.__name__, time.time()
            self.wake.wait(60)
            self.wake.clear()

    # ── What pages show ───────────────────────────────────────────────────
    def period(self, c, domain, d0, d1):
        """Sums from day d0 to d1, and the same number of days before."""
        out, n = {}, d1 - d0 + 1
        for sid in ("umami", "google"):
            def total(a, b):
                r = c.execute("SELECT COUNT(*) n, COALESCE(SUM(a),0) a, COALESCE(SUM(b),0) b, COALESCE(SUM(c*b)/NULLIF(SUM(b),0),0) p FROM traffic "
                              "WHERE domain=? AND source=? AND day>=? AND day<=?", (domain, sid, a, b)).fetchone()
                return [r["a"], r["b"], round(r["p"], 1)] if r["n"] else None
            now = total(d0, d1)
            if now is None:
                continue
            since, last = c.execute("SELECT MIN(day), MAX(day) FROM traffic WHERE domain=? AND source=?", (domain, sid)).fetchone()
            # Google is days behind: 27 days are compared with 27, not with 30.
            out[sid] = {"now": now, "before": total(d0 - n, min(last, d1) - n) if since <= d0 - n else None, "since": since * DAY}
        return out

    def view(self, c, domain, now, days=30):
        """One site: its days, its month, its tops. {} when there is nothing."""
        d1, out = int(now) // DAY, {}
        if not domain:
            return out
        sums = self.period(c, domain, d1 - days + 1, d1)
        for sid in ("umami", "google"):
            t = c.execute("SELECT * FROM traffic_top WHERE domain=? AND source=?", (domain, sid)).fetchone()
            if not t and sid not in sums:
                continue
            line = {r["day"]: [r["a"], r["b"]] for r in c.execute("SELECT day, a, b FROM traffic WHERE domain=? AND source=? AND day>? AND day<=?", (domain, sid, d1 - days, d1))}
            out[sid] = dict(sums.get(sid) or {"now": None}, top=json.loads(t["body"]) if t else {}, at=t["at"] if t else 0, error=t["error"] if t else "",
                            days=[line.get(d) for d in range(d1 - days + 1, d1 + 1)], first=(d1 - days + 1) * DAY)
        return out

    # ── Connect ───────────────────────────────────────────────────────────
    def save_connect(self, given):
        """The bastion, for all sites."""
        with self.lock:
            all_ = self.settings()
            url = self._url(given["url"], "Warpgate") if str(given.get("url") or "").strip() else ""
            ip = str(given.get("ip") or "").strip()
            try:
                ip = str(ipaddress.ip_address(ip)) if ip else ""
            except ValueError:
                raise Refused("Warpgate's inside address: an IP address, such as 10.0.0.5") from None
            all_["connect"] = {"url": url, "ssh_port": self._port(given.get("ssh_port", 2222)), "ip": ip}
            self._write(all_)
            return all_["connect"]

    @staticmethod
    def _port(v):
        try:
            v = int(v)
        except (TypeError, ValueError):
            v = 0
        if not 0 < v < 65536:
            raise Refused("a port is a number from 1 to 65535")
        return v

    def save_node(self, node, given):
        user, host, target = (str(given.get(k) or "").strip() for k in ("user", "host", "target"))
        if user and not SSH_USER_RE.match(user):
            raise Refused("the user: small letters, digits, - and _")
        if user == "root":
            raise Refused("a WASP VM lets nobody in as root: write its own user")
        if host and not HOST_RE.match(host) and not self._v6(host):
            raise Refused("the address: a name or an IP address")
        if target and not TARGET_RE.match(target):
            raise Refused("the name in Warpgate: letters, digits, dots, spaces, - and _")
        row = (node, user, host, self._port(given.get("port", 22)), target)
        with self.store.lock, self.store.conn() as c:
            c.execute("INSERT OR REPLACE INTO connect VALUES (?,?,?,?,?)", row)

    @staticmethod
    def _v6(h):
        try:
            return ipaddress.ip_address(h).version == 6
        except ValueError:
            return False

    def connect(self, c, node, source_ip, me):
        """How to get to one VM, as text. me: who is asking, the name he likely has in Warpgate."""
        r = c.execute("SELECT * FROM connect WHERE node=?", (node,)).fetchone()
        w = self.settings().get("connect") or {}
        src = str(source_ip or "")
        src = src[7:] if src.startswith("::ffff:") else src
        out = {"user": r["user"] if r else "", "host": (r["host"] if r else "") or src, "own_host": r["host"] if r else "", "port": r["port"] if r else 22,
               "target": (r["target"] if r else "") or node, "own_target": r["target"] if r else "", "key": "~/.ssh/" + node, "line": "", "gate": None}
        if out["user"] and out["host"]:
            out["line"] = "ssh -i %s%s %s@%s" % (out["key"], " -p %d" % out["port"] if out["port"] != 22 else "", out["user"], out["host"])
        if w.get("url"):
            host = urllib.parse.urlsplit(w["url"]).hostname
            who = me if re.fullmatch(r"[A-Za-z0-9._-]+", me or "") else "YOUR-NAME"
            t = out["target"]
            # name, ip: for the line of a hosts file, on a computer whose DNS does not know the name (2.20).
            out["gate"] = {"url": w["url"], "name": host, "ip": w.get("ip", ""), "line": "ssh %s -p %d" % (("'%s:%s@%s'" if " " in t else "%s:%s@%s") % (who, t, host), w.get("ssh_port", 2222))}
        return out

    def ssh_config(self, c, rows, me):
        """An ~/.ssh/config for these (node, source_ip, what people call it)."""
        w = self.settings().get("connect") or {}
        out = ["# Made by WASP Hive for %s. Put it at the end of ~/.ssh/config, then: ssh NAME" % _text(me, 40),
               "# It holds no key. Each site has a key of its own, in ~/.ssh, named after it.", ""]
        for node, ip, label in rows:
            x = self.connect(c, node, ip, me)
            if label and label != node:
                out.append("# %s" % _text(label, 60))
            if x["line"]:
                out += ["Host %s" % node, "  HostName %s" % x["host"], "  User %s" % x["user"], "  Port %d" % x["port"],
                        "  IdentityFile %s" % x["key"], "  IdentitiesOnly yes", ""]
            else:
                out += ["# %s: nobody has said yet which user it has (its page, Connect)" % node, ""]
            if x["gate"]:
                out += ["Host %s-gate" % node, "  HostName %s" % urllib.parse.urlsplit(w["url"]).hostname, "  Port %d" % w.get("ssh_port", 2222),
                        '  User "%s:%s"' % (me, x["target"]) if " " in x["target"] else "  User %s:%s" % (me, x["target"]), ""]
        return "\n".join(out)
