"""lookup.py -- look into a domain, an address or a link (Hive 2.13).

Two halves. OUR OWN: what this server can find out by itself, free and without
an account. OTHERS: services with a key of the operator's own. Those are off
until an administrator switches them on, are asked only when somebody presses the
button, and stop at the free amount unless an administrator has said "go on, it
costs". Each question is counted before it is sent, so a crash or a time-out
can only make the count too high.

What leaves this server is the site only: https://example.com/. Not what follows
"?" and "#", no name or password, and (2.16) no path: a link to reset a password
or to a private file has its secret there. Somebody who needs more can choose the
page without what looks private, or the whole path, after a warning. No path is
ever kept, whatever was chosen.
"""
import base64
import calendar
import ipaddress
import json
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import linkcheck

UA = linkcheck.UA
PHISH_URL = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"   # Phishing.Database, MIT
PHISH_MAX = 64 * 1024 * 1024
UUID_RE = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
HOST_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")

# free: how many a "period" cost nothing. price: US dollars for 1,000 beyond them,
# for a service that bills by use; the others have plans and simply refuse, so
# "paid" there is the number your plan allows. Read in December 2026.
SERVICES = {
    "webrisk": {
        "name": "Google Web Risk", "kinds": ("domain", "ip"), "period": "month", "free": 100000, "price": 0.5,
        "says": "Is it on Google's lists of malware, phishing or unwanted software?",
        "key_at": "https://cloud.google.com/web-risk/docs/quickstart", "prices": "https://cloud.google.com/web-risk/pricing",
        "note": "Free up to 100,000 a month for a whole Google billing account, not for each key. Google wants a billing "
                "account with a card before it gives a key."},
    "urlscan": {
        "name": "urlscan.io", "kinds": ("domain", "ip"), "period": "day", "free": 50, "price": 0,
        "says": "Opens the page in a browser of theirs: a picture, where it leads, who hosts it. The scan is private: hidden from the public, not from them.",
        "key_at": "https://urlscan.io/user/signup", "prices": "https://urlscan.io/pricing",
        "note": "Free: 50 private scans a day. There is no bill beyond them: urlscan.io refuses until the next day."},
    "abusech": {
        "name": "abuse.ch", "kinds": ("domain", "ip"), "period": "day", "free": 200, "price": 0,
        "says": "Does it hand out malware (URLhaus) or belong to it (ThreatFox)?",
        "key_at": "https://auth.abuse.ch/", "prices": "https://abuse.ch/terms-of-use/",
        "note": "200 a day is our own limit, to keep to their fair use.",
        "terms": "I use this not for profit, or I have the paid subscription (through Spamhaus)"},
    "abuseipdb": {
        "name": "AbuseIPDB", "kinds": ("ip",), "period": "day", "free": 1000, "price": 0,
        "says": "How often did others report this address, and for what?",
        "key_at": "https://www.abuseipdb.com/register", "prices": "https://www.abuseipdb.com/pricing",
        "note": "Free: 1,000 a day. Beyond them it refuses until the next day."},
    "virustotal": {
        "name": "VirusTotal", "kinds": ("domain", "ip"), "period": "day", "free": 500, "price": 0,
        "says": "How many of its scanners call it bad?",
        "key_at": "https://www.virustotal.com/gui/join-us", "prices": "https://docs.virustotal.com/reference/public-vs-premium-api",
        "note": "Free: 500 a day, 4 a minute.",
        "terms": "I do not use this in a business, or I have the Premium API"},
    "certs": {
        "name": "Cert Spotter", "kinds": ("domain",), "period": "hour", "free": 10, "price": 0, "keyless": True,
        "says": "Which certificates are valid for this domain, and who issued them?",
        "key_at": "https://sslmate.com/ct_search_api/", "prices": "https://sslmate.com/ct_search_api/",
        "note": "Works without a key: 10 an hour, meant for personal use or trying it out. The Hive also looks at your "
                "own sites' domains once a day with it, and says so when somebody new issued a certificate."},
}
MAX_USD = 500     # more than that is a slip of the finger


class Refused(Exception):
    """Said to the person who asked, as it is."""


# ── What was typed ───────────────────────────────────────────────────────────
def unwrap(s):
    """Take a link out of what mail filters put around it, and undo the harmless
    spelling. -> (link, [what was undone])"""
    s, did = (s or "").strip().strip("<>\"'"), []
    t = re.sub(r"^hxxp", "http", s, flags=re.I)
    t = re.sub(r"\[\.\]|\(\.\)|\[dot\]|\(dot\)", ".", t, flags=re.I).replace("[:]", ":").replace("[://]", "://").replace("[at]", "@")
    if t != s:
        s = t
        did.append("made harmless for mail")
    for _ in range(5):
        u = urllib.parse.urlsplit(s) if "://" in s else None
        host = (u.hostname or "").lower() if u else ""
        q = urllib.parse.parse_qs(u.query) if u else {}
        new, how = "", ""
        if host.endswith(".safelinks.protection.outlook.com") and q.get("url"):
            new, how = q["url"][0], "Outlook Safe Links"
        elif host.startswith("urldefense."):
            m = re.search(r"/v3/__(.+?)__;([^!]*)", s)
            if m:
                new, how = _proofpoint3(m.group(1), m.group(2)), "Proofpoint"
            elif "/v2/" in u.path and q.get("u"):
                new, how = urllib.parse.unquote(q["u"][0].replace("-", "%").replace("_", "/")), "Proofpoint"
            elif "/v1/" in u.path and q.get("u"):
                new, how = q["u"][0], "Proofpoint"
        elif host in ("www.google.com", "google.com") and u.path == "/url" and (q.get("q") or q.get("url")):
            new, how = (q.get("q") or q.get("url"))[0], "a Google link"
        elif re.match(r"^https?%3a", s, re.I):
            new, how = urllib.parse.unquote(s), "percent signs"
        elif not u and re.fullmatch(r"aHR0c[A-Za-z0-9+/_-]{6,}={0,2}", s):
            try:
                new = base64.b64decode(s.replace("-", "+").replace("_", "/") + "=" * (-len(s) % 4)).decode("utf-8")
                how = "Base64"
            except (ValueError, UnicodeDecodeError):
                new = ""
        if not new or new == s:
            break
        s = new.strip()
        did.append(how)
    return s, did


def _proofpoint3(link, enc):
    """Version 3 replaces characters by * (one) or **X (a run), kept in Base64 after it."""
    try:
        chars = base64.b64decode(enc.replace("-", "+").replace("_", "/") + "=" * (-len(enc) % 4)).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return link
    runs = {c: i + 2 for i, c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")}
    pos = [0]

    def back(m):
        n = runs.get(m.group(1), 1) if m.group(1) else 1
        out = chars[pos[0]:pos[0] + n]
        pos[0] += n
        return out
    return re.sub(r"\*(?:\*([A-Za-z0-9_-]))?", back, link)


# ── What in a path can be somebody's secret (2.16) ───────────────────────────
SCOPES = ("site", "page", "whole")
BEFORE_SECRET = re.compile(r"reset|passw|token|invit|verif|confirm|activat|subscri|opt-?out|magic|shar(?:e|ing)|secret|sess|auth|recover|"
                           r"one-?time|otp|download|preference|sign-?(?:in|up)|log-?in|key|^(?:s|d|i|r|t|u|dl|file|files|doc|document|account|user|order|invoice)$", re.I)


def private(seg, prev=""):
    """Could this part of a path be a token, a document's number or a person? When in
    doubt, yes: the person who asks can still choose the whole path."""
    seg = urllib.parse.unquote(seg)
    if not seg:
        return False
    if (prev and BEFORE_SECRET.search(prev)) or re.search(r"[@;=:%/\\]|\d{7}", seg) or seg.startswith("eyJ"):
        return True
    if re.search(r"token|secret|passw", seg, re.I) and re.search(r"\d", seg):
        return True
    for w in re.split(r"[^A-Za-z0-9]+", seg):
        low, upp, num = (re.search(x, w) for x in ("[a-z]", "[A-Z]", "[0-9]"))
        if len(w) >= 6 and low and upp and num:
            return True
        if len(w) >= 8 and num and (low or upp) and not re.fullmatch(r"[a-z]+(?:\d{1,2}|(?:19|20)\d\d)|\d{1,2}[a-z]+", w):
            return True
        if len(w) >= 25 or (len(w) >= 16 and len(re.findall(r"[a-z][A-Z]", w)) >= 4):
            return True
    return False


def public_path(path):
    """The path up to the first part that looks private -> (path, whether it was cut)."""
    parts = path.split("/")
    for i, s in enumerate(parts):
        if private(s, urllib.parse.unquote(parts[i - 1]) if i else ""):
            return "/".join(parts[:i]) + "/", True
    return path, False


def target(text, scope="site"):
    """What to look into: {kind, host, domain, undone, dropped (something was cut off),
    site / page / whole (the three things that can be sent), cut (page is not all of
    whole), scope, url (the chosen one of the three), safe (to paste into a mail)}."""
    if scope not in SCOPES:
        raise Refused("choose the site, the page or the whole path")
    s, did = unwrap(str(text or "")[:4000])
    if not s:
        raise Refused("type a domain, an IP address or a link")
    if "@" in s and "://" not in s and "/" not in s:
        s = s.rsplit("@", 1)[1]
        did.append("took the domain of the mail address")
    try:
        bare = ipaddress.ip_address(s.strip("[]"))
        s = "http://[%s]/" % bare if bare.version == 6 else "http://%s/" % bare
        given = False
    except ValueError:
        given = "://" in s
        if not given:
            s = "https://" + s
    try:
        u = urllib.parse.urlsplit(s)
        host, port = (u.hostname or "").rstrip("."), u.port
    except ValueError:
        raise Refused("that is not an address the Hive can read") from None
    if u.scheme not in ("http", "https"):
        raise Refused("only web addresses: http or https")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip:
        if not ip.is_global:
            raise Refused("%s is not a public address: only you can know what it is" % ip)
        kind, host = "ip", str(ip)
    else:
        try:
            host = host.lower().encode("ascii").decode() if host.isascii() else host.lower().encode("idna").decode()
        except UnicodeError:
            host = ""
        if not HOST_RE.match(host):
            raise Refused("that is not a domain, an IP address or a link")
        kind = "domain"
    net = ("[%s]" % host if ":" in host else host) + (":%d" % port if port and port not in (80, 443) else "")
    path = urllib.parse.quote(urllib.parse.unquote(u.path or "/"), safe="/:@!$&'()*+,;=~-._")[:1500]
    root = "%s://%s" % (u.scheme, net)
    short, cut = public_path(path)
    is_ = {"site": root + "/", "page": root + short, "whole": root + path}
    return dict(is_, kind=kind, host=host, domain=linkcheck.registrable(host) if kind == "domain" else "",
                scope=scope, url=is_[scope], link=given and path != "/", cut=cut, undone=did,
                dropped=bool(u.query or u.fragment or u.username or u.password),
                safe=(is_["page"] + ("..." if cut else "")).replace("http", "hxxp", 1).replace(host, host.replace(".", "[.]").replace(":", "[:]"), 1))


# ── How many are left ────────────────────────────────────────────────────────
def periods(kind, now):
    """-> ([keys to count under], when the free ones are back).
    Google's month is one of Pacific time, which is 7 or 8 hours behind: both are
    counted and the fuller one decides, so the turn of the month is never early."""
    if kind == "month":
        keys = ["%s%d" % (time.strftime("%Y-%m/", time.gmtime(now - h * 3600)), h) for h in (7, 8)]
        t = time.gmtime(now - 8 * 3600)
        y, m = (t.tm_year + 1, 1) if t.tm_mon == 12 else (t.tm_year, t.tm_mon + 1)
        return keys, calendar.timegm((y, m, 1, 0, 0, 0)) + 8 * 3600
    if kind == "day":
        return [time.strftime("%Y-%m-%d", time.gmtime(now))], (int(now) // 86400 + 1) * 86400
    return [time.strftime("%Y-%m-%dT%H", time.gmtime(now))], (int(now) // 3600 + 1) * 3600


class Desk:
    """Settings, counts, and the questions themselves."""

    def __init__(self, cfg, store, net=None, ask=None):
        self.cfg, self.store = cfg, store
        self.net = net or linkcheck.Net()
        self.ask = ask or self._ask
        self.file = os.path.join(cfg["DATA_DIR"], "services.json")
        self.phish_file = os.path.join(cfg["DATA_DIR"], "phishing-domains.txt")
        self.set_lock = threading.Lock()
        self.one = threading.BoundedSemaphore(2)      # own lookups fetch pages: two at a time
        self.status = {"phish_at": 0, "phish_n": 0, "phish_error": "", "certs_error": ""}

    @property
    def enabled(self):
        return self.cfg["LINKCHECK"] == "1"

    # ── Settings ──────────────────────────────────────────────────────────
    def settings(self):
        try:
            with open(self.file, encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, ValueError):
            d = {}
        return d if isinstance(d, dict) else {}

    def save(self, sid, given):
        """given: on, paid, max, terms, key (only when a new one was typed), forget."""
        s = SERVICES[sid]
        with self.set_lock:
            all_ = self.settings()
            cur = dict(all_.get(sid) or {})
            key = given.get("key")
            if key:
                if not isinstance(key, str) or not re.fullmatch(r"[\x21-\x7e]{8,300}", key.strip()):
                    raise Refused("that does not look like a key")
                cur["key"] = key.strip()
            if given.get("forget") is True:
                cur.pop("key", None)
            cur["on"], cur["paid"], cur["terms"] = given.get("on") is True, given.get("paid") is True, given.get("terms") is True
            try:
                cur["max"] = max(0, min(int(given.get("max") or 0), MAX_USD if s["price"] else 1000000))
            except (TypeError, ValueError):
                raise Refused("the limit must be a whole number") from None
            if cur["on"] and not cur.get("key") and not s.get("keyless"):
                raise Refused("%s needs a key first" % s["name"])
            if cur["on"] and s.get("terms") and not cur["terms"]:
                raise Refused("tick what their terms ask, or leave it off")
            if cur["paid"] and not cur["max"]:
                raise Refused("say how much it may cost a month" if s["price"] else "say how many your plan allows")
            all_[sid] = cur
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(self.file))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:     # mkstemp: 0600
                    json.dump(all_, fh)
                os.replace(tmp, self.file)
            except BaseException:
                os.unlink(tmp)
                raise
        return cur

    @staticmethod
    def limit(sid, cur):
        s = SERVICES[sid]
        if not cur.get("paid"):
            return s["free"]
        if s["price"]:
            return s["free"] + int(cur.get("max", 0) / s["price"] * 1000)
        return max(s["free"], int(cur.get("max", 0)))

    def used(self, c, sid, now):
        keys, _ = periods(SERVICES[sid]["period"], now)
        return max((r["n"] for r in c.execute("SELECT n FROM lookup_use WHERE service=? AND period IN (%s)"
                                              % ",".join("?" * len(keys)), [sid] + keys)), default=0)

    def states(self, now, admin=False):
        """Every service as the page sees it. The key itself is never sent."""
        out, conf = [], self.settings()
        with self.store.conn() as c:
            for sid, s in SERVICES.items():
                cur = conf.get(sid) or {}
                n, lim, (_, back) = self.used(c, sid, now), self.limit(sid, cur), periods(s["period"], now)
                on = bool(cur.get("on")) and (bool(cur.get("key")) or bool(s.get("keyless")))
                d = {"id": sid, "name": s["name"], "says": s["says"], "kinds": s["kinds"], "period": s["period"], "on": on,
                     "used": n, "limit": lim, "free": s["free"], "open": on and n < lim, "back": back,
                     "paying": bool(s["price"]) and s["free"] <= n < lim}
                if s["price"]:
                    d["cost"] = round(max(0, n - s["free"]) * s["price"] / 1000, 2)
                if admin:
                    d.update(note=s["note"], key_at=s["key_at"], prices=s["prices"], price=s["price"], terms=s.get("terms", ""),
                             agreed=bool(cur.get("terms")), keyless=bool(s.get("keyless")), has_key=bool(cur.get("key")),
                             paid=bool(cur.get("paid")), max=cur.get("max", 0), max_usd=MAX_USD)
                out.append(d)
        return out

    def take(self, sid, now, spare=0):
        """Count one, or refuse. Before the question is sent, in one step."""
        s, cur = SERVICES[sid], self.settings().get(sid) or {}
        if not cur.get("on") or not (cur.get("key") or s.get("keyless")):
            raise Refused("%s is switched off" % s["name"])
        keys, back = periods(s["period"], now)
        with self.store.lock, self.store.conn() as c:
            if self.used(c, sid, now) >= self.limit(sid, cur) - spare:
                raise Refused("%s: this %s's %s are used up%s" % (s["name"], s["period"], format(self.limit(sid, cur), ","),
                                                                 "" if cur.get("paid") else " (the free ones)"))
            for k in keys:
                c.execute("INSERT INTO lookup_use VALUES (?,?,1) ON CONFLICT(service, period) DO UPDATE SET n=n+1", (sid, k))
        return cur.get("key", "")

    def full(self, sid, now):
        """The service itself says it is enough: believe it, not our count."""
        keys, _ = periods(SERVICES[sid]["period"], now)
        lim = self.limit(sid, self.settings().get(sid) or {})
        with self.store.lock, self.store.conn() as c:
            for k in keys:
                c.execute("INSERT INTO lookup_use VALUES (?,?,?) ON CONFLICT(service, period) DO UPDATE SET n=MAX(n, excluded.n)", (sid, k, lim))

    # ── The wire ──────────────────────────────────────────────────────────
    class _Stay(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):      # a key is not carried to another address
            return None

    def _ask(self, method, url, headers=None, body=None, limit=4 * 1024 * 1024, timeout=20):
        """-> (status, bytes, headers). Never raises with the address in the text."""
        req = urllib.request.Request(url, data=body, method=method, headers=dict({"User-Agent": UA}, **(headers or {})))
        try:
            with urllib.request.build_opener(*([self._Stay] if headers else [])).open(req, timeout=timeout) as r:
                return r.status, r.read(limit), dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read(65536), dict(e.headers or {})
        except (OSError, ValueError) as e:
            raise Refused("no answer from %s (%s)" % (urllib.parse.urlsplit(url).hostname, e.__class__.__name__)) from None

    def _json(self, sid, now, method, url, headers=None, body=None):
        code, raw, _ = self.ask(method, url, headers, body)
        name = SERVICES[sid]["name"]
        if code == 429:
            if sid != "virustotal":           # there it can also be the four a minute
                self.full(sid, now)
            raise Refused("%s says: enough for now" % name)
        if code in (401, 403):
            raise Refused("%s does not accept the key (HTTP %d)" % (name, code))
        try:
            d = json.loads(raw.decode("utf-8", "replace")) if raw.strip() else {}
        except ValueError:
            d = None
        return code, d

    # ── Our own ───────────────────────────────────────────────────────────
    def _doh(self, name, typ):
        try:
            code, d = self.net.get_json(self.net.doh["public"] + "?" + urllib.parse.urlencode({"name": name, "type": typ}), "application/dns-json")
        except Exception:  # noqa: BLE001 -- one missing line on a page
            return []
        num = {"A": 1, "NS": 2, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28}[typ]
        if code != 200 or not isinstance(d, dict):
            return []
        got = [str(a.get("data", "")) for a in d.get("Answer") or [] if isinstance(a, dict) and a.get("type") == num]
        return [re.sub(r'"\s*"', "", g).strip('"').rstrip(".")[:400] for g in got][:20]

    def network(self, ip):
        """Whose network an address is in: Team Cymru's table, over DNS."""
        a = ipaddress.ip_address(ip)
        rev = a.reverse_pointer.rsplit(".", 2)[0]
        r = self._doh(rev + (".origin.asn.cymru.com" if a.version == 4 else ".origin6.asn.cymru.com"), "TXT")
        out = {"ip": str(a), "asn": "", "prefix": "", "country": "", "name": "", "ptr": (self._doh(a.reverse_pointer, "PTR") or [""])[0]}
        p = [x.strip() for x in r[0].split("|")] if r else []
        if len(p) >= 3 and re.match(r"^\d+", p[0]):
            asn = p[0].split()[0]
            out.update(asn="AS" + asn, prefix=p[1], country=p[2])
            n = self._doh("AS%s.asn.cymru.com" % asn, "TXT")
            if n:
                out["name"] = n[0].split("|")[-1].strip()[:120]
        return out

    def tor(self, ip):
        a = ipaddress.ip_address(ip)
        if a.version != 4:
            return None
        got = self._doh(".".join(reversed(ip.split("."))) + ".dnsel.torproject.org", "A")
        return any(g.startswith("127.0.0.") for g in got)

    def own(self, t):
        """Everything this server finds by itself."""
        if not self.one.acquire(blocking=False):
            raise Refused("two are being looked into already: try again in a moment")
        try:
            if t["kind"] == "ip":
                return {"at": int(time.time()), "network": [self.network(t["host"])], "tor": self.tor(t["host"])}
            r = linkcheck.check_domain(self.net, t["host"], t["url"])
            lvl, why = linkcheck.verdict(r)
            now = r["at"]
            age = (now - r["registered_at"]) // 86400 if r.get("registered_at") else None
            if age is not None and age < 60 and lvl != "bad":
                lvl, why = "look", why + ["registered only %d days ago: most phishing sites are that young" % age]
            listed = self.phish_match({t["host"]}) if os.path.exists(self.phish_file) else None
            if listed:
                lvl, why = "bad", why + ["on the list of phishing sites that are up now (Phishing.Database)"]
            dom, short = t["domain"], (self._short if t["scope"] == "site" else self._site)
            ips = self._doh(t["host"], "A") + self._doh(t["host"], "AAAA")[:1]
            txt = self._doh(dom, "TXT")
            return {"at": now, "level": lvl, "why": why, "age_days": age, "registered_at": r.get("registered_at", 0),
                    "expires_at": r.get("expires_at", 0), "registrar": r.get("registrar", ""), "rdap": r.get("rdap"),
                    "status": r.get("rdap_status", []), "nameservers": r.get("nameservers", []), "family": r.get("family"),
                    "dns": r.get("dns"), "final_url": short(r.get("final_url", "")), "http": r.get("status", 0),
                    "title": r.get("title", ""), "redirects": [short(x) for x in r.get("redirects", [])], "error": r.get("error", ""),
                    "tls_error": r.get("tls_error", ""), "unverified": dict(r["unverified"], final_url=short(r["unverified"]["final_url"])) if r.get("unverified") else None,
                    "mx": self._doh(dom, "MX"), "spf": [x for x in txt if x.lower().startswith("v=spf1")][:2],
                    "dmarc": [x for x in self._doh("_dmarc." + dom, "TXT") if x.lower().startswith("v=dmarc1")][:2],
                    "network": [self.network(i) for i in ips[:3] if _is_ip(i)], "phish_list": None if listed is None else bool(listed)}
        finally:
            self.one.release()

    @staticmethod
    def _site(u):
        """https://example.com/ of any address; nothing if it is none."""
        try:
            p = urllib.parse.urlsplit(str(u or ""))
            h, port = p.hostname or "", p.port
        except ValueError:
            return ""
        return "%s://%s%s/" % (p.scheme, "[%s]" % h if ":" in h else h, ":%d" % port if port else "") if h else ""

    @classmethod
    def _short(cls, u):
        """The same with its path, up to the first part that looks private."""
        root = cls._site(u)
        return (root[:-1] + (public_path(urllib.parse.urlsplit(str(u)).path or "/")[0]))[:300] if root else ""

    # ── The list of phishing sites: fetched whole, searched here ──────────
    def phish_fetch(self):
        code, raw, _ = self.ask("GET", PHISH_URL, None, None, PHISH_MAX, 120)
        lines = raw.count(b"\n")
        if code != 200 or lines < 1000 or b"<html" in raw[:500].lower() or len(raw) >= PHISH_MAX:
            raise Refused("the list of phishing sites did not arrive whole (HTTP %s, %d lines)" % (code, lines))
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(self.phish_file))
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
        os.replace(tmp, self.phish_file)
        self.status.update(phish_at=int(time.time()), phish_n=lines, phish_error="")

    def phish_match(self, names):
        """Which of these names are on the list. The file is read through, so it costs
        no memory; exact names only: a page on a shared host is not its host."""
        want = {n[4:] if n.startswith("www.") else n for n in names}
        hits = set()
        try:
            with open(self.phish_file, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    n = line.strip().lower()
                    n = n[4:] if n.startswith("www.") else n
                    if n in want:
                        hits.add(n)
        except OSError:
            pass
        return hits

    def phish_fleet(self):
        """The fleet's links against the list, once after each download."""
        with self.store.conn() as c:
            doms = set()
            for r in c.execute("SELECT l.body FROM links_inventory l JOIN nodes n ON n.name=l.node WHERE n.revoked=0"):
                try:
                    doms |= {d["domain"] for d in json.loads(r["body"])}
                except (ValueError, KeyError, TypeError):
                    continue
        hits = self.phish_match(doms) if doms else set()
        with self.store.lock, self.store.conn() as c:
            c.execute("DELETE FROM phish_hits")
            c.executemany("INSERT OR IGNORE INTO phish_hits VALUES (?)", [(d,) for d in doms if (d[4:] if d.startswith("www.") else d) in hits])

    # ── Others ────────────────────────────────────────────────────────────
    def query(self, sid, t, now):
        """One question to one service. What comes back may be anything."""
        try:
            return {"webrisk": self.webrisk, "urlscan": self.urlscan, "abusech": self.abusech, "abuseipdb": self.abuseipdb,
                    "virustotal": self.virustotal, "certs": self.certs}[sid](t, now)
        except (AttributeError, TypeError, KeyError, ValueError):
            raise Refused("%s answered something the Hive does not understand" % SERVICES[sid]["name"]) from None

    def webrisk(self, t, now):
        key = self.take("webrisk", now)
        q = [("threatTypes", x) for x in ("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE")] + [("uri", t["url"])]
        code, d = self._json("webrisk", now, "GET", "https://webrisk.googleapis.com/v1/uris:search?" + urllib.parse.urlencode(q),
                             {"X-Goog-Api-Key": key})
        if code != 200 or not isinstance(d, dict):
            raise Refused("Google answered HTTP %s" % code)
        kinds = [str(x) for x in (d.get("threat") or {}).get("threatTypes") or []][:5]
        words = {"MALWARE": "malware", "SOCIAL_ENGINEERING": "phishing", "UNWANTED_SOFTWARE": "unwanted software"}
        return {"bad": bool(kinds), "line": "On Google's list: " + ", ".join(words.get(k, k.lower()[:40]) for k in kinds) if kinds
                else "Not on Google's lists"}

    def urlscan(self, t, now):
        key = self.take("urlscan", now)
        body = json.dumps({"url": t["url"], "visibility": "private"}).encode()
        code, d = self._json("urlscan", now, "POST", "https://urlscan.io/api/v1/scan", {"API-Key": key, "Content-Type": "application/json"}, body)
        uid = str((d or {}).get("uuid", ""))
        if code != 200 or not UUID_RE.match(uid):
            why = str((d or {}).get("description") or (d or {}).get("message") or "")[:160]
            raise Refused("urlscan.io did not take it: %s" % (why or "HTTP %s" % code))
        if str(d.get("visibility", "private")) != "private":
            return {"bad": False, "uuid": uid, "wait": True, "line": "urlscan.io is opening the page. Note: it made this scan %s" % str(d["visibility"])[:20]}
        return {"bad": False, "uuid": uid, "wait": True, "line": "urlscan.io is opening the page"}

    def urlscan_result(self, uid):
        """-> the finished answer, or None while it is not there."""
        key = (self.settings().get("urlscan") or {}).get("key", "")
        code, raw, _ = self.ask("GET", "https://urlscan.io/api/v1/result/%s/" % uid, {"API-Key": key}, None, 24 * 1024 * 1024, 30)
        if code == 404:
            return None
        try:
            d = json.loads(raw.decode("utf-8", "replace")) if code == 200 else {}
        except ValueError:
            d = {}
        if not d:
            return {"bad": False, "line": "urlscan.io could not open the page" if code in (200, 400, 410) else "urlscan.io answered HTTP %s" % code}
        g = lambda o, *ks: g(o.get(ks[0]) if isinstance(o, dict) else None, *ks[1:]) if ks else o     # noqa: E731
        s = lambda v, n=200: str(v if v is not None else "")[:n]      # noqa: E731
        v, brands = g(d, "verdicts", "overall") or {}, []
        for b in (v.get("brands") or [])[:4]:
            brands.append(s(b.get("name") if isinstance(b, dict) else b, 40))
        bad = v.get("malicious") is True
        return {"bad": bad, "uuid": uid, "shot": True,
                "line": "Called malicious by urlscan.io" + (", dressed up as " + ", ".join(brands) if brands else "") if bad else "Nothing malicious seen by urlscan.io",
                "facts": [["Ended at", self._site(g(d, "page", "url"))], ["Title", s(g(d, "page", "title"))],
                          ["Server", " ".join(x for x in (s(g(d, "page", "ip"), 45), s(g(d, "page", "asnname"), 80), s(g(d, "page", "country"), 3)) if x)],
                          ["It talked to", "%s addresses in %s countries" % (s(len(g(d, "lists", "ips") or []), 6), s(len(g(d, "lists", "countries") or []), 6))]]}

    def urlscan_shot(self, uid):
        key = (self.settings().get("urlscan") or {}).get("key", "")
        code, raw, _ = self.ask("GET", "https://urlscan.io/screenshots/%s.png" % uid, {"API-Key": key}, None, 6 * 1024 * 1024, 30)
        return raw if code == 200 and raw.startswith(b"\x89PNG\r\n\x1a\n") else None

    def abusech(self, t, now):
        key = self.take("abusech", now)
        h = {"Auth-Key": key}
        code, u = self._json("abusech", now, "POST", "https://urlhaus-api.abuse.ch/v1/host/", h, urllib.parse.urlencode({"host": t["host"]}).encode())
        if code != 200 or not isinstance(u, dict):
            raise Refused("abuse.ch answered HTTP %s" % code)
        _, f = self._json("abusech", now, "POST", "https://threatfox-api.abuse.ch/api/v1/", dict(h, **{"Content-Type": "application/json"}),
                          json.dumps({"query": "search_ioc", "search_term": t["host"], "exact_match": True}).encode())
        urls = [x for x in u.get("urls") or [] if isinstance(x, dict)] if u.get("query_status") == "ok" else []
        live = sum(1 for x in urls if x.get("url_status") == "online")
        iocs = [x for x in f.get("data") or [] if isinstance(x, dict)] if isinstance(f, dict) and f.get("query_status") == "ok" and isinstance(f.get("data"), list) else []
        fams = sorted({str(x.get("malware_printable") or "")[:40] for x in iocs} - {""})[:4]
        facts = []
        if urls:
            facts.append(["URLhaus", "%s malware addresses known here, %d in use now, first seen %s" % (str(u.get("url_count") or len(urls))[:8], live, str(u.get("firstseen") or "?")[:10])])
        if iocs:
            facts.append(["ThreatFox", ", ".join(fams) or "listed"])
        return {"bad": bool(urls or iocs), "line": "Known to abuse.ch for malware" if facts else "Not known to abuse.ch", "facts": facts}

    def abuseipdb(self, t, now):
        key = self.take("abuseipdb", now)
        code, d = self._json("abuseipdb", now, "GET", "https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode({"ipAddress": t["host"], "maxAgeInDays": 90}),
                             {"Key": key, "Accept": "application/json"})
        r = d.get("data") if isinstance(d, dict) else None
        if code != 200 or not isinstance(r, dict):
            raise Refused("AbuseIPDB answered HTTP %s" % code)
        n, score = _int(r.get("totalReports")), _int(r.get("abuseConfidenceScore"))
        return {"bad": score >= 50, "line": "Reported %d times in 90 days; AbuseIPDB is %d%% sure it is abusive" % (n, score) if n else "Nobody reported it in 90 days",
                "facts": [["Provider", str(r.get("isp") or "")[:100]], ["Used as", str(r.get("usageType") or "")[:80]], ["Its domain", str(r.get("domain") or "")[:100]]]}

    def virustotal(self, t, now):
        key = self.take("virustotal", now)
        what = "ip_addresses" if t["kind"] == "ip" else "domains"
        code, d = self._json("virustotal", now, "GET", "https://www.virustotal.com/api/v3/%s/%s" % (what, urllib.parse.quote(t["host"])), {"x-apikey": key})
        if code == 404:
            return {"bad": False, "line": "VirusTotal does not know it"}
        try:
            st = d["data"]["attributes"]["last_analysis_stats"]
            bad, sus, total = _int(st.get("malicious")), _int(st.get("suspicious")), sum(_int(x) for x in st.values())
        except (KeyError, TypeError, AttributeError):
            raise Refused("VirusTotal answered HTTP %s" % code) from None
        return {"bad": bad >= 3, "line": "%d of %d scanners call it bad" % (bad, total) + (", %d more suspicious" % sus if sus else "") + (
            ". One or two alone are often wrong" if 0 < bad < 3 else "")}

    def certs(self, t, now):
        names, issuers, soonest, n = set(), {}, "", 0
        for c in self._certs_page(t["domain"], "", now)[0]:
            n += 1
            names |= set(c["names"])
            issuers[c["by"]] = issuers.get(c["by"], 0) + 1
            soonest = max(soonest, c["from"])
        if not n:
            return {"bad": False, "line": "No valid certificate in the public logs"}
        top = sorted(issuers.items(), key=lambda x: -x[1])[:6]
        return {"bad": False, "line": "%d valid certificates for %s" % (n, t["domain"]),
                "facts": [["Issued by", ", ".join("%s (%d)" % x for x in top)], ["Newest", soonest[:10]],
                          ["Names", ", ".join(sorted(names)[:30]) + (" and %d more" % (len(names) - 30) if len(names) > 30 else "")]]}

    def _certs_page(self, domain, after, now, spare=0):
        key = self.take("certs", now, spare)
        q = [("domain", domain), ("include_subdomains", "true"), ("expand", "dns_names"), ("expand", "issuer")] + ([("after", after)] if after else [])
        code, d = self._json("certs", now, "GET", "https://api.certspotter.com/v1/issuances?" + urllib.parse.urlencode(q),
                             {"Authorization": "Bearer " + key} if key else None)
        if code != 200 or not isinstance(d, list):
            raise Refused("Cert Spotter answered HTTP %s" % code)
        out = []
        for x in d:
            if isinstance(x, dict):
                i = x.get("issuer") if isinstance(x.get("issuer"), dict) else {}
                out.append({"by": str(i.get("friendly_name") or i.get("name") or "unknown")[:80], "from": str(x.get("not_before") or "")[:25],
                            "names": [str(y)[:253] for y in x.get("dns_names") or []][:100]})
        return out, (str(d[-1].get("id", ""))[:40] if d and isinstance(d[-1], dict) else after)

    # ── Our own sites' certificates ───────────────────────────────────────
    def certs_step(self, now=None):
        """One of our domains, the one looked at longest ago. After the first round
        a new ISSUER is news: somebody else got a certificate for the name."""
        now = now or time.time()
        if not (self.settings().get("certs") or {}).get("on"):
            return None
        with self.store.conn() as c:
            doms = set()
            for r in c.execute("SELECT r.body FROM reports r JOIN nodes n ON n.name=r.node WHERE n.revoked=0 AND r.received_at="
                               "(SELECT MAX(received_at) FROM reports x WHERE x.node=r.node)"):
                try:
                    d = str(json.loads(r["body"]).get("domain") or "").lower()
                except (ValueError, AttributeError):
                    continue
                if HOST_RE.match(d):
                    doms.add(linkcheck.registrable(d))
            have = {r["domain"]: r for r in c.execute("SELECT * FROM certs")}
        due = [d for d in doms if d not in have or now - have[d]["at"] >= (82800 if have[d]["ready"] else 0)]
        if not due:
            return None
        dom = min(due, key=lambda d: (have[d]["at"] if d in have else 0, d))
        row = have.get(dom)
        seen = json.loads(row["issuers"]) if row else {}
        page, last = self._certs_page(dom, row["after"] if row else "", now, spare=4)     # four an hour stay for people
        ready = bool(row and row["ready"])
        for x in page:
            if x["by"] not in seen:
                seen[x["by"]] = {"at": int(now), "new": ready, "names": x["names"][:5]}
        with self.store.lock, self.store.conn() as c:
            c.execute("INSERT OR REPLACE INTO certs VALUES (?,?,?,?,?)", (dom, int(now), last, 1 if ready or not page else 0, json.dumps(seen)))
        return dom

    def certs_view(self, c, domains, now):
        """New issuers of the last 30 days for these domains."""
        out = {"on": bool((self.settings().get("certs") or {}).get("on")), "looked": 0, "news": []}
        want = {linkcheck.registrable(d) for d in domains if d}
        for r in c.execute("SELECT * FROM certs"):
            if r["domain"] not in want:
                continue
            out["looked"] += 1
            for by, i in json.loads(r["issuers"]).items():
                if i.get("new") and now - i["at"] < 30 * 86400:
                    out["news"].append({"domain": r["domain"], "by": by, "at": i["at"], "names": i.get("names", [])})
        return out

    def run(self):
        """Once a day the list; every ten minutes one of our domains' certificates."""
        while True:
            now = time.time()
            try:
                at = os.path.getmtime(self.phish_file)
            except OSError:
                at = 0
            self.status["phish_at"] = int(at)
            if now - at > 86400 and now - self.status.get("phish_try", 0) > 7200:
                self.status["phish_try"] = now
                try:
                    self.phish_fetch()
                    self.phish_fleet()
                except Exception as e:  # noqa: BLE001 -- shown on the page; yesterday's list stays
                    self.status["phish_error"] = str(e)[:200]
            try:
                self.certs_step(now)
                self.status["certs_error"] = ""
            except Exception as e:  # noqa: BLE001
                self.status["certs_error"] = str(e)[:200]
            time.sleep(600)


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _int(v):
    try:
        return max(0, int(v))
    except (TypeError, ValueError):
        return 0
