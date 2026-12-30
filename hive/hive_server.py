#!/usr/bin/env python3
"""
WASP Hive — a read-only fleet console for WASP VMs.

IT WATCHES. WASP VMs push signed-in reports here (wasp-hive-report.sh); this
server never connects to them and holds no credential that could. Since 2.0 it
also keeps themes and plugins that a VM may come and fetch, when somebody on
that VM asks; the VM trusts the operator's signature on them, not this server
(library.py). Its outbound
connections are optional and read-only: a Wazuh manager's API, to show agent
status, file-integrity events and SCA (CIS benchmark) results beside WASP's own
data; and, with LINKCHECK=1 (10.34), the public sites the fleet's pages link
to, to see where those links lead now (linkcheck.py says how, and what it will
not fetch).

Python standard library only. A console that sees the whole fleet's weak spots
should not also pull a dependency tree from a package registry at install time.

    hive_server.py [--config /etc/wasp-hive/hive.conf]

Everything an operator changes -- enrolling a VM, revoking one, adding a user --
is done with hive_admin.py on this VM's console or over SSH. The web interface
can write one thing, a package for the library, and asks for a fresh
authenticator code each time.
"""
import base64
import contextlib
import fnmatch
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
import re
import secrets
import socketserver
import sqlite3
import ssl
import struct
import sys
import threading
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import library  # noqa: E402 -- beside this file, standard library only
import linkcheck
import lookup  # noqa: E402
import traffic  # noqa: E402
DEFAULTS = {
    "LISTEN_ADDR": "0.0.0.0",
    "LISTEN_PORT": "8443",
    "DATA_DIR": "/var/lib/wasp-hive",
    "CERT": "/etc/wasp-hive/hive.crt",
    "KEY": "/etc/wasp-hive/hive.key",
    "STATIC_DIR": os.path.join(HERE, "static"),
    "COMPLIANCE": os.path.join(HERE, "compliance.json"),
    "STALE_MINUTES": "45",
    "RETENTION_DAYS": "365",
    # 2.10: a report every 15 minutes is worth keeping for days, not for a year.
    # After this many days one an hour stays, then one a day: always the worst.
    "REPORTS_ALL_DAYS": "7",
    "REPORTS_HOURLY_DAYS": "30",
    "SESSION_HOURS": "8",
    "MAX_REPORT_BYTES": "524288",
    "DASHBOARD_CIDRS": "",         # empty = anywhere the firewall allows
    "INGEST_CIDRS": "",
    "WAZUH_URL": "",               # e.g. https://wazuh.example:55000
    "WAZUH_USER": "",
    "WAZUH_PASSWORD_FILE": "",
    "WAZUH_CERT_SHA256": "",       # pin the manager's certificate
    "WAZUH_POLL_MINUTES": "10",
    "WAZUH_HIDE": "",              # agents not shown here, by name, commas; * works: glpi-*
    "WAZUH_HIDE_GROUPS": "",       # rule groups not shown or counted here, commas: glpi
    # 10.34: check where the fleet's links to other sites lead (linkcheck.py).
    # Off unless set: it is this server's first connection to the internet at
    # large, and that is the operator's decision. docs/HIVE.md.
    "LINKCHECK": "0",
    "LINKCHECK_DAYS": "7",          # each domain looked at again after this long
    "LINKCHECK_PER_HOUR": "60",     # at most this many domains an hour, fleet-wide
    # 2.0: the attack map. Where your servers are: latitude, longitude, a name.
    "HOME": "",
    # 2.10: more than one location. Each is "latitude,longitude,name: which VMs",
    # apart by ";". Which VMs: node names, * works, or the network they report from.
    "PLACES": "",
    "ATTACK_DAYS": "365",
    # 2.5: what one VM may make the Hive store. A site that was broken into has
    # its token, and could otherwise fill this disk and stop every report.
    "NODE_REPORT_MB_PER_DAY": "10",      # a normal VM: under 2
    "NODE_ATTACKS_PER_DAY": "20000",     # new ones; one already kept does not count
    "NODE_ATTACKS_KEPT": "250000",
    # 2.0: the library of themes and plugins. 0 turns it off.
    "LIBRARY": "1",
    "LIBRARY_PUBKEY": "",           # minisign public key, to show whether a signature is good
    "LIBRARY_MAX_MB": "200",        # one package
    "LIBRARY_TOTAL_MB": "3000",     # all of them
    "WAZUH_DASHBOARD": "",          # a link to the SIEM's own pages, shown on the Wazuh page
}

NODE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


# ── Configuration ────────────────────────────────────────────────────────────
def load_config(path):
    """KEY=value lines. Parsed, never executed."""
    cfg = dict(DEFAULTS)
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                if k in DEFAULTS:
                    cfg[k] = v.strip().strip('"').strip("'")
    return cfg


# ── Storage ──────────────────────────────────────────────────────────────────
SCHEMA = """
CREATE TABLE IF NOT EXISTS nodes (
  name TEXT PRIMARY KEY, token_hash TEXT NOT NULL, client TEXT DEFAULT '',
  created INTEGER NOT NULL, revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS reports (
  node TEXT NOT NULL, received_at INTEGER NOT NULL, sent_at INTEGER,
  source_ip TEXT, body TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS reports_node_time ON reports(node, received_at);
CREATE TABLE IF NOT EXISTS users (
  name TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, totp_secret TEXT NOT NULL,
  totp_last_step INTEGER DEFAULT 0, created INTEGER NOT NULL, disabled INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions (
  id_hash TEXT PRIMARY KEY, user TEXT NOT NULL, created INTEGER NOT NULL,
  expires INTEGER NOT NULL, ip TEXT);
CREATE TABLE IF NOT EXISTS accounts (
  name TEXT PRIMARY KEY, role TEXT NOT NULL DEFAULT 'viewer', setup_hash TEXT DEFAULT '',
  setup_until INTEGER DEFAULT 0, needs TEXT DEFAULT '', pending_totp TEXT DEFAULT '', last_login INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS days (
  node TEXT NOT NULL, day INTEGER NOT NULL, worst INTEGER NOT NULL, n INTEGER NOT NULL,
  crit INTEGER NOT NULL, high INTEGER NOT NULL, malware INTEGER NOT NULL, PRIMARY KEY (node, day));
CREATE TABLE IF NOT EXISTS audit (
  at INTEGER NOT NULL, actor TEXT, action TEXT, detail TEXT, ip TEXT);
CREATE TABLE IF NOT EXISTS wazuh (
  node TEXT PRIMARY KEY, at INTEGER NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outside (          -- 2.12: the site as an outside checker sees it
  node TEXT PRIMARY KEY, received_at INTEGER NOT NULL, body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS lookups (          -- 2.13: what was found about an address
  host TEXT NOT NULL, service TEXT NOT NULL, at INTEGER NOT NULL, by TEXT, url TEXT, body TEXT NOT NULL,
  PRIMARY KEY (host, service));
CREATE TABLE IF NOT EXISTS lookup_use (
  service TEXT NOT NULL, period TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (service, period));
CREATE TABLE IF NOT EXISTS node_names (       -- 2.14: what people call a site here
  node TEXT PRIMARY KEY, label TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS phish_hits (domain TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS certs (
  domain TEXT PRIMARY KEY, at INTEGER NOT NULL, after TEXT, ready INTEGER NOT NULL, issuers TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS links_inventory (
  node TEXT PRIMARY KEY, at INTEGER NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS linkcheck (
  domain TEXT PRIMARY KEY, checked_at INTEGER NOT NULL, first_at INTEGER NOT NULL,
  baseline TEXT, last TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS attacks (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL, at INTEGER NOT NULL, node TEXT NOT NULL,
  ip TEXT, cn TEXT, lat REAL, lon REAL, net TEXT, what TEXT, site TEXT, hits INTEGER, blocked INTEGER);
CREATE INDEX IF NOT EXISTS attacks_at ON attacks(at);
CREATE INDEX IF NOT EXISTS attacks_node ON attacks(node);
CREATE TABLE IF NOT EXISTS intake (
  node TEXT NOT NULL, day INTEGER NOT NULL, what TEXT NOT NULL, n INTEGER NOT NULL,
  full INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (node, day, what));
CREATE TABLE IF NOT EXISTS blocks (
  node TEXT PRIMARY KEY, at INTEGER NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS library (
  sha TEXT PRIMARY KEY, kind TEXT, slug TEXT, name TEXT, version TEXT, size INTEGER, files INTEGER,
  at INTEGER, by TEXT, nodes TEXT, sig TEXT, sig_state TEXT, notes TEXT);
CREATE TABLE IF NOT EXISTS library_log (
  at INTEGER NOT NULL, node TEXT, sha TEXT);
"""


class Store:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with self.conn() as c:
            # Before 2.2 every user could do everything, and every user was made on
            # the console: they become administrators, once. Whoever has no row
            # after that is a viewer.
            old = not c.execute("SELECT 1 FROM sqlite_master WHERE name='accounts'").fetchone()
            c.executescript(SCHEMA)
            if old:
                c.execute("INSERT OR IGNORE INTO accounts (name, role) SELECT name, 'admin' FROM users")
            if "clients" not in [r["name"] for r in c.execute("PRAGMA table_info(accounts)")]:     # 2.11
                c.execute("ALTER TABLE accounts ADD COLUMN clients TEXT DEFAULT ''")
            # 2.13 to 2.15 kept the path of a link that was looked up, and a path can
            # hold a secret (2.16). Those answers go, and the list of what happened
            # keeps the site only. Overwritten in the file, not only marked as free.
            c.execute("PRAGMA secure_delete=ON")
            c.execute("DELETE FROM lookups WHERE url NOT LIKE '%/' OR length(url)-length(replace(url,'/',''))<>3")
            for r in c.execute("SELECT rowid, detail FROM audit WHERE action='lookup'").fetchall():
                cut = re.sub(r"(https?://[^/\s]+/)\S.*", r"\1", r["detail"] or "", flags=re.S)
                if cut != r["detail"]:
                    c.execute("UPDATE audit SET detail=? WHERE rowid=?", (cut, r["rowid"]))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    @contextlib.contextmanager
    def conn(self):
        """Commit on success, roll back on error, and always close: sqlite3's
        own context manager commits but leaves the connection open, which in
        a long-running server is a file descriptor per request."""
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        try:
            yield c
            c.commit()
        except BaseException:
            c.rollback()
            raise
        finally:
            c.close()

    def audit(self, actor, action, detail="", ip=""):
        with self.lock, self.conn() as c:
            c.execute("INSERT INTO audit VALUES (?,?,?,?,?)",
                      (int(time.time()), actor, action, detail[:500], ip))


def sha256_hex(s):
    return hashlib.sha256(s.encode()).hexdigest()


# ── Passwords and TOTP ───────────────────────────────────────────────────────
PBKDF2_ITERS = 600000


def hash_password(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, PBKDF2_ITERS)
    return "pbkdf2_sha256$%d$%s$%s" % (PBKDF2_ITERS, base64.b64encode(salt).decode(),
                                       base64.b64encode(dk).decode())


DUMMY_HASH = "pbkdf2_sha256$%d$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" % PBKDF2_ITERS


def check_password(pw, stored):
    try:
        algo, iters, salt, dk = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        got = hashlib.pbkdf2_hmac("sha256", pw.encode(), base64.b64decode(salt), int(iters))
        return hmac.compare_digest(got, base64.b64decode(dk))
    except (ValueError, TypeError):
        return False


def totp_at(secret_b32, step):
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000
    return "%06d" % code


def totp_verify(secret_b32, code, last_step, now=None):
    """Returns the matching time step, or None. A step at or before the last
    one accepted is refused, so a code seen over a shoulder cannot be replayed
    inside its 30 seconds."""
    if not secret_b32 or not re.fullmatch(r"\d{6}", code or ""):
        return None         # no authenticator set up: no code is right
    step = int((now or time.time()) // 30)
    for s in (step - 1, step, step + 1):
        if s > last_step and hmac.compare_digest(totp_at(secret_b32, s), code):
            return s
    return None


# ── Accounts (2.2) ───────────────────────────────────────────────────────────
# An administrator never sets or sees anybody's password or authenticator. He
# gets a setup code to pass on, once; its owner uses it, once, to set what is
# missing. What a reset takes away is gone at once, and the factor that was not
# reset is still asked for, so the code alone is not enough to take an account.
USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
ROLES = ("admin", "viewer", "client")    # client (2.11): only the clients named for him
SETUP_HOURS = 72
SETUP_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"     # nothing that looks like something else
PW_MIN, PW_MAX = 12, 256


def setup_norm(code):
    return re.sub(r"[^A-Z0-9]", "", str(code).upper())[:64]


def issue_setup(c, name, needs):
    """Take away what is being reset, sign the user out everywhere, and return
    the setup code. Only its hash is kept."""
    raw = "".join(secrets.choice(SETUP_ALPHABET) for _ in range(20))
    until = int(time.time()) + SETUP_HOURS * 3600
    if "password" in needs:
        c.execute("UPDATE users SET pw_hash='' WHERE name=?", (name,))
    if "totp" in needs:
        c.execute("UPDATE users SET totp_secret='', totp_last_step=0 WHERE name=?", (name,))
    c.execute("INSERT OR IGNORE INTO accounts (name) VALUES (?)", (name,))
    # A second reset before the first was used adds to it.
    old = c.execute("SELECT needs FROM accounts WHERE name=?", (name,)).fetchone()["needs"]
    both = [n for n in ("password", "totp") if n in needs or n in old.split(",")]
    c.execute("UPDATE accounts SET setup_hash=?, setup_until=?, needs=?, pending_totp='' WHERE name=?",
              (sha256_hex(raw), until, ",".join(both), name))
    c.execute("DELETE FROM sessions WHERE user=?", (name,))
    return "-".join(raw[i:i + 5] for i in range(0, 20, 5)), until


def count_day(c, node, at, rep):
    """One line a site a day (2.11): its worst state, how many reports, and the
    flaws in the last one. A monthly report reads these, not thousands of reports,
    and they stay as they were when the reports themselves are thinned."""
    s = summarise(rep, at, at, 1)
    c.execute("INSERT INTO days VALUES (?,?,?,1,?,?,?) ON CONFLICT(node, day) DO UPDATE SET worst=MIN(worst, excluded.worst), "
              "n=n+1, crit=excluded.crit, high=excluded.high, malware=MAX(malware, excluded.malware)",
              (node, at // 86400, {"critical": 0, "warning": 1}.get(s["state"], 2), s["vulns"]["CRITICAL"], s["vulns"]["HIGH"],
               s["malware"]["CRITICAL"]))


def client_list(v):
    """The clients an account may see, as kept in it. Anything odd: none."""
    try:
        v = json.loads(v or "[]")
    except (ValueError, TypeError):
        v = []
    return [x for x in v if isinstance(x, str) and x][:500] if isinstance(v, list) else []


def add_user(c, name, role):
    c.execute("INSERT INTO users VALUES (?,'','',0,?,0)", (name, int(time.time())))
    c.execute("INSERT OR REPLACE INTO accounts (name, role) VALUES (?,?)", (name, role))


def totp_uri(name, secret):
    return "otpauth://totp/WASP%%20Hive:%s?secret=%s&issuer=WASP%%20Hive&digits=6&period=30" % (name, secret)


def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def qr_rows(text):
    """The QR code as rows of 0 and 1, for the page to draw. Without qrencode
    the page shows the key to type."""
    import subprocess
    try:
        # On stdin: an argument would be in the process list.
        q = subprocess.run(["qrencode", "-t", "ASCII", "-m", "0"], input=text.encode(), capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    rows = [ln for ln in q.stdout.decode("ascii", "replace").split("\n") if ln.strip()]
    if q.returncode or not rows:
        return None
    n = len(rows)
    out = ["".join("1" if ln[i:i + 1] == "#" else "0" for i in range(0, 2 * n, 2)) for ln in rows]
    return out if 21 <= n <= 177 else None


# ── Compliance ───────────────────────────────────────────────────────────────
def _get(d, path):
    cur = d
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def eval_check(check, report, now):
    """One evidence check against one report -> (ok: bool|None, observed: str).
    None means the report does not carry the evidence (an older WASP)."""
    op = check["op"]
    if op in ("all", "any"):
        results = [eval_check(c, report, now) for c in check["checks"]]
        oks = [r[0] for r in results]
        if None in oks:
            return None, "evidence missing"
        ok = all(oks) if op == "all" else any(oks)
        return ok, "; ".join(r[1] for r in results)
    val = _get(report, check["field"])
    if val is None:
        return None, "not reported"
    shown = ("yes" if val else "no") if isinstance(val, bool) else str(val)
    if op == "eq":
        return val == check["value"], shown
    if op == "in":
        return val in check["value"], shown
    if op == "lte":
        return isinstance(val, (int, float)) and val <= check["value"], str(val)
    if op == "fresh_hours":
        if not isinstance(val, (int, float)) or val <= 0:
            return False, "never"
        age = (now - val) / 3600.0
        return age <= check["value"], "%.0fh ago" % age
    if op == "none_with":
        if not isinstance(val, list):
            return None, "not reported"
        bad = [x for x in val if isinstance(x, dict) and x.get(check["key"]) in check["value"]]
        return not bad, "%d matching" % len(bad)
    if op == "empty":
        return (not val), "%d" % len(val) if isinstance(val, list) else str(val)
    raise ValueError("unknown op " + op)


def evaluate(compliance, report, now):
    """Every framework, every control -> status. Statuses:
       pass / partial / fail  -- WASP evidence decides
       unknown                -- the report lacks the evidence
       operator               -- outside a VM: the MSP's process or another system
       exempt                 -- does not apply to a WASP VM, with the reason"""
    checks = compliance["checks"]
    out = {}
    for fw in compliance["frameworks"]:
        rows, tally = [], {"pass": 0, "partial": 0, "fail": 0, "unknown": 0, "operator": 0, "exempt": 0}
        for ctl in fw["controls"]:
            row = {"id": ctl["id"], "title": ctl["title"], "evidence": []}
            if ctl.get("status") in ("operator", "exempt"):
                row["status"] = ctl["status"]
                row["reason"] = ctl.get("reason", "")
            else:
                oks = []
                for cid in ctl.get("checks", []):
                    ok, observed = eval_check(checks[cid], report, now)
                    oks.append(ok)
                    row["evidence"].append({"check": cid, "title": checks[cid]["title"],
                                            "ok": ok, "observed": observed})
                if not oks or None in oks:
                    row["status"] = "unknown"
                elif all(oks):
                    row["status"] = "pass"
                elif any(oks):
                    row["status"] = "partial"
                else:
                    row["status"] = "fail"
                if ctl.get("note"):
                    row["note"] = ctl["note"]
            tally[row["status"]] += 1
            rows.append(row)
        scored = tally["pass"] + tally["partial"] + tally["fail"] + tally["unknown"]
        score = round(100.0 * (tally["pass"] + 0.5 * tally["partial"]) / scored) if scored else None
        out[fw["id"]] = {"name": fw["name"], "score": score, "tally": tally, "controls": rows}
    return out


# ── Report summary ───────────────────────────────────────────────────────────
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def summarise(report, received_at, now, stale_minutes):
    v = report.get("vulns", {}) or {}
    vc = {s: 0 for s in SEV_ORDER}
    for f in v.get("findings", []) or []:
        if isinstance(f, dict) and f.get("severity") in vc:
            vc[f["severity"]] += 1
    m = report.get("malware", {}) or {}
    mc = {"CRITICAL": 0, "HIGH": 0, "SUSPICIOUS": 0}
    for f in m.get("findings", []) or []:
        if isinstance(f, dict) and f.get("severity") in mc:
            mc[f["severity"]] += 1
    health = (report.get("health") or {}).get("check_rc", 2)
    integ = report.get("integrity") or {}
    cs = report.get("crowdsec") or {}
    asx = cs.get("appsec") or {}
    seo = report.get("seo") or {}
    age_min = (now - received_at) / 60.0
    # One overall state, worst first. Stale beats everything: an old report
    # describes a VM that may no longer exist in that state.
    if age_min > stale_minutes:
        state = "stale"
    elif health == 2 or mc["CRITICAL"] or integ.get("tooling") == "fail" or vc["CRITICAL"]:
        state = "critical"
    elif health == 1 or vc["HIGH"] or mc["HIGH"] or v.get("result") == "incomplete" \
            or (report.get("_hive") or {}).get("links_bad") \
            or integ.get("checksums") == "fail" or not cs.get("lapi_ok", True) \
            or (asx.get("enabled") and not asx.get("listening")) \
            or seo.get("indexing") == "discouraged":
        state = "warning"
    else:
        state = "ok"
    return {"state": state, "age_minutes": round(age_min, 1), "vulns": vc, "malware": mc,
            "vuln_result": v.get("result", "unknown"),
            "integrity": integ.get("tooling", "unknown"), "checksums": integ.get("checksums", "unknown"),
            "crowdsec": {"decisions": cs.get("decisions", 0), "alerts_24h": cs.get("alerts_24h", 0),
                         "mode": cs.get("mode", "?"), "lapi_ok": cs.get("lapi_ok"),
                         "appsec": bool(asx.get("enabled")), "appsec_listening": bool(asx.get("listening"))},
            "health": (report.get("health") or {}).get("check", ""),
            "links_bad": (report.get("_hive") or {}).get("links_bad", 0),
            "seo_indexing": seo.get("indexing", "unknown"),
            "release": report.get("wasp_release", "?"),
            "domain": report.get("domain", ""),
            "versions": report.get("versions", {})}


def with_hive_facts(rep, wazuh_row, now, poll_minutes, links=None):
    """Evidence the Hive holds and the VM does not, under the reserved "_hive"
    key. A VM cannot assert these: ingest drops any "_hive" a report carries.
    Central logging counts only when the Wazuh manager itself says the agent
    is active, recently -- not because the VM says it has an agent."""
    rep = dict(rep)
    active = False
    if wazuh_row:
        try:
            agent = (json.loads(wazuh_row["body"]) or {}).get("agent") or {}
        except ValueError:
            agent = {}
        fresh = now - wazuh_row["at"] <= max(3 * poll_minutes * 60, 1800)
        active = fresh and agent.get("status") == "active"
    rep["_hive"] = {"wazuh_active": active}
    if links is not None:
        rep["_hive"]["links_bad"] = len(links.get("bad", []))
        rep["_hive"]["links_look"] = len(links.get("look", []))
    return rep


def validate_report(rep):
    """Shape checks on what a VM sent. Content is data, shown escaped by the
    dashboard; this keeps a malformed or hostile report from breaking the page
    or the database, not from lying -- a compromised VM can always lie about
    itself, and the console says so."""
    if not isinstance(rep, dict) or rep.get("schema") != 1:
        return "schema must be 1"
    for k in ("health", "vulns", "malware", "integrity", "crowdsec", "backups", "controls", "seo"):
        if k in rep and not isinstance(rep[k], dict):
            return "%s must be an object" % k
    for k in ("findings",):
        for sec in ("vulns", "malware"):
            if k in rep.get(sec, {}) and not isinstance(rep[sec][k], list):
                return "%s.%s must be a list" % (sec, k)
    if "host" in rep and not (isinstance(rep["host"], dict) and isinstance(rep["host"].get("findings", []), list)):
        return "host must be an object with a list of findings"
    if "outside" in rep and not isinstance(rep["outside"], dict):
        return "outside must be an object"
    if "links" in rep:
        if not isinstance(rep["links"], dict):
            return "links must be an object"
        if "domains" in rep["links"] and not isinstance(rep["links"]["domains"], list):
            return "links.domains must be a list"
    return None


# ── Attacks and blocks (2.0) ─────────────────────────────────────────────────
def _s(v, n):
    """Attackers wrote part of this. Printable, one line, and short."""
    return re.sub(r"[^ -~\u00a1-\uffff]", "", str(v if v is not None else ""))[:n]


def _n(v, lo, hi, kind=int, other=0):
    try:
        v = kind(v)
    except (TypeError, ValueError, OverflowError):
        return other
    return v if lo <= v <= hi else other


def clean_attacks(items, node, now):
    """Rows for the attacks table. The same alert, sent again by this VM or by
    another that reports to the same CrowdSec, has the same id and is kept once."""
    out = []
    for a in items[:1000]:
        if not isinstance(a, dict):
            continue
        at = _n(a.get("at"), 1, int(now) + 600)
        ip = _s(a.get("ip"), 64)
        if not at or not ip:
            continue
        what, site = _s(a.get("what"), 100), _s(a.get("site"), 120).lower()
        site = site[4:] if site.startswith("www.") else site
        cn = _s(a.get("cn"), 2).upper()
        out.append((sha256_hex("%d|%s|%s|%s" % (at, ip, what, site))[:32], at, node, ip,
                    cn if re.fullmatch("[A-Z]{2}", cn) else "", _n(a.get("lat"), -90, 90, float, 0.0),
                    _n(a.get("lon"), -180, 180, float, 0.0), _s(a.get("net"), 80), what, site,
                    _n(a.get("hits"), 0, 10 ** 9), 1 if a.get("blocked") is True else 0))
    return out


# What became of it (2.8). CrowdSec writes a ban into the alert; for a request that
# its web firewall refused there is no ban to write, only the rule's name, and the
# Hive called those "seen" although the visitor got a 403. These two families are
# rules that refuse; their alerts say "WAF block".
WAF_RE = re.compile(r"^(?:[\w-]+/)?(?:vpatch|generic)-")
WAF_SQL = "(what LIKE '%/vpatch-%' OR what LIKE '%/generic-%' OR what LIKE 'vpatch-%' OR what LIKE 'generic-%')"


def outcome(r):
    """1 the address was banned, 2 the request was refused, 0 seen only."""
    return 1 if r["blocked"] else 2 if WAF_RE.match(r["what"] or "") else 0


DUR_RE = re.compile(r"(\d+(?:\.\d+)?)(ms|h|m|s)")


def clean_blocks(items, now):
    out = []
    for b in items[:3000]:
        if not isinstance(b, dict) or not b.get("ip"):
            continue
        left = sum(float(n) * {"h": 3600, "m": 60, "s": 1, "ms": 0}[u] for n, u in DUR_RE.findall(_s(b.get("left"), 40)))
        cn = _s(b.get("cn"), 2).upper()
        out.append({"ip": _s(b.get("ip"), 64), "kind": _s(b.get("kind"), 20), "why": _s(b.get("why"), 120),
                    "origin": _s(b.get("origin"), 40), "until": int(now + left),
                    "cn": cn if re.fullmatch("[A-Z]{2}", cn) else "", "net": _s(b.get("net"), 80)})
    return out


def intake_used(c, node, what, now):
    r = c.execute("SELECT n FROM intake WHERE node=? AND day=? AND what=?", (node, int(now) // 86400, what)).fetchone()
    return r[0] if r else 0


def intake_add(c, node, what, n, now):
    c.execute("INSERT INTO intake (node,day,what,n) VALUES (?,?,?,?) "
              "ON CONFLICT(node,day,what) DO UPDATE SET n=n+excluded.n", (node, int(now) // 86400, what, n))


def intake_full(c, node, what, now):
    """A limit was met: written to the audit log once a day, not once a request."""
    intake_add(c, node, what, 0, now)
    if c.execute("UPDATE intake SET full=1 WHERE node=? AND day=? AND what=? AND full=0",
                 (node, int(now) // 86400, what)).rowcount:
        c.execute("INSERT INTO audit VALUES (?,?,?,?,?)", (int(now), node, "intake-limit",
                  "this VM sent more %s than one VM may; the rest is not kept. Look at the VM." % what, ""))


def store_attacks(c, node, rep, now, cfg=DEFAULTS):
    if isinstance(rep.get("attacks"), list):
        # What is already kept stays: a VM that floods loses its new rows, and
        # cannot push out its own history or another VM's.
        room = min(int(cfg["NODE_ATTACKS_PER_DAY"]) - intake_used(c, node, "attacks", now),
                   int(cfg["NODE_ATTACKS_KEPT"]) - c.execute("SELECT COUNT(*) FROM attacks WHERE node=?", (node,)).fetchone()[0])
        new = 0
        for row in clean_attacks(rep["attacks"], node, now):
            if new >= room:
                if c.execute("SELECT 1 FROM attacks WHERE id=?", (row[0],)).fetchone():
                    continue
                intake_full(c, node, "attacks", now)
                break
            new += c.execute("INSERT OR IGNORE INTO attacks (id,at,node,ip,cn,lat,lon,net,what,site,hits,blocked) "
                             "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", row).rowcount
        if new:
            intake_add(c, node, "attacks", new, now)
    if isinstance(rep.get("blocks"), list):
        c.execute("INSERT OR REPLACE INTO blocks VALUES (?,?,?)",
                  (node, int(now), json.dumps(clean_blocks(rep["blocks"], now))))


def home(cfg):
    p = [x.strip() for x in cfg["HOME"].split(",", 2)]
    try:
        return {"lat": _n(p[0], -90, 90, float), "lon": _n(p[1], -180, 180, float), "name": p[2] if len(p) > 2 else ""} \
            if None not in (_n(p[0], -90, 90, float, None), _n(p[1], -180, 180, float, None)) else None
    except (ValueError, IndexError):
        return None


def places(cfg):
    """[{lat, lon, name, names, nets}], the default place (HOME) first or None in
    its stead. An entry that cannot be read is left out and said once, at the start."""
    out, bad = [home(cfg)], []
    for part in cfg["PLACES"].split(";"):
        if not part.strip():
            continue
        where, _, who = part.partition(":")
        p, names, nets = home({"HOME": where}), [], []
        for w in re.split(r"[\s,]+", who.strip()):
            try:
                nets.append(ipaddress.ip_network(w, strict=False)) if "/" in w else names.append(w.lower()) if w else None
            except ValueError:
                p = None
        if p and (names or nets):
            out.append(dict(p, names=names, nets=nets))
        else:
            bad.append(part.strip())
    return out, bad


def place_of(all_places, node, ip):
    """The number of a VM's place: by name first, then by network, else 0 (HOME)."""
    for i, p in enumerate(all_places[1:], 1):
        if any(fnmatch.fnmatchcase(node.lower(), n) for n in p["names"]):
            return i
    try:
        a = ipaddress.ip_address(ip or "")
    except ValueError:
        return 0
    a = getattr(a, "ipv4_mapped", None) or a
    for i, p in enumerate(all_places[1:], 1):
        if any(a.version == n.version and a in n for n in p["nets"]):
            return i
    return 0


# ── Links to other sites (10.34) ─────────────────────────────────────────────
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)+$")


OUTSIDE_GROUPS = ("connection", "headers", "page", "domain", "mail")
OUTSIDE_STATES = ("fix", "weak", "unknown", "pass")


def clean_outside(o):
    """What wasp-outside.sh found (WASP 10.86), as kept here: known groups and
    states, at most 60 points, every field short. Parts of it come from the site
    and from public DNS, which strangers write."""
    items, seen = [], set()
    for i in (o.get("items") if isinstance(o.get("items"), list) else [])[:60]:
        if not isinstance(i, dict) or i.get("group") not in OUTSIDE_GROUPS or i.get("state") not in OUTSIDE_STATES:
            continue
        pid = str(i.get("id", ""))
        if not re.fullmatch(r"[a-z0-9_]{1,30}", pid) or pid in seen:
            continue
        seen.add(pid)
        items.append({"group": i["group"], "id": pid, "state": i["state"], "what": _s(i.get("what"), 200),
                      "do": _s(i.get("do"), 240)})
    return {"at": _n(o.get("at"), 0, int(time.time()) + 600), "host": _s(o.get("host"), 253), "items": items}


def clean_inventory(domains):
    """A VM's list of the sites its pages link to, as kept here: valid domain
    names only, at most 500, every field a short string or a number. The list
    is a database's contents and the console shows it, escaped."""
    out, seen = [], set()
    for d in domains[:500]:
        if not isinstance(d, dict):
            continue
        dom = str(d.get("domain", "")).lower().strip(".")
        if not DOMAIN_RE.match(dom) or dom.rsplit(".", 1)[-1].isdigit() or dom in seen:
            continue
        seen.add(dom)
        url = str(d.get("url", ""))[:400]
        if not url.startswith(("http://", "https://")):
            url = ""
        try:
            lb = int(d.get("linked_by") or 0)
        except (TypeError, ValueError):
            lb = 0
        try:
            cnt = int(d.get("count") or 1)
        except (TypeError, ValueError):
            cnt = 1
        out.append({"domain": dom, "url": url, "text": str(d.get("text", ""))[:80],
                    "where": str(d.get("where", ""))[:120], "linked_by": max(0, lb), "count": max(1, cnt)})
    return out


def node_links(c, node, cfg, now, checks=None):
    """What the Hive knows about where one VM's outbound links lead:
    the domains it has checked, those to act on, and those still waiting.
    checks: every linkcheck row by domain, read once for a whole fleet page."""
    on = cfg["LINKCHECK"] == "1"
    inv = c.execute("SELECT * FROM links_inventory WHERE node=?", (node,)).fetchone()
    res = {"enabled": on, "inventory_at": inv["at"] if inv else 0, "domains": 0, "checked": 0,
           "pending": 0, "bad": [], "look": [], "unknown": 0}
    if not inv:
        return res
    try:
        doms = json.loads(inv["body"])
    except ValueError:
        doms = []
    res["domains"] = len(doms)
    phish = {r["domain"] for r in c.execute("SELECT domain FROM phish_hits")}
    for d in doms:
        row = checks.get(d["domain"]) if checks is not None else \
            c.execute("SELECT * FROM linkcheck WHERE domain=?", (d["domain"],)).fetchone()
        if not row:
            res["pending"] += 1
            continue
        res["checked"] += 1
        try:
            last = json.loads(row["last"])
            base = json.loads(row["baseline"]) if row["baseline"] else None
        except ValueError:
            continue
        lvl, why = linkcheck.verdict(last, d.get("linked_by", 0), base)
        if d["domain"] in phish:       # 2.13. "look", not "bad": such lists are wrong now and then
            lvl, why = ("bad" if lvl == "bad" else "look"), why + ["on the list of phishing sites that are up now (Phishing.Database)"]
        if lvl in ("bad", "look"):
            res[lvl].append({"domain": d["domain"], "text": d.get("text", ""), "where": d.get("where", ""),
                             "url": d.get("url", ""), "reasons": why, "title": last.get("title", ""),
                             "final_url": last.get("final_url", ""), "checked_at": row["checked_at"]})
        elif lvl == "unknown":
            res["unknown"] += 1
    return res


class LinkWorker:
    """Checks the fleet's outbound domains one at a time, oldest first, each at
    most once per LINKCHECK_DAYS, spread over the hour so that neither this
    server nor the sites it looks at see a burst."""

    def __init__(self, cfg, store, net=None):
        self.lc = linkcheck
        self.cfg, self.store = cfg, store
        self.net = net or linkcheck.Net()
        self.status = {"enabled": cfg["LINKCHECK"] == "1", "at": 0, "last_domain": "", "error": "",
                       "family_filter": None}

    def due(self, now):
        """(domain, sample url) of the domain checked longest ago, or None."""
        days = max(1, int(self.cfg["LINKCHECK_DAYS"]))
        with self.store.conn() as c:
            wanted = {}
            for inv in c.execute("SELECT l.body FROM links_inventory l JOIN nodes n ON n.name=l.node WHERE n.revoked=0"):
                try:
                    for d in json.loads(inv["body"]):
                        wanted.setdefault(d["domain"], d.get("url", ""))
                except ValueError:
                    continue
            if not wanted:
                return None
            have = {r["domain"]: r["checked_at"] for r in c.execute("SELECT domain, checked_at FROM linkcheck")}
        never = sorted(d for d in wanted if d not in have)
        if never:
            return never[0], wanted[never[0]]
        oldest = min(wanted, key=lambda d: have[d])
        if now - have[oldest] >= days * 86400:
            return oldest, wanted[oldest]
        return None

    def check_one(self, now=None):
        now = now or time.time()
        nxt = self.due(now)
        if not nxt:
            return None
        dom, url = nxt
        res = self.lc.check_domain(self.net, dom, url)
        self.status.update(at=int(now), last_domain=dom, error=res.get("error", ""),
                           family_filter=res.get("family") != "unavailable")
        with self.store.lock, self.store.conn() as c:
            row = c.execute("SELECT * FROM linkcheck WHERE domain=?", (dom,)).fetchone()
            first = row["first_at"] if row else int(now)
            base = json.loads(row["baseline"]) if row and row["baseline"] else {}
            # The first time the page could be read is what later answers are
            # compared with ("it led to X when first checked"); likewise the
            # first registry record (who held it, where its DNS was), which is
            # what shows a domain sold without being registered again (10.35).
            # A 10.34 baseline gains the registry part on its next check.
            if "final_domain" not in base and res.get("final_domain") and not res.get("error"):
                base.update({k: res.get(k) for k in ("final_domain", "title", "category", "at")})
            if "rdap_at" not in base and res.get("rdap") == "ok" and (res.get("registrar") or res.get("nameservers")):
                base.update(registrar=res.get("registrar", ""), nameservers=res.get("nameservers", []),
                            rdap_at=res.get("at"))
            base = json.dumps(base) if base else None
            c.execute("INSERT OR REPLACE INTO linkcheck VALUES (?,?,?,?,?)",
                      (dom, int(now), first, base, json.dumps(res)))
        return res

    def run(self):
        gap = 3600.0 / max(1, int(self.cfg["LINKCHECK_PER_HOUR"]))
        while True:
            try:
                did = self.check_one()
            except Exception as e:  # noqa: BLE001 -- shown on the dashboard, carried on
                self.status.update(error=str(e)[:300], at=int(time.time()))
                did = None
            time.sleep(gap if did else 300)


# ── Wazuh (optional, read-only) ──────────────────────────────────────────────
class Wazuh:
    """Polls a Wazuh manager's API with a read-only user and caches what it
    finds per agent name. An agent whose name matches an enrolled node is shown
    on that node's page. The manager's certificate is pinned by SHA-256 when
    WAZUH_CERT_SHA256 is set; without a pin the connection is still encrypted
    but not authenticated, and the dashboard says so."""

    def __init__(self, cfg, store):
        self.cfg, self.store = cfg, store
        self.url = cfg["WAZUH_URL"].rstrip("/")
        self.status = {"configured": bool(self.url), "ok": None, "error": "", "at": 0,
                       "pinned": bool(cfg["WAZUH_CERT_SHA256"])}
        self.overview = None        # the whole manager, for the Wazuh page (2.0)

    def _req(self, method, path, token=None, auth=None):
        """One request on a connection whose certificate is checked BEFORE
        anything -- the Basic credentials above all -- is sent on it."""
        import http.client
        u = urllib.parse.urlsplit(self.url)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE   # authenticated by the pin below, when set
        conn = http.client.HTTPSConnection(u.hostname, u.port or 55000, timeout=20, context=ctx)
        try:
            conn.connect()
            pin = self.cfg["WAZUH_CERT_SHA256"].replace(":", "").lower()
            if pin:
                der = conn.sock.getpeercert(binary_form=True)
                if hashlib.sha256(der).hexdigest() != pin:
                    raise ssl.SSLError("Wazuh certificate does not match WAZUH_CERT_SHA256")
            headers = {"Accept": "application/json"}
            if token:
                headers["Authorization"] = "Bearer " + token
            if auth:
                headers["Authorization"] = "Basic " + base64.b64encode(auth.encode()).decode()
            conn.request(method, (u.path.rstrip("/") or "") + path, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            if resp.status >= 400:
                raise RuntimeError("Wazuh API %s %s -> HTTP %d" % (method, path, resp.status))
            return json.loads(data.decode())
        finally:
            conn.close()

    def poll_once(self):
        pwfile = self.cfg["WAZUH_PASSWORD_FILE"]
        password = open(pwfile, encoding="utf-8").read().strip() if pwfile else ""
        tok = self._req("POST", "/security/user/authenticate",
                        auth="%s:%s" % (self.cfg["WAZUH_USER"], password))["data"]["token"]
        agents = self._req("GET", "/agents?limit=500&select=id,name,status,version,lastKeepAlive,os.name,group",
                           token=tok)["data"]["affected_items"]
        # Machines that have no place on this page (a help desk, say) are left out
        # before anything else is asked about them.
        hide = [p.strip() for p in self.cfg["WAZUH_HIDE"].split(",") if p.strip()]
        agents = [a for a in agents if not any(fnmatch.fnmatchcase(str(a.get("name", "")), p) for p in hide)]
        with self.store.conn() as c:
            names = {r["name"] for r in c.execute("SELECT name FROM nodes WHERE revoked=0")}
        found = 0
        view = self._manager(tok, agents)
        for a in agents[:100]:
            if a.get("id") == "000":
                continue
            if a.get("name") in names:
                found += 1
            aid = a["id"]
            body = {"agent": a}
            try:
                body["fim"] = self._req("GET", "/syscheck/%s?limit=20&sort=-date" % aid,
                                        token=tok)["data"]["affected_items"]
            except Exception as e:  # noqa: BLE001 -- one missing module is not a failed poll
                body["fim_error"] = str(e)[:200]
            try:
                body["sca"] = self._req("GET", "/sca/%s" % aid, token=tok)["data"]["affected_items"]
            except Exception as e:  # noqa: BLE001
                body["sca_error"] = str(e)[:200]
            sca = body.get("sca") or []
            row = next(x for x in view["agents"] if x["id"] == a["id"])
            row.update(sca=[{"name": p.get("name", ""), "score": p.get("score")} for p in sca],
                       last_file=(body.get("fim") or [{}])[0].get("date", ""))
            view["files"] += [{"agent": a.get("name", ""), "file": f.get("file", ""), "date": f.get("date", ""),
                               "size": f.get("size")} for f in (body.get("fim") or [])[:12]]
            if a.get("name") not in names:
                continue
            with self.store.lock, self.store.conn() as c:
                c.execute("INSERT OR REPLACE INTO wazuh VALUES (?,?,?)",
                          (a["name"], int(time.time()), json.dumps(body)))
        view["files"] = sorted(view["files"], key=lambda f: str(f["date"]), reverse=True)[:40]
        view["at"] = int(time.time())
        self.overview = view
        self.status.update(ok=True, error="", at=int(time.time()), agents=len([a for a in agents if a.get("id") != "000"]), matched=found)

    def _manager(self, tok, agents):
        """The manager's own counters: how many alerts each hour, by level and
        by rule. The alerts themselves are in the indexer, which stays closed;
        the counters are enough to say what is going on, and the SIEM has the
        rest."""
        view = {"agents": [{"id": a.get("id"), "name": a.get("name"), "status": a.get("status"), "version": a.get("version"),
                            "os": (a.get("os") or {}).get("name", ""), "seen": a.get("lastKeepAlive", ""),
                            "groups": a.get("group") or [], "sca": [], "last_file": ""} for a in agents if a.get("id") != "000"],
                "files": [], "hours": [], "rules": [], "levels": {}, "stats_error": ""}
        try:
            now, counts, hours = time.time(), {}, {}
            hidden = set()
            for g in self.cfg["WAZUH_HIDE_GROUPS"].split(","):
                if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", g.strip()):
                    got = self._req("GET", "/rules?limit=500&select=id&group=" + g.strip(), token=tok)["data"]["affected_items"]
                    hidden |= {int(r["id"]) for r in got}
            # Its days are days where it stands, not here.
            info = (self._req("GET", "/manager/info", token=tok)["data"]["affected_items"] or [{}])[0]
            z = re.fullmatch(r"([+-])(\d\d):?(\d\d)", str(info.get("tz_offset", "")))
            off = (int(z.group(2)) * 3600 + int(z.group(3)) * 60) * (-1 if z.group(1) == "-" else 1) if z else 0
            for back in (1, 0):
                day = time.strftime("%Y-%m-%d", time.gmtime(now + off - back * 86400))
                try:
                    items = self._req("GET", "/manager/stats?date=" + day, token=tok)["data"]["affected_items"]
                except RuntimeError as e:
                    if back:            # the first day has no yesterday
                        continue
                    raise e
                for h in items:
                    hours[(day, int(h.get("hour", 0)))] = h
            for (day, hr), h in sorted(hours.items()):
                b = {"day": day, "hour": hr, "events": h.get("events", 0), "low": 0, "mid": 0, "high": 0}
                for al in h.get("alerts", []) or []:
                    lv, n = int(al.get("level", 0)), int(al.get("times", 0))
                    if lv < 3 or int(al.get("sigid", 0)) in hidden:     # under 3 Wazuh records no alert
                        continue
                    b["high" if lv >= 10 else "mid" if lv >= 7 else "low"] += n
                    k = counts.setdefault(int(al.get("sigid", 0)), [lv, 0])
                    k[1] += n
                view["hours"].append(b)
            view["hours"] = view["hours"][-24:]
            top = sorted(counts.items(), key=lambda kv: (-kv[1][0], -kv[1][1]))[:40]
            names = {}
            if top:
                got = self._req("GET", "/rules?limit=100&rule_ids=" + ",".join(str(k) for k, _ in top), token=tok)["data"]["affected_items"]
                names = {int(r["id"]): re.sub(r"\s*\$\([^)]*\)", " …", r.get("description", "")) for r in got}
            view["rules"] = [{"id": k, "level": lv, "count": n, "text": names.get(k, "")} for k, (lv, n) in top]
        except Exception as e:  # noqa: BLE001 -- shown on the page; the agents are still worth having
            view["stats_error"] = str(e)[:200]
        return view

    def run(self):
        while True:
            try:
                self.poll_once()
            except Exception as e:  # noqa: BLE001 -- shown on the dashboard, retried next cycle
                self.status.update(ok=False, error=str(e)[:300], at=int(time.time()))
            time.sleep(max(1, int(self.cfg["WAZUH_POLL_MINUTES"])) * 60)


# ── HTTP ─────────────────────────────────────────────────────────────────────
def ip_allowed(ip, cidrs):
    if not cidrs.strip():
        return True
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for c in cidrs.split(","):
        c = c.strip()
        if c and addr in ipaddress.ip_network(c, strict=False):
            return True
    return False


class Hive:
    def __init__(self, cfg):
        self.cfg = cfg
        self.store = Store(os.path.join(cfg["DATA_DIR"], "hive.db"))
        with open(cfg["COMPLIANCE"], encoding="utf-8") as fh:
            self.compliance = json.load(fh)
        self.wazuh = Wazuh(cfg, self.store)
        self.links = LinkWorker(cfg, self.store)
        self.desk = lookup.Desk(cfg, self.store)
        self.traffic = traffic.Traffic(cfg, self.store)
        self.fails = {}   # ip -> [count, first_at]
        self.fails_lock = threading.Lock()
        self.refused_minute, self.refused = 0, set()
        self.tickets = {}           # (user, until, None: one change; or the SHA-256 that may be uploaded)
        self.uploading = threading.Lock()
        self.libdir = os.path.join(cfg["DATA_DIR"], "library")
        os.makedirs(self.libdir, mode=0o700, exist_ok=True)

    # Login throttling: five failures from one address in 15 minutes locks it
    # out for the rest of the window.
    def throttled(self, ip):
        with self.fails_lock:
            n, first = self.fails.get(ip, (0, 0))
            if time.time() - first > 900:
                self.fails.pop(ip, None)
                return False
            return n >= 5

    def first_in_minute(self, ip):
        m = int(time.time() // 60)
        with self.fails_lock:
            if self.refused_minute != m:
                self.refused_minute, self.refused = m, set()
            new = ip not in self.refused and len(self.refused) < 20
            if new:
                self.refused.add(ip)
            return new

    def failed(self, ip):
        with self.fails_lock:
            n, first = self.fails.get(ip, (0, time.time()))
            self.fails[ip] = (n + 1, first)

    def latest(self, c, node):
        return c.execute("SELECT * FROM reports WHERE node=? ORDER BY received_at DESC LIMIT 1",
                         (node,)).fetchone()

    def prune(self):
        cut = int(time.time()) - int(self.cfg["RETENTION_DAYS"]) * 86400
        with self.store.lock, self.store.conn() as c:
            c.execute("DELETE FROM reports WHERE received_at < ?", (cut,))
            c.execute("DELETE FROM sessions WHERE expires < ?", (int(time.time()),))
            c.execute("DELETE FROM attacks WHERE at < ?", (int(time.time()) - int(self.cfg["ATTACK_DAYS"]) * 86400,))
            c.execute("DELETE FROM library_log WHERE at < ?", (cut,))
            c.execute("DELETE FROM lookups WHERE at < ?", (int(time.time()) - 90 * 86400,))
            c.execute("DELETE FROM days WHERE day < ?", (cut // 86400,))
            c.execute("DELETE FROM intake WHERE day < ?", (int(time.time()) // 86400 - 7,))
            c.execute("DELETE FROM audit WHERE action='ingest-refused' AND at < ?", (cut,))
        self.fill_days()
        self.thin(int(time.time()))

    def fill_days(self):
        """The days before 2.11, from the reports still here: once for each VM."""
        with self.store.conn() as c:
            todo = [r[0] for r in c.execute("SELECT DISTINCT node FROM reports r WHERE EXISTS (SELECT 1 FROM reports o WHERE o.node=r.node "
                                            "AND o.received_at/86400 < COALESCE((SELECT MIN(day) FROM days d WHERE d.node=r.node), 1<<40))")]
        for name in todo:
            with self.store.conn() as c:
                first = c.execute("SELECT COALESCE(MIN(day), 1<<40) FROM days WHERE node=?", (name,)).fetchone()[0]
                span = [r[0] for r in c.execute("SELECT DISTINCT received_at/86400 FROM reports WHERE node=? AND received_at<? ORDER BY 1", (name, first * 86400))]
            for d in reversed(span):        # newest first: stopped halfway, the next run goes on below
                with self.store.lock, self.store.conn() as c:
                    c.execute("DELETE FROM days WHERE node=? AND day=?", (name, d))
                    for r in c.execute("SELECT received_at, body FROM reports WHERE node=? AND received_at>=? AND received_at<? ORDER BY received_at",
                                       (name, d * 86400, (d + 1) * 86400)).fetchall():
                        with contextlib.suppress(ValueError, TypeError, AttributeError, KeyError):
                            count_day(c, name, r["received_at"], json.loads(r["body"]))

    def thin(self, now, most=20000):
        """One report an hour after REPORTS_ALL_DAYS, one a day after
        REPORTS_HOURLY_DAYS. The worst one stays, the newest of equals: an hour of
        critical malware must not leave the history as a good day. Looks at `most`
        reports a run at the most, and gives the lock back after each hour or day,
        so a first run over months of reports holds nobody up."""
        full = max(1, int(self.cfg["REPORTS_ALL_DAYS"]))
        hourly = max(full, int(self.cfg["REPORTS_HOURLY_DAYS"]))
        rank, gone = {"critical": 0, "warning": 1, "ok": 2}, 0
        with self.store.conn() as c:
            names = [r[0] for r in c.execute("SELECT DISTINCT node FROM reports")]
        for size, lo, hi in ((86400, 0, now - hourly * 86400), (3600, now - hourly * 86400, now - full * 86400)):
            # Whole hours and days only. Half of one would be thinned twice.
            lo, hi = -(-lo // size) * size, hi // size * size
            for name in names:
                with self.store.conn() as c:
                    todo = c.execute("SELECT received_at/?, COUNT(*) FROM reports WHERE node=? AND received_at>=? AND received_at<? "
                                     "GROUP BY 1 HAVING COUNT(*)>1 ORDER BY 1", (size, name, lo, hi)).fetchall()
                for b, n in todo:
                    if most <= 0:
                        return gone
                    most -= n
                    with self.store.lock, self.store.conn() as c:
                        rows = c.execute("SELECT rowid, received_at, body FROM reports WHERE node=? AND received_at>=? AND received_at<?",
                                         (name, b * size, (b + 1) * size)).fetchall()
                        def worst(r):
                            try:
                                st = summarise(json.loads(r["body"]), r["received_at"], r["received_at"], 1)["state"]
                            except (ValueError, TypeError, AttributeError):
                                st = "ok"
                            return (rank.get(st, 2), -r["received_at"])
                        keep = min(rows, key=worst)["rowid"]
                        c.executemany("DELETE FROM reports WHERE rowid=?", [(r["rowid"],) for r in rows if r["rowid"] != keep])
                        gone += len(rows) - 1
        return gone


SEC_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self'; "
                               "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
                               "base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Strict-Transport-Security": "max-age=31536000",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "application/javascript; charset=utf-8"),
          "/map.js": ("map.js", "application/javascript; charset=utf-8"),
          "/map-us.js": ("map-us.js", "application/javascript; charset=utf-8"),
          "/pages.js": ("pages.js", "application/javascript; charset=utf-8"),
          "/player.js": ("player.js", "application/javascript; charset=utf-8"),
          "/player.css": ("player.css", "text/css; charset=utf-8"),
          "/rrweb.js": ("rrweb.js", "application/javascript; charset=utf-8"),
          "/visitors.js": ("visitors.js", "application/javascript; charset=utf-8"),
          "/lookup.js": ("lookup.js", "application/javascript; charset=utf-8"),
          "/report.js": ("report.js", "application/javascript; charset=utf-8"),
          "/attacks.js": ("attacks.js", "application/javascript; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8"),
          "/favicon.svg": ("favicon.svg", "image/svg+xml"),
          "/seal.svg": ("seal.svg", "image/svg+xml"),
          "/comb.svg": ("comb.svg", "image/svg+xml")}


def make_handler(hive):
    cfg = hive.cfg

    class H(http.server.BaseHTTPRequestHandler):
        server_version = "WASP-Hive"
        sys_version = ""
        timeout = 30          # a client that stops talking is dropped

        def log_message(self, fmt, *args):  # one line per request, no bodies
            sys.stderr.write("%s %s\n" % (self.client_address[0], fmt % args))

        def _drain(self):
            """Read a request body nobody consumed (a refused or unused POST)
            before answering. Closing a TLS socket with unread input sends a
            reset, and the client loses the answer -- a 401 becomes a
            "connection reset" in the VM's log."""
            if getattr(self, "_consumed", False) or self.command not in ("POST", "PUT"):
                return
            self._consumed = True
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = 0
            if 0 < n <= 4 * int(cfg["MAX_REPORT_BYTES"]):
                try:
                    self.rfile.read(n)
                except OSError:
                    pass
            elif n:
                self.close_connection = True

        def _send(self, code, body=b"", ctype="application/json", extra=None):
            self._drain()
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode()
            elif isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            for k, v in dict(SEC_HEADERS, **(extra or {})).items():
                self.send_header(k, v)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)

        def _ip(self):
            return self.client_address[0]

        def _session(self):
            raw = self.headers.get("Cookie", "")
            m = re.search(r"(?:^|;\s*)hive_session=([A-Za-z0-9_-]{20,})", raw)
            if not m:
                return None
            with hive.store.conn() as c:
                r = c.execute("SELECT * FROM sessions WHERE id_hash=? AND expires>?",
                              (sha256_hex(m.group(1)), int(time.time()))).fetchone()
            return r["user"] if r else None

        def _role(self, user):
            with hive.store.conn() as c:
                r = c.execute("SELECT role FROM accounts WHERE name=?", (user,)).fetchone()
            return r["role"] if r else "viewer"

        # ── Who may see what (2.11) ──────────────────────────────────────
        # None: every site. A set of node names: those and nothing else. An account
        # that is not an administrator or a viewer sees what it was given, so a role
        # nobody knows sees nothing. Asked anew at each request: what is taken away
        # is gone at once.
        def _scope(self, user):
            with hive.store.conn() as c:
                a = c.execute("SELECT role, clients FROM accounts WHERE name=?", (user,)).fetchone()
                if not a or a["role"] in ("admin", "viewer"):
                    return None
                mine = set(client_list(a["clients"]))
                return frozenset(r["name"] for r in c.execute("SELECT name, client FROM nodes WHERE revoked=0") if r["client"] and r["client"] in mine)

        @staticmethod
        def _nodes(c, scope):
            return [n for n in c.execute("SELECT * FROM nodes WHERE revoked=0 ORDER BY client, name").fetchall()
                    if scope is None or n["name"] in scope]

        @staticmethod
        def _labels(c):
            """{node: the name an administrator gave it}. For the eye only: a VM is
            known by its node name everywhere else, and in every address."""
            return {r["node"]: r["label"] for r in c.execute("SELECT node, label FROM node_names")}

        def node_name(self):
            me, ip = self._session(), self._ip()
            if not me:
                return self._send(401, {"error": "login required"})
            if self._role(me) != "admin":
                return self._send(403, {"error": "administrators only"})
            d = self._json()
            node, label = str(d.get("node", "")), d.get("label", "")
            if not isinstance(label, str) or len(label) > 400:
                return self._send(400, {"error": "a name of up to 60 characters"})
            label = "".join(ch if ch.isprintable() else " " for ch in label)
            label = " ".join(label.split())
            if len(label) > 60:
                return self._send(400, {"error": "a name of up to 60 characters"})
            with hive.store.lock, hive.store.conn() as c:
                names = [r["name"] for r in c.execute("SELECT name FROM nodes WHERE revoked=0")]
                if node not in names:
                    return self._send(404, {"error": "no such node"})
                # Two sites that read the same are worse than one with an odd name.
                taken = {v.casefold() for k, v in self._labels(c).items() if k != node and k in names} | {n.casefold() for n in names if n != node}
                if label and label.casefold() in taken:
                    return self._send(409, {"error": "another site is called that"})
                if label and label != node:
                    c.execute("INSERT OR REPLACE INTO node_names VALUES (?,?)", (node, label))
                else:
                    label = ""
                    c.execute("DELETE FROM node_names WHERE node=?", (node,))
            hive.store.audit(me, "node-name", "%s: %s" % (node, label or "its own name again"), ip)
            return self._send(200, {"node": node, "label": label})

        def _domains(self, c):
            """{node: its domain}, as its last report says."""
            out = {}
            for n in self._nodes(c, None):
                r = hive.latest(c, n["name"])
                try:
                    d = str(json.loads(r["body"]).get("domain") or "").lower() if r else ""
                except (ValueError, AttributeError):
                    d = ""
                out[n["name"]] = d[4:] if d.startswith("www.") else d
            return out

        def _countable(self, c, scope):
            """{node: the domain whose numbers may be shown for it}. A VM names its own
            domain and can lie: a client's account gets none that a VM of somebody
            else claims as well (2.17)."""
            doms = self._domains(c)
            theirs = {d for n, d in doms.items() if d and n not in scope} if scope is not None else ()
            return {n: "" if d in theirs else d for n, d in doms.items() if scope is None or n in scope}

        def _mine(self, c, scope):
            """The attacks a scope may see, as SQL. By the site that was attacked: with one
            CrowdSec for several VMs, the VM that sent an alert need not be the one it
            is about. A domain that a VM of somebody else claims too (a VM can lie)
            counts only from the VMs in the scope."""
            if scope is None:
                return "1=1", []
            doms = self._domains(c)
            mine, theirs = {d for n, d in doms.items() if n in scope and d}, {d for n, d in doms.items() if n not in scope and d}
            sure, both, own = sorted(mine - theirs), sorted(mine & theirs), sorted(scope)
            marks = lambda x: ",".join("?" * len(x))    # noqa: E731
            return ("(site IN (%s) OR (node IN (%s) AND (site='' OR site IN (%s))))" % (marks(sure), marks(own), marks(both)), sure + own + both)

        def _json(self, limit=4096):
            raw = self._body(limit)
            try:
                d = json.loads(raw.decode()) if raw else {}
            except (ValueError, UnicodeDecodeError):
                d = {}
            return d if isinstance(d, dict) else {}

        def _open_session(self, c, user, ip):
            """Returns the Set-Cookie header of a new session."""
            sid, now = secrets.token_urlsafe(32), int(time.time())
            c.execute("INSERT INTO sessions VALUES (?,?,?,?,?)",
                      (sha256_hex(sid), user, now, now + int(cfg["SESSION_HOURS"]) * 3600, ip))
            c.execute("INSERT OR IGNORE INTO accounts (name) VALUES (?)", (user,))
            c.execute("UPDATE accounts SET last_login=? WHERE name=?", (now, user))
            return {"Set-Cookie": "hive_session=%s; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=%d"
                    % (sid, int(cfg["SESSION_HOURS"]) * 3600)}

        def _body(self, limit):
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return None
            if n <= 0 or n > limit:
                return None
            self._consumed = True
            return self.rfile.read(n)

        # ── GET ──────────────────────────────────────────────────────────
        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            if path == "/api/v1/ping":
                return self._send(200, {"ok": True, "service": "wasp-hive"})
            if path in STATIC:
                if not ip_allowed(self._ip(), cfg["DASHBOARD_CIDRS"]):
                    return self._send(403, {"error": "forbidden"})
                fn, ctype = STATIC[path]
                try:
                    with open(os.path.join(cfg["STATIC_DIR"], fn), "rb") as fh:
                        return self._send(200, fh.read(), ctype)
                except OSError:
                    return self._send(404, {"error": "not found"})
            if not path.startswith("/api/v1/"):
                return self._send(404, {"error": "not found"})
            if path == "/api/v1/packages" or path.startswith("/api/v1/packages/"):
                return self.packages(path[len("/api/v1/packages"):].strip("/"))
            if not ip_allowed(self._ip(), cfg["DASHBOARD_CIDRS"]):
                return self._send(403, {"error": "forbidden"})
            user = self._session()
            if not user:
                return self._send(401, {"error": "login required"})
            now = time.time()
            if path == "/api/v1/me":
                return self._send(200, {"user": user, "role": self._role(user)})
            if path == "/api/v1/users":
                return self.users(user, now)
            scope = self._scope(user)
            # A list of what a client may ask for, not of what he may not: a page made
            # later is closed to him until somebody has thought about it.
            if scope is not None and not re.fullmatch(r"/api/v1/(fleet|attacks|attacks/log|attacks\.csv|blocks|vulns|outside|visitors(/map)?|frameworks|monthly|node/[^/]+|compliance/[^/]+)", path):
                return self._send(403, {"error": "not for this account"})
            if path == "/api/v1/fleet":
                return self._send(200, self.fleet(now, scope))
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            if path == "/api/v1/attacks":
                return self._send(200, self.attacks(now, q, scope))
            if path == "/api/v1/attacks/log":
                return self._send(200, self.attack_log(now, q, scope))
            if path == "/api/v1/attacks.csv":
                return self.attack_csv(now, q, user, scope)
            if path == "/api/v1/blocks":
                return self._send(200, self.blocks(now, scope))
            if path == "/api/v1/vulns":
                return self._send(200, self.vulns(now, scope))
            if path == "/api/v1/outside":
                return self._send(200, self.outside(now, scope))
            if path == "/api/v1/visitors":
                return self._send(200, self.visitors(now, q, scope))
            m = re.fullmatch(r"/api/v1/(replays|player)(?:/([A-Za-z0-9._-]{1,64}))?(?:/([0-9a-f-]{36}))?", path)
            if m:
                return self.replays(user, now, *m.groups())
            if path == "/api/v1/visitors/map":
                return self._send(200, self.visitor_map(now, q, scope))
            if path == "/api/v1/ssh-config":
                return self.ssh_config(user)
            if path == "/api/v1/traffic":
                if self._role(user) != "admin":
                    return self._send(403, {"error": "administrators only"})
                return self._send(200, hive.traffic.public())
            if path == "/api/v1/lookup":
                return self.lookup_page(user, now, "")
            m = re.fullmatch(r"/api/v1/lookup/(scan|shot)/([0-9a-f-]{36})", path)
            if m:
                return self.lookup_scan(m.group(1), m.group(2))
            if path == "/api/v1/services":
                if self._role(user) != "admin":
                    return self._send(403, {"error": "administrators only"})
                return self._send(200, {"enabled": hive.desk.enabled, "services": hive.desk.states(now, True), "status": hive.desk.status})
            if path == "/api/v1/monthly":
                return self.monthly(now, q, scope)
            if path == "/api/v1/audit.csv":
                return self.audit_csv(now, user)
            if path == "/api/v1/wazuh":
                return self._send(200, {"status": hive.wazuh.status, "view": hive.wazuh.overview,
                                        "dashboard": cfg["WAZUH_DASHBOARD"] if cfg["WAZUH_DASHBOARD"].startswith("https://") else ""})
            if path == "/api/v1/library":
                return self._send(200, self.library(now))
            if path == "/api/v1/frameworks":
                return self._send(200, {"disclaimer": hive.compliance.get("disclaimer", ""),
                                    "frameworks": [{"id": f["id"], "name": f["name"], "scope": f.get("scope", "")}
                                                   for f in hive.compliance["frameworks"]]})
            m = re.fullmatch(r"/api/v1/node/([A-Za-z0-9._-]{1,64})", path)
            if m:
                q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                return self.node(m.group(1), now, 365 if q.get("days") == ["365"] else 30, scope, user)
            m = re.fullmatch(r"/api/v1/compliance/([a-z0-9]{1,16})", path)
            if m:
                q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                return self.matrix(m.group(1), now, (q.get("client") or [None])[0], scope)
            return self._send(404, {"error": "not found"})

        def fleet(self, now, scope=None):
            stale = int(cfg["STALE_MINUTES"])
            out = []
            with hive.store.conn() as c:
                checks, labels = {r["domain"]: r for r in c.execute("SELECT * FROM linkcheck")}, self._labels(c)
                for n in self._nodes(c, scope):
                    r = hive.latest(c, n["name"])
                    item = {"node": n["name"], "label": labels.get(n["name"], ""), "client": n["client"]}
                    if r:
                        wz = c.execute("SELECT * FROM wazuh WHERE node=?", (n["name"],)).fetchone()
                        rep = with_hive_facts(json.loads(r["body"]), wz, now, int(cfg["WAZUH_POLL_MINUTES"]),
                                              node_links(c, n["name"], cfg, now, checks))
                        item.update(summarise(rep, r["received_at"], now, stale))
                        ev = evaluate(hive.compliance, rep, now)
                        item["compliance"] = {k: v["score"] for k, v in ev.items()}
                    else:
                        item.update({"state": "never", "compliance": {}})
                    out.append(item)
            return {"generated_at": int(now), "nodes": out, "wazuh": hive.wazuh.status if scope is None else None,
                    "linkcheck": hive.links.status if scope is None else None, "stale_minutes": stale}

        # ── 2.0 ──────────────────────────────────────────────────────────
        def attacks(self, now, q, scope=None):
            """after=SEQ: only what arrived since, for the live map."""
            def num(k, d, hi):
                return _n((q.get(k) or [d])[0], 0, hi, int, d)
            hours, after = max(1, num("hours", 24, 8784)), num("after", 0, 1 << 60)
            cut = int(now) - hours * 3600
            with hive.store.conn() as c:
                # Where each VM is. By its site first: with one CrowdSec for several VMs, the
                # VM that sent an alert need not be the one that was attacked.
                spots, at_site, at_node, own = places(cfg)[0], {}, {}, set()
                if len(spots) > 1:
                    for n in c.execute("SELECT name FROM nodes WHERE revoked=0").fetchall():
                        r = hive.latest(c, n["name"])
                        at_node[n["name"]] = i = place_of(spots, n["name"], r["source_ip"] if r else "")
                        try:
                            dom = str(json.loads(r["body"]).get("domain") or "").lower() if r else ""
                        except ValueError:
                            dom = ""
                        if dom:
                            dom = dom[4:] if dom.startswith("www.") else dom
                            at_site[dom] = i
                            own.add((n["name"], dom))
                def spot(r):
                    mine = at_node.get(r["node"], 0)
                    return mine if (r["node"], r["site"]) in own else at_site.get(r["site"], mine)
                mine, own_args = self._mine(c, scope)
                if scope is not None:       # the other locations are not his to know
                    seen = {at_node.get(n, 0) for n in scope}
                    spots = [p if i in seen else None for i, p in enumerate(spots)]
                seq = c.execute("SELECT COALESCE(MAX(seq),0) FROM attacks").fetchone()[0]
                rows = c.execute("SELECT * FROM attacks WHERE at>=? AND seq>? AND " + mine + " ORDER BY at DESC LIMIT 3000", [cut, after] + own_args).fetchall()
                out = {"now": int(now), "seq": seq, "hours": hours, "places": [p and {k: p[k] for k in ("lat", "lon", "name")} for p in spots],
                       "events": [[r["at"], r["ip"], r["cn"], round(r["lat"] or 0, 2), round(r["lon"] or 0, 2), r["net"], r["what"],
                                   r["site"], r["hits"], outcome(r), spot(r)] for r in rows]}
                if after:
                    return out
                t = c.execute("SELECT COUNT(*) n, COUNT(DISTINCT ip) ips, COALESCE(SUM(blocked=1 OR " + WAF_SQL + "),0) b FROM attacks WHERE at>=? AND " + mine, [cut] + own_args).fetchone()
                out["kept"] = {"days": int(cfg["ATTACK_DAYS"]), "since": c.execute("SELECT MIN(at) FROM attacks WHERE " + mine, own_args).fetchone()[0] or 0}
                out["total"] = {"attacks": t["n"], "ips": t["ips"], "blocked": t["b"]}
                for k, col in (("countries", "cn"), ("kinds", "what"), ("sites", "site"), ("networks", "net")):
                    out[k] = [[r[0] or "", r[1]] for r in c.execute(
                        "SELECT %s, COUNT(*) FROM attacks WHERE at>=? AND %s GROUP BY 1 ORDER BY 2 DESC LIMIT %d"
                        % (col, mine, 250 if k == "countries" else 12), [cut] + own_args)]
                if len(spots) > 1:
                    n = [0] * len(spots)
                    for r in c.execute("SELECT node, site, COUNT(*) k FROM attacks WHERE at>=? AND " + mine + " GROUP BY 1, 2", [cut] + own_args):
                        n[spot(r)] += r["k"]
                    out["landed"] = sorted(([p["name"] if p else "", k] for p, k in zip(spots, n) if k or p), key=lambda x: -x[1])
                step = max(1, hours * 3600 // 96)
                bars = dict(c.execute("SELECT (at-?)/?, COUNT(*) FROM attacks WHERE at>=? AND " + mine + " GROUP BY 1", [cut, step, cut] + own_args).fetchall())
                out["bars"] = [bars.get(i, 0) for i in range(96)]
                # An empty map and a VM that could not look are not the same (2.3).
                out["blind"] = []
                for n in sorted(self._nodes(c, scope), key=lambda x: x["name"]):
                    r = hive.latest(c, n["name"])
                    cs = (json.loads(r["body"]).get("crowdsec") or {}) if r else {}
                    st = "silent" if not r or now - r["received_at"] > int(cfg["STALE_MINUTES"]) * 60 else \
                        "failed" if cs.get("attacks_state") == "failed" or cs.get("lapi_ok") is False else \
                        "cut" if cs.get("attacks_state") == "cut" else ""
                    if st:
                        out["blind"].append([n["name"], st])
            return out

        def _log_where(self, now, q, c, scope=None):
            """hours (or from and to, in seconds), q (every word must be in it somewhere),
            site and what the account may see, as SQL with its values apart."""
            hours = max(1, _n((q.get("hours") or [24])[0], 0, 8784, int, 24))
            sql, args = "at>=?", [_n((q.get("from") or [None])[0], 0, 1 << 40, int, int(now) - hours * 3600)]
            to = _n((q.get("to") or [None])[0], 0, 1 << 40, int, 0)
            if to:
                sql, args = sql + " AND at<?", args + [to]
            mine, own = self._mine(c, self._narrow(c, scope, q))
            sql, args = sql + " AND " + mine, args + own
            site = _s((q.get("site") or [""])[0], 120).lower()
            if site:
                sql, args = sql + " AND site=?", args + [site]
            for w in _s((q.get("q") or [""])[0], 120).split()[:6]:
                w = "%" + re.sub(r"([\\\\%_])", r"\\\1", w) + "%"
                sql += " AND (ip LIKE ? ESCAPE '\\' OR cn LIKE ? ESCAPE '\\' OR net LIKE ? ESCAPE '\\' OR what LIKE ? ESCAPE '\\' OR site LIKE ? ESCAPE '\\')"
                args += [w] * 5
            return sql, args

        def _narrow(self, c, scope, q):
            """The scope, or the part of it that belongs to the client asked for."""
            who = (q.get("client") or [""])[0]
            return frozenset(n["name"] for n in self._nodes(c, scope) if n["client"] == who) if who else scope

        def attack_log(self, now, q, scope=None):
            """The attacks one by one, newest first, 100 at a time; before=AT.SEQ
            goes on from the last one shown."""
            with hive.store.conn() as c:
                sql, args = self._log_where(now, q, c, scope)
                total = c.execute("SELECT COUNT(*) FROM attacks WHERE " + sql, args).fetchone()[0]
                m = re.fullmatch(r"(\d{1,12})\.(\d{1,12})", (q.get("before") or [""])[0])
                if m:
                    sql, args = sql + " AND (at<? OR (at=? AND seq<?))", args + [int(m.group(1)), int(m.group(1)), int(m.group(2))]
                rows = c.execute("SELECT * FROM attacks WHERE " + sql + " ORDER BY at DESC, seq DESC LIMIT 101", args).fetchall()
            return {"now": int(now), "total": total, "next": "%d.%d" % (rows[99]["at"], rows[99]["seq"]) if len(rows) > 100 else "",
                    "rows": [[r["at"], r["ip"], r["cn"], r["net"], r["site"], r["what"], r["hits"], outcome(r)] for r in rows[:100]]}

        @staticmethod
        def _cell(v):
            # Attackers write part of this, and a spreadsheet runs a cell
            # that starts like a formula.
            v = str(v if v is not None else "")
            v = "'" + v if v[:1] in "=+-@\t\r" else v
            return '"' + v.replace('"', '""') + '"'

        def _csv(self, name, now, lines):
            """Sent as it is read: a year of attacks need not fit in memory, and is
            not cut off without a word (until 2.11 it was, at 200,000)."""
            self.close_connection = True
            self.send_response(200)
            for k, v in SEC_HEADERS.items():
                self.send_header(k, v)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="%s-%s.csv"' % (name, time.strftime("%Y-%m-%d", time.gmtime(now))))
            self.send_header("Connection", "close")
            self.end_headers()
            n, buf = -1, []
            for x in lines:
                n += 1
                buf.append(x)
                if len(buf) >= 500:
                    if self.command != "HEAD":
                        self.wfile.write(("\r\n".join(buf) + "\r\n").encode())
                    buf = []
            if buf and self.command != "HEAD":
                self.wfile.write(("\r\n".join(buf) + "\r\n").encode())
            return n

        def audit_csv(self, now, user):
            """Sign-ins, refusals and changes: administrators."""
            if self._role(user) != "admin":
                return self._send(403, {"error": "administrators only"})
            def lines():
                yield "time_utc,who,what,detail,from"
                with hive.store.conn() as c:
                    for r in c.execute("SELECT * FROM audit ORDER BY at DESC, rowid DESC"):
                        yield ",".join([time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r["at"]))] + [self._cell(r[k]) for k in ("actor", "action", "detail", "ip")])
            hive.store.audit(user, "audit-csv", "%d rows" % self._csv("hive-sign-ins-and-changes", now, lines()), self._ip())

        def attack_csv(self, now, q, user, scope=None):
            cell = self._cell
            def lines():
                yield "time_utc,address,country,network,site,scenario,events,stopped,how"
                with hive.store.conn() as c:
                    sql, args = self._log_where(now, q, c, scope)
                    for r in c.execute("SELECT * FROM attacks WHERE " + sql + " ORDER BY at DESC, seq DESC", args):
                        yield ",".join([time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r["at"]))] + [cell(r[k]) for k in ("ip", "cn", "net", "site", "what")]
                                       + [str(r["hits"] or 0), ("no,", "yes,address banned", "yes,request refused")[outcome(r)]])
            hive.store.audit(user, "attacks-csv", "%d rows" % self._csv("hive-attacks", now, lines()), self._ip())

        # ── The report for a client (2.11) ───────────────────────────────
        def monthly(self, now, q, scope=None):
            """What a report on a period says: from, to (seconds), client, site, q.
            Counted here; written out and printed by the page."""
            to = _n((q.get("to") or [None])[0], 1, 1 << 40, int, int(now))
            frm = _n((q.get("from") or [None])[0], 0, 1 << 40, int, to - 30 * 86400)
            if not 0 < to - frm <= 370 * 86400:
                return self._send(400, {"error": "a period of one day to a year"})
            ndays = max(1, -(-(to - frm) // 86400))
            with hive.store.conn() as c:
                part = self._narrow(c, scope, q)
                doms, site = self._domains(c), _s((q.get("site") or [""])[0], 120).lower()
                nodes = [n for n in self._nodes(c, part) if not site or doms[n["name"]] == site]
                sql, args = self._log_where(now, q, c, scope)
                one = lambda what, tail="", a=args: c.execute("SELECT " + what + " FROM attacks WHERE " + sql + tail, a)   # noqa: E731
                head = "COUNT(*) n, COUNT(DISTINCT ip) ips, COALESCE(SUM(blocked=1 OR " + WAF_SQL + "),0) stopped, COUNT(DISTINCT NULLIF(cn,'')) lands"
                t = dict(one(head).fetchone())
                mine, own = self._mine(c, part)
                since = c.execute("SELECT MIN(at) FROM attacks WHERE " + mine, own).fetchone()[0] or 0
                # The period before counts only if the Hive was there for all of it.
                before = None
                if since and since <= 2 * frm - to:
                    before = one("COUNT(*)", a=[2 * frm - to, frm] + args[2:]).fetchone()[0] if "to" in q else None
                bars = dict(c.execute("SELECT MIN((at-?)/86400, ?), COUNT(*) FROM attacks WHERE " + sql + " GROUP BY 1", [frm, ndays - 1] + args).fetchall())
                top = {k: [[r[0] or "", r[1]] for r in one(col + ", COUNT(*)", " GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT %d" % m)]
                       for k, col, m in (("countries", "cn", 250), ("kinds", "what", 60), ("networks", "net", 8))}
                ips = [[r[0], r[1], r[2] or "", r[3]] for r in one("ip, cn, net, COUNT(*)", " GROUP BY ip ORDER BY 4 DESC, 1 LIMIT 15")]
                per = dict(one("site, COUNT(*)", " GROUP BY 1").fetchall())
                sites, may = [], self._countable(c, scope)
                d0, d1 = frm // 86400, (to - 1) // 86400
                for n in nodes:
                    r = hive.latest(c, n["name"])
                    rows = c.execute("SELECT * FROM days WHERE node=? AND day>=? AND day<=? ORDER BY day", (n["name"], d0, d1)).fetchall()
                    x = {"node": n["name"], "label": self._labels(c).get(n["name"], ""), "client": n["client"], "domain": doms[n["name"]], "attacks": per.get(doms[n["name"]], 0) if doms[n["name"]] else 0,
                         "days": [[d["day"], d["worst"], d["n"]] for d in rows], "malware": max([d["malware"] for d in rows] or [0])}
                    if may[n["name"]]:        # 2.17
                        x["traffic"] = hive.traffic.period(c, may[n["name"]], d0, d1)
                    if rows:
                        x["first"], x["last"] = [rows[0]["crit"], rows[0]["high"]], [rows[-1]["crit"], rows[-1]["high"]]
                    if r:
                        rep = json.loads(r["body"])
                        sm = summarise(rep, r["received_at"], now, int(cfg["STALE_MINUTES"]))
                        x.update(state=sm["state"], release=_s(rep.get("wasp_release"), 20),
                                 scores={k: v["score"] for k, v in evaluate(hive.compliance, rep, now).items()})
                    else:
                        x["state"] = "never"
                    sites.append(x)
            return self._send(200, {
                "now": int(now), "from": frm, "to": to, "client": (q.get("client") or [""])[0][:120], "site": site, "q": _s((q.get("q") or [""])[0], 120),
                "total": t, "before": before, "since": since, "bars": [bars.get(i, 0) for i in range(ndays)], "countries": top["countries"], "kinds": top["kinds"],
                "networks": top["networks"], "addresses": ips, "sites": sites, "day0": d0, "day1": d1,
                "frameworks": [[f["id"], f["name"]] for f in hive.compliance["frameworks"]]})

        def blocks(self, now, scope=None):
            """Every address blocked now. VMs that share a CrowdSec list the
            same blocks: one row, with how many of them."""
            by, nodes = {}, []
            with hive.store.conn() as c:
                for r in c.execute("SELECT b.* FROM blocks b JOIN nodes n ON n.name=b.node WHERE n.revoked=0 ORDER BY b.node"):
                    if scope is not None and r["node"] not in scope:
                        continue
                    nodes.append({"node": r["node"], "at": r["at"]})
                    for b in json.loads(r["body"]):
                        if b["until"] <= now:
                            continue
                        k = (b["ip"], b["why"])
                        if k in by:
                            by[k]["nodes"].append(r["node"])
                            by[k]["until"] = max(by[k]["until"], b["until"])
                        else:
                            by[k] = dict(b, nodes=[r["node"]])
            rows = sorted(by.values(), key=lambda b: -b["until"])
            return {"now": int(now), "nodes": nodes, "total": len(rows), "blocks": rows[:2000]}

        def vulns(self, now, scope=None):
            """Every known flaw on every site, from each VM's last report."""
            rows, sites = [], []
            with hive.store.conn() as c:
                labels = self._labels(c)
                for n in self._nodes(c, scope):
                    r = hive.latest(c, n["name"])
                    if not r:
                        sites.append({"node": n["name"], "label": labels.get(n["name"], ""), "client": n["client"], "domain": "", "at": 0, "result": "never"})
                        continue
                    rep = json.loads(r["body"])
                    v, hst = rep.get("vulns") or {}, rep.get("host") or {}
                    sites.append({"node": n["name"], "label": labels.get(n["name"], ""), "client": n["client"], "domain": _s(rep.get("domain"), 120),
                                  "at": v.get("at") or 0, "result": v.get("result", "unknown"), "host_at": hst.get("at") or 0,
                                  "host_result": _s(hst.get("result"), 120)})
                    for f in v.get("findings") or []:
                        if isinstance(f, dict):
                            rows.append({"node": n["name"], "where": "WordPress", "severity": _s(f.get("severity"), 10), "component": _s(f.get("component"), 120),
                                         "title": _s(f.get("title"), 200), "cve": _s(f.get("cve"), 40), "fix": _s(f.get("fix"), 60), "exploited": f.get("exploited") is True})
                    for f in hst.get("findings") or []:
                        if isinstance(f, dict):
                            rows.append({"node": n["name"], "where": _s(f.get("where"), 40), "severity": _s(f.get("severity"), 10), "component": _s(f.get("component"), 120),
                                         "title": "", "cve": _s(f.get("cve"), 40), "fix": _s(f.get("fix"), 60), "exploited": False,
                                         # why nobody can use it on that VM; empty: they may (WASP 10.82)
                                         "na": _s(f["na"], 200) if isinstance(f.get("na"), str) else ""})
            # Every WASP VM runs the same images, so most flaws are the same on
            # all of them. Each is sent once, with the sites it is on (2.10):
            # 100 sites were half a megabyte, nearly all of it repeated.
            once = {}
            for r in rows:
                node = r.pop("node")
                on = once.setdefault(tuple(sorted(r.items())), dict(r, nodes=[]))["nodes"]
                if node not in on[-1:]:  # a site's flaws come one after another
                    on.append(node)
            return {"now": int(now), "sites": sites, "findings": list(once.values())}

        def outside(self, now, scope=None):
            """What an outside checker says about each site (2.12). A point is
            sent once, with the sites it is on, as the flaws are."""
            once, sites = {}, []
            with hive.store.conn() as c:
                labels = self._labels(c)
                for n in self._nodes(c, scope):
                    r = c.execute("SELECT body FROM outside WHERE node=?", (n["name"],)).fetchone()
                    o = json.loads(r["body"]) if r else {"at": 0, "host": "", "items": []}
                    k = {s: 0 for s in OUTSIDE_STATES}
                    for i in o["items"]:
                        k[i["state"]] += 1
                        if i["state"] == "pass":
                            continue
                        p = once.setdefault((i["group"], i["id"], i["state"]), {"group": i["group"], "id": i["id"], "state": i["state"], "on": []})
                        p["on"].append({"node": n["name"], "what": i["what"], "do": i["do"]})
                    dom = o["host"]
                    if not dom:
                        l = hive.latest(c, n["name"])
                        dom = _s(json.loads(l["body"]).get("domain"), 253) if l else ""
                    sites.append(dict(k, node=n["name"], label=labels.get(n["name"], ""), client=n["client"], domain=dom, at=o["at"]))
                certs = hive.desk.certs_view(c, [s["domain"] for s in sites], now)
            return {"now": int(now), "sites": sites, "points": list(once.values()), "certs": certs}

        # ── Look into it (2.13) ──────────────────────────────────────────
        # Anybody but a client's account may look and use what is our own; asking
        # somebody else costs quota, perhaps money, and is for administrators.
        def lookup_page(self, user, now, text, scope="site"):
            res = {"enabled": hive.desk.enabled, "admin": self._role(user) == "admin", "services": hive.desk.states(now),
                   "list": {k: hive.desk.status[k] for k in ("phish_at", "phish_error")}}
            if not text:
                with hive.store.conn() as c:
                    res["recent"] = [dict(r) for r in c.execute("SELECT host, MAX(at) AS at, COUNT(*) AS n FROM lookups GROUP BY host ORDER BY 2 DESC LIMIT 12")]
                return self._send(200, res)
            try:
                t = lookup.target(text, scope)
            except lookup.Refused as e:
                return self._send(400, {"error": str(e)})
            res["target"] = t
            with hive.store.conn() as c:
                res["found"] = {r["service"]: {"at": r["at"], "by": r["by"], "url": r["url"], "body": json.loads(r["body"])}
                                for r in c.execute("SELECT * FROM lookups WHERE host=?", (t["host"],))}
                on = []
                if t["kind"] == "domain":
                    for inv in c.execute("SELECT l.node, l.body FROM links_inventory l JOIN nodes n ON n.name=l.node WHERE n.revoked=0"):
                        for d in json.loads(inv["body"]):
                            if linkcheck.registrable(d["domain"]) == t["domain"]:
                                on.append({"node": inv["node"], "label": self._labels(c).get(inv["node"], ""), "domain": d["domain"], "where": d.get("where", ""), "text": d.get("text", "")})
                else:
                    r = c.execute("SELECT COUNT(*) n, MIN(at) a, MAX(at) z FROM attacks WHERE ip=?", (t["host"],)).fetchone()
                    if r["n"]:
                        res["attacks"] = {"n": r["n"], "first": r["a"], "last": r["z"], "what": [x["what"] for x in c.execute(
                            "SELECT what, COUNT(*) n FROM attacks WHERE ip=? GROUP BY what ORDER BY n DESC LIMIT 5", (t["host"],))],
                            "sites": [x["site"] for x in c.execute("SELECT DISTINCT site FROM attacks WHERE ip=? AND site<>'' LIMIT 20", (t["host"],))]}
                res["ours"] = on[:50]
            return self._send(200, res)

        def lookup_ask(self, sid):
            me, ip, now = self._session(), self._ip(), time.time()
            if not me:
                return self._send(401, {"error": "login required"})
            role = self._role(me)
            if sid == "read" and self._scope(me) is None:      # a POST: a whole link can carry a token, and addresses are logged
                j = self._json(8192)
                return self.lookup_page(me, now, j.get("d"), j.get("scope", "site"))
            if self._scope(me) is not None or (sid != "own" and role != "admin"):
                return self._send(403, {"error": "for administrators" if sid != "own" else "not for this account"})
            if sid != "own" and sid not in lookup.SERVICES:
                return self._send(404, {"error": "not found"})
            if not hive.desk.enabled:
                return self._send(409, {"error": "off: LINKCHECK=1 in hive.conf lets the Hive ask the internet"})
            try:
                j = self._json(8192)
                t = lookup.target(j.get("d"), j.get("scope", "site"))
                if sid != "own" and t["kind"] not in lookup.SERVICES[sid]["kinds"]:
                    raise lookup.Refused("%s does not know this kind of address" % lookup.SERVICES[sid]["name"])
                body = hive.desk.own(t) if sid == "own" else hive.desk.query(sid, t, now)
            except lookup.Refused as e:
                return self._send(409, {"error": str(e)})
            # Kept: the site, and how much was asked about. Never a path (2.16). What we
            # found on one page (its title can name a person) is shown and not kept.
            body["scope"] = t["scope"]
            if sid != "own" or t["scope"] == "site":
                self._keep(t["host"], sid, me, t["site"], body)
            if sid != "own":        # what left this server, and by whom
                much = {"site": "", "page": ", one page of it", "whole": ", one page of it with its whole path"}[t["scope"]]
                hive.store.audit(me, "lookup", "%s: %s%s" % (lookup.SERVICES[sid]["name"], t["site"][:300], much), ip)
            return self._send(200, {"at": int(now), "by": me, "url": t["site"], "body": body, "services": hive.desk.states(now)})

        def _keep(self, host, sid, me, url, body):
            with hive.store.lock, hive.store.conn() as c:
                c.execute("INSERT OR REPLACE INTO lookups VALUES (?,?,?,?,?,?)", (host, sid, int(time.time()), me, url, json.dumps(body)))

        def lookup_scan(self, what, uid):
            """Only a scan that was asked for here: this is no way to fetch others."""
            with hive.store.conn() as c:
                row = next((r for r in c.execute("SELECT * FROM lookups WHERE service='urlscan' AND body LIKE ?", ("%" + uid + "%",))
                            if json.loads(r["body"]).get("uuid") == uid), None)
            if not row:
                return self._send(404, {"error": "not found"})
            try:
                if what == "shot":
                    png = hive.desk.urlscan_shot(uid)
                    return self._send(200, png, "image/png") if png else self._send(404, {"error": "no picture"})
                body = json.loads(row["body"])
                if body.get("wait"):
                    try:
                        done = hive.desk.urlscan_result(uid)
                    except (AttributeError, TypeError, ValueError):
                        done = {"bad": False, "line": "urlscan.io answered something the Hive does not understand"}
                    if done is None:
                        return self._send(200, {"wait": True})
                    done["scope"] = body.get("scope", "site")
                    if done["scope"] != "site":
                        done["facts"] = [f for f in done.get("facts", []) if f[0] != "Title"]
                    body = done
                    self._keep(row["host"], "urlscan", row["by"], row["url"], body)
            except lookup.Refused as e:
                return self._send(409, {"error": str(e)})
            return self._send(200, {"at": row["at"], "by": row["by"], "url": row["url"], "body": body})

        # ── Visitors, searches, and the way to a VM (2.17) ───────────────
        def visitors(self, now, q, scope=None):
            """Every site a scope may see, with its last 30 days or its year."""
            days, sites = 365 if q.get("days") == ["365"] else 30, []
            with hive.store.conn() as c:
                labels, doms, may = self._labels(c), self._domains(c), self._countable(c, scope)
                for n in self._nodes(c, scope):
                    sites.append({"node": n["name"], "label": labels.get(n["name"], ""), "client": n["client"], "domain": doms[n["name"]],
                                  "traffic": hive.traffic.view(c, may[n["name"]], now, days)})
            return {"now": int(now), "days": days, "sites": sites, "umami": hive.traffic.on("umami"), "google": hive.traffic.on("google")}

        def replays(self, user, now, what, node, rid):
            """Recordings of visitors who agreed (2.18): for your own people, not for a client's
            account. The list, one recording, and the frame that shows it."""
            with hive.store.conn() as c:
                labels, doms = self._labels(c), {n: d for n, d in self._countable(c, None).items() if d in hive.traffic.known and re.fullmatch(r"[a-z0-9.-]{1,253}", d)}
            if node and node not in doms:
                return self._send(404, {"error": "no recordings for this site"})
            if what == "player":
                if not node or rid:
                    return self._send(404, {"error": "not found"})
                # Nothing runs but the Hive's own player, nothing is sent anywhere, and pictures
                # and styles come from the recorded site only: a stranger's page may name any.
                site = "https://%s https://*.%s" % (doms[node], doms[node])
                with open(os.path.join(cfg["STATIC_DIR"], "player.html"), "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8", {"Content-Security-Policy":
                                      "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline' %s; img-src data: blob: %s; font-src data: %s; media-src %s; "
                                      "connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'" % (site, site, site, site)})
            try:
                if rid:
                    ev = hive.traffic.replay(doms[node], rid)
                    hive.store.audit(user, "replay-watched", "%s %s" % (node, rid[:8]), self._ip())
                    return self._send(200, {"node": node, "label": labels.get(node, "") or doms[node], "events": ev})
                out, bad = [], []
                for n, d in sorted(doms.items(), key=lambda x: x[1])[:60]:
                    if (node or n) != n:
                        continue
                    try:
                        out += [dict(r, node=n, site=labels.get(n, "") or d) for r in hive.traffic.replays(d, now, 100 if node else 25)]
                    except traffic.Refused as e:
                        bad.append("%s: %s" % (d, e))
                return self._send(200, {"now": int(now), "on": hive.traffic.on("umami"), "sites": sorted([n, labels.get(n, "") or d] for n, d in doms.items()),
                                        "list": sorted(out, key=lambda r: -r["at"])[:200], "error": "; ".join(bad)[:300]})
            except (traffic.Refused, RecursionError) as e:
                return self._send(502, {"error": str(e)})

        def visitor_map(self, now, q, scope=None):
            """Where visitors were, hour by hour (2.18). Counts only; a scope sees its own sites and their location."""
            hours = _n((q.get("hours") or ["24"])[0], 1, 744, int, 24)
            with hive.store.conn() as c:
                labels, spots, by = self._labels(c), places(cfg)[0], {}
                for node, dom in self._countable(c, scope).items():
                    if dom and dom not in by:
                        r = hive.latest(c, node) if len(spots) > 1 else None
                        by[dom] = [labels.get(node, "") or dom, place_of(spots, node, r["source_ip"] if r else ""), node]
                rows = hive.traffic.places(c, sorted(by), now, hours)
            if scope is not None:
                seen = {x[1] for x in by.values()}
                spots = [p if i in seen else None for i, p in enumerate(spots)]
            names = sorted({r[5] for r in rows})
            at, bars, cn, rg, sites, total = {d: i for i, d in enumerate(names)}, [0] * hours, {}, {}, {}, 0
            for h_, c_, r_, _, n, d in rows:
                i = h_ - (int(now) // 3600 - hours) - 1
                if 0 <= i < hours:
                    bars[i] += n
                total += n
                cn[c_], sites[d] = cn.get(c_, 0) + n, sites.get(d, 0) + n
                if r_:
                    rg[r_] = rg.get(r_, 0) + n
            top = lambda x: sorted(([k, v] for k, v in x.items()), key=lambda y: (-y[1], y[0]))      # noqa: E731
            return {"now": int(now), "hours": hours, "on": hive.traffic.on("umami"), "at": int(hive.traffic.map_at), "error": hive.traffic.map_error if scope is None else "",
                    "places": [p and {k: p[k] for k in ("lat", "lon", "name")} for p in spots], "sites": [by[d] for d in names],
                    "events": [r[:5] + [at[r[5]]] for r in rows[:6000]], "bars": bars, "total": total, "countries": top(cn), "regions": top(rg)[:60],
                    "by_site": [[by[d][0], n] for d, n in top(sites)]}

        def ssh_config(self, user):
            with hive.store.conn() as c:
                labels, rows = self._labels(c), []
                for n in self._nodes(c, None):
                    r = hive.latest(c, n["name"])
                    rows.append((n["name"], r["source_ip"] if r else "", labels.get(n["name"], "")))
                text = hive.traffic.ssh_config(c, rows, user)
            hive.store.audit(user, "ssh-config", "%d sites" % len(rows), self._ip())
            return self._send(200, text.encode(), "text/plain; charset=utf-8", {"Content-Disposition": 'attachment; filename="wasp-hive-ssh-config.txt"'})

        def traffic_write(self, what):
            """umami, google, warpgate: the accounts. node: the way to one VM. now: ask again."""
            me, ip = self._session(), self._ip()
            if not me:
                return self._send(401, {"error": "login required"})
            if self._role(me) != "admin":
                hive.store.audit(me, "traffic-refused", what[:40], ip)
                return self._send(403, {"error": "administrators only"})
            d = self._json(16384)
            if what == "now":
                for sid in ("umami", "google"):
                    hive.traffic.status[sid]["at"] = 0
                hive.traffic.wake.set()
                return self._send(200, {"ok": True})
            if what not in ("umami", "google", "warpgate", "node"):
                return self._send(404, {"error": "not found"})
            # Also for the address of a VM: somebody who can change that can send
            # an administrator to a machine of his own.
            if not self._ticket_ok(me):
                return self._send(403, {"error": "a fresh authenticator code is needed"})
            try:
                if what == "node":
                    node = str(d.get("node", ""))
                    with hive.store.conn() as c:
                        if not c.execute("SELECT 1 FROM nodes WHERE name=? AND revoked=0", (node,)).fetchone():
                            return self._send(404, {"error": "no such node"})
                    hive.traffic.save_node(node, d)
                    said = "%s: %s@%s port %s, in Warpgate %s" % (node, d.get("user") or "?", d.get("host") or "its own address", d.get("port") or 22, d.get("target") or node)
                elif what == "warpgate":
                    w = hive.traffic.save_connect(d)
                    said = "Warpgate: %s" % (w["url"] or "none")
                else:
                    cur = hive.traffic.save(what, d)
                    said = "%s: %s%s%s" % ({"umami": "Umami", "google": "Google Search Console"}[what], "on" if cur.get("on") else "off",
                                           ", " + (cur.get("url") or cur.get("mail")) if cur.get("url") or cur.get("mail") else "",
                                           ", account removed" if d.get("forget") is True else ", new password or key" if d.get("secret") else "")
            except lookup.Refused as e:
                return self._send(400, {"error": str(e)})
            hive.store.audit(me, "connect-set" if what in ("node", "warpgate") else "service-set", said, ip)
            return self._send(200, hive.traffic.public())

        def services_write(self, sid):
            me, ip = self._session(), self._ip()
            if not me:
                return self._send(401, {"error": "login required"})
            if self._role(me) != "admin":
                hive.store.audit(me, "services-refused", sid[:40], ip)
                return self._send(403, {"error": "administrators only"})
            if sid not in lookup.SERVICES:
                return self._send(404, {"error": "not found"})
            d = self._json(8192)
            if not self._ticket_ok(me):
                return self._send(403, {"error": "a fresh authenticator code is needed"})
            try:
                cur = hive.desk.save(sid, d)
            except lookup.Refused as e:
                return self._send(400, {"error": str(e)})
            s = lookup.SERVICES[sid]
            hive.store.audit(me, "service-set", "%s: %s%s%s" % (s["name"], "on" if cur["on"] else "off",
                             (", may cost up to $%d a month" % cur["max"] if s["price"] else ", paid plan of %d a %s" % (cur["max"], s["period"])) if cur["paid"] else ", free only",
                             ", new key" if d.get("key") else ", key removed" if d.get("forget") is True else ""), ip)
            return self._send(200, {"services": hive.desk.states(time.time(), True)})

        # The library, as the people see it.
        def library(self, now):
            if cfg["LIBRARY"] != "1":
                return {"enabled": False}
            with hive.store.conn() as c:
                rows = [library.row_public(r) for r in c.execute("SELECT * FROM library ORDER BY kind DESC, slug, at DESC")]
                for r in rows:
                    r["fetched"] = [[x["node"], x["t"]] for x in c.execute(
                        "SELECT node, MAX(at) t FROM library_log WHERE sha=? GROUP BY node ORDER BY t DESC", (r["sha256"],))]
                nodes = [r["name"] for r in c.execute("SELECT name FROM nodes WHERE revoked=0 ORDER BY name")]
            return {"enabled": True, "packages": rows, "nodes": nodes, "key": bool(cfg["LIBRARY_PUBKEY"]),
                    "max_mb": int(cfg["LIBRARY_MAX_MB"])}

        def library_write(self, what):
            """ticket: a fresh authenticator code buys one upload or removal.
            upload, remove: with that ticket."""
            user, ip = self._session(), self._ip()
            if not user:
                return self._send(401, {"error": "login required"})
            if cfg["LIBRARY"] != "1":
                return self._send(404, {"error": "the library is off on this Hive"})
            if self._role(user) != "admin":
                return self._send(403, {"error": "only an administrator can change the library"})
            if what == "ticket":
                return self._ticket(user, ip)
            if not self._ticket_ok(user, upload=what == "upload"):
                return self._send(403, {"error": "a fresh authenticator code is needed"})
            if what == "remove":
                raw = self._body(4096)
                try:
                    sha = str(json.loads(raw.decode()).get("sha256", "")) if raw else ""
                except (ValueError, AttributeError):
                    sha = ""
                with hive.store.lock, hive.store.conn() as c:
                    r = c.execute("SELECT * FROM library WHERE sha=?", (sha,)).fetchone()
                    if not r:
                        return self._send(404, {"error": "no such package"})
                    c.execute("DELETE FROM library WHERE sha=?", (sha,))
                with contextlib.suppress(OSError):
                    os.unlink(os.path.join(hive.libdir, sha + ".zip"))
                hive.store.audit(user, "library-remove", "%s %s %s" % (r["slug"], r["version"], sha[:12]), ip)
                return self._send(200, {"ok": True})
            if what != "upload":
                return self._send(404, {"error": "not found"})
            if not hive.uploading.acquire(blocking=False):
                return self._send(409, {"error": "another upload is running"})
            try:
                return self._upload(user, ip)
            finally:
                hive.uploading.release()

        def _upload(self, user, ip):
            top = int(cfg["LIBRARY_MAX_MB"]) * 1048576
            size = _n(self.headers.get("Content-Length"), 1, top)
            if not size:
                return self._send(413, {"error": "the file is empty, or larger than %s MB" % cfg["LIBRARY_MAX_MB"]})
            try:
                sig = library.clean_sig(base64.b64decode(self.headers.get("X-Hive-Signature", ""), validate=True).decode("utf-8")) \
                    if self.headers.get("X-Hive-Signature") else ""
                want = json.loads(self.headers.get("X-Hive-Nodes") or "[]")
            except (ValueError, UnicodeDecodeError) as e:   # Refused is a ValueError
                return self._send(400, {"error": str(e) if isinstance(e, library.Refused) else "bad signature or list of sites"})
            with hive.store.conn() as c:
                known = {r["name"] for r in c.execute("SELECT name FROM nodes WHERE revoked=0")}
                used = c.execute("SELECT COALESCE(SUM(size),0) FROM library").fetchone()[0]
            if not isinstance(want, list) or any(w not in known for w in want):
                return self._send(400, {"error": "a site in the list is not enrolled here"})
            if used + size > int(cfg["LIBRARY_TOTAL_MB"]) * 1048576:
                return self._send(413, {"error": "the library is full (%s MB): remove old packages first" % cfg["LIBRARY_TOTAL_MB"]})
            tmp = os.path.join(hive.libdir, ".upload")
            self._consumed = True
            try:
                self.connection.settimeout(60)
                with open(tmp, "wb") as fh:
                    os.fchmod(fh.fileno(), 0o600)
                    left = size
                    while left:
                        b = self.rfile.read(min(left, 1 << 20))
                        if not b:
                            raise OSError("the upload stopped before the end")
                        fh.write(b)
                        left -= len(b)
                info = library.inspect(tmp)
                state = library.check_signature(tmp, sig, cfg["LIBRARY_PUBKEY"])
                if state == "bad":
                    raise library.Refused("the signature does not belong to this file, or was made with another key")
                sha = library.sha256_file(tmp)
                if self._files is not None:
                    with hive.fails_lock:
                        if sha not in self._files:
                            raise library.Refused("it is not the file your browser named with the code")
                        self._files.discard(sha)
                os.replace(tmp, os.path.join(hive.libdir, sha + ".zip"))
            except (library.Refused, OSError) as e:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
                hive.store.audit(user, "library-refused", str(e), ip)
                return self._send(400, {"error": str(e)})
            with hive.store.lock, hive.store.conn() as c:
                c.execute("INSERT OR REPLACE INTO library VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (sha, info["kind"], info["slug"], info["name"], info["version"], size, info["files"], int(time.time()),
                           user, json.dumps(want) if want else "", sig, state, json.dumps(info["notes"])))
            hive.store.audit(user, "library-add", "%s %s %s" % (info["slug"], info["version"], sha[:12]), ip)
            return self._send(200, dict(info, sha256=sha, signature=state))

        def packages(self, what):
            """The library as a VM sees it: what it may have, with its token."""
            node = self._node()
            if not node:
                return None
            if cfg["LIBRARY"] != "1":
                return self._send(404, {"error": "the library is off on this Hive"})
            with hive.store.conn() as c:
                rows = [r for r in c.execute("SELECT * FROM library ORDER BY slug, at DESC") if library.allowed(r, node)]
            if not what:
                return self._send(200, {"packages": [{"sha256": r["sha"], "kind": r["kind"], "slug": r["slug"], "name": r["name"],
                                                      "version": r["version"], "size": r["size"], "signed": bool(r["sig"])} for r in rows]})
            m = re.fullmatch(r"([0-9a-f]{64})\.(zip|minisig)", what)
            r = next((x for x in rows if m and x["sha"] == m.group(1)), None)
            if not r or (m.group(2) == "minisig" and not r["sig"]):
                return self._send(404, {"error": "not found"})
            if m.group(2) == "minisig":
                return self._send(200, r["sig"], "text/plain; charset=utf-8")
            try:
                fh = open(os.path.join(hive.libdir, r["sha"] + ".zip"), "rb")
            except OSError:
                return self._send(404, {"error": "not found"})
            with fh:
                with hive.store.lock, hive.store.conn() as c:
                    c.execute("INSERT INTO library_log SELECT ?,?,? WHERE NOT EXISTS (SELECT 1 FROM library_log "
                              "WHERE node=? AND sha=? AND at>?)",
                              (int(time.time()), node, r["sha"], node, r["sha"], int(time.time()) - 3600))
                self.send_response(200)
                for k, v in SEC_HEADERS.items():
                    self.send_header(k, v)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Length", str(os.fstat(fh.fileno()).st_size))
                self.end_headers()
                if self.command != "HEAD":
                    for b in iter(lambda: fh.read(1 << 18), b""):
                        self.wfile.write(b)
            return None

        def matrix(self, fwid, now, client=None, scope=None):
            """One framework across the fleet, or one client: controls down, nodes across."""
            fw = next((f for f in hive.compliance["frameworks"] if f["id"] == fwid), None)
            if not fw:
                return self._send(404, {"error": "no such framework"})
            cols = []
            with hive.store.conn() as c:
                for n in self._nodes(c, scope):
                    if client is not None and n["client"] != client:
                        continue
                    r = hive.latest(c, n["name"])
                    col = {"node": n["name"], "label": self._labels(c).get(n["name"], ""), "client": n["client"]}
                    if r:
                        wz = c.execute("SELECT * FROM wazuh WHERE node=?", (n["name"],)).fetchone()
                        rep = with_hive_facts(json.loads(r["body"]), wz, now, int(cfg["WAZUH_POLL_MINUTES"]))
                        ev = evaluate(hive.compliance, rep, now)[fwid]
                        col.update(domain=_s(rep.get("domain"), 120), state=summarise(rep, r["received_at"], now, int(cfg["STALE_MINUTES"]))["state"],
                                   score=ev["score"], statuses=[row["status"] for row in ev["controls"]])
                    else:
                        col.update(state="never", score=None, statuses=[])
                    cols.append(col)
            return self._send(200, {
                "disclaimer": hive.compliance.get("disclaimer", ""),
                "framework": {"id": fw["id"], "name": fw["name"], "scope": fw.get("scope", ""),
                              "controls": [{k: ctl[k] for k in ("id", "title", "status", "reason", "note", "checks")
                                            if k in ctl} for ctl in fw["controls"]]},
                "checks": {k: v["title"] for k, v in hive.compliance["checks"].items()},
                "nodes": cols})

        def node(self, name, now, days=30, scope=None, user=""):
            # The same answer as for a VM that does not exist: names tell something too.
            if scope is not None and name not in scope:
                return self._send(404, {"error": "no such node"})
            full = scope is None
            with hive.store.conn() as c:
                n = c.execute("SELECT * FROM nodes WHERE name=? AND revoked=0", (name,)).fetchone()
                if not n:
                    return self._send(404, {"error": "no such node"})
                r = hive.latest(c, name)
                hist = c.execute(
                    "SELECT received_at, body FROM reports WHERE node=? AND received_at>? ORDER BY received_at",
                    (name, int(now) - days * 86400)).fetchall()
                wz = c.execute("SELECT * FROM wazuh WHERE node=?", (name,)).fetchone()
                links = node_links(c, name, cfg, now)
                outs = c.execute("SELECT body FROM outside WHERE node=?", (name,)).fetchone()
                label = self._labels(c).get(name, "")
                way = hive.traffic.connect(c, name, r["source_ip"] if r else "", user) if full else None
                seen = hive.traffic.view(c, self._countable(c, scope).get(name, ""), now, days) if r else {}
                if full and seen.get("umami"):
                    seen["umami"]["replays"], seen["umami"]["heat"] = name, hive.traffic.own_page(self._countable(c, scope).get(name, ""))
            if not r:
                return self._send(200, {"node": name, "label": label, "client": n["client"], "state": "never", "connect": way})
            rep = with_hive_facts(json.loads(r["body"]), wz, now, int(cfg["WAZUH_POLL_MINUTES"]), links)
            # At most one point an hour, or a day for the year: 30 days of
            # 15-minute reports is 2,880 rows, and a sparkline needs 720.
            series, last_hour = [], None
            for h in hist:
                hr = h["received_at"] // (3600 if days == 30 else 86400)
                if hr == last_hour:
                    continue
                last_hour = hr
                old = json.loads(h["body"])
                s = summarise(old, h["received_at"], h["received_at"], 10 ** 9)
                series.append({"t": h["received_at"], "vuln": sum(s["vulns"].values()),
                               "malware": s["malware"]["CRITICAL"] + s["malware"]["HIGH"],
                               "decisions": s["crowdsec"]["decisions"] or 0,
                               "alerts": s["crowdsec"]["alerts_24h"] or 0,
                               "disk": (old.get("health") or {}).get("disk_used_pct", 0)})
            return self._send(200, {
                "node": name, "label": label, "client": n["client"], "received_at": r["received_at"],
                "source_ip": r["source_ip"] if full else None,
                "summary": summarise(rep, r["received_at"], now, int(cfg["STALE_MINUTES"])),
                "report": rep, "compliance": evaluate(hive.compliance, rep, now),
                "history": series, "history_days": days,
                "wazuh": json.loads(wz["body"]) if wz and full else None,
                "wazuh_at": wz["at"] if wz and full else None,
                "wazuh_status": hive.wazuh.status if full else None,
                "outside": json.loads(outs["body"]) if outs else None,
                "connect": way, "traffic": seen,
                "links": links, "linkcheck_status": hive.links.status})

        # ── POST ─────────────────────────────────────────────────────────
        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            if path == "/api/v1/report":
                return self.ingest()
            if path == "/api/v1/live":
                return self.live()
            if not ip_allowed(self._ip(), cfg["DASHBOARD_CIDRS"]):
                return self._send(403, {"error": "forbidden"})
            # Same-origin only. The session cookie is SameSite=Strict as well;
            # this is the second lock on the same door.
            origin = self.headers.get("Origin")
            host = self.headers.get("Host", "")
            if origin and urllib.parse.urlsplit(origin).netloc != host:
                return self._send(403, {"error": "cross-origin request refused"})
            if path == "/api/v1/login":
                return self.login()
            if path == "/api/v1/logout":
                return self.logout()
            if path in ("/api/v1/setup/start", "/api/v1/setup/finish"):
                return self.account_setup(path.endswith("finish"))
            if path.startswith("/api/v1/users/"):
                return self.users_write(path[len("/api/v1/users/"):])
            if path == "/api/v1/node-name":
                return self.node_name()
            if path.startswith("/api/v1/lookup/"):
                return self.lookup_ask(path[len("/api/v1/lookup/"):])
            if path.startswith("/api/v1/services/"):
                return self.services_write(path[len("/api/v1/services/"):])
            if path.startswith("/api/v1/traffic/"):
                return self.traffic_write(path[len("/api/v1/traffic/"):])
            if path.startswith("/api/v1/library/"):
                return self.library_write(path[len("/api/v1/library/"):])
            return self._send(404, {"error": "not found"})

        def _node(self):
            """The VM whose token this is, or None with the refusal already sent."""
            ip = self._ip()
            if not ip_allowed(ip, cfg["INGEST_CIDRS"]):
                self._send(403, {"error": "forbidden"})
                return None
            node = self.headers.get("X-Hive-Node", "")
            auth = self.headers.get("Authorization", "")
            if not NODE_RE.match(node) or not auth.startswith("Bearer "):
                self._send(401, {"error": "unauthorised"})
                return None
            with hive.store.conn() as c:
                n = c.execute("SELECT token_hash FROM nodes WHERE name=? AND revoked=0", (node,)).fetchone()
            # Compared as hashes, constant-time. An unknown node and a wrong
            # token give the same answer.
            if not n or not hmac.compare_digest(n["token_hash"], sha256_hex(auth[7:].strip())):
                # Once a minute for an address: this is written before anybody
                # has proved who they are.
                if hive.first_in_minute(ip):
                    hive.store.audit(node, "ingest-refused", "bad token", ip)
                self._send(401, {"error": "unauthorised"})
                return None
            return node

        def live(self):
            """Only the attacks and blocks since the last time: small, and every
            two minutes, so the map is not a quarter of an hour behind."""
            node = self._node()
            if not node:
                return None
            raw = self._body(int(cfg["MAX_REPORT_BYTES"]))
            try:
                rep = json.loads(raw.decode("utf-8")) if raw else None
            except (ValueError, UnicodeDecodeError):
                rep = None
            if not isinstance(rep, dict):
                return self._send(400, {"error": "not a JSON object, or too large"})
            with hive.store.lock, hive.store.conn() as c:
                store_attacks(c, node, rep, time.time(), cfg)
            return self._send(200, {"ok": True})

        def ingest(self):
            ip, node = self._ip(), self._node()
            if not node:
                return None
            raw = self._body(int(cfg["MAX_REPORT_BYTES"]))
            if raw is None:
                return self._send(413, {"error": "missing or too large"})
            try:
                rep = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return self._send(400, {"error": "not JSON"})
            err = validate_report(rep)
            if err:
                return self._send(400, {"error": err})
            # The token decides which row this is, not the body. A VM cannot
            # write another VM's report by naming it.
            rep["node"] = node
            rep.pop("_hive", None)
            # 10.34: the list of sites this VM's pages link to arrives about
            # once a day. It is kept once, per VM, not in every stored report.
            inv = None
            if isinstance(rep.get("links"), dict) and isinstance(rep["links"].get("domains"), list):
                inv = clean_inventory(rep["links"].pop("domains"))
            # 2.12: once a day on the VM, in every report: kept once, not 96 times a day.
            out = rep.pop("outside", None)
            out = clean_outside(out) if isinstance(out, dict) else None
            now = int(time.time())
            with hive.store.lock, hive.store.conn() as c:
                # Kept once, in tables of their own, not in every stored report.
                store_attacks(c, node, rep, now, cfg)
                rep.pop("attacks", None)
                rep.pop("blocks", None)
                body = json.dumps(rep)
                full = intake_used(c, node, "reports", now) + len(body) > int(cfg["NODE_REPORT_MB_PER_DAY"]) * 1048576
                if full:
                    intake_full(c, node, "reports", now)
                else:
                    intake_add(c, node, "reports", len(body) + 200, now)
                    c.execute("INSERT INTO reports VALUES (?,?,?,?,?)", (node, now, rep.get("sent_at"), ip, body))
                    count_day(c, node, now, rep)
                if out and out["at"] and not full:
                    c.execute("INSERT OR REPLACE INTO outside VALUES (?,?,?)", (node, now, json.dumps(out)))
                if inv is not None and not full:
                    c.execute("INSERT OR REPLACE INTO links_inventory VALUES (?,?,?)", (node, now, json.dumps(inv)))
            if full:
                return self._send(429, {"error": "this VM has sent more reports today than one VM may"})
            # The answer carries what the Hive has found about this VM's links,
            # so the VM's own report and alert can name them. An older VM
            # ignores it.
            with hive.store.conn() as c:
                lk = node_links(c, node, cfg, now)
            return self._send(200, {"ok": True, "links": {
                "enabled": lk["enabled"], "inventory_at": lk["inventory_at"], "domains": lk["domains"],
                "checked": lk["checked"], "pending": lk["pending"], "bad": lk["bad"], "look": lk["look"],
                "family_filter": hive.links.status.get("family_filter")}})

        def login(self):
            ip = self._ip()
            if hive.throttled(ip):
                return self._send(429, {"error": "too many failed logins; wait 15 minutes"})
            raw = self._body(4096)
            try:
                d = json.loads(raw.decode()) if raw else {}
            except ValueError:
                d = {}
            user, pw, code = str(d.get("user", "")), str(d.get("password", "")), str(d.get("totp", ""))
            with hive.store.conn() as c:
                u = c.execute("SELECT * FROM users WHERE name=? AND disabled=0", (user,)).fetchone()
            # Password and code both checked, then one answer. Which one was
            # wrong is not said.
            step = None
            # An unknown user costs the same PBKDF2 as a known one, so the
            # response time does not say which names exist.
            if not u:
                check_password(pw, DUMMY_HASH)
            elif check_password(pw, u["pw_hash"]):
                step = totp_verify(u["totp_secret"], code, u["totp_last_step"])
            if step is None:
                hive.failed(ip)
                hive.store.audit(user[:64], "login-failed", "", ip)
                return self._send(401, {"error": "invalid login"})
            with hive.store.lock, hive.store.conn() as c:
                c.execute("UPDATE users SET totp_last_step=? WHERE name=?", (step, user))
                cookie = self._open_session(c, user, ip)
            hive.store.audit(user, "login", "", ip)
            return self._send(200, {"user": user, "role": self._role(user)}, extra=cookie)

        # ── Accounts (2.2) ───────────────────────────────────────────────
        def _ticket(self, user, ip):
            """A fresh authenticator code buys one change; or, for uploads, the files
            whose SHA-256 are named with it, and no others (2.4)."""
            if hive.throttled(ip):
                return self._send(429, {"error": "too many wrong codes; wait 15 minutes"})
            body = self._json()
            code, files = str(body.get("totp", "")), body.get("files")
            if files is not None and not (isinstance(files, list) and 0 < len(files) <= 20
                                          and all(isinstance(f, str) and re.fullmatch("[0-9a-f]{64}", f) for f in files)):
                return self._send(400, {"error": "from 1 to 20 files at a time"})
            with hive.store.lock, hive.store.conn() as c:
                u = c.execute("SELECT * FROM users WHERE name=? AND disabled=0", (user,)).fetchone()
                step = totp_verify(u["totp_secret"], code, u["totp_last_step"]) if u else None
                if step is not None:
                    c.execute("UPDATE users SET totp_last_step=? WHERE name=?", (step, user))
            if step is None:
                hive.failed(ip)
                hive.store.audit(user, "code-refused", "", ip)
                return self._send(403, {"error": "that code is wrong, or was used already: wait for the next one"})
            t = secrets.token_urlsafe(24)
            with hive.fails_lock:
                hive.tickets = {k: v for k, v in hive.tickets.items() if v[1] > time.time()}
                hive.tickets[t] = (user, time.time() + (3600 if files else 600), set(files) if files else None)
            return self._send(200, {"ticket": t})

        def _ticket_ok(self, user, upload=False):
            t = self.headers.get("X-Hive-Ticket", "")
            with hive.fails_lock:
                tk = hive.tickets.get(t)
                if tk and tk[2] is None:
                    del hive.tickets[t]
            ok = bool(tk and tk[0] == user and tk[1] >= time.time() and (tk[2] is None or upload))
            self._files = tk[2] if ok else None
            return ok

        def users(self, me, now):
            if self._role(me) != "admin":
                return self._send(403, {"error": "administrators only"})
            with hive.store.conn() as c:
                rows = c.execute("SELECT u.name, u.disabled, u.created, a.role, a.clients, a.needs, a.setup_until, a.last_login, "
                                 "(SELECT COUNT(*) FROM sessions s WHERE s.user=u.name AND s.expires>?) AS open "
                                 "FROM users u LEFT JOIN accounts a ON a.name=u.name ORDER BY u.name COLLATE NOCASE",
                                 (int(now),)).fetchall()
                named = [r[0] for r in c.execute("SELECT DISTINCT client FROM nodes WHERE revoked=0 AND client<>'' ORDER BY 1 COLLATE NOCASE")]
                log = c.execute("SELECT at, actor, action, detail, ip FROM audit WHERE action NOT LIKE 'ingest%' "
                                "ORDER BY at DESC, rowid DESC LIMIT 40").fetchall()
            out = []
            for r in rows:
                needs = [n for n in (r["needs"] or "").split(",") if n]
                state = "disabled" if r["disabled"] else "active" if not needs else \
                    "waiting" if (r["setup_until"] or 0) > now else "expired"
                out.append({"name": r["name"], "role": r["role"] or "viewer", "clients": client_list(r["clients"]), "state": state, "needs": needs,
                            "setup_until": r["setup_until"] or 0, "created": r["created"],
                            "last_login": r["last_login"] or 0, "sessions": r["open"]})
            return self._send(200, {"me": me, "users": out, "clients": named, "log": [dict(r) for r in log]})

        def users_write(self, what):
            """add, reset, role, disable, enable, remove: administrators, with a ticket."""
            me, ip = self._session(), self._ip()
            if not me:
                return self._send(401, {"error": "login required"})
            if self._role(me) != "admin":
                hive.store.audit(me, "users-refused", what[:40], ip)
                return self._send(403, {"error": "administrators only"})
            if what == "ticket":
                return self._ticket(me, ip)
            if what not in ("add", "reset", "role", "disable", "enable", "remove"):
                return self._send(404, {"error": "not found"})
            d = self._json()
            name, role, part = str(d.get("name", "")), str(d.get("role", "viewer")), str(d.get("what", ""))
            needs = {"password": ["password"], "totp": ["totp"], "both": ["password", "totp"]}.get(part)
            # What is wrong with the question is said before the code is spent.
            if not USER_RE.match(name):
                return self._send(400, {"error": "a name may hold letters, digits, dot, dash and underscore, 32 at most"})
            given = d.get("clients") or []
            if not isinstance(given, list) or len(given) > 500 or not all(isinstance(x, str) and 0 < len(x) <= 120 for x in given):
                return self._send(400, {"error": "bad request"})
            given = json.dumps(sorted(set(given))) if role == "client" else ""
            if role not in ROLES or (what == "reset" and not needs):
                return self._send(400, {"error": "bad request"})
            if name.lower() == me.lower() and what in ("role", "disable", "remove"):
                return self._send(400, {"error": "not your own account: another administrator does that, or hive-admin on the console"})
            if not self._ticket_ok(me):
                return self._send(403, {"error": "a fresh authenticator code is needed"})
            res, detail = {"ok": True}, name
            with hive.store.lock, hive.store.conn() as c:
                u = c.execute("SELECT * FROM users WHERE name=? COLLATE NOCASE", (name,)).fetchone()
                if what == "add":
                    if u:
                        return self._send(409, {"error": "%s exists already" % u["name"]})
                    add_user(c, name, role)
                    c.execute("UPDATE accounts SET clients=? WHERE name=?", (given, name))
                    needs, detail = ["password", "totp"], "%s as %s%s" % (name, role, ": " + ", ".join(client_list(given)) if given else "")
                elif not u:
                    return self._send(404, {"error": "no such user"})
                else:
                    name = u["name"]
                if what in ("add", "reset"):
                    code, until = issue_setup(c, name, needs)
                    res.update(name=name, setup_code=code, until=until)
                    if what == "reset":
                        detail = "%s: %s" % (name, " and ".join(needs))
                elif what == "role":
                    c.execute("INSERT OR IGNORE INTO accounts (name) VALUES (?)", (name,))
                    c.execute("UPDATE accounts SET role=?, clients=? WHERE name=?", (role, given, name))
                    detail = "%s to %s%s" % (name, role, ": " + (", ".join(client_list(given)) or "nothing") if role == "client" else "")
                elif what == "enable":
                    c.execute("UPDATE users SET disabled=0 WHERE name=?", (name,))
                else:
                    c.execute("DELETE FROM sessions WHERE user=?", (name,))
                    if what == "disable":
                        c.execute("UPDATE users SET disabled=1 WHERE name=?", (name,))
                    else:
                        c.execute("DELETE FROM users WHERE name=?", (name,))
                        c.execute("DELETE FROM accounts WHERE name=?", (name,))
            hive.store.audit(me, "user-" + what, detail, ip)
            return self._send(200, res)

        def account_setup(self, finish):
            """The owner of a setup code sets what is missing. start: what is
            missing, and a new authenticator key if that is. finish: all of it
            at once, and signed in."""
            ip = self._ip()
            if hive.throttled(ip):
                return self._send(429, {"error": "too many wrong codes; wait 15 minutes"})
            d = self._json()
            name, now = str(d.get("user", "")), int(time.time())
            code = sha256_hex(setup_norm(d.get("code", "")))

            def refuse(status, text):
                hive.failed(ip)
                hive.store.audit(name[:64], "setup-refused", "", ip)
                return self._send(status, {"error": text})
            with hive.store.conn() as c:
                a = c.execute("SELECT u.*, a.setup_hash, a.setup_until, a.needs, a.pending_totp FROM users u "
                              "JOIN accounts a ON a.name=u.name WHERE u.name=? AND u.disabled=0", (name,)).fetchone()
            # One answer for a wrong name, a wrong code, a used one and an old one.
            if not a or not a["setup_hash"] or not hmac.compare_digest(a["setup_hash"], code) or a["setup_until"] <= now:
                return refuse(401, "that setup code is wrong, used or expired; ask for a new one")
            needs = a["needs"].split(",")
            if not finish:
                res = {"needs": needs, "min": PW_MIN}
                if "totp" in needs:
                    secret = new_totp_secret()
                    with hive.store.lock, hive.store.conn() as c:
                        c.execute("UPDATE accounts SET pending_totp=? WHERE name=? AND setup_hash=?", (secret, name, code))
                    uri = totp_uri(name, secret)
                    res.update(secret=secret, uri=uri, qr=qr_rows(uri))
                return self._send(200, res)
            pw, totp = str(d.get("password", "")), str(d.get("totp", ""))
            if "password" in needs:
                if not PW_MIN <= len(pw) <= PW_MAX:
                    return self._send(400, {"error": "the password needs %d characters or more" % PW_MIN})
                if name.lower() in pw.lower() and len(pw) < len(name) + PW_MIN:
                    return self._send(400, {"error": "leave your user name out of the password"})
                pw_hash = hash_password(pw)
            else:
                if not check_password(pw, a["pw_hash"]):
                    return refuse(401, "that is not your password")
                pw_hash = a["pw_hash"]
            secret = a["pending_totp"] if "totp" in needs else a["totp_secret"]
            step = totp_verify(secret, totp, 0 if "totp" in needs else a["totp_last_step"])
            if step is None:
                return refuse(401, "the six digits do not match; take the next ones, and check your device's clock")
            with hive.store.lock, hive.store.conn() as c:
                # Used up in the same step that uses it: of two at once, one wins.
                n = c.execute("UPDATE accounts SET setup_hash='', setup_until=0, needs='', pending_totp='' "
                              "WHERE name=? AND setup_hash=?", (name, code)).rowcount
                if n:
                    c.execute("UPDATE users SET pw_hash=?, totp_secret=?, totp_last_step=? WHERE name=?",
                              (pw_hash, secret, step, name))
                    cookie = self._open_session(c, name, ip)
            if not n:
                return refuse(401, "that setup code is wrong, used or expired; ask for a new one")
            hive.store.audit(name, "setup-done", " and ".join(needs), ip)
            return self._send(200, {"user": name, "role": self._role(name)}, extra=cookie)

        def logout(self):
            raw = self.headers.get("Cookie", "")
            m = re.search(r"(?:^|;\s*)hive_session=([A-Za-z0-9_-]{20,})", raw)
            if m:
                with hive.store.lock, hive.store.conn() as c:
                    c.execute("DELETE FROM sessions WHERE id_hash=?", (sha256_hex(m.group(1)),))
            return self._send(200, {"ok": True},
                              extra={"Set-Cookie": "hive_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"})

        def do_HEAD(self):
            return self.do_GET()

    return H


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """TLS is negotiated in each connection's own thread, not in accept():
    wrapping the listening socket would let one client that opens a
    connection and never finishes the handshake stall every other one."""
    daemon_threads = True
    allow_reuse_address = True
    tls = None

    def finish_request(self, request, client_address):
        request.settimeout(15)
        try:
            request = self.tls.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError):
            request.close()
            return
        try:
            super().finish_request(request, client_address)
        finally:
            try:
                request.close()
            except OSError:
                pass


def main(argv):
    cfg_path = "/etc/wasp-hive/hive.conf"
    if len(argv) > 2 and argv[1] == "--config":
        cfg_path = argv[2]
    cfg = load_config(cfg_path)
    hive = Hive(cfg)
    for x in places(cfg)[1]:
        print("PLACES: cannot read, left out: %s" % x[:120], file=sys.stderr, flush=True)
    srv = Server((cfg["LISTEN_ADDR"], int(cfg["LISTEN_PORT"])), make_handler(hive))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cfg["CERT"], cfg["KEY"])
    srv.tls = ctx
    if hive.wazuh.url:
        threading.Thread(target=hive.wazuh.run, daemon=True).start()
    if cfg["LINKCHECK"] == "1":
        threading.Thread(target=hive.links.run, daemon=True).start()
        threading.Thread(target=hive.desk.run, daemon=True).start()

    threading.Thread(target=hive.traffic.run, daemon=True).start()      # asks nobody until an administrator gave an account

    def pruner():
        while True:
            try:
                hive.prune()
            except sqlite3.Error:
                pass
            time.sleep(3600)
    threading.Thread(target=pruner, daemon=True).start()
    sys.stderr.write("WASP Hive listening on %s:%s\n" % (cfg["LISTEN_ADDR"], cfg["LISTEN_PORT"]))
    srv.serve_forever()


if __name__ == "__main__":
    main(sys.argv)
