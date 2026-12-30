"""stats-admin: the visitor counter's own commands. Root only.

  stats-admin setup             after an installation; again does no harm
  stats-admin add example.org   a website, and the line for that site's VM
  stats-admin list              the websites
  stats-admin replay example.org on|strict|off
                                recordings of what visitors do; strict hides all text
  stats-admin tidy              deletes recordings after 30 days, sooner when the disk fills
  stats-admin login hive        what the Hive's settings page asks for
  stats-admin login admin       the first password for Umami's own pages
  stats-admin state             for the Hive: running, version, memory
"""
import hashlib
import http.client
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import time

ETC = os.environ.get("WASP_STATS_ETC", "/etc/wasp-stats")
OPT = os.environ.get("WASP_STATS_OPT", "/opt/wasp-stats")
PORT = int(os.environ.get("WASP_STATS_PORT", "3000"))
FILE = ETC + "/stats.json"
KEEP_DAYS, FILM_MB, FULL = 30, 6000, 0.88      # recordings: how long, how much together, and when the disk counts as full
NAME_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")


class Stop(Exception):
    pass


def ask(method, path, body=None, token=None, tries=1):
    head = {"Content-Type": "application/json", "User-Agent": "stats-admin"}
    if token:
        head["Authorization"] = "Bearer " + token
    for n in range(tries):
        try:
            c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)
            c.request(method, "/api" + path, json.dumps(body) if body is not None else None, head)
            r = c.getresponse()
            raw = r.read()
            try:
                return r.status, json.loads(raw) if raw.strip() else None
            except ValueError:
                return r.status, None
        except OSError as e:
            if n + 1 == tries:
                raise Stop("Umami does not answer (%s). See: doas %s/run.sh logs" % (e.__class__.__name__, OPT)) from None
            time.sleep(2)


def read():
    try:
        with open(FILE, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def write(d):
    fd = os.open(FILE + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=1)
    os.replace(FILE + ".new", FILE)


def sign_in(user, password):
    code, d = ask("POST", "/auth/login", {"username": user, "password": password}, tries=15)
    return d["token"] if code == 200 and isinstance(d, dict) and d.get("token") else None


def good(what, answer):
    code, d = answer
    if code != 200:
        raise Stop("Umami refused: %s (HTTP %d)" % (what, code))
    return d


def setup():
    d = read()
    # Written down before it is used: an interruption leaves nothing locked out.
    for who in ("admin", "box", "hive"):
        d.setdefault(who, secrets.token_urlsafe(24))
    write(d)
    if d.get("ready"):
        if sign_in("admin", "umami"):
            raise Stop("Umami takes its known first password again. It is not safe to open.")
        if not sign_in("box", d["box"]):
            raise Stop("Umami does not take this tool's own password")
        return
    first = sign_in("admin", "umami")
    if first:
        good("a new password", ask("POST", "/me/password", {"currentPassword": "umami", "newPassword": d["admin"]}, first))
    t = sign_in("admin", d["admin"])
    if not t:
        raise Stop("Umami does not take the password made for it")
    if sign_in("admin", "umami"):
        raise Stop("Umami still takes its known first password")
    ids = {}
    for who, role in (("box", "user"), ("hive", "view-only")):
        code, u = ask("POST", "/users", {"username": who, "password": d[who], "role": role}, t)
        if code != 200:
            rows = good("the list of users", ask("GET", "/admin/users?pageSize=100", None, t))
            u = next((x for x in rows.get("data", []) if x.get("username") == who), None)
            if not u:
                raise Stop("Umami refused: the user %s (HTTP %d)" % (who, code))
        ids[who] = u["id"]
    # This tool works as "box", who owns the sites and is no administrator.
    b = sign_in("box", d["box"])
    if not b:
        raise Stop("Umami does not take this tool's own password")
    if not d.get("team"):
        team = good("a team", ask("POST", "/teams", {"name": "Sites"}, b))
        team = team[0] if isinstance(team, list) else team
        d["team"] = team["id"]
        write(d)
    code, _ = ask("POST", "/teams/%s/users" % d["team"], {"userId": ids["hive"], "role": "team-view-only"}, b)
    if code not in (200, 400):      # 400: a member already
        raise Stop("Umami refused: the Hive in the team (HTTP %d)" % code)
    d["ready"] = True
    write(d)


def sites(d, b):
    out, page = [], 1
    while True:
        rows = good("the list of websites", ask("GET", "/teams/%s/websites?pageSize=100&page=%d" % (d["team"], page), None, b)).get("data", [])
        out += rows
        if len(rows) < 100:
            return out
        page += 1


def tool():
    d = read()
    if not d.get("ready"):
        raise Stop("It is not set up yet: doas stats-admin setup")
    b = sign_in("box", d["box"])
    if not b:
        raise Stop("Umami does not take this tool's own password")
    return d, b


def public_name():
    with open(ETC + "/answers", encoding="utf-8") as f:
        return next(x[5:].strip() for x in f if x.startswith("NAME="))


def bare(domain):
    domain = re.sub(r"^https?://", "", domain.strip().lower()).split("/")[0]
    domain = domain[4:] if domain.startswith("www.") else domain
    if not NAME_RE.match(domain):
        raise Stop("that is not a domain: write it as example.org")
    return domain


def replay(domain, how):
    """What is typed is never recorded, whatever is chosen. Passwords, payment fields and
    whatever carries data-private are left out as if they were not there."""
    domain = bare(domain)
    if how not in ("on", "strict", "off"):
        raise Stop("replay %s on, strict or off" % domain)
    d, b = tool()
    w = next((x for x in sites(d, b) if x.get("domain") == domain), None)
    if not w:
        raise Stop("%s is not counted yet: doas stats-admin add %s" % (domain, domain))
    on = how != "off"
    good("the replay", ask("POST", "/websites/" + w["id"], {"replayConfig": {
        "replayEnabled": on, "heatmapEnabled": on, "sampleRate": 1, "heatmapSampleRate": 1, "maxDuration": 600000,
        "maskLevel": "strict" if how == "strict" else "moderate",
        "blockSelector": "[data-private], input[type=password], [autocomplete^=cc-], #wpadminbar"}}, b))
    print("  %s: %s\n  On its VM:  doas wasp-site.sh analytics replay %s" % (domain, "a visitor who agrees is recorded" + (", all text hidden" if how == "strict" else "") if on else "nobody is recorded", "on" if on else "off"))
    if on:
        print("  Its privacy page has to say so. Watch them in the Hive: Visitors, Recordings. Kept for %d days." % KEEP_DAYS)


def sql(q):
    return subprocess.run([OPT + "/run.sh", "sql", q], capture_output=True, text=True, timeout=120, check=True).stdout.strip()


def tidy():
    """Old recordings go, those saved in Umami too. A flood of them must not fill the disk."""
    full = OPT + "/www/.full"
    s = os.statvfs("/")
    try:
        for t, col in (("session_replay", "created_at"), ("session_replay_saved", "created_at"), ("heatmap_event", "created_at")):
            sql("delete from %s where %s < now() - interval '%d days'" % (t, col, KEEP_DAYS))
        over = int(sql("select coalesce(sum(octet_length(events)),0) from session_replay") or 0) // 1048576 - FILM_MB
        if over > 0:
            sql("delete from session_replay where replay_id in (select replay_id from (select replay_id, sum(octet_length(events)) over (order by created_at, replay_id) as upto from session_replay) x where upto < %d)" % ((over + FILM_MB // 10) * 1048576))
    except (OSError, ValueError, subprocess.SubprocessError):
        raise Stop("the database did not answer") from None
    finally:
        if (s.f_blocks - s.f_bavail) / s.f_blocks > FULL:
            open(full, "w").close()
        elif os.path.exists(full):
            os.unlink(full)


def add(domain):
    domain = bare(domain)
    d, b = tool()
    w = next((x for x in sites(d, b) if x.get("domain") == domain), None)
    if not w:
        w = good("the website", ask("POST", "/websites", {"name": domain, "domain": domain, "teamId": d["team"]}, b))
    print("  On the VM of %s:\n\n    doas wasp-site.sh analytics umami https://%s/script.js %s\n" % (domain, public_name(), w["id"]))


def pin():
    with open(ETC + "/box.crt", encoding="ascii") as f:
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read())).hexdigest()


def login(who):
    d = read()
    if who not in ("hive", "admin") or not d.get("ready"):
        raise Stop("login hive, or login admin")
    print("  User      %s\n  Password  %s" % (who, d[who]))
    if who == "hive":
        print("  Pin       %s\n  Address   https://  and this VM's inside address" % pin())
    else:
        print("  Change it after the first sign-in, and turn on the second factor: Settings, Security.")


def state():
    """What the Hive shows. No name, no address, no password."""
    out = {"at": int(time.time()), "parts": []}
    try:
        with open(OPT + "/images.env", encoding="utf-8") as f:
            env = dict(x.strip().split("=", 1) for x in f if "=" in x and not x.startswith("#"))
        rows = json.loads(subprocess.run([OPT + "/run.sh", "state"], capture_output=True, timeout=40, check=True).stdout or b"[]")
        for name, label, v in (("umami", "Umami", "UMAMI_VERSION"), ("umami-db", "Postgres", "POSTGRES_VERSION")):
            r = next((x for x in rows if name in (x.get("Names") or [])), None)
            out["parts"].append({"name": label, "version": env.get(v, ""), "running": bool(r) and r.get("State") == "running", "since": int(r.get("StartedAt") or 0) if r else 0})
    except (OSError, ValueError, subprocess.SubprocessError):
        out["error"] = "the containers could not be asked"
    try:
        with open("/proc/meminfo", encoding="ascii") as f:
            m = {x.split(":")[0]: int(x.split()[1]) for x in f}
        out["memory"] = [(m["MemTotal"] - m["MemAvailable"]) // 1024, m["MemTotal"] // 1024]
    except (OSError, KeyError, ValueError):
        pass
    s = os.statvfs("/")
    out["disk"] = [(s.f_blocks - s.f_bfree) * s.f_frsize >> 20, s.f_blocks * s.f_frsize >> 20]
    path = OPT + "/www/box-state.json"
    with open(path + ".new", "w", encoding="utf-8") as f:
        json.dump(out, f)
    os.chmod(path + ".new", 0o644)
    os.replace(path + ".new", path)


def main(a):
    try:
        if os.geteuid() != 0:
            raise Stop("run it with doas")
        if a == ["setup"]:
            setup()
        elif a == ["state"]:
            state()
        elif a == ["list"]:
            for w in sorted(sites(*tool()), key=lambda x: x.get("domain") or ""):
                print("  %-40s %s" % (w.get("domain"), w.get("id")))
        elif len(a) == 2 and a[0] == "add":
            add(a[1])
        elif a == ["tidy"]:
            tidy()
        elif len(a) == 3 and a[0] == "replay":
            replay(a[1], a[2])
        elif len(a) == 2 and a[0] == "login":
            login(a[1])
        else:
            print(__doc__)
            return 2
    except Stop as e:
        print("  " + str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
