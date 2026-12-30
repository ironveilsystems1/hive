"""A stand-in for Umami, as far as stats-admin and the gate in front need one."""
import http.server
import json
import sys

FIRST = {"admin": "umami"}
users, sites, film = dict(FIRST), [], {}


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def say(self, code, d):
        raw = json.dumps(d).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path.startswith("/api/teams/t-1/websites") and self.headers.get("Authorization") == "Bearer box":
            return self.say(200, {"data": sites})
        if self.path == "/replay":
            return self.say(200, film)
        self.say(200, {"ok": True})

    def do_POST(self):
        b = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        who = (self.headers.get("Authorization") or "")[7:]
        if self.path == "/reset":
            users.clear()
            users.update(FIRST)
            sites.clear()
            return self.say(200, {})
        if self.path == "/api/record":
            return self.say(400 if self.headers.get("Cookie") else 200, {})
        if self.path.startswith("/api/websites/w-") and who == "box":
            film.update(on=b["replayConfig"]["replayEnabled"], mask=b["replayConfig"]["maskLevel"])
            return self.say(200, {})
        if self.path == "/api/send":
            extra = [k for k in ("CF-Connecting-IP", "X-Forwarded-For", "Cookie", "Authorization") if self.headers.get(k)]
            with open(sys.argv[2], "a") as f:
                f.write("%s %s\n" % (self.headers.get("X-Box-Client"), ",".join(extra) or "none"))
            return self.say(200, {})
        if self.path == "/api/auth/login":
            return self.say(200, {"token": b["username"]}) if users.get(b["username"]) == b["password"] else self.say(401, {})
        if self.path == "/api/me/password":
            users[who] = b["newPassword"]
            return self.say(200, {})
        if self.path == "/api/users" and who == "admin":
            users[b["username"]] = b["password"]
            return self.say(200, {"id": "u-" + b["username"]})
        if self.path == "/api/teams" and who == "box":
            return self.say(200, [{"id": "t-1"}, {}])
        if self.path == "/api/teams/t-1/users" and who == "box":
            return self.say(200 if b == {"userId": "u-hive", "role": "team-view-only"} else 403, {})
        if self.path == "/api/websites" and who == "box" and b.get("teamId") == "t-1":
            sites.append({"id": "w-%d" % (len(sites) + 1), "domain": b["domain"]})
            return self.say(200, sites[-1])
        self.say(403, {})


http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
