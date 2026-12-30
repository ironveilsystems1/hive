#!/usr/bin/env python3
"""test-hive.py — WASP Hive server: authentication, ingest, compliance engine.

Standard library only, like the server. Starts the real server on localhost
with a throwaway key for the HTTP tests.

    python3 test/test-hive.py
"""
import calendar
import http.client
import json, re
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "hive"))
sys.path.insert(0, HERE)
import hive_server as hs  # noqa: E402
import hive_fixtures as fx  # noqa: E402

COMPLIANCE = json.load(open(os.path.join(REPO, "hive", "compliance.json"), encoding="utf-8"))
SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


class Crypto(unittest.TestCase):
    def test_password_roundtrip(self):
        h = hs.hash_password("correct horse battery")
        self.assertTrue(h.startswith("pbkdf2_sha256$600000$"))
        self.assertTrue(hs.check_password("correct horse battery", h))
        self.assertFalse(hs.check_password("correct horse batterY", h))
        self.assertFalse(hs.check_password("x", "garbage"))
        self.assertFalse(hs.check_password("x", hs.DUMMY_HASH))

    def test_totp_rfc6238_vector(self):
        # RFC 6238 appendix B, SHA-1, T=59 -> 94287082 (8 digits); 6 digits = 287082
        secret = __import__("base64").b32encode(b"12345678901234567890").decode()
        self.assertEqual(hs.totp_at(secret, 59 // 30), "287082")

    def test_totp_window_and_replay(self):
        now = 1_800_000_000
        step = now // 30
        code = hs.totp_at(SECRET, step)
        self.assertEqual(hs.totp_verify(SECRET, code, 0, now), step)
        self.assertEqual(hs.totp_verify(SECRET, hs.totp_at(SECRET, step - 1), 0, now), step - 1)
        self.assertIsNone(hs.totp_verify(SECRET, hs.totp_at(SECRET, step - 2), 0, now), "outside +-1 step")
        self.assertIsNone(hs.totp_verify(SECRET, code, step, now), "the same code twice is a replay")
        self.assertIsNone(hs.totp_verify(SECRET, "12345", 0, now))
        self.assertIsNone(hs.totp_verify(SECRET, "abcdef", 0, now))


class Engine(unittest.TestCase):
    def setUp(self):
        self.now = time.time()
        self.rep = fx.report("n1", "www.example.com", {}, self.now)

    def test_every_check_has_evidence_in_a_report(self):
        """A check whose field no report carries is a control that can only
        ever be 'unknown'. _hive.* is added by the Hive itself."""
        rep = hs.with_hive_facts(self.rep, None, self.now, 10)
        for cid, chk in COMPLIANCE["checks"].items():
            subs = chk["checks"] if chk["op"] in ("any", "all") else [chk]
            for sub in subs:
                self.assertIsNotNone(hs._get(rep, sub["field"]), "%s: %s not in a report" % (cid, sub["field"]))

    def test_compliance_file_is_consistent(self):
        for fw in COMPLIANCE["frameworks"]:
            seen = set()
            for ctl in fw["controls"]:
                self.assertNotIn(ctl["id"], seen, fw["id"])
                seen.add(ctl["id"])
                if ctl.get("status"):
                    self.assertIn(ctl["status"], ("operator", "exempt"))
                    self.assertTrue(ctl.get("reason"), "%s %s needs a reason" % (fw["id"], ctl["id"]))
                else:
                    self.assertTrue(ctl.get("checks"), "%s %s has no evidence" % (fw["id"], ctl["id"]))
                    for k in ctl["checks"]:
                        self.assertIn(k, COMPLIANCE["checks"])

    def test_clean_report_scores(self):
        ev = hs.evaluate(COMPLIANCE, hs.with_hive_facts(self.rep, None, self.now, 10), self.now)
        self.assertEqual(set(ev), {f["id"] for f in COMPLIANCE["frameworks"]})
        cis = {c["id"]: c for c in ev["cis8"]["controls"]}
        self.assertEqual(cis["6.3"]["status"], "pass")
        self.assertEqual(cis["8.9"]["status"], "fail", "no Wazuh means no central logs")
        self.assertEqual(cis["14"]["status"], "operator")
        self.assertEqual(cis["10.2"]["status"], "exempt")
        t = ev["cis8"]["tally"]
        scored = t["pass"] + t["partial"] + t["fail"] + t["unknown"]
        self.assertEqual(ev["cis8"]["score"], round(100.0 * (t["pass"] + 0.5 * t["partial"]) / scored))

    def test_findings_move_controls(self):
        self.rep["vulns"]["findings"] = [{"severity": "CRITICAL", "component": "x 1", "title": "t", "cve": ""}]
        self.rep["controls"]["mfa_enforce"] = False
        ev = hs.evaluate(COMPLIANCE, self.rep, self.now)
        cis = {c["id"]: c for c in ev["cis8"]["controls"]}
        self.assertEqual(cis["7.4"]["status"], "partial")
        self.assertEqual(cis["6.3"]["status"], "fail")
        self.assertEqual(cis["6.3"]["evidence"][0]["observed"], "no")

    def test_older_wasp_is_unknown_not_fail(self):
        del self.rep["controls"]
        ev = hs.evaluate(COMPLIANCE, self.rep, self.now)
        cis = {c["id"]: c for c in ev["cis8"]["controls"]}
        self.assertEqual(cis["6.3"]["status"], "unknown")

    def test_wazuh_evidence_comes_from_the_manager(self):
        row = {"at": int(self.now), "body": json.dumps({"agent": {"status": "active"}})}
        self.assertTrue(hs.with_hive_facts(self.rep, row, self.now, 10)["_hive"]["wazuh_active"])
        row_old = {"at": int(self.now) - 7200, "body": row["body"]}
        self.assertFalse(hs.with_hive_facts(self.rep, row_old, self.now, 10)["_hive"]["wazuh_active"])
        row_dis = {"at": int(self.now), "body": json.dumps({"agent": {"status": "disconnected"}})}
        self.assertFalse(hs.with_hive_facts(self.rep, row_dis, self.now, 10)["_hive"]["wazuh_active"])

    def test_summarise_states(self):
        s = lambda r, age=60: hs.summarise(r, self.now - age, self.now, 45)["state"]  # noqa: E731
        self.assertEqual(s(self.rep), "ok")
        self.assertEqual(s(self.rep, age=46 * 60), "stale")
        r = json.loads(json.dumps(self.rep)); r["vulns"]["result"] = "incomplete"
        self.assertEqual(s(r), "warning")
        r = json.loads(json.dumps(self.rep)); r["malware"]["findings"] = [{"severity": "CRITICAL"}]
        self.assertEqual(s(r), "critical")
        r = json.loads(json.dumps(self.rep)); r["integrity"]["tooling"] = "fail"
        self.assertEqual(s(r), "critical")
        r = json.loads(json.dumps(self.rep)); r["crowdsec"]["lapi_ok"] = False
        self.assertEqual(s(r), "warning")
        r = json.loads(json.dumps(self.rep)); r["seo"] = {"indexing": "discouraged"}
        self.assertEqual(s(r), "warning", "a site hidden from search engines is a warning")
        self.assertEqual(hs.summarise(r, self.now - 60, self.now, 45)["seo_indexing"], "discouraged")
        r["seo"]["indexing"] = "public"
        self.assertEqual(s(r), "ok")
        self.assertTrue(hs.validate_report({"schema": 1, "seo": "x"}), "seo must be an object")

    def test_appsec_evidence(self):
        cis = lambda r: {c["id"]: c for c in hs.evaluate(COMPLIANCE, r, self.now)["cis8"]["controls"]}  # noqa: E731
        self.assertEqual(cis(self.rep)["13.10"]["status"], "partial", "log-only CrowdSec is filtering after the fact")
        r = json.loads(json.dumps(self.rep))
        r["crowdsec"]["appsec"].update(enabled=True, listening=True)
        self.assertEqual(cis(r)["13.10"]["status"], "pass")
        r["crowdsec"]["appsec"]["listening"] = False
        self.assertEqual(cis(r)["13.10"]["status"], "partial")
        self.assertEqual(hs.summarise(r, self.now - 60, self.now, 45)["state"], "warning",
                         "AppSec on but not listening means requests pass uninspected")

    def test_validate_report(self):
        self.assertIsNone(hs.validate_report(self.rep))
        self.assertTrue(hs.validate_report({"schema": 2}))
        self.assertTrue(hs.validate_report([]))
        self.assertTrue(hs.validate_report({"schema": 1, "health": "x"}))
        self.assertTrue(hs.validate_report({"schema": 1, "vulns": {"findings": "x"}}))


class Http(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-days", "2", "-keyout", cls.d + "/k", "-out", cls.d + "/c", "-subj", "/CN=t"],
                       check=True, capture_output=True)
        cfg = dict(hs.DEFAULTS)
        cfg.update(LISTEN_ADDR="127.0.0.1", LISTEN_PORT="0", DATA_DIR=cls.d + "/data", CERT=cls.d + "/c",
                   KEY=cls.d + "/k", MAX_REPORT_BYTES="4096")
        cls.hive = hs.Hive(cfg)
        handler = hs.make_handler(cls.hive)
        handler.log_message = lambda *a: None
        cls.srv = hs.Server(("127.0.0.1", 0), handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cfg["CERT"], cfg["KEY"])
        cls.srv.tls = ctx
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        with cls.hive.store.conn() as c:
            c.execute("INSERT INTO nodes VALUES ('n1', ?, '', 0, 0)", (hs.sha256_hex("tok1"),))
            c.execute("INSERT INTO users VALUES ('ops', ?, ?, 0, 0, 0)", (hs.hash_password("pw-long-enough"), SECRET))
            c.execute("INSERT INTO accounts (name, role) VALUES ('ops', 'admin')")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        shutil.rmtree(cls.d, ignore_errors=True)

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPSConnection("127.0.0.1", self.port, context=ssl._create_unverified_context(), timeout=10)
        h = dict(headers or {})
        data = None
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            h.setdefault("Content-Type", "application/json")
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        out = r.read()
        c.close()
        return r, out

    def ingest(self, body, token="tok1", node="n1"):
        return self.req("POST", "/api/v1/report", body, {"Authorization": "Bearer " + token, "X-Hive-Node": node})

    def login(self, code=None, pw="pw-long-enough", ip_reset=True):
        if ip_reset:
            self.hive.fails.clear()
            with self.hive.store.conn() as c:
                c.execute("UPDATE users SET totp_last_step=0")
        code = code or hs.totp_at(SECRET, int(time.time() // 30))
        return self.req("POST", "/api/v1/login", {"user": "ops", "password": pw, "totp": code},
                        {"Origin": "https://127.0.0.1:%d" % self.port, "Host": "127.0.0.1:%d" % self.port})

    def test_ingest(self):
        rep = fx.report("n1", "www.example.com", {}, time.time())
        self.assertEqual(self.ingest(rep, token="wrong")[0].status, 401)
        self.assertEqual(self.ingest(rep, node="nope")[0].status, 401)
        self.assertEqual(self.ingest(b"x" * 5000)[0].status, 413)
        self.assertEqual(self.ingest(b"{not json")[0].status, 400)
        self.assertEqual(self.ingest({"schema": 9})[0].status, 400)
        small = {"schema": 1, "sent_at": int(time.time())}
        r = self.ingest(small)
        self.assertEqual(r[0].status, 200, "10.34: the answer carries what the Hive knows about this VM's links")

    def test_api_needs_a_session(self):
        for p in ("/api/v1/fleet", "/api/v1/node/n1", "/api/v1/compliance/cis8", "/api/v1/me"):
            self.assertEqual(self.req("GET", p)[0].status, 401, p)

    def test_static_has_security_headers(self):
        r, body = self.req("GET", "/")
        self.assertEqual(r.status, 200)
        csp = r.getheader("Content-Security-Policy")
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
        self.assertNotIn(b"<script>", body, "no inline script in the page")

    def test_login_flow(self):
        r, _ = self.login(code="000000")
        self.assertEqual(r.status, 401)
        r, _ = self.login(pw="wrong")
        self.assertEqual(r.status, 401)
        r, _ = self.login()
        self.assertEqual(r.status, 200)
        ck = r.getheader("Set-Cookie")
        for attr in ("HttpOnly", "Secure", "SameSite=Strict"):
            self.assertIn(attr, ck)
        sid = ck.split(";")[0]
        r, body = self.req("GET", "/api/v1/fleet", headers={"Cookie": sid})
        self.assertEqual(r.status, 200)
        self.assertIn("nodes", json.loads(body))
        r, body = self.req("GET", "/api/v1/compliance/pci4", headers={"Cookie": sid})
        self.assertEqual(json.loads(body)["framework"]["id"], "pci4")
        # The same code again is a replay.
        with self.hive.store.conn() as c:
            last = c.execute("SELECT totp_last_step FROM users").fetchone()[0]
        r, _ = self.login(code=hs.totp_at(SECRET, last), ip_reset=False)
        self.hive.fails.clear()
        self.assertEqual(r.status, 401)
        # Logout ends the session server-side.
        self.req("POST", "/api/v1/logout", {}, {"Cookie": sid})
        self.assertEqual(self.req("GET", "/api/v1/fleet", headers={"Cookie": sid})[0].status, 401)

    # ── Accounts (2.2) ───────────────────────────────────────────────────
    def cookie(self, r):
        return {"Cookie": r.getheader("Set-Cookie").split(";")[0]}

    def change(self, ck, what, body, secret=SECRET, user="ops"):
        """One change with its own ticket, as the page does it."""
        self.hive.fails.clear()
        with self.hive.store.conn() as c:
            c.execute("UPDATE users SET totp_last_step=0 WHERE name=?", (user,))
        r, b = self.req("POST", "/api/v1/users/ticket", {"totp": hs.totp_at(secret, int(time.time() // 30))}, ck)
        t = json.loads(b).get("ticket", "")
        r, b = self.req("POST", "/api/v1/users/" + what, body, dict(ck, **{"X-Hive-Ticket": t}))
        return r.status, json.loads(b)

    def finish(self, user, code, pw, secret):
        return self.req("POST", "/api/v1/setup/finish", {"user": user, "code": code, "password": pw,
                                                          "totp": hs.totp_at(secret, int(time.time() // 30))})

    def test_accounts(self):
        ck = self.cookie(self.login()[0])
        self.assertEqual(self.req("GET", "/api/v1/users")[0].status, 401)
        # Nothing without a fresh code, and a ticket buys one change.
        self.assertEqual(self.req("POST", "/api/v1/users/add", {"name": "ann"}, ck)[0].status, 403)
        st, j = self.change(ck, "add", {"name": "ann", "role": "viewer"})
        self.assertEqual(st, 200)
        code = j["setup_code"]
        self.assertRegex(code, r"^([A-Z2-9]{5}-){3}[A-Z2-9]{5}$")
        with self.hive.store.conn() as c:
            self.assertNotIn(code.replace("-", ""), str([tuple(r) for r in c.execute("SELECT * FROM accounts")]), "only its hash is kept")
        self.assertEqual(self.change(ck, "add", {"name": "ANN"})[0], 409, "one name, however it is written")
        self.assertEqual(self.change(ck, "add", {"name": "a b<"})[0], 400)
        # No password and no authenticator yet: no sign-in, whatever is typed.
        for totp in ("000000", hs.totp_at("", int(time.time() // 30))):
            self.assertEqual(self.req("POST", "/api/v1/login", {"user": "ann", "password": "", "totp": totp})[0].status, 401)
        self.hive.fails.clear()
        # A wrong code, a wrong name: the same answer.
        a = self.req("POST", "/api/v1/setup/start", {"user": "ann", "code": "AAAAA-AAAAA-AAAAA-AAAAA"})
        b = self.req("POST", "/api/v1/setup/start", {"user": "nobody", "code": code})
        self.assertEqual((a[0].status, a[1]), (b[0].status, b[1]))
        self.assertEqual(a[0].status, 401)
        r, b = self.req("POST", "/api/v1/setup/start", {"user": "ann", "code": code.lower().replace("-", " ")})
        self.assertEqual(r.status, 200, "typed small and without dashes is fine")
        d = json.loads(b)
        self.assertEqual(d["needs"], ["password", "totp"])
        # Short, or with the wrong six digits: not used up.
        self.assertEqual(self.finish("ann", code, "short", d["secret"])[0].status, 400)
        self.assertEqual(self.finish("ann", code, "a long enough one", SECRET)[0].status, 401)
        r, b = self.finish("ann", code, "a long enough one", d["secret"])
        self.assertEqual((r.status, json.loads(b)["role"]), (200, "viewer"))
        ann = self.cookie(r)
        self.assertEqual(self.finish("ann", code, "another long one!", d["secret"])[0].status, 401, "a setup code works once")
        # A viewer sees the fleet and changes nothing.
        self.assertEqual(self.req("GET", "/api/v1/fleet", headers=ann)[0].status, 200)
        self.assertEqual(self.req("GET", "/api/v1/users", headers=ann)[0].status, 403)
        for p in ("users/ticket", "users/add", "users/role", "library/ticket", "library/upload", "library/remove"):
            self.assertEqual(self.req("POST", "/api/v1/" + p, {"name": "ann", "role": "admin"}, ann)[0].status, 403, p)
        # A new authenticator: signed out, the old one is dead, the password is still asked for.
        st, j = self.change(ck, "reset", {"name": "ann", "what": "totp"})
        self.assertEqual(st, 200)
        self.assertEqual(self.req("GET", "/api/v1/fleet", headers=ann)[0].status, 401)
        self.assertEqual(self.req("POST", "/api/v1/login", {"user": "ann", "password": "a long enough one",
                                                            "totp": hs.totp_at(d["secret"], int(time.time() // 30))})[0].status, 401)
        r, b = self.req("POST", "/api/v1/setup/start", {"user": "ann", "code": j["setup_code"]})
        d2 = json.loads(b)
        self.assertEqual(d2["needs"], ["totp"])
        self.assertNotEqual(d2["secret"], d["secret"])
        self.assertEqual(self.finish("ann", j["setup_code"], "not her password", d2["secret"])[0].status, 401, "the code alone takes no account")
        self.assertEqual(self.finish("ann", j["setup_code"], "a long enough one", d2["secret"])[0].status, 200)
        # A new password: the authenticator she has is still asked for.
        st, j = self.change(ck, "reset", {"name": "ann", "what": "password"})
        r, b = self.req("POST", "/api/v1/setup/start", {"user": "ann", "code": j["setup_code"]})
        self.assertEqual(json.loads(b)["needs"], ["password"])
        self.assertNotIn("secret", json.loads(b))
        self.assertEqual(self.finish("ann", j["setup_code"], "yet another long one", SECRET)[0].status, 401)
        # An old code is no code; and a second reset adds to the first.
        with self.hive.store.conn() as c:
            c.execute("UPDATE accounts SET setup_until=1 WHERE name='ann'")
        self.assertEqual(self.req("POST", "/api/v1/setup/start", {"user": "ann", "code": j["setup_code"]})[0].status, 401)
        st, j = self.change(ck, "reset", {"name": "ann", "what": "totp"})
        self.hive.fails.clear()
        self.assertEqual(json.loads(self.req("POST", "/api/v1/setup/start", {"user": "ann", "code": j["setup_code"]})[1])["needs"], ["password", "totp"])
        # Not yourself; and what an administrator can do to others.
        for w in ("disable", "remove", "role"):
            self.assertEqual(self.change(ck, w, {"name": "OPS", "role": "viewer"})[0], 400, w)
        self.assertEqual(self.change(ck, "disable", {"name": "ann"})[0], 200)
        self.assertEqual(self.req("POST", "/api/v1/setup/start", {"user": "ann", "code": j["setup_code"]})[0].status, 401, "disabled")
        self.assertEqual(self.change(ck, "enable", {"name": "ann"})[0], 200)
        self.assertEqual(self.change(ck, "role", {"name": "ann", "role": "admin"})[0], 200)
        r, b = self.req("GET", "/api/v1/users", headers=ck)
        u = {x["name"]: x for x in json.loads(b)["users"]}
        self.assertEqual((u["ann"]["role"], u["ann"]["state"], u["ops"]["state"]), ("admin", "waiting", "active"))
        self.assertNotIn(b"pbkdf2", b)
        self.assertNotIn(SECRET.encode(), b)
        self.assertEqual(self.change(ck, "remove", {"name": "ann"})[0], 200)
        self.assertEqual(self.change(ck, "reset", {"name": "ann", "what": "both"})[0], 404)
        self.hive.fails.clear()

    def test_attacks_say_who_is_missing(self):
        with self.hive.store.conn() as c:
            c.execute("DELETE FROM reports WHERE node='n1'")
        ck = self.cookie(self.login()[0])
        get = lambda: json.loads(self.req("GET", "/api/v1/attacks", headers=ck)[1])["blind"]
        self.assertEqual(get(), [["n1", "silent"]])
        self.ingest({"schema": 1, "sent_at": int(time.time()), "crowdsec": {"attacks_state": "ok", "lapi_ok": True}})
        self.assertEqual(get(), [])
        time.sleep(1.1)
        self.ingest({"schema": 1, "sent_at": int(time.time()), "crowdsec": {"attacks_state": "failed", "lapi_ok": True}})
        self.assertEqual(get(), [["n1", "failed"]])

    def test_flaws_nobody_can_use_keep_their_reason(self):
        ck = self.cookie(self.login()[0])
        time.sleep(1.1)
        f = {"where": "mariadb", "severity": "HIGH", "cve": "CVE-2026-20003", "component": "stdlib 1", "fix": "2"}
        self.ingest({"schema": 1, "sent_at": int(time.time()), "host": {"at": 1, "findings": [f, dict(f, na="never started" + "x" * 500), dict(f, na=["x"])]}})
        got = [x["na"] for x in json.loads(self.req("GET", "/api/v1/vulns", headers=ck)[1])["findings"]]
        self.assertEqual(got[0], "", "an older WASP sends no reason: the flaw counts")
        self.assertTrue(got[1].startswith("never started") and len(got[1]) <= 201)
        self.assertEqual(len(got), 2, "not a text: the flaw counts, as the first one does")

    def test_the_same_flaw_on_many_sites_is_sent_once(self):
        ck = self.cookie(self.login()[0]); now = int(time.time())
        f = {"where": "crowdsec", "severity": "HIGH", "cve": "CVE-2026-20001", "component": "stdlib 1", "fix": "2"}
        with self.hive.store.lock, self.hive.store.conn() as c:
            for i, own in ((1, []), (2, []), (3, [dict(f, cve="CVE-2026-20009")])):
                c.execute("INSERT INTO nodes (name, client, token_hash, created) VALUES (?,?,?,?)", ("same%d" % i, "Client %d" % (i // 2), "x%d" % i, now))
                c.execute("INSERT INTO reports (node, received_at, body) VALUES (?,?,?)", ("same%d" % i, now, json.dumps({"schema": 1, "sent_at": now, "host": {"at": 1, "findings": [f] + own}})))
        try:
            got = {x["cve"]: x for x in json.loads(self.req("GET", "/api/v1/vulns", headers=ck)[1])["findings"] if any(n.startswith("same") for n in x["nodes"])}
            self.assertEqual(sorted(got["CVE-2026-20001"]["nodes"]), ["same1", "same2", "same3"])
            self.assertEqual(got["CVE-2026-20009"]["nodes"], ["same3"])
            self.assertNotIn("node", got["CVE-2026-20009"])
            one = json.loads(self.req("GET", "/api/v1/compliance/cis8?client=Client%201", headers=ck)[1])
            self.assertEqual([n["node"] for n in one["nodes"]], ["same2", "same3"], "one client's sites only")
            self.assertEqual(json.loads(self.req("GET", "/api/v1/compliance/cis8?client=x%27%20OR%201=1", headers=ck)[1])["nodes"], [])
        finally:
            with self.hive.store.lock, self.hive.store.conn() as c:
                c.execute("DELETE FROM nodes WHERE name LIKE 'same%'"); c.execute("DELETE FROM reports WHERE node LIKE 'same%'")

    def test_history_thins_and_keeps_the_worst(self):
        now, day = (int(time.time()) // 86400) * 86400 + 43200, 86400
        fine = {"schema": 1, "health": {"check_rc": 0}}
        good, bad = json.dumps(fine), json.dumps(dict(fine, malware={"findings": [{"severity": "CRITICAL"}]}))
        self.assertEqual([hs.summarise(json.loads(x), 1, 1, 1)["state"] for x in (good, bad)], ["ok", "critical"])
        worst_day, worst_hour = (now // day - 60) * day + 7 * 900, (now // day - 20) * day + 900
        with self.hive.store.lock, self.hive.store.conn() as c:
            for d in (2, 20, 60):
                for q in range(96):
                    at = (now // day - d) * day + q * 900
                    c.execute("INSERT INTO reports (node, received_at, body) VALUES (?,?,?)", ("thin", at, bad if at in (worst_day, worst_hour) else good))
        def left(d):
            lo = (now // day - d) * day
            with self.hive.store.conn() as c:
                return [r[0] for r in c.execute("SELECT received_at FROM reports WHERE node='thin' AND received_at>=? AND received_at<? ORDER BY 1", (lo, lo + day))]
        try:
            self.assertGreater(self.hive.thin(now, most=90), 0)
            self.assertEqual(len(left(20)), 96, "one run does a limited amount of work")
            self.hive.thin(now)
            self.assertEqual(len(left(2)), 96, "every report of the last week stays")
            self.assertEqual(len(left(20)), 24, "then one an hour")
            self.assertEqual(left(60), [worst_day], "then one a day: the worst, not the last")
            self.assertEqual(left(20)[0], worst_hour)
            self.assertEqual(left(20)[1], (now // day - 20) * day + 7 * 900, "of equals, the newest")
            self.assertEqual(self.hive.thin(now), 0, "and a second run finds nothing to do")
        finally:
            with self.hive.store.lock, self.hive.store.conn() as c:
                c.execute("DELETE FROM reports WHERE node='thin'")

    def test_places(self):
        cfg = dict(hs.DEFAULTS, HOME="41.88,-87.63,Chicago", PLACES="33.45,-112.07,Phoenix: phx-* 10.40.0.0/16; 51.5,-0.12,London: ldn-1; 95,0,Nowhere: a; 1,2,Empty:; x: b")
        p, bad = hs.places(cfg)
        self.assertEqual([x["name"] for x in p], ["Chicago", "Phoenix", "London"])
        self.assertEqual(len(bad), 3)
        for node, ip, want in (("PHX-7", "", 1), ("wp1", "10.40.3.2", 1), ("wp1", "::ffff:10.40.3.2", 1), ("ldn-1", "10.40.3.2", 2), ("wp1", "10.20.0.1", 0), ("wp1", "?", 0)):
            self.assertEqual(hs.place_of(p, node, ip), want, (node, ip))
        self.assertIsNone(hs.home({"HOME": "nan,0,x"}))

    def test_attacks_land_where_the_site_is(self):
        now = int(time.time())
        ck = self.cookie(self.login()[0]); time.sleep(1.1)
        self.ingest({"schema": 1, "sent_at": now, "domain": "www.here.example"})
        old = self.hive.cfg["PLACES"]
        try:
            self.hive.cfg["PLACES"] = "33.45,-112.07,Phoenix: n1"
            with self.hive.store.lock, self.hive.store.conn() as c:
                c.execute("DELETE FROM attacks")
                a = {"at": now - 60, "ip": "198.51.100.7", "cn": "NL", "what": "x/y", "site": "here.example"}
                hs.store_attacks(c, "gone", {"attacks": [a, dict(a, site="other.example", ip="198.51.100.8")]}, now)
            d = json.loads(self.req("GET", "/api/v1/attacks?hours=1", headers=ck)[1])
            self.assertEqual({e[7]: e[10] for e in d["events"]}, {"here.example": 1, "other.example": 0}, "by its site, whoever sent it")
            self.assertEqual(d["landed"][0][1] + d["landed"][-1][1], 2)
            self.assertEqual(d["places"][1], {"lat": 33.45, "lon": -112.07, "name": "Phoenix"}, "no names or networks of VMs")
        finally:
            self.hive.cfg["PLACES"] = old
            with self.hive.store.lock, self.hive.store.conn() as c:
                c.execute("DELETE FROM attacks")

    def two_clients(self, now):
        """Two clients on one CrowdSec: b1 sends an alert about a1's site too."""
        doms = {"a1": "www.a.example", "a2": "shop.a.example", "b1": "b.example"}
        with self.hive.store.lock, self.hive.store.conn() as c:
            c.execute("DELETE FROM attacks")
            for n, d in doms.items():
                c.execute("INSERT INTO nodes (name, client, token_hash, created) VALUES (?,?,?,?)", (n, "Client " + n[0].upper(), "x", now))
                rep = {"schema": 1, "sent_at": now, "domain": d, "health": {"check_rc": 0}, "host": {"at": 1, "findings": [
                    {"where": "x", "severity": "HIGH", "cve": "CVE-2026-3000%d" % (n[0] == "b"), "component": "y", "fix": "2"}]}}
                c.execute("INSERT INTO reports VALUES (?,?,?,?,?)", (n, now, now, "10.9.9.9", json.dumps(rep)))
                hs.count_day(c, n, now, rep)
            one = lambda i, site: {"at": now - 60 * i, "ip": "198.51.100.%d" % i, "cn": "NL", "net": "Net of " + site, "what": "x/http-probing", "site": site, "blocked": True}
            hs.store_attacks(c, "b1", {"attacks": [one(1, "a.example"), one(2, "b.example"), one(3, "")], "blocks": []}, now)
            hs.store_attacks(c, "a1", {"attacks": [one(4, "shop.a.example"), one(5, "elsewhere.example"), one(6, "")]}, now)
            hs.add_user(c, "cas", "client")
            c.execute("UPDATE users SET pw_hash=(SELECT pw_hash FROM users WHERE name='ops'), totp_secret=? WHERE name='cas'", (SECRET,))
            sid = "s" * 40
            c.execute("INSERT INTO sessions VALUES (?,?,?,?,?)", (hs.sha256_hex(sid), "cas", now, now + 3600, ""))
        return {"Cookie": "hive_session=" + sid}

    def forget_two_clients(self):
        with self.hive.store.lock, self.hive.store.conn() as c:
            c.execute("DELETE FROM attacks")
            for t, k in (("nodes", "name"), ("reports", "node"), ("days", "node")):
                c.execute("DELETE FROM %s WHERE %s IN ('a1','a2','b1')" % (t, k))
            for t, k in (("users", "name"), ("accounts", "name"), ("sessions", "user")):
                c.execute("DELETE FROM %s WHERE %s='cas'" % (t, k))

    def grant(self, *clients):
        with self.hive.store.lock, self.hive.store.conn() as c:
            c.execute("UPDATE accounts SET clients=? WHERE name='cas'", (json.dumps(clients),))

    def test_who_may_look_up_and_who_may_ask(self):
        now = int(time.time())
        ck = self.two_clients(now)
        ops = {"Cookie": "hive_session=" + "o" * 40}
        post = lambda p, b, h: (lambda r: (r[0].status, json.loads(r[1] or b"{}")))(self.req("POST", "/api/v1/" + p, b, h))      # noqa: E731
        asked, desk, old = [], self.hive.desk, self.hive.cfg["LINKCHECK"]
        keep = desk.ask, desk.own
        desk.ask = lambda *a, **k: asked.append(a) or (200, b"{}", {})
        desk.own = lambda t: {"level": "ok"}
        try:
            with self.hive.store.lock, self.hive.store.conn() as c:
                c.execute("INSERT INTO sessions VALUES (?,?,?,?,?)", (hs.sha256_hex("o" * 40), "ops", now, now + 3600, ""))
                c.execute("INSERT INTO links_inventory VALUES ('a1', 1, ?)", (json.dumps([{"domain": "www.evil.example", "where": "Home"}]),))
            self.grant("Client A")
            self.assertEqual(self.req("GET", "/api/v1/lookup")[0].status, 401)
            self.assertEqual(post("lookup/own", {"d": "x.example"}, {})[0], 401)
            for p in ("lookup", "services", "lookup/scan/0196d976-07f6-7aae-8a57-aa019145f31c"):
                self.assertEqual(self.req("GET", "/api/v1/" + p, headers=ck)[0].status, 403, p)
            for p in ("read", "own", "webrisk"):
                self.assertEqual(post("lookup/" + p, {"d": "x.example"}, ck)[0], 403, p)
            self.assertEqual(post("lookup/own", {"d": "x.example"}, ops)[0], 409, "off until LINKCHECK=1")
            self.hive.cfg["LINKCHECK"] = "1"
            st, j = post("lookup/read", {"d": "https://evil.example/a?token=SECRET"}, ops)
            self.assertEqual((st, j["ours"][0]["node"], j["target"]["url"]), (200, "a1", "https://evil.example/"))
            self.assertEqual(post("lookup/read", {"d": "10.1.1.1"}, ops)[0], 400)
            self.assertEqual(post("lookup/own", {"d": "evil.example"}, ops)[0], 200)
            self.assertEqual(post("lookup/webrisk", {"d": "evil.example"}, ops)[0], 409, "switched off")
            self.assertEqual(post("services/webrisk", {"on": True, "key": "k" * 20}, ops)[0], 403, "a fresh code for each change")
            desk.save("webrisk", {"on": True, "key": "k" * 20})
            self.assertEqual(post("lookup/webrisk", {"d": "evil.example"}, ops)[0], 200)
            for much in ("site", "page", "whole"):
                for s in ("own", "webrisk"):
                    st, j = post("lookup/" + s, {"d": "https://evil.example/reset/SECRET", "scope": much}, ops)
                    self.assertEqual((st, j["url"], j["body"]["scope"]), (200, "https://evil.example/", much))
            self.assertEqual(sum("SECRET" in repr(a) for a in asked), 1, "sent once: when the whole path was chosen")
            self.assertEqual(post("lookup/webrisk", {"d": "evil.example", "scope": "all"}, ops)[0], 409)
            with self.hive.store.conn() as c:
                kept = repr([tuple(r) for q in ("SELECT * FROM lookups", "SELECT * FROM audit WHERE action='lookup'") for r in c.execute(q)])
                self.assertEqual(json.loads(c.execute("SELECT body FROM lookups WHERE service='own'").fetchone()[0])["scope"], "site")
            self.assertNotIn("SECRET", kept)
            self.assertNotIn("reset", kept)
            self.assertIn("one page of it with its whole path", kept)
            self.assertEqual(post("lookup/abuseipdb", {"d": "evil.example"}, ops)[0], 409, "that one knows addresses only")
            self.assertEqual(post("lookup/__init__", {"d": "evil.example"}, ops)[0], 404)
            with self.hive.store.lock, self.hive.store.conn() as c:
                self.assertIn("evil.example", c.execute("SELECT detail FROM audit WHERE action='lookup'").fetchone()[0])
                c.execute("UPDATE accounts SET role='viewer' WHERE name='cas'")
            self.assertEqual(post("lookup/own", {"d": "evil.example"}, ck)[0], 200)
            self.assertEqual(post("lookup/webrisk", {"d": "evil.example"}, ck)[0], 403, "a viewer spends nobody's quota")
            self.assertEqual(self.req("GET", "/api/v1/services", headers=ck)[0].status, 403)
            self.assertEqual(self.req("GET", "/api/v1/lookup/scan/0196d976-07f6-7aae-8a57-aa019145f31c", headers=ops)[0].status, 404, "only scans made here")
            self.assertEqual(len(asked), 4)
        finally:
            desk.ask, desk.own = keep
            self.hive.cfg["LINKCHECK"] = old
            if os.path.exists(desk.file):
                os.unlink(desk.file)
            with self.hive.store.conn() as c:
                c.execute("DELETE FROM sessions WHERE user='ops'")
                for t in ("lookups", "lookup_use", "links_inventory"):
                    c.execute("DELETE FROM " + t)
            self.forget_two_clients()

    def test_a_name_for_a_site(self):
        """2.14: for the eye only, by administrators only, and in a client's own view too."""
        now = int(time.time())
        ck = self.two_clients(now)
        ops = {"Cookie": "hive_session=" + "o" * 40}
        with self.hive.store.lock, self.hive.store.conn() as c:
            c.execute("INSERT INTO sessions VALUES (?,?,?,?,?)", (hs.sha256_hex("o" * 40), "ops", now, now + 3600, ""))
        put = lambda node, label, h=ops: (lambda r: (r[0].status, json.loads(r[1] or b"{}")))(self.req("POST", "/api/v1/node-name", {"node": node, "label": label}, h))      # noqa: E731
        fleet = lambda h: {n["node"]: n["label"] for n in json.loads(self.req("GET", "/api/v1/fleet", headers=h)[1])["nodes"]}      # noqa: E731
        try:
            self.assertEqual(put("a1", "x", {})[0], 401)
            self.assertEqual(put("a1", "x", ck)[0], 403)
            self.assertEqual(put("a1", "  The \n Clinic\x00 <b>  "), (200, {"node": "a1", "label": "The Clinic <b>"}))
            self.assertEqual(fleet(ops)["a1"], "The Clinic <b>")
            for bad, st in (("the clinic <B>", 409), ("a1", 409), ("x" * 61, 400), (7, 400), (["x"], 400)):
                self.assertEqual(put("b1", bad)[0], st, bad)
            self.assertEqual(put("nobody", "x")[0], 404)
            self.grant("Client A")
            self.assertEqual(fleet(ck), {"a1": "The Clinic <b>", "a2": ""})
            for p in ("vulns", "outside"):
                self.assertIn("The Clinic <b>", [s["label"] for s in json.loads(self.req("GET", "/api/v1/" + p, headers=ck)[1])["sites"]], p)
            self.assertEqual(json.loads(self.req("GET", "/api/v1/node/a1", headers=ck)[1])["label"], "The Clinic <b>")
            for same in ("a1", " "):
                put("a1", "Again")
                self.assertEqual(put("a1", same)[1]["label"], "", "its own name, or none: as before")
            self.assertEqual(fleet(ops)["a1"], "")
            with self.hive.store.conn() as c:
                self.assertIn("a1: The Clinic", c.execute("SELECT detail FROM audit WHERE action='node-name' ORDER BY rowid").fetchone()[0])
        finally:
            with self.hive.store.conn() as c:
                c.execute("DELETE FROM node_names")
                c.execute("DELETE FROM sessions WHERE user='ops'")
            self.forget_two_clients()

    def test_the_outside_view(self):
        """2.12: kept once per VM, cleaned, one point once with its sites, and
        a client sees its own."""
        now, item = int(time.time()), lambda i, s, w="w", d="d": {"group": "mail", "id": i, "state": s, "what": w, "do": d}
        bad = {"at": now, "host": "one.example\n<b>", "items": [item("dmarc", "fix", "No DMARC\x00", "add"), item("dmarc", "pass"), item("spf", "pass"),
               item("x y", "fix"), item("q", "broken"), {"group": "evil", "id": "a", "state": "fix"}, 7] + [item("n%d" % i, "weak", "w" * 900) for i in range(2)]}
        ck = self.two_clients(now)
        ops = {"Cookie": "hive_session=" + "o" * 40}
        with self.hive.store.lock, self.hive.store.conn() as c:
            c.execute("INSERT INTO sessions VALUES (?,?,?,?,?)", (hs.sha256_hex("o" * 40), "ops", now, now + 3600, ""))
            for n in ("a1", "b1"):
                c.execute("UPDATE nodes SET token_hash=? WHERE name=?", (hs.sha256_hex("tok-" + n[0]), n))
        try:
            self.assertEqual(self.ingest({"schema": 1, "outside": []})[0].status, 400)
            for _ in range(2):
                self.assertEqual(self.ingest({"schema": 1, "outside": bad}, "tok-a", "a1")[0].status, 200)
            self.assertEqual(self.ingest({"schema": 1, "outside": {"at": now, "host": "b.example", "items": [item("dmarc", "fix", "No DMARC", "add")]}}, "tok-b", "b1")[0].status, 200)
            with self.hive.store.conn() as c:
                self.assertEqual(c.execute("SELECT COUNT(*) FROM outside WHERE node='a1'").fetchone()[0], 1)
                self.assertNotIn("outside", c.execute("SELECT body FROM reports WHERE node='a1' ORDER BY received_at DESC").fetchone()[0])
            full = json.loads(self.req("GET", "/api/v1/outside", headers=ops)[1])
            pt = [p for p in full["points"] if p["id"] == "dmarc"]
            self.assertEqual((len(pt), sorted(o["node"] for o in pt[0]["on"])), (1, ["a1", "b1"]))
            self.assertEqual(pt[0]["on"][0]["what"], "No DMARC")
            self.assertEqual(sorted(p["id"] for p in full["points"]), ["dmarc", "n0", "n1"], "unknown groups, states and ids are dropped, and what is in order is not a point")
            self.assertTrue(all(len(o["what"]) <= 200 for p in full["points"] for o in p["on"]))
            self.assertEqual([(s["fix"], s["weak"], s["pass"]) for s in full["sites"] if s["node"] == "a1"], [(1, 2, 1)])
            # An old VM sends none: what is there stays, and nothing breaks.
            self.assertEqual(self.ingest({"schema": 1, "outside": {"at": 0, "items": []}}, "tok-a", "a1")[0].status, 200)
            self.grant("Client A")
            mine = json.loads(self.req("GET", "/api/v1/outside", headers=ck)[1])
            self.assertEqual([s["node"] for s in mine["sites"]], ["a1", "a2"])
            self.assertEqual({o["node"] for p in mine["points"] for o in p["on"]}, {"a1"})
            self.assertEqual(json.loads(self.req("GET", "/api/v1/node/a1", headers=ck)[1])["outside"]["host"], "one.example<b>")
        finally:
            with self.hive.store.conn() as c:
                c.execute("DELETE FROM outside")
                c.execute("DELETE FROM sessions WHERE user='ops'")
            self.forget_two_clients()

    def test_a_clients_account_sees_its_own_sites_only(self):
        now = int(time.time())
        ck = self.two_clients(now)
        get = lambda p, h=ck: (lambda r: (r[0].status, r[1]))(self.req("GET", "/api/v1/" + p, headers=h))    # noqa: E731
        try:
            # Nothing until something is granted.
            self.assertEqual(json.loads(get("fleet")[1])["nodes"], [])
            self.assertEqual(json.loads(get("attacks?hours=1")[1])["total"]["attacks"], 0)
            self.assertEqual(json.loads(get("vulns")[1])["sites"], [])
            self.assertEqual(get("node/a1")[0], 404)
            self.assertEqual(json.loads(get("monthly")[1])["sites"], [])
            self.grant("Client A")
            f = json.loads(get("fleet")[1])
            self.assertEqual([n["node"] for n in f["nodes"]], ["a1", "a2"])
            self.assertIsNone(f["wazuh"])
            a = json.loads(get("attacks?hours=1")[1])
            self.assertEqual(sorted(e[7] for e in a["events"]), ["", "a.example", "shop.a.example"], "its sites, whoever sent them; and what its own VM saw without a site")
            self.assertEqual(a["total"]["attacks"], 3)
            # Every page he may open, whole: not a word of the other client in it.
            pages = ["fleet", "attacks?hours=1", "attacks/log?hours=1", "attacks.csv?hours=1", "blocks", "vulns", "compliance/cis8", "monthly", "node/a1",
                     "attacks?hours=1&site=b.example", "attacks/log?hours=1&site=b.example", "attacks/log?hours=1&q=b.example", "monthly?client=Client%20B", "monthly?site=b.example",
                     "attacks.csv?hours=1&client=Client%20B", "compliance/cis8?client=Client%20B"]
            for p in pages:
                st, b = get(p)
                self.assertEqual(st, 200, p)
                for word in (b"b1", b"Client B", b"Net of b.example", b"CVE-2026-30001", b"198.51.100.2\"", b"elsewhere", b"10.9.9.9"):
                    if word.decode() not in urllib.parse.unquote(p):     # his own question, given back
                        self.assertNotIn(word, b, "%s: %r" % (p, word))
            self.assertEqual(json.loads(get("monthly?client=Client%20B")[1])["total"]["n"], 0)
            # Another's VM, and one that does not exist: the same answer.
            self.assertEqual(get("node/b1"), get("node/nope"))
            for p in ("users", "wazuh", "library", "audit.csv", "packages", "made-later"):
                self.assertIn(get(p)[0], (401, 403), p)
            for p in ("users/ticket", "users/role", "library/ticket", "library/upload"):
                self.assertEqual(self.req("POST", "/api/v1/" + p, {"name": "cas", "role": "admin", "clients": ["Client B"]}, ck)[0].status, 403, p)
            # The other one's VM claims a1's domain: he keeps only what his own VMs sent about it.
            with self.hive.store.lock, self.hive.store.conn() as c:
                c.execute("UPDATE reports SET body=? WHERE node='a2'", (json.dumps({"schema": 1, "domain": "b.example"}),))
            b = json.loads(get("attacks?hours=1")[1])
            self.assertNotIn("b.example", [e[7] for e in b["events"]], "claiming a domain does not show its attacks")
            # Taken away: gone at the next request, without signing out.
            self.grant()
            self.assertEqual(json.loads(get("fleet")[1])["nodes"], [])
            with self.hive.store.lock, self.hive.store.conn() as c:
                c.execute("UPDATE accounts SET clients='not json', role='made-up' WHERE name='cas'")
            self.assertEqual(json.loads(get("fleet")[1])["nodes"], [], "a role nobody knows sees nothing")
        finally:
            self.forget_two_clients()

    def test_an_administrator_grants_clients(self):
        ck = self.cookie(self.login()[0])
        st, j = self.change(ck, "add", {"name": "kim", "role": "client", "clients": ["Client Z"]})
        self.assertEqual(st, 200)
        kim = lambda: next(u for u in json.loads(self.req("GET", "/api/v1/users", headers=ck)[1])["users"] if u["name"] == "kim")     # noqa: E731
        self.assertEqual((kim()["role"], kim()["clients"]), ("client", ["Client Z"]))
        self.assertEqual(self.change(ck, "role", {"name": "kim", "role": "client", "clients": "Client Z"})[0], 400)
        self.assertEqual(self.change(ck, "role", {"name": "kim", "role": "viewer", "clients": ["Client Z"]})[0], 200)
        self.assertEqual((kim()["role"], kim()["clients"]), ("viewer", []))
        self.assertEqual(self.change(ck, "remove", {"name": "kim"})[0], 200)

    def test_monthly_report(self):
        now = int(time.time())
        self.two_clients(now)
        ck = self.cookie(self.login()[0])
        get = lambda p: json.loads(self.req("GET", "/api/v1/monthly?" + p, headers=ck)[1])     # noqa: E731
        try:
            d = get("from=%d&to=%d&client=Client%%20A" % (now - 86400, now + 60))
            self.assertEqual((d["total"]["n"], d["total"]["stopped"], d["total"]["lands"]), (3, 3, 1))
            self.assertEqual(sum(d["bars"]), 3)
            self.assertEqual([x["node"] for x in d["sites"]], ["a1", "a2"])
            self.assertEqual(d["sites"][0]["days"][-1], [now // 86400, 2, 1], "healthy, one report")
            self.assertIsNone(d["before"], "the Hive was not there for the time before: nothing to compare with")
            self.assertEqual(get("from=%d&to=%d&site=b.example" % (now - 86400, now + 60))["total"]["n"], 1)
            self.assertEqual(get("from=%d&to=%d&q=elsewhere" % (now - 86400, now + 60))["total"]["n"], 1)
            for bad in ("from=9&to=5", "from=0&to=%d" % now):
                self.assertEqual(self.req("GET", "/api/v1/monthly?" + bad, headers=ck)[0].status, 400)
            csv = self.req("GET", "/api/v1/attacks.csv?from=%d&to=%d&client=Client%%20A" % (now - 86400, now + 60), headers=ck)[1].decode()
            self.assertEqual(len(csv.strip().split("\r\n")), 4, "the same three, and the heading")
            log = self.req("GET", "/api/v1/audit.csv", headers=ck)
            self.assertEqual((log[0].status, log[1][:12]), (200, b"time_utc,who"))
        finally:
            self.forget_two_clients()

    def test_days_from_before_are_filled_once(self):
        day = int(time.time()) // 86400
        good, bad = {"schema": 1, "health": {"check_rc": 0}}, {"schema": 1, "health": {"check_rc": 2}}
        with self.hive.store.lock, self.hive.store.conn() as c:
            for d, r in ((3, good), (3, bad), (3, good), (2, good)):
                c.execute("INSERT INTO reports VALUES (?,?,?,?,?)", ("old", (day - d) * 86400 + 99, 0, "", json.dumps(r)))
            hs.count_day(c, "old", day * 86400 + 5, good)
        try:
            for _ in range(2):
                self.hive.fill_days()
                with self.hive.store.conn() as c:
                    self.assertEqual([tuple(r) for r in c.execute("SELECT day, worst, n FROM days WHERE node='old' ORDER BY day")],
                                     [(day - 3, 0, 3), (day - 2, 2, 1), (day, 2, 1)])
        finally:
            with self.hive.store.lock, self.hive.store.conn() as c:
                c.execute("DELETE FROM days WHERE node='old'"); c.execute("DELETE FROM reports WHERE node='old'")

    def test_attack_log(self):
        now = int(time.time())
        one = lambda i, **k: dict({"at": now - 60 * i, "ip": "198.51.100.%d" % (i % 250), "cn": "NL", "net": "Example Net", "what": "crowdsecurity/http-probing", "site": "a.example", "hits": 3, "blocked": True}, **k)
        old = one(1, at=now - 200 * 86400, ip="203.0.113.200", site="old.example")
        with self.hive.store.conn() as c:
            c.execute("DELETE FROM attacks")
            hs.store_attacks(c, "n1", {"attacks": [one(i) for i in range(150)] + [old, one(3, net='=HYPERLINK("x")', site="b.example")]}, now)
        self.assertEqual(self.req("GET", "/api/v1/attacks/log")[0].status, 401)
        self.assertEqual(self.req("GET", "/api/v1/attacks.csv")[0].status, 401)
        ck = self.cookie(self.login()[0])
        get = lambda x: json.loads(self.req("GET", "/api/v1/attacks/log?" + x, headers=ck)[1])
        a = get("hours=24")
        self.assertEqual((a["total"], len(a["rows"]), bool(a["next"])), (151, 100, True))
        b = get("hours=24&before=" + a["next"])
        self.assertEqual((len(b["rows"]), b["next"]), (51, ""))
        self.assertEqual(len({json.dumps(r) for r in a["rows"] + b["rows"]}), 151, "no row twice or lost between pages")
        self.assertEqual(get("hours=8760&q=203.0.113.200")["total"], 1, "older than CrowdSec keeps")
        self.assertEqual([get("hours=8760&q=" + x)["total"] for x in ("probing+old", "%25", "_", "%27+OR+1%3D1", "%5C")], [1, 0, 0, 0, 0], "every word; no wildcard or quote gets through")
        self.assertEqual(get("hours=24&site=b.example")["total"], 1)
        r, body = self.req("GET", "/api/v1/attacks.csv?hours=8760", headers=ck)
        self.assertEqual(len(body.decode().strip().split("\r\n")), 153)
        self.assertIn(b"\"'=HYPERLINK(\"\"x\"\")\"", body, "a cell that is a formula is text")
        self.assertIn("attachment", r.getheader("Content-Disposition"))
        k = json.loads(self.req("GET", "/api/v1/attacks?hours=8760", headers=ck)[1])["kept"]
        self.assertEqual((k["days"], k["since"]), (365, now - 200 * 86400))

    def test_nothing_moves_past_the_edge_of_the_page(self):
        """2.9: a light slid off the right edge and gave every page a scroll bar."""
        css = self.req("GET", "/app.css")[1].decode()
        for name, body in re.findall(r"@keyframes ([\w-]+) \{((?:[^{}]|\{[^{}]*\})*)\}", css):
            for x in re.findall(r"translate(?:X|3d)?\(([^)]*)", body):
                self.assertNotRegex(x.split(",")[0], r"\d(vw|%)", "%s moves sideways by the width of something: animate a background" % name)

    def test_a_refused_request_is_not_seen_only(self):
        """2.8: the web firewall's alert carries no ban, and the visitor got a 403."""
        now = int(time.time())
        rows = [("crowdsecurity/vpatch-env-access", False, 2), ("crowdsecurity/generic-ai-assistant-config-probe", False, 2),
                ("crowdsecurity/http-probing", True, 1), ("crowdsecurity/vpatch-git-config", True, 1),
                ("crowdsecurity/http-generic-bf", False, 0), ("crowdsecurity/http-probing", False, 0), ("", False, 0)]
        with self.hive.store.conn() as c:
            c.execute("DELETE FROM attacks")
            hs.store_attacks(c, "n1", {"attacks": [{"at": now - 60 * i, "ip": "198.51.100.%d" % i, "what": w, "site": "a.example", "hits": 1, "blocked": b}
                                                   for i, (w, b, _) in enumerate(rows, 1)]}, now)
        ck = self.cookie(self.login()[0])
        self.assertEqual([r[7] for r in json.loads(self.req("GET", "/api/v1/attacks/log?hours=24", headers=ck)[1])["rows"]], [x[2] for x in rows])
        d = json.loads(self.req("GET", "/api/v1/attacks?hours=24", headers=ck)[1])
        self.assertEqual((sorted(e[9] for e in d["events"]), d["total"]["blocked"]), ([0, 0, 0, 1, 1, 2, 2], 4))
        csv = self.req("GET", "/api/v1/attacks.csv?hours=24", headers=ck)[1].decode()
        self.assertEqual([csv.count(x) for x in (",yes,request refused", ",yes,address banned", ",no,")], [2, 2, 3])

    def test_one_vm_cannot_fill_the_disk(self):
        now = time.time()
        cfg = dict(hs.DEFAULTS, NODE_ATTACKS_PER_DAY="50", NODE_ATTACKS_KEPT="80")
        mk = lambda a, b: {"attacks": [{"at": int(now) - i, "ip": "192.0.2.%d" % i, "what": "flood"} for i in range(a, b)]}
        with self.hive.store.lock, self.hive.store.conn() as c:
            c.execute("DELETE FROM attacks"); c.execute("DELETE FROM intake"); c.execute("DELETE FROM audit WHERE action='intake-limit'")
            n = lambda node: c.execute("SELECT COUNT(*) FROM attacks WHERE node=?", (node,)).fetchone()[0]
            lim = lambda: c.execute("SELECT COUNT(*) FROM audit WHERE action='intake-limit'").fetchone()[0]
            hs.store_attacks(c, "n1", mk(0, 40), now, cfg)
            hs.store_attacks(c, "n1", mk(0, 40), now, cfg)
            self.assertEqual((n("n1"), lim()), (40, 0), "sent twice: kept once, counted once")
            for _ in range(3):
                hs.store_attacks(c, "n1", mk(40, 100), now, cfg)
            self.assertEqual((n("n1"), lim()), (50, 1), "stops at the day's limit, and says so once")
            hs.store_attacks(c, "n1", mk(0, 50), now, cfg)
            self.assertEqual(lim(), 1)
            hs.store_attacks(c, "n2", mk(100, 120), now, cfg)
            self.assertEqual(n("n2"), 20, "another VM is not held up")
            hs.store_attacks(c, "n1", mk(120, 200), now + 86400, cfg)
            self.assertEqual(n("n1"), 80, "the next day goes on, up to what one VM may keep")
            c.execute("DELETE FROM attacks"); c.execute("DELETE FROM intake")
        was = {k: self.hive.cfg[k] for k in ("NODE_REPORT_MB_PER_DAY", "MAX_REPORT_BYTES")}
        try:
            self.hive.cfg.update(NODE_REPORT_MB_PER_DAY="1", MAX_REPORT_BYTES="524288")
            big = {"schema": 1, "sent_at": int(now), "pad": "x" * 300000}
            got = [self.ingest(big) for _ in range(5)]
            got = [g if isinstance(g, int) else getattr(g[0], "status", g[0]) for g in got]
            self.assertEqual(got, [200, 200, 200, 429, 429])
        finally:
            self.hive.cfg.update(was)
            with self.hive.store.conn() as c:
                c.execute("DELETE FROM intake"); c.execute("DELETE FROM reports WHERE length(body)>200000")

    def test_wrong_tokens_do_not_fill_the_log(self):
        with self.hive.store.conn() as c:
            c.execute("DELETE FROM audit WHERE action='ingest-refused'")
        self.hive.refused_minute = 0
        for _ in range(30):
            self.req("POST", "/api/v1/live", b"{}", {"X-Hive-Node": "n1", "Authorization": "Bearer wrong"})
        with self.hive.store.conn() as c:
            self.assertLessEqual(c.execute("SELECT COUNT(*) FROM audit WHERE action='ingest-refused'").fetchone()[0], 2)

    def test_several_vms_send_the_same_attacks_at_once(self):
        """One CrowdSec behind several VMs: each sends what it sees, partly the
        same, all at the same moment, while a copy of the database is made.
        The copy opens as a Hive with whole data."""
        import sqlite3, tempfile, threading
        now, errs = int(time.time()), []
        one = lambda i: {"at": now - i, "ip": "198.51.100.%d" % (i % 250), "what": "scan", "site": "s%d.example" % (i % 3)}
        with self.hive.store.conn() as c:
            c.execute("DELETE FROM attacks"); c.execute("DELETE FROM intake")

        def vm(k):
            try:
                for lo in range(k * 100, k * 100 + 500, 50):
                    with self.hive.store.lock, self.hive.store.conn() as c:
                        hs.store_attacks(c, "vm%d" % k, {"attacks": [one(i) for i in range(lo, lo + 100)]}, now)
            except Exception as e:  # noqa: BLE001
                errs.append(e)
        ts = [threading.Thread(target=vm, args=(k,)) for k in range(6)]
        d = tempfile.mkdtemp()
        [t.start() for t in ts]
        src, dst = sqlite3.connect(self.hive.store.path, timeout=10), sqlite3.connect(os.path.join(d, "hive.db"))
        src.backup(dst); src.close(); dst.close()
        [t.join() for t in ts]
        self.assertEqual(errs, [])
        with self.hive.store.conn() as c:
            n, ids, seen = c.execute("SELECT COUNT(*), COUNT(DISTINCT id), SUM(1) FROM attacks").fetchone()
            self.assertEqual((n, ids), (1050, 1050), "every attack once, whoever sent it first")
            self.assertEqual(c.execute("SELECT SUM(n) FROM intake WHERE what='attacks'").fetchone()[0], 1050)
            c.execute("DELETE FROM attacks"); c.execute("DELETE FROM intake")
        back = hs.Hive(dict(self.hive.cfg, DATA_DIR=d))
        with back.store.conn() as c:
            self.assertEqual(c.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertTrue(c.execute("SELECT COUNT(*) FROM users").fetchone()[0])

    def test_setup_is_throttled(self):
        self.hive.fails.clear()
        for _ in range(5):
            self.req("POST", "/api/v1/setup/start", {"user": "ops", "code": "x"})
        self.assertEqual(self.req("POST", "/api/v1/setup/start", {"user": "ops", "code": "x"})[0].status, 429)
        self.hive.fails.clear()

    def test_no_secret_no_code(self):
        step = int(time.time() // 30)
        self.assertIsNone(hs.totp_verify("", hs.totp_at("", step), 0), "an empty key has codes too; none may work")

    def test_old_users_become_administrators_once(self):
        d = tempfile.mkdtemp(dir=self.d)
        import sqlite3
        c = sqlite3.connect(d + "/h.db")
        c.execute("CREATE TABLE users (name TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, totp_secret TEXT NOT NULL, "
                  "totp_last_step INTEGER DEFAULT 0, created INTEGER NOT NULL, disabled INTEGER DEFAULT 0)")
        c.execute("INSERT INTO users VALUES ('old','x','y',0,0,0)")
        c.commit(), c.close()
        s = hs.Store(d + "/h.db")
        with s.conn() as c:
            self.assertEqual(c.execute("SELECT role FROM accounts WHERE name='old'").fetchone()[0], "admin")
            c.execute("INSERT INTO users VALUES ('late','x','y',0,0,0)")
        s = hs.Store(d + "/h.db")
        with s.conn() as c:
            self.assertIsNone(c.execute("SELECT 1 FROM accounts WHERE name='late'").fetchone())

    def test_cross_origin_post_refused(self):
        r, _ = self.req("POST", "/api/v1/login", {"user": "ops", "password": "x", "totp": "1"},
                        {"Origin": "https://evil.example", "Host": "127.0.0.1:%d" % self.port})
        self.assertEqual(r.status, 403)

    def test_login_throttle(self):
        self.hive.fails.clear()
        for _ in range(5):
            self.login(code="000000", ip_reset=False)
        r, _ = self.login(ip_reset=False)
        self.assertEqual(r.status, 429, "a sixth try in the window is refused even with the right code")
        self.hive.fails.clear()

    def test_slow_handshake_does_not_block(self):
        import socket
        s = socket.create_connection(("127.0.0.1", self.port))   # opens, never speaks TLS
        try:
            t0 = time.time()
            r, _ = self.req("GET", "/api/v1/ping")
            self.assertEqual(r.status, 200)
            self.assertLess(time.time() - t0, 5)
        finally:
            s.close()


class Lookup(unittest.TestCase):
    """2.13. Nothing here leaves the machine: the services are a list of answers."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.cfg = dict(hs.DEFAULTS, DATA_DIR=self.d, LINKCHECK="1")
        self.store = hs.Store(self.d + "/hive.db")
        self.sent = []
        self.answer = (200, b"{}", {})

        def ask(method, url, headers=None, body=None, limit=0, timeout=0):
            self.sent.append((method, url, headers or {}, body or b""))
            a = self.answer
            return a.pop(0) if isinstance(a, list) else a
        self.desk = hs.lookup.Desk(self.cfg, self.store, net=object(), ask=ask)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def on(self, sid, **k):
        return self.desk.save(sid, dict({"on": True, "key": "k" * 20, "terms": True}, **k))

    def fill(self, sid, n, now):
        with self.store.conn() as c:
            for p in hs.lookup.periods(hs.lookup.SERVICES[sid]["period"], now)[0]:
                c.execute("INSERT OR REPLACE INTO lookup_use VALUES (?,?,?)", (sid, p, n))

    def test_what_was_typed(self):
        t = hs.lookup.target
        x = t("hxxps://user:pw@Bad[.]example.com/reset?token=SECRET#frag")
        self.assertEqual((x["host"], x["url"], x["page"], x["dropped"]), ("bad.example.com", "https://bad.example.com/", "https://bad.example.com/reset", True))
        self.assertEqual(x["safe"], "hxxps://bad[.]example[.]com/reset")
        self.assertEqual(t("https://eu.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Fa%3Fid%3D1&data=x")["page"], "https://evil.example/a")
        self.assertEqual(t("https://urldefense.com/v3/__https://evil.example/a*b__;Kw!!x!y$")["whole"], "https://evil.example/a+b")
        self.assertEqual(t("https://urldefense.proofpoint.com/v2/url?u=http-3A__www.example.org_x-2Dy&d=1")["page"], "http://www.example.org/x-y")
        self.assertEqual(t("someone@example.org")["host"], "example.org")
        self.assertEqual(t("8.8.8.8")["kind"], "ip")
        for bad in ("", "foo", "10.0.0.1", "http://127.0.0.1/", "http://[::1]/", "ftp://a.example/", "http://a b.example/", "javascript:alert(1)", "https://a.example:99999/"):
            with self.assertRaises(hs.lookup.Refused, msg=bad):
                t(bad)

    def test_a_path_can_hold_a_secret(self):
        """2.16, from an outside review: the site is what is sent, unless somebody chose more."""
        t = hs.lookup.target
        for path, page in (("password-reset/SECRET-TOKEN-123", "password-reset/"), ("a/SECRET-TOKEN-123", "a/"), ("invite/swordfish", "invite/"),
                           ("d/1aB2c3D4e5F6g7H8/edit", "d/"), ("x/0196d976-07f6-7aae-8a57-aa019145f31c/y", "x/"), ("mail/bob@firm.example", "mail/"),
                           ("mail/bob%40firm.example", "mail/"), ("a/eyJhbGciOi.x.y", "a/"), ("p;jsessionid=9", ""), ("orders/20261234567", "orders/"),
                           ("x/deadbeefcafe1234", "x/"), ("x/kjhgfdsaqwertyuiopmnbvcxzlk", "x/"), ("s/abc", "s/"),
                           ("a%252Fb/c", "")):
            x = t("https://e.example/" + path)
            self.assertEqual((x["url"], x["page"], x["cut"]), ("https://e.example/", "https://e.example/" + page, True), path)
            self.assertNotIn("SECRET", x["safe"])
        for path in ("wp-content/plugins/contact-form-7/index.html", "2026/12/how-to-choose-a-new-roof-for-your-house", "en/About-Us", "wordpress72/", "page2"):
            self.assertEqual(t("https://e.example/" + path)["page"], "https://e.example/" + path)
        x = "https://e.example/password-reset/SECRET-TOKEN-123?q=1#f"
        self.assertEqual(t(x, "page")["url"], "https://e.example/password-reset/")
        self.assertEqual(t(x, "whole")["url"], "https://e.example/password-reset/SECRET-TOKEN-123")
        for bad in ("all", None, ["whole"], ""):
            with self.assertRaises(hs.lookup.Refused):
                t(x, bad)
        now = time.time()
        for s in hs.lookup.SERVICES:
            self.on(s)
            try:
                self.desk.query(s, t(x), now)
            except hs.lookup.Refused:
                pass
        self.assertGreaterEqual(len(self.sent), 5)
        self.assertNotIn("SECRET", repr(self.sent))
        self.assertNotIn("password-reset", repr(self.sent))
        # Where a page led, as it is kept.
        self.assertEqual(self.desk._short("https://u:p@e.example:8443/reset/SECRET?x"), "https://e.example:8443/reset/")
        self.assertEqual(self.desk._site("https://[2001:db8::1]/a"), "https://[2001:db8::1]/")
        self.assertEqual((self.desk._short("nonsense"), self.desk._short(None)), ("", ""))

    def test_paths_kept_by_earlier_versions_go(self):
        with self.store.conn() as c:
            for h, u in (("a.example", "https://a.example/"), ("b.example", "https://b.example/reset/SECRET"), ("c.example", "https://c.example/SECRET/")):
                c.execute("INSERT INTO lookups VALUES (?,'own',1,'me',?,'{}')", (h, u))
        self.store.audit("me", "lookup", "urlscan.io: https://b.example/reset/SECRET x")
        self.store.audit("me", "login", "https://b.example/stays")
        for _ in range(2):
            with hs.Store(self.d + "/hive.db").conn() as c:
                self.assertEqual([r["host"] for r in c.execute("SELECT host FROM lookups")], ["a.example"])
                self.assertEqual([r["detail"] for r in c.execute("SELECT detail FROM audit ORDER BY rowid")], ["urlscan.io: https://b.example/", "https://b.example/stays"])
        with open(self.d + "/hive.db", "rb") as fh:
            self.assertNotIn(b"SECRET", fh.read())

    def test_free_is_the_limit_until_somebody_pays(self):
        now, t = time.time(), hs.lookup.target("https://a.example/x?token=SECRET")
        with self.assertRaises(hs.lookup.Refused):
            self.desk.webrisk(t, now)                       # off
        self.assertEqual(self.sent, [])
        self.on("webrisk")
        self.fill("webrisk", 99999, now)
        self.assertFalse(self.desk.webrisk(t, now)["bad"])  # number 100,000
        self.assertNotIn("SECRET", repr(self.sent))
        self.assertNotIn("kkkk", self.sent[0][1], "the key goes in a header, not in the address")
        s = [x for x in self.desk.states(now) if x["id"] == "webrisk"][0]
        self.assertEqual((s["used"], s["limit"], s["open"], s["cost"]), (100000, 100000, False, 0))
        with self.assertRaises(hs.lookup.Refused):
            self.desk.webrisk(t, now)
        self.assertEqual(len(self.sent), 1, "refused before anything is sent")
        with self.assertRaises(hs.lookup.Refused):
            self.on("webrisk", paid=True)                   # how much is part of the yes
        self.on("webrisk", paid=True, max=1)                # one dollar: 2,000 more
        self.desk.webrisk(t, now)
        s = [x for x in self.desk.states(now) if x["id"] == "webrisk"][0]
        self.assertEqual((s["limit"], s["paying"]), (102000, True))
        self.fill("webrisk", 102000, now)
        with self.assertRaises(hs.lookup.Refused):
            self.desk.webrisk(t, now)
        self.assertEqual(self.on("webrisk", paid=True, max=10 ** 9)["max"], hs.lookup.MAX_USD)

    def test_counted_even_when_nothing_answers(self):
        self.on("urlscan")
        now, t = time.time(), hs.lookup.target("a.example")

        def dead(*a, **k):
            raise hs.lookup.Refused("no answer")
        good, self.desk.ask = self.desk.ask, dead
        with self.assertRaises(hs.lookup.Refused):
            self.desk.urlscan(t, now)
        self.assertEqual([x["used"] for x in self.desk.states(now) if x["id"] == "urlscan"], [1])
        # The service says it is enough (scans made on its own site count too): so it is.
        self.desk.ask, self.answer = good, (429, b"", {})
        with self.assertRaises(hs.lookup.Refused):
            self.desk.urlscan(t, now)
        self.assertEqual([x["open"] for x in self.desk.states(now) if x["id"] == "urlscan"], [False])
        self.assertEqual([x["open"] for x in self.desk.states(now + 86400) if x["id"] == "urlscan"], [True])

    def test_many_at_once_do_not_pass_the_limit(self):
        self.on("urlscan")
        now, ok = time.time(), []
        self.fill("urlscan", 45, now)

        def one():
            try:
                self.desk.take("urlscan", now)
                ok.append(1)
            except hs.lookup.Refused:
                pass
        ts = [threading.Thread(target=one) for _ in range(20)]
        [x.start() for x in ts]
        [x.join() for x in ts]
        self.assertEqual(len(ok), 5)

    def test_googles_month_is_pacific(self):
        at = lambda *a: calendar.timegm(a + (0,) * (6 - len(a)))      # noqa: E731
        p = lambda t: hs.lookup.periods("month", t)      # noqa: E731
        self.assertEqual(p(at(2027, 1, 1, 7, 30))[0], ["2027-01/7", "2026-12/8"], "in the hour that is unsure, both count")
        self.assertEqual(p(at(2026, 12, 15))[1], at(2027, 1, 1, 8))
        self.assertEqual(p(at(2027, 3, 31, 9))[0], ["2027-03/7", "2027-03/8"])

    def test_settings_are_kept_and_the_key_is_not_told(self):
        for sid in ("abusech", "virustotal"):
            with self.assertRaises(hs.lookup.Refused, msg=sid):
                self.on(sid, terms=False)
        self.on("abusech")
        self.assertEqual(os.stat(self.desk.file).st_mode & 0o777, 0o600)
        self.assertNotIn("kkkk", json.dumps(self.desk.states(time.time(), True)))
        self.assertEqual(self.on("abusech", key="")["key"], "k" * 20, "saving without typing keeps the key")
        with self.assertRaises(hs.lookup.Refused):
            self.desk.save("abusech", {"on": True, "terms": True, "forget": True})
        self.desk.save("abusech", {"on": False, "forget": True})
        with open(self.desk.file) as fh:
            self.assertNotIn("kkkk", fh.read())
        with open(self.desk.file, "w") as fh:
            fh.write("not json")
        self.assertFalse(any(s["on"] for s in self.desk.states(time.time())))

    def test_what_the_services_say(self):
        now, t, ip = time.time(), hs.lookup.target("a.example"), hs.lookup.target("8.8.8.8")
        for s in hs.lookup.SERVICES:
            self.on(s)
        J = lambda d: (200, json.dumps(d).encode(), {})      # noqa: E731
        self.answer = J({"threat": {"threatTypes": ["SOCIAL_ENGINEERING"], "expireTime": "x"}})
        r = self.desk.webrisk(t, now)
        self.assertEqual((r["bad"], r["line"]), (True, "On Google's list: phishing"))
        uid = "0196d976-07f6-7aae-8a57-aa019145f31c"
        self.answer = J({"uuid": uid, "visibility": "private"})
        self.assertTrue(self.desk.urlscan(t, now)["wait"])
        self.assertEqual(json.loads(self.sent[-1][3])["visibility"], "private")
        self.answer = J({"uuid": "../../etc/passwd"})
        with self.assertRaises(hs.lookup.Refused):
            self.desk.urlscan(t, now)
        self.answer = (404, b"", {})
        self.assertIsNone(self.desk.urlscan_result(uid))
        self.answer = J({"verdicts": {"overall": {"malicious": True, "brands": [{"name": "Bank"}]}}, "page": {"url": "https://x.example/?t=1", "ip": "1.1.1.1"}, "lists": {"ips": [1, 2], "countries": []}})
        r = self.desk.urlscan_result(uid)
        self.assertIn("Bank", r["line"])
        self.assertEqual(r["facts"][0][1], "https://x.example/")
        self.answer = (200, b"<svg onload=alert(1)>", {})
        self.assertIsNone(self.desk.urlscan_shot(uid), "a picture is a PNG or it is not passed on")
        self.answer = [J({"query_status": "ok", "url_count": "3", "firstseen": "2026-01-02 x", "urls": [{"url_status": "online"}]}), J({"query_status": "ok", "data": [{"malware_printable": "Bad"}]})]
        self.assertTrue(self.desk.abusech(t, now)["bad"])
        self.answer = [J({"query_status": "no_results"}), J({"query_status": "no_result", "data": "Your search did not yield any results"})]
        self.assertFalse(self.desk.abusech(t, now)["bad"])
        self.answer = J({"data": {"totalReports": 9, "abuseConfidenceScore": 80, "isp": "I"}})
        self.assertTrue(self.desk.abuseipdb(ip, now)["bad"])
        self.answer = J({"data": {"attributes": {"last_analysis_stats": {"malicious": 1, "harmless": 60, "suspicious": 0}}}})
        self.assertEqual((self.desk.virustotal(t, now)["bad"]), False)
        self.answer = J([{"id": "7", "not_before": "2026-12-01T00:00:00Z", "issuer": {"friendly_name": "Let's Encrypt"}, "dns_names": ["a.example"]}])
        self.assertIn("Let's Encrypt (1)", repr(self.desk.certs(t, now)["facts"]))
        # Rubbish is refused with a sentence, never a traceback.
        for name, x in (("webrisk", t), ("urlscan", t), ("abusech", t), ("abuseipdb", ip), ("virustotal", t), ("certs", t)):
            for junk in ((200, b"[1]", {}), (200, b"nonsense", {}), (500, b"", {}), (401, b"", {}), (200, b'{"data":5}', {})):
                self.answer = junk
                try:
                    self.desk.query(name, x, now)
                except hs.lookup.Refused:
                    pass

    def test_the_list_of_phishing_sites(self):
        self.answer = (200, b"<html>moved</html>" + b"\n" * 2000, {})
        with self.assertRaises(hs.lookup.Refused):
            self.desk.phish_fetch()
        self.answer = (200, b"\n".join([b"p%d.example" % i for i in range(1500)] + [b"www.evil.example", b"page.shared.example", b""]), {})
        self.desk.phish_fetch()
        self.assertEqual(self.desk.phish_match({"evil.example", "shared.example", "good.example"}), {"evil.example"})
        self.assertEqual(self.sent[-1][2], {}, "nothing about us goes with it")
        with self.store.conn() as c:
            c.execute("INSERT INTO nodes (name, client, token_hash, created) VALUES ('n','','x',0)")
            c.execute("INSERT INTO links_inventory VALUES ('n', 1, ?)", (json.dumps([{"domain": "evil.example"}, {"domain": "good.example"}]),))
            for d in ("evil.example", "good.example"):
                c.execute("INSERT INTO linkcheck VALUES (?,1,1,NULL,?)", (d, json.dumps({"domain": d, "family": "clean", "dns": "ok", "rdap": "ok", "at": 1})))
        self.desk.phish_fleet()
        with self.store.conn() as c:
            r = hs.node_links(c, "n", self.cfg, time.time())
        self.assertEqual(([x["domain"] for x in r["look"]], r["bad"]), (["evil.example"], []))

    def test_a_new_issuer_for_our_domain_is_news(self):
        now = time.time()
        with self.store.conn() as c:
            c.execute("INSERT INTO nodes (name, client, token_hash, created) VALUES ('n','','x',0)")
            c.execute("INSERT INTO reports VALUES ('n', 5, 5, '', ?)", (json.dumps({"domain": "www.ours.example"}),))
        self.assertIsNone(self.desk.certs_step(now), "off")
        self.desk.save("certs", {"on": True})
        one = lambda i, by: (200, json.dumps([{"id": i, "issuer": {"friendly_name": by}, "dns_names": ["www.ours.example"]}]).encode(), {})      # noqa: E731
        self.answer = [one("1", "Let's Encrypt"), one("2", "ZeroSSL"), (200, b"[]", {}), one("3", "Let's Encrypt"), one("4", "Somebody Else")]
        for i in range(3):
            self.assertEqual(self.desk.certs_step(now + i), "ours.example")
        self.assertIn("after=2", self.sent[-1][1])
        self.assertIsNone(self.desk.certs_step(now + 600), "once a day after the first round")
        view = lambda t: [x["by"] for x in self._view(["www.ours.example"], t)]      # noqa: E731
        self.desk.certs_step(now + 90000)
        self.assertEqual(view(now + 90000), [])
        self.desk.certs_step(now + 180000)
        self.assertEqual(view(now + 180001), ["Somebody Else"])
        self.assertEqual(self._view(["other.example"], now + 180001), [], "a client is told about its own")

    def _view(self, doms, t):
        with self.store.conn() as c:
            return self.desk.certs_view(c, doms, t)["news"]


class WazuhConnector(unittest.TestCase):
    """Against a stand-in manager speaking the documented 4.x shapes. Not a
    substitute for a real manager (docs/HIVE.md says so); it does prove the
    pin is checked before the password is sent."""

    @classmethod
    def setUpClass(cls):
        import http.server
        cls.d = tempfile.mkdtemp()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-days", "2", "-keyout", cls.d + "/k", "-out", cls.d + "/c", "-subj", "/CN=wazuh"],
                       check=True, capture_output=True)
        cls.seen_auth = []
        seen = cls.seen_auth
        cls.stat_days = []

        class W(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _j(self, obj):
                b = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_POST(self):
                seen.append(self.headers.get("Authorization", ""))
                self._j({"data": {"token": "jwt-x"}})

            def do_GET(self):
                assert self.headers.get("Authorization") == "Bearer jwt-x"
                if self.path.startswith("/agents"):
                    return self._j({"data": {"affected_items": [
                        {"id": "003", "name": "n1", "status": "active", "version": "Wazuh v4.12.0"},
                        {"id": "004", "name": "not-enrolled", "status": "active"}]}})
                if self.path.startswith("/syscheck/003"):
                    return self._j({"data": {"affected_items": [{"file": "/etc/passwd", "date": "2026-11-10T01:00:00Z"}]}})
                if self.path.startswith("/sca/003"):
                    return self._j({"data": {"affected_items": [{"policy_id": "cis_alpine", "pass": 40, "fail": 3, "score": 93}]}})
                if self.path == "/manager/info":
                    return self._j({"data": {"affected_items": [{"tz_offset": "-0600"}]}})
                if self.path.startswith("/manager/stats"):
                    cls.stat_days.append(self.path[-10:])
                    return self._j({"data": {"affected_items": [{"hour": 3, "events": 50, "alerts": [
                        {"sigid": 100120, "level": 13, "times": 2}, {"sigid": 5501, "level": 3, "times": 7},
                        {"sigid": 1002, "level": 2, "times": 99}]}]}})
                if "group=glpi" in self.path:
                    return self._j({"data": {"affected_items": [{"id": 5501}]}})
                if self.path.startswith("/rules"):
                    return self._j({"data": {"affected_items": [
                        {"id": 100120, "description": "Must-use plugin changed: $(file)"}, {"id": 5501, "description": "Login"}]}})
                self.send_response(404)
                self.end_headers()

        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), W)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cls.d + "/c", cls.d + "/k")
        cls.srv.socket = ctx.wrap_socket(cls.srv.socket, server_side=True)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        der = subprocess.run(["openssl", "x509", "-in", cls.d + "/c", "-outform", "der"],
                             check=True, capture_output=True).stdout
        cls.pin = __import__("hashlib").sha256(der).hexdigest()
        open(cls.d + "/pw", "w").write("secret-pw\n")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        shutil.rmtree(cls.d, ignore_errors=True)

    def connector(self, pin):
        cfg = dict(hs.DEFAULTS)
        cfg.update(WAZUH_URL="https://127.0.0.1:%d" % self.srv.server_address[1], WAZUH_USER="hive-ro",
                   WAZUH_PASSWORD_FILE=self.d + "/pw", WAZUH_CERT_SHA256=pin)
        store = hs.Store(tempfile.mkdtemp(dir=self.d) + "/h.db")
        with store.conn() as c:
            c.execute("INSERT INTO nodes VALUES ('n1', 'x', '', 0, 0)")
        return hs.Wazuh(cfg, store), store

    def test_poll_stores_matching_agents(self):
        w, store = self.connector(self.pin)
        w.poll_once()
        self.assertEqual((w.status["ok"], w.status["agents"], w.status["matched"]), (True, 2, 1))
        with store.conn() as c:
            rows = c.execute("SELECT node, body FROM wazuh").fetchall()
        self.assertEqual([r["node"] for r in rows], ["n1"])
        body = json.loads(rows[0]["body"])
        self.assertEqual(body["sca"][0]["score"], 93)
        self.assertEqual(body["fim"][0]["file"], "/etc/passwd")

    def test_manager_view(self):
        del self.stat_days[:]
        w, _ = self.connector(self.pin)
        w.poll_once()
        v = w.overview
        self.assertEqual(v["stats_error"], "")
        # Rows below level 3 are not alerts; the worst rule comes first.
        self.assertEqual([(x["id"], x["count"]) for x in v["rules"]], [(100120, 4), (5501, 14)])
        self.assertEqual(v["rules"][0]["text"], "Must-use plugin changed: \u2026")
        self.assertEqual((v["hours"][-1]["high"], v["hours"][-1]["low"]), (2, 7))
        # Its days are asked for by its own clock.
        here = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 6 * 3600))
        self.assertEqual(self.stat_days[-1], here)
        self.assertEqual(len(v["agents"]), 2)

    def test_hidden_machines_and_rules(self):
        w, _ = self.connector(self.pin)
        w.cfg.update(WAZUH_HIDE="not-*", WAZUH_HIDE_GROUPS="glpi")
        w.poll_once()
        self.assertEqual([a["name"] for a in w.overview["agents"]], ["n1"])
        self.assertEqual(w.status["agents"], 1)
        self.assertEqual([x["id"] for x in w.overview["rules"]], [100120])
        self.assertEqual(w.overview["hours"][-1]["low"], 0, "not counted either")

    def test_wrong_pin_sends_no_password(self):
        del self.seen_auth[:]
        w, _ = self.connector("00" * 32)
        with self.assertRaises(ssl.SSLError):
            w.poll_once()
        self.assertEqual(self.seen_auth, [], "credentials went to an unpinned server")


if __name__ == "__main__":
    unittest.main(verbosity=1)
