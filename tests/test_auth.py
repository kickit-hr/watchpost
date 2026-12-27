"""Authorisation tests: login, sessions, permissions per client, pseudonymised read, default deny.

    python -m unittest discover -s tests -v
"""
import http.client
import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest

TMP = tempfile.mkdtemp(prefix="wp-test-")
os.environ["WATCHPOST_DATA_DIR"] = TMP
os.environ["WATCHPOST_REPORT_DIR"] = os.path.join(TMP, "reports")
os.environ["WATCHPOST_MASTER_KEY_FILE"] = os.path.join(TMP, "master.key")
os.environ["WATCHPOST_SCHEDULER"] = "0"
os.environ.pop("WATCHPOST_AUTH", None)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import auth  # noqa: E402
import server  # noqa: E402
import tenants  # noqa: E402

PW = "correct-horse-battery"


class Client:
    def __init__(self, port):
        self.port, self.cookie = port, None

    def req(self, method, path, data=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        h = {"Host": "127.0.0.1"}
        if self.cookie:
            h["Cookie"] = self.cookie
        body = None
        if method == "POST":
            h.update({"Content-Type": "application/json", "X-ESC-Request": "1"})
            body = json.dumps(data or {})
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        raw = r.read()
        sc = r.getheader("Set-Cookie")
        if sc and sc.startswith(auth.COOKIE + "="):
            v = sc.split(";", 1)[0]
            self.cookie = None if v.endswith("=") else v
        try:
            js = json.loads(raw)
        except ValueError:
            js = None
        c.close()
        return r.status, js, raw, r

    def get(self, path):
        return self.req("GET", path)

    def post(self, path, data=None):
        return self.req("POST", path, data)

    def login(self, user, pw=PW):
        st, js, _, _ = self.post("/api/session/login", {"username": user, "password": pw})
        return st, js


class AuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = server.Server(("127.0.0.1", 0), server.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def c(self):
        return Client(self.port)

    # runs first (names sorted): no users yet -> first admin through the setup token
    def test_00_setup(self):
        anon = self.c()
        st, js, _, _ = anon.get("/api/session/me")
        self.assertEqual(st, 200)
        self.assertTrue(js["setup"])
        st, _, _, r = anon.get("/")
        self.assertEqual(st, 302)
        self.assertEqual(r.getheader("Location"), "/login.html")
        self.assertEqual(anon.get("/api/tenants")[0], 401)
        self.assertEqual(anon.get("/login.html")[0], 200)
        self.assertEqual(anon.get("/healthz")[0], 200)
        tok = auth.setup_token()
        st, _, _, _ = anon.post("/api/session/setup", {"token": "wrong", "username": "admin", "password": PW})
        self.assertEqual(st, 403)
        st, _, _, _ = anon.post("/api/session/setup", {"token": tok, "username": "admin", "password": "short"})
        self.assertEqual(st, 400)
        st, js, _, _ = anon.post("/api/session/setup", {"token": tok, "username": "admin", "password": PW})
        self.assertEqual(st, 200, js)
        self.assertIsNotNone(anon.cookie)
        self.assertFalse(os.path.exists(auth.SETUP_TOKEN_PATH))
        st, js, _, _ = anon.post("/api/session/setup", {"token": tok, "username": "admin2", "password": PW})
        self.assertEqual(st, 400)
        # data for the other tests
        ctl = tenants.control()
        for cid in ("a", "b"):
            _, err = tenants.save_client(ctl, {"id": "c" + cid, "name": "C" + cid.upper(), "is_new": True})
            self.assertIsNone(err)
            _, err = tenants.save(ctl, {"id": "t" + cid, "name": "T" + cid, "client_id": "c" + cid})
            self.assertIsNone(err)
        users = {"fulla": [("ca", "full", 0)], "reada": [("ca", "read", 0)], "pseudoa": [("ca", "read", 1)],
                 "fullb": [("cb", "full", 0)]}
        for u, grants in users.items():
            row, err = auth.create_user(ctl, u, PW)
            self.assertIsNone(err)
            auth.set_grants(ctl, row["id"], [{"client_id": c, "role": r, "pseudo": p} for c, r, p in grants])
        ctl.commit()
        con = tenants.connect_tenant(tenants.get(ctl, "ta"))
        con.execute("INSERT INTO message(x_msg_ref, ts, is_outbound, subject, env_from, env_to, category) VALUES (?,?,?,?,?,?,?)",
                    ("ref1", int(time.time()) - 60, 0, "Salary list Q4", "john.doe@evil.example", '["mary.smith@a.example"]', "Malware"))
        con.commit()
        con.close()
        ctl.close()

    def test_10_login_and_lockout(self):
        x = self.c()
        st, js = x.login("reada", "wrong-password-1")
        self.assertEqual(st, 401)
        st, js = x.login("nobody", "wrong-password-1")
        self.assertEqual(st, 401)
        self.assertEqual(x.login("reada")[0], 200)
        self.assertEqual(x.get("/api/tenants")[0], 200)
        x.post("/api/session/logout")
        self.assertIsNone(x.cookie)
        self.assertEqual(x.get("/api/tenants")[0], 401)
        ctl = tenants.control()
        auth.create_user(ctl, "victim", PW)
        ctl.commit()
        ctl.close()
        for _ in range(5):
            x.login("victim", "wrong-password-1")
        st, js = x.login("victim")
        self.assertEqual(st, 401)
        self.assertIn("locked", js["error"])

    def test_20_read_user(self):
        x = self.c()
        x.login("reada")
        st, js, _, _ = x.get("/api/tenants")
        self.assertEqual([t["id"] for t in js["tenants"]], ["ta"])
        st, js, _, _ = x.get("/api/clients")
        self.assertEqual([c["id"] for c in js["clients"]], ["ca"])
        self.assertEqual(x.get("/api/summary?t=ta")[0], 200)
        self.assertEqual(x.get("/api/summary?t=tb")[0], 403)
        self.assertEqual(x.get("/api/summary")[0], 200)   # first allowed tenant
        self.assertEqual(x.post("/api/tenants/save", {"id": "ta", "name": "x", "client_id": "ca"})[0], 403)
        self.assertEqual(x.post("/api/tenants/collect", {"id": "ta"})[0], 403)
        for p in ("/api/mail", "/api/audit", "/api/users", "/api/privacy/search?c=ca&q=x@y.z", "/tools/Setup-WatchpostMailer.ps1"):
            self.assertEqual(x.get(p)[0], 403, p)
        self.assertEqual(x.post("/api/retention/save", {})[0], 403)
        self.assertEqual(x.post("/api/branding/save", {})[0], 403)
        st, js, _, _ = x.get("/api/messages?t=ta&days=1")
        self.assertEqual(st, 200)
        self.assertIn("john.doe@evil.example", json.dumps(js))

    def test_30_pseudo_user(self):
        x = self.c()
        x.login("pseudoa")
        st, js, raw, _ = x.get("/api/messages?t=ta&days=1")
        self.assertEqual(st, 200)
        text = raw.decode()
        self.assertNotIn("john.doe", text)
        self.assertNotIn("mary.smith", text)
        self.assertNotIn("Salary", text)
        self.assertIn("j***@evil.example", text)
        st, js, raw, _ = x.get("/api/message?t=ta&ref=ref1")
        self.assertEqual(st, 200)
        self.assertNotIn("john.doe", raw.decode())
        self.assertEqual(x.get("/api/messages?t=ta&q=john")[0], 403)
        st, _, raw, _ = x.get("/report?t=ta&days=7")
        self.assertEqual(st, 200)
        self.assertNotIn("john.doe", raw.decode())

    def test_40_full_user(self):
        x = self.c()
        x.login("fulla")
        st, js, _, _ = x.post("/api/tenants/save", {"id": "ta", "name": "Ta renamed", "client_id": "ca"})
        self.assertEqual(st, 200, js)
        self.assertEqual(x.post("/api/tenants/save", {"id": "ta", "name": "Ta", "client_id": "cb"})[0], 403)  # move to b
        self.assertEqual(x.post("/api/tenants/save", {"id": "tb", "name": "Tb", "client_id": "cb"})[0], 403)
        self.assertEqual(x.post("/api/tenants/save", {"id": "tnew", "name": "New"})[0], 403)   # would create a client
        self.assertEqual(x.post("/api/clients/save", {"id": "cc", "name": "C", "is_new": True})[0], 403)
        self.assertEqual(x.post("/api/clients/save", {"id": "ca", "name": "A Ltd"})[0], 200)
        self.assertEqual(x.post("/api/clients/delete", {"id": "cb", "confirm": "cb"})[0], 403)
        st, js, _, _ = x.post("/api/jobs/save", {"tenant_id": "tb", "name": "x"})
        self.assertEqual(st, 403)
        st, js, _, _ = x.post("/api/jobs/save", {"tenant_id": "ta", "name": "Weekly"})
        self.assertEqual(st, 200, js)
        # users of own client only
        st, js, _, _ = x.get("/api/users")
        self.assertEqual(st, 200)
        names = {u["username"] for u in js["users"]}
        self.assertIn("reada", names)
        self.assertNotIn("fullb", names)
        self.assertNotIn("admin", names)
        st, js, _, _ = x.post("/api/users/save", {"username": "newb", "password": PW, "grants": [{"client_id": "cb", "role": "read"}]})
        self.assertEqual(st, 403)
        st, js, _, _ = x.post("/api/users/save", {"username": "newa", "password": PW, "is_admin": True,
                                                  "grants": [{"client_id": "ca", "role": "read"}]})
        self.assertEqual(st, 403)
        st, js, _, _ = x.post("/api/users/save", {"username": "newa", "password": PW, "grants": [{"client_id": "ca", "role": "read"}]})
        self.assertEqual(st, 200, js)
        self.assertTrue(js["user"]["must_change_pw"])
        st, js, _, _ = x.get("/api/audit")
        self.assertEqual(st, 200)
        self.assertTrue(all(r["tenant_id"] in ("ca", "ta") for r in js["rows"]))
        fb = self.c()
        fb.login("fullb")
        ctl = tenants.control()
        uid = auth.get_user_by_name(ctl, "reada")["id"]
        ctl.close()
        self.assertEqual(fb.post("/api/users/save", {"id": uid, "grants": [{"client_id": "cb", "role": "full"}]})[0], 403)

    def test_50_must_change_password(self):
        x = self.c()
        st, js = x.login("newa")
        self.assertTrue(js["must_change_pw"])
        st, js, _, _ = x.get("/api/tenants")
        self.assertEqual(st, 403)
        self.assertTrue(js["change_password"])
        self.assertEqual(x.post("/api/session/password", {"current": PW, "new": PW})[0], 400)
        self.assertEqual(x.post("/api/session/password", {"current": PW, "new": "another-long-password"})[0], 200)
        self.assertEqual(x.get("/api/tenants")[0], 200)

    def test_60_admin(self):
        x = self.c()
        x.login("admin")
        st, js, _, _ = x.get("/api/tenants")
        self.assertEqual({t["id"] for t in js["tenants"]} >= {"ta", "tb"}, True)
        self.assertEqual(x.get("/api/mail")[0], 200)
        self.assertEqual(x.get("/api/audit")[0], 200)
        ctl = tenants.control()
        me = auth.get_user_by_name(ctl, "admin")["id"]
        ctl.close()
        st, js, _, _ = x.post("/api/users/save", {"id": me, "is_admin": False, "grants": [{"client_id": "ca", "role": "full"}]})
        self.assertEqual(st, 400)   # cannot remove own admin
        st, js, _, _ = x.post("/api/users/delete", {"id": me})
        self.assertEqual(st, 400)

    def test_70_every_get_route_refuses_other_client(self):
        """reada asks every GET route for client b: never 200 with b's data."""
        src = open(server.__file__, encoding="utf-8").read() + open(server.ses_api.__file__, encoding="utf-8").read()
        paths = set(re.findall(r'"(/api/[a-z/._-]+|/report(?:\.pdf)?|/tools/[A-Za-z.-]+)"', src)) | set(server.ROUTES)
        global_ok = {"/api/tenants", "/api/clients", "/api/ses/config", "/api/ses/tenants", "/api/ses/clients", "/api/setup",
                     "/api/retention", "/api/session/me", "/api/branding", "/api/alerts", "/api/session/", "/api/users/"}
        x = self.c()
        x.login("reada")
        for p in sorted(paths):
            st, js, raw, _ = x.get(p + "?t=tb&c=cb&s=sb&ref=ref1&days=30")
            if st == 200:
                self.assertIn(p, global_ok | {"/api/session/password", "/api/session/login", "/api/session/logout",
                                              "/api/session/setup"} | set(p for p in paths if p.startswith("/api/session")),
                              f"{p} answered 200 for client b")
                self.assertNotIn('"tb"', raw.decode(), p)

    def test_80_default_deny(self):
        """A route without an authorisation check is refused."""
        orig = server.Handler._get

        def bad(h):
            if h.path.startswith("/api/unchecked"):
                h.send_json({"secret": 1})
                return
            return orig(h)
        server.Handler._get = bad
        try:
            x = self.c()
            x.login("admin")
            st, js, _, _ = x.get("/api/unchecked")
            self.assertEqual(st, 403)
        finally:
            server.Handler._get = orig

    def test_90_reports_folder(self):
        os.makedirs(os.path.join(TMP, "reports", "tb"), exist_ok=True)
        with open(os.path.join(TMP, "reports", "tb", "ESC_report_x.html"), "w") as fh:
            fh.write("<p>b</p>")
        x = self.c()
        x.login("reada")
        self.assertEqual(x.get("/reports/tb/ESC_report_x.html")[0], 403)
        y = self.c()
        y.login("fullb")
        self.assertEqual(y.get("/reports/tb/ESC_report_x.html")[0], 200)

    def test_80_background_requests_do_not_extend_the_session(self):
        x = self.c()
        self.assertEqual(x.login("reada")[0], 200)
        h = auth._hash(x.cookie.split("=", 1)[1])
        ctl = tenants.control()
        old = int(time.time()) - 600
        ctl.execute("UPDATE user_session SET last_seen=? WHERE token_sha256=?", (old, h))
        ctl.commit()
        seen = lambda: ctl.execute("SELECT last_seen FROM user_session WHERE token_sha256=?", (h,)).fetchone()[0]  # noqa: E731
        self.assertEqual(x.req("GET", "/api/tenants", headers={"X-ESC-Background": "1"})[0], 200)
        self.assertEqual(seen(), old)
        self.assertEqual(x.get("/api/tenants")[0], 200)
        self.assertGreater(seen(), old)
        ctl.execute("UPDATE user_session SET last_seen=? WHERE token_sha256=?", (int(time.time()) - auth.IDLE_SECONDS - 5, h))
        ctl.commit()
        self.assertEqual(x.req("GET", "/api/tenants", headers={"X-ESC-Background": "1"})[0], 401)
        ctl.close()

    def test_81_tenant_is_never_overwritten_or_created_by_mistake(self):
        x = self.c()
        self.assertEqual(x.login("admin")[0], 200)
        save = lambda **d: x.post("/api/tenants/save", dict({"name": "X", "client_id": "ca"}, **d))  # noqa: E731
        self.assertEqual(save(id="ta", is_new=True)[0], 400)
        self.assertEqual(save(id="typo", is_new=False)[0], 400)
        self.assertEqual(save(id="noclient", client_id="", is_new=True)[0], 400)
        self.assertEqual(x.post("/api/ses/save", {"id": "typo", "name": "X", "client_id": "ca", "is_new": False})[0], 400)
        ctl = tenants.control()
        self.assertNotEqual(tenants.get(ctl, "ta")["name"], "X")
        self.assertIsNone(tenants.get(ctl, "typo"))
        self.assertIsNone(tenants.get_client(ctl, "noclient"))
        ctl.close()

    def test_82_first_collection_activates_the_tenant(self):
        ctl = tenants.control()
        tenants.save(ctl, {"id": "guide", "name": "Guide", "client_id": "ca", "active": 0, "is_new": True})
        real, server.esc_collector.collect_tenant = server.esc_collector.collect_tenant, lambda t, feed=None, reset=None: f"active={t['active']} reset={reset}"
        try:
            for activate, want in ((False, 0), (True, 1)):
                server._run_collect("guide", 168, activate)
                t = tenants.get(ctl, "guide")
                self.assertEqual((t["active"], t["last_collect_status"]), (want, "active=0 reset=168"))
        finally:
            server.esc_collector.collect_tenant = real
            tenants.delete(ctl, "guide")
            ctl.close()


if __name__ == "__main__":
    unittest.main()
