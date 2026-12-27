"""A message sent to several organisations must count only the tenant's own recipients."""
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import esc_db  # noqa: E402
import report  # noqa: E402
import server  # noqa: E402


class OwnRecipients(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.con = esc_db.connect(os.path.join(self.dir.name, "esc.sqlite"))
        ts = int(time.time()) - 3600
        rows = [("m1", 0, "a@sender.example", ["X@own.example", "y@mail.own.example", "z@other.example"], "Malware"),
                ("m2", 0, "a@sender.example", ["n@new-own.example"], "Clean"),
                ("m3", 1, "x@own.example", ["p@partner.example"], "Policy")]
        for ref, out, frm, to, cat in rows:
            self.con.execute("INSERT INTO message(x_msg_ref, ts, is_outbound, env_from, env_to, category) VALUES (?,?,?,?,?,?)",
                             (ref, ts, out, frm, json.dumps(to), cat))
        self.con.commit()

    def tearDown(self):
        self.con.close()
        self.dir.cleanup()

    def api(self):
        a = server.Api(self.con, {"days": ["30"]})
        a.tenant = {"own_domains": '["own.example"]', "retention_days": None}
        return a

    def test_console(self):
        d = self.api().domains()
        # a domain that alone receives mail stays visible: it is probably missing in the tenant's own domains
        self.assertEqual({x["k"] for x in d["inbound"]}, {"own.example", "mail.own.example", "new-own.example"})
        self.assertEqual([x["k"] for x in d["outbound"]], ["own.example"])
        self.assertEqual({x["k"] for x in self.api().top()["recipients"]}, {"x@own.example", "y@mail.own.example"})
        self.assertEqual(self.api().summary()["affected_recipients"], 2)

    def test_top_list_rows_open_exactly_the_counted_messages(self):
        ts = int(time.time()) - 60
        extra = [("a", 0, "s_1@bad.example", ["x@own.example"], "Policy", "1.1.1.1", "DE"), ("b", 0, "q@sub.bad.example", ["ax@own.example"], "Spam", "1.1.1.11", None),
                 ("c", 0, "s@bad.example", ["x@own.example"], "Clean", "1.1.1.1", "DE"), ("d", 1, "x@own.example", ["x@own.example"], "Policy", "1.1.1.1", "DE"),
                 ("e", 0, None, ["x@own.example"], "Spam", None, "")]
        for ref, out, frm, to, cat, ip, cty in extra:
            self.con.execute("INSERT INTO message(x_msg_ref, ts, is_outbound, env_from, env_to, category, sender_ip, country) VALUES (?,?,?,?,?,?,?,?)",
                             (ref, ts, out, frm, json.dumps(to), cat, ip, cty))
        top = self.api().top()
        attacked = "Malware,Phishing/BEC,Policy,Other"
        for name, key, cats in (("recipients", "rcpt_is", attacked), ("sender_domains", "from_domain_is", attacked + ",Spam"), ("ips", "ip_is", attacked + ",Spam")):
            self.assertTrue(top[name])
            for r in top[name]:
                a = self.api()
                a.q = {"dir": ["in"], "category": [cats], key: [r["k"] or "~none~"]}
                a.direction = "in"
                self.assertEqual(a.messages()["total"], r["n"], (name, r["k"]))

    def test_rows_of_other_lists_match_too(self):
        ts = int(time.time()) - 60
        for i, (rcpt, mal) in enumerate([("x@own.example", "Bad.1"), ("x@own.example;y@own.example", "Bad.1"), ("x@own.example", None)]):
            self.con.execute("INSERT INTO click_event(x_msg_ref, ts, recipient, url, risk) VALUES (?,?,?,?,?)", ("m1", ts + i, rcpt, f"https://e.example/{i}", 5))
            self.con.execute("INSERT INTO incident(x_msg_ref, ts, security_service, verdict, action, malware_name, category) VALUES (?,?,?,?,?,?,?)",
                             ("m1", ts + i, "Anti-Malware", f"v{i}", "Quarantined", mal, "Malware"))
        a = self.api()
        self.assertEqual(a.summary()["incidents"], a.incidents()["total"])
        for name, key, call in (("users", "user_is", "clicks"), ("malware", "malware_is", "incidents"), ("recipients", "rcpt_is", "quarantine")):
            full = getattr(self.api(), call)()
            self.assertTrue(full[name])
            pairs = [(r, key) for r in full[name]] + [(r, "cat_is") for r in full.get("categories", [])]
            for r, key in pairs:
                a = self.api()
                a.q = {key: [r["k"]]}
                d = getattr(a, call)()
                self.assertEqual((d["total"], len(d["rows"])), (r["n"], r["n"]), (call, r["k"]))
                self.assertEqual(d[name], full[name])

    def test_pen_id_in_every_message_list(self):
        for ref, pen in (("m1", "35354_1798144849"), ("m2", "0")):
            rid = self.con.execute("INSERT INTO raw_event(feed, received_at, x_msg_ref, payload) VALUES ('all',1,?,?)",
                                   (ref, json.dumps({"emailInfo": {"avQuarantinePenId": pen}}))).lastrowid
            self.con.execute("UPDATE message SET raw_id=?, action='Block' WHERE x_msg_ref=?", (rid, ref))
        self.con.execute("INSERT INTO incident(x_msg_ref, ts, action, category) VALUES ('m1',?,'Block','Malware')", (int(time.time()) - 60,))
        for call in ("messages", "incidents", "quarantine"):
            pens = {r["x_msg_ref"]: r["pen_id"] for r in getattr(self.api(), call)()["rows"]}
            self.assertEqual(pens["m1"], "35354_1798144849", call)
            self.assertIsNone(pens.get("m2"))

    def test_report(self):
        now = int(time.time())
        d = report.build(self.con, now - 86400, now, ["own.example"])
        self.assertNotIn("z@other.example", dict(d["top_recips"]))
        self.assertIn("x@own.example", dict(d["top_recips"]))

    def test_unknown_own_domains(self):
        self.assertEqual(report.own_rcpts('["a@b.example"]', []), ["a@b.example"])


if __name__ == "__main__":
    unittest.main()
