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

    def test_report(self):
        now = int(time.time())
        d = report.build(self.con, now - 86400, now, ["own.example"])
        self.assertNotIn("z@other.example", dict(d["top_recips"]))
        self.assertIn("x@own.example", dict(d["top_recips"]))

    def test_unknown_own_domains(self):
        self.assertEqual(report.own_rcpts('["a@b.example"]', []), ["a@b.example"])


if __name__ == "__main__":
    unittest.main()
