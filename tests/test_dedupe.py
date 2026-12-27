"""Records received twice must not create duplicate rows, and old duplicates are removed on connect."""
import os
import sqlite3
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import esc_db  # noqa: E402

TABLES = ("incident", "click_event", "isolation_event", "message_item", "message")


def record(ref="m1", verdict="Newsletter"):
    return {
        "emailInfo": {"xMsgRef": ref, "mailProcessingStartTime": 1798300000, "envFrom": "a@example.com",
                      "envTo": ["b@example.com"], "filesAndLinks": [{"index": 0, "nodeType": "file"}]},
        "incidents": [{"securityService": "Anti-Spam", "verdict": verdict, "action": "Tag subject"}],
        "clicktimeInfo": [{"xMsgRef": ref, "dateUrlAccess": 1798300100}],
        "fireglass_log": [{"xMsgRef": ref, "timestamp": 1798300200}],
    }


def counts(con):
    return {t: con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in TABLES}


class DedupeTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "esc.sqlite")

    def tearDown(self):
        self.dir.cleanup()

    def old_database(self):
        """A database as 1.0.x left it: same tables, no dedupe indexes, everything imported twice."""
        con = sqlite3.connect(self.path)
        con.row_factory = sqlite3.Row
        con.executescript(esc_db.SCHEMA)
        for _ in range(2):
            esc_db.ingest_record(con, "all", record())
        con.commit()
        self.assertEqual(counts(con)["incident"], 2)
        con.close()

    def test_same_record_twice(self):
        con = esc_db.connect(self.path)
        for _ in range(2):
            esc_db.ingest_record(con, "all", record())
        self.assertEqual(counts(con), dict.fromkeys(TABLES, 1))
        con.close()

    def test_different_incidents_are_kept(self):
        con = esc_db.connect(self.path)
        esc_db.ingest_record(con, "all", record())
        esc_db.ingest_record(con, "all", record(verdict="Spam detected heuristically"))
        esc_db.ingest_record(con, "all", record(ref="m2"))
        self.assertEqual(counts(con)["incident"], 3)
        con.close()

    def test_rows_without_reference_are_kept(self):
        con = sqlite3.connect(self.path)
        con.executescript(esc_db.SCHEMA)
        for ts in (1, 2):
            con.execute("INSERT INTO incident(ts, verdict) VALUES (?, 'x')", (ts,))
        con.commit()
        con.close()
        con = esc_db.connect(self.path)
        self.assertEqual(counts(con)["incident"], 2)
        con.close()

    def test_old_duplicates_are_removed(self):
        self.old_database()
        con = esc_db.connect(self.path)
        self.assertEqual(counts(con), dict.fromkeys(TABLES, 1))
        self.assertEqual(con.execute("SELECT MIN(id) FROM incident").fetchone()[0], 1)
        con.close()

    def test_concurrent_migration(self):
        self.old_database()
        errors = []

        def run():
            try:
                esc_db.connect(self.path).close()
            except Exception as e:  # noqa: BLE001
                errors.append(e)
        ts = [threading.Thread(target=run) for _ in range(6)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
