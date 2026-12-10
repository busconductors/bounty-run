"""Unit tests for runner.tracker (SQLite findings tracker).

Stdlib unittest only.  Every test repoints ``tracker.DEFAULT_DB`` at a throwaway
temp file so the real ``~/bounty-run/tracker.db`` is never touched:

    cd ~/tools/bounty-run && python3 -m unittest discover -s tests -v
    # or directly:
    python3 tests/test_tracker.py -v
"""

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

# Make the project root importable regardless of cwd / how the test is invoked.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from runner import tracker  # noqa: E402
from runner.finding import fingerprint_of  # noqa: E402


class TrackerTestCase(unittest.TestCase):
    """Base: redirect the tracker to a fresh temp DB for each test."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_db = tracker.DEFAULT_DB
        tracker.DEFAULT_DB = Path(self._tmp.name) / "tracker.db"
        self.addCleanup(self._tmp.cleanup)
        self.addCleanup(setattr, tracker, "DEFAULT_DB", self._orig_db)

    def _target_ids(self):
        conn = tracker.get_db()
        try:
            return [r["domain"] for r in conn.execute("SELECT domain FROM targets")]
        finally:
            conn.close()


class TestAddTargetAndRoundTrip(TrackerTestCase):
    def test_add_target_returns_id_and_roundtrips(self):
        tid = tracker.add_target("example.com", program="Acme", scope="*.example.com")
        self.assertIsInstance(tid, int)
        conn = tracker.get_db()
        try:
            row = conn.execute(
                "SELECT domain, program, scope FROM targets WHERE id = ?", (tid,)
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(row["domain"], "example.com")
        self.assertEqual(row["program"], "Acme")
        self.assertEqual(row["scope"], "*.example.com")

    def test_duplicate_domain_does_not_create_second_row(self):
        first = tracker.add_target("example.com")
        second = tracker.add_target("example.com")
        self.assertEqual(first, second)
        self.assertEqual(len(self._target_ids()), 1)

    def test_duplicate_domain_reuses_existing_row(self):
        tracker.add_target("example.com", program="Acme")
        again = tracker.add_target("example.com", program="Other")
        conn = tracker.get_db()
        try:
            rows = conn.execute(
                "SELECT id, program FROM targets WHERE domain = 'example.com'"
            ).fetchall()
        finally:
            conn.close()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["id"], again)


class TestAddFinding(TrackerTestCase):
    def test_add_finding_roundtrips_via_list(self):
        tid = tracker.add_target("example.com")
        fid = tracker.add_finding(
            "example.com", "SQLi in search", "high",
            "https://example.com/search?q=x", template="sqli", bounty=1500.0,
        )
        rows = tracker.list_findings()
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual(r["id"], fid)
        self.assertEqual(r["target_id"], tid)
        self.assertEqual(r["domain"], "example.com")
        self.assertEqual(r["title"], "SQLi in search")
        self.assertEqual(r["severity"], "high")
        self.assertEqual(r["url"], "https://example.com/search?q=x")
        self.assertEqual(r["template"], "sqli")
        self.assertEqual(r["status"], "new")
        self.assertEqual(r["bounty"], 1500.0)
        self.assertEqual(r["notes"], "")
        self.assertIsNotNone(r["created"])

    def test_add_finding_auto_creates_target_row(self):
        fid = tracker.add_finding("unknown.com", "XSS", "medium", "https://unknown.com/a")
        self.assertIn("unknown.com", self._target_ids())
        rows = tracker.list_findings(target="unknown.com")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["id"], fid)


class TestUpdateFinding(TrackerTestCase):
    def test_update_changes_status_and_bounty(self):
        fid = tracker.add_finding("example.com", "XSS", "medium", "https://x/")
        tracker.update_finding(fid, status="paid", bounty=500.0, notes="payout #12")
        rows = tracker.list_findings()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "paid")
        self.assertEqual(rows[0]["bounty"], 500.0)
        self.assertEqual(rows[0]["notes"], "payout #12")

    def test_update_ignores_unknown_fields(self):
        fid = tracker.add_finding("example.com", "XSS", "medium", "https://x/")
        tracker.update_finding(fid, status="triaged", bogus="drop; table")
        rows = tracker.list_findings()
        self.assertEqual(rows[0]["status"], "triaged")
        self.assertEqual(rows[0]["title"], "XSS")

    def test_update_nonexistent_id_returns_false(self):
        self.assertFalse(tracker.update_finding(999999, status="paid"))


class TestStats(TrackerTestCase):
    def test_stats_counts_statuses_and_totals_bounty(self):
        tracker.add_finding("a.com", "f1", "high", "https://a/1", status="new", bounty=100.0)
        tracker.add_finding("a.com", "f2", "high", "https://a/2", status="triaged", bounty=200.0)
        tracker.add_finding("b.com", "f3", "low", "https://b/1", status="paid", bounty=700.0)
        tracker.add_finding("b.com", "f4", "low", "https://b/2", status="paid", bounty=0.0)

        s = tracker.stats()
        self.assertEqual(s["total_findings"], 4)
        self.assertEqual(s["total_bounty"], 1000.0)
        self.assertEqual(s["statuses"], {"new": 1, "triaged": 1, "paid": 2})

    def test_stats_empty_db(self):
        s = tracker.stats()
        self.assertEqual(s["total_findings"], 0)
        self.assertEqual(s["total_bounty"], 0.0)
        self.assertEqual(s["statuses"], {})


class TestListFilters(TrackerTestCase):
    def test_filter_by_target_and_status(self):
        tracker.add_finding("a.com", "f1", "high", "https://a/1", status="new")
        tracker.add_finding("a.com", "f2", "high", "https://a/2", status="paid")
        tracker.add_finding("b.com", "f3", "high", "https://b/1", status="new")

        self.assertEqual(len(tracker.list_findings()), 3)
        self.assertEqual(len(tracker.list_findings(target="a.com")), 2)
        self.assertEqual(len(tracker.list_findings(status="new")), 2)
        self.assertEqual(len(tracker.list_findings(target="b.com", status="new")), 1)
        self.assertEqual(len(tracker.list_findings(target="b.com", status="paid")), 0)


class TestCli(TrackerTestCase):
    def test_cli_add_target_and_stats(self):
        self.assertEqual(tracker.main(["add-target", "example.com", "--program", "Acme"]), 0)
        self.assertEqual(tracker.main(["add-finding", "example.com", "--title", "XSS",
                                       "--severity", "high", "--bounty", "250"]), 0)
        rows = tracker.list_findings()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["bounty"], 250.0)

    def test_cli_update(self):
        fid = tracker.add_finding("example.com", "XSS", "medium", "https://x/")
        self.assertEqual(tracker.main(["update", str(fid), "--status", "paid",
                                       "--bounty", "99"]), 0)
        self.assertEqual(tracker.list_findings()[0]["status"], "paid")

    def test_cli_update_nonexistent_id_returns_1(self):
        self.assertEqual(tracker.main(["update", "999999", "--status", "paid"]), 1)


# Verbatim copy of the pre-v1 (user_version 0) schema, used to build legacy DBs.
_V0_SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY,
    domain TEXT UNIQUE,
    program TEXT DEFAULT '',
    scope TEXT DEFAULT '',
    created TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    target_id INTEGER,
    title TEXT,
    severity TEXT,
    url TEXT,
    template TEXT DEFAULT '',
    status TEXT DEFAULT 'new',
    bounty REAL DEFAULT 0,
    notes TEXT DEFAULT '',
    created TEXT
);
"""


class TestSchemaMigration(TrackerTestCase):
    def _make_v0(self):
        conn = sqlite3.connect(str(tracker.DEFAULT_DB))
        conn.executescript(_V0_SCHEMA)
        conn.execute("INSERT INTO targets (id, domain, created) VALUES (1, 'a.com', 't0')")
        for i in (1, 2):
            conn.execute(
                "INSERT INTO findings (target_id, title, severity, url, template, "
                "status, bounty, notes, created) VALUES "
                "(1, ?, 'high', ?, 'tpl', 'triaged', 50, 'keep', '2020-01-01T00:00:00')",
                (f"old{i}", f"https://a.com/{i}"),
            )
        conn.commit()
        conn.close()

    def test_v0_db_migrates_to_v1(self):
        self._make_v0()
        conn = tracker.get_db()
        try:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(findings)")}
            self.assertTrue({"fingerprint", "first_seen", "last_seen", "seen_count"} <= cols)
        finally:
            conn.close()

    def test_legacy_rows_kept_with_null_fingerprint(self):
        self._make_v0()
        rows = tracker.list_findings()
        self.assertEqual(len(rows), 2)
        for r in rows:
            self.assertIsNone(r["fingerprint"])
            self.assertEqual(r["status"], "triaged")
            self.assertEqual(r["notes"], "keep")
            self.assertEqual(r["seen_count"], 1)
            self.assertEqual(r["first_seen"], "2020-01-01T00:00:00")
            self.assertEqual(r["last_seen"], "2020-01-01T00:00:00")

    def test_migration_is_idempotent(self):
        self._make_v0()
        tracker.get_db().close()
        conn = tracker.get_db()
        try:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)
        finally:
            conn.close()
        self.assertEqual(len(tracker.list_findings()), 2)

    def test_unique_index_tolerates_null_legacy_rows(self):
        self._make_v0()
        tracker.add_finding("a.com", "n1", "low", "https://a.com/n1")
        tracker.add_finding("a.com", "n2", "low", "https://a.com/n2")
        self.assertEqual(len(tracker.list_findings()), 4)

    def test_unique_index_rejects_duplicate_fingerprint(self):
        tracker.add_finding("a.com", "x", "low", "u", fingerprint="abc")
        with self.assertRaises(sqlite3.IntegrityError):
            tracker.add_finding("a.com", "y", "low", "u2", fingerprint="abc")
        # same fingerprint under another target is fine
        tracker.add_finding("b.com", "x", "low", "u", fingerprint="abc")

    def test_fresh_db_is_v1(self):
        conn = tracker.get_db()
        try:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)
        finally:
            conn.close()


class TestIngestUpsert(TrackerTestCase):
    FINDINGS = [
        {"severity": "high", "name": "XSS", "template": "xss-1",
         "url": "https://a.com/x", "host": "a.com"},
        {"severity": "low", "name": "Misc", "template": "misc",
         "url": "https://a.com/m", "host": "a.com"},
    ]

    def test_double_ingest_one_row_seen_count_two(self):
        from runner import cli
        self.assertEqual(cli.ingest_findings("a.com", self.FINDINGS[:1]), 1)
        self.assertEqual(cli.ingest_findings("a.com", self.FINDINGS[:1]), 0)
        rows = tracker.list_findings(target="a.com")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["seen_count"], 2)
        self.assertEqual(
            rows[0]["fingerprint"],
            fingerprint_of("xss-1", "a.com", "https://a.com/x"),
        )
        self.assertGreaterEqual(rows[0]["last_seen"], rows[0]["first_seen"])

    def test_status_bounty_notes_preserved_across_reingest(self):
        from runner import cli
        cli.ingest_findings("a.com", self.FINDINGS)
        fid = tracker.list_findings()[0]["id"]
        tracker.update_finding(fid, status="paid", bounty=900.0, notes="hello")
        cli.ingest_findings("a.com", self.FINDINGS)
        row = [r for r in tracker.list_findings() if r["id"] == fid][0]
        self.assertEqual(row["status"], "paid")
        self.assertEqual(row["bounty"], 900.0)
        self.assertEqual(row["notes"], "hello")
        self.assertEqual(row["seen_count"], 2)

    def test_same_fingerprint_other_target_is_separate_row(self):
        from runner import cli
        cli.ingest_findings("a.com", self.FINDINGS[:1])
        cli.ingest_findings("b.com", self.FINDINGS[:1])
        self.assertEqual(len(tracker.list_findings()), 2)

    def test_ingest_does_not_use_has_finding(self):
        from unittest import mock

        from runner import cli
        with mock.patch.object(tracker, "has_finding", side_effect=AssertionError):
            self.assertEqual(cli.ingest_findings("a.com", self.FINDINGS), 2)

    def test_legacy_row_adopted_on_ingest(self):
        from runner import cli
        conn = sqlite3.connect(str(tracker.DEFAULT_DB))
        conn.executescript(_V0_SCHEMA)
        conn.execute("INSERT INTO targets (id, domain, created) VALUES (1, 'a.com', 't0')")
        conn.execute(
            "INSERT INTO findings (target_id, title, severity, url, template, "
            "status, bounty, notes, created) VALUES (1, 'XSS', 'high', "
            "'https://a.com/x', 'xss-1', 'reported', 75, 'mine', '2020-01-01T00:00:00')"
        )
        conn.commit()
        conn.close()
        self.assertEqual(cli.ingest_findings("a.com", self.FINDINGS[:1]), 0)
        rows = tracker.list_findings()
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual(
            r["fingerprint"], fingerprint_of("xss-1", "a.com", "https://a.com/x"))
        self.assertEqual(r["status"], "reported")
        self.assertEqual(r["bounty"], 75.0)
        self.assertEqual(r["notes"], "mine")
        self.assertEqual(r["seen_count"], 2)
        self.assertEqual(r["first_seen"], "2020-01-01T00:00:00")

    def test_has_finding_still_public(self):
        tracker.add_finding("a.com", "XSS", "high", "u", template="t")
        self.assertTrue(tracker.has_finding("a.com", "t", "u"))


class TestListJsonAndUpdateByFp(TrackerTestCase):
    def _run(self, *argv):
        import contextlib
        import io
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = tracker.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def test_list_json_shape(self):
        tracker.add_finding("a.com", "XSS", "high", "u", fingerprint="fp1")
        tracker.add_finding("a.com", "Old", "low", "u2")
        rc, out, _ = self._run("list", "--json")
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertEqual(len(data), 2)
        for key in ("id", "fingerprint", "status", "first_seen", "last_seen"):
            self.assertIn(key, data[0])
        self.assertEqual(data[0]["fingerprint"], "fp1")
        self.assertIsNone(data[1]["fingerprint"])

    def test_list_json_empty_is_empty_array(self):
        rc, out, _ = self._run("list", "--json")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out), [])

    def test_update_by_fingerprint(self):
        tracker.add_finding("a.com", "XSS", "high", "u", fingerprint="fp1")
        tracker.add_finding("b.com", "XSS", "high", "u", fingerprint="fp1")
        rc, _, _ = self._run("update", "--fp", "fp1", "--target", "a.com",
                             "--status", "submitted")
        self.assertEqual(rc, 0)
        by_dom = {r["domain"]: r["status"] for r in tracker.list_findings()}
        self.assertEqual(by_dom, {"a.com": "submitted", "b.com": "new"})

    def test_update_by_fp_unknown_fails(self):
        rc, _, err = self._run("update", "--fp", "nope", "--target", "a.com",
                               "--status", "paid")
        self.assertEqual(rc, 1)
        self.assertIn("error", err)

    def test_update_requires_id_or_fp_and_target(self):
        for argv in (("update", "--status", "paid"),
                     ("update", "--fp", "x", "--status", "paid")):
            with self.assertRaises(SystemExit):
                self._run(*argv)

    def test_update_by_id_still_works(self):
        fid = tracker.add_finding("a.com", "XSS", "high", "u")
        rc, _, _ = self._run("update", str(fid), "--status", "triaged")
        self.assertEqual(rc, 0)
        self.assertEqual(tracker.list_findings()[0]["status"], "triaged")


if __name__ == "__main__":
    unittest.main(verbosity=2)
