"""Live-host rows carry the resolved IP and SUMMARY.md renders it."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from runner import cli, stages


class TestLiveHostIP(unittest.TestCase):
    def test_probe_row_has_resolved_ip(self):
        resp = mock.Mock(status_code=200, headers={"Server": "nginx"}, url="https://a.com")
        with mock.patch.object(stages, "_gethostbyname_bounded", lambda h: "93.184.216.34"), \
             mock.patch.object(stages.requests, "get", return_value=resp):
            row = stages._probe_host("a.com", 3)
        self.assertEqual(row["ip"], "93.184.216.34")
        self.assertEqual(row["status"], 200)

    def test_unresolved_row_has_empty_ip(self):
        def boom(h):
            raise OSError("nxdomain")
        with mock.patch.object(stages, "_gethostbyname_bounded", boom):
            row = stages._probe_host("a.com", 3)
        self.assertEqual(row["ip"], "")

    def test_summary_live_line_shows_ip(self):
        rows = [{"host": "a.com", "ip": "203.0.113.9", "url": "https://a.com",
                 "status": 200, "server": "nginx", "cloudflare": False}]
        with tempfile.TemporaryDirectory() as t:
            cli.write_summary(Path(t), "a.com", ["a.com"], rows,
                              {"target": "a.com", "cloudflare": False, "ip": "203.0.113.9",
                               "evidence": []}, [])
            text = (Path(t) / "SUMMARY.md").read_text()
        self.assertIn("- `a.com` — 203.0.113.9 — 200 — nginx", text)
