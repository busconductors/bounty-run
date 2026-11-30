"""The final SUMMARY.md must always surface the target's resolved IP boldly."""
import tempfile
import unittest
from pathlib import Path

from runner import cli


class TestSummaryTargetIP(unittest.TestCase):
    def _write(self, cf):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = Path(tmp.name)
        cli.write_summary(out, "example.com", subs=["example.com"],
                          rows=[], cf=cf, origins=[])
        return (out / "SUMMARY.md").read_text()

    def test_resolved_ip_is_shown_bold(self):
        summary = self._write({"target": "example.com", "cloudflare": False,
                               "ip": "203.0.113.9", "evidence": []})
        self.assertIn("**Target IP: `203.0.113.9`**", summary)

    def test_unresolved_ip_is_still_shown(self):
        summary = self._write({"target": "example.com", "cloudflare": False,
                               "ip": "", "evidence": []})
        self.assertIn("**Target IP: `unresolved`**", summary)

    def test_ip_appears_before_the_live_hosts_section(self):
        summary = self._write({"target": "example.com", "cloudflare": False,
                               "ip": "203.0.113.9", "evidence": []})
        self.assertLess(summary.index("Target IP"), summary.index("## Live hosts"))


if __name__ == "__main__":
    unittest.main()
