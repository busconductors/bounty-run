"""Unit tests for runner.dashboard (self-contained HTML findings dashboard).

Stdlib unittest only.  Every test repoints ``tracker.DEFAULT_DB`` at a throwaway
temp file and generates into a throwaway outputs dir, so the real tracker DB and
``outputs/dashboard.html`` are never touched:

    cd ~/tools/bounty-run && python3 -m unittest discover -s tests -v
    # or directly:
    python3 tests/test_dashboard.py -v
"""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from runner import dashboard as dashboard_mod  # noqa: E402
from runner import finding as finding_mod  # noqa: E402
from runner import tracker  # noqa: E402
from runner.dashboard import generate, write_run_summary  # noqa: E402


class DashboardTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_db = tracker.DEFAULT_DB
        tracker.DEFAULT_DB = Path(self._tmp.name) / "tracker.db"
        self.outputs = Path(self._tmp.name) / "outputs"
        self.addCleanup(self._tmp.cleanup)
        self.addCleanup(setattr, tracker, "DEFAULT_DB", self._orig_db)

    def _html(self):
        out_path = generate(self.outputs)
        return out_path.read_text()


class TestGenerate(DashboardTestCase):
    def test_writes_html_with_seeded_finding_title(self):
        tracker.add_target("example.com", program="Acme", scope="*.example.com")
        tracker.add_finding(
            "example.com", "SQLi in search", "high",
            "https://example.com/search?q=x", template="sqli",
        )
        html_doc = self._html()
        self.assertIn("<html", html_doc)
        self.assertIn("SQLi in search", html_doc)
        self.assertIn("example.com", html_doc)

    def test_empty_db_renders_placeholder_without_crash(self):
        html_doc = self._html()
        self.assertIn("<html", html_doc)
        self.assertIn("no data yet", html_doc)


class TestEscaping(DashboardTestCase):
    def test_script_tag_title_is_escaped(self):
        payload = "<script>alert(1)</script>"
        tracker.add_finding("evil.com", payload, "high", "https://evil.com/x")
        html_doc = self._html()
        self.assertNotIn("<script>alert(1)", html_doc)
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_doc)


class TestNoExternalReferences(DashboardTestCase):
    def test_no_src_or_href_attributes(self):
        tracker.add_finding("example.com", "XSS", "medium", "https://example.com/a")
        html_doc = self._html()
        self.assertNotIn("src=", html_doc)
        self.assertNotIn("href=", html_doc)


class TestRefactorSurface(DashboardTestCase):
    def test_esc_is_public_alias(self):
        self.assertIs(dashboard_mod.esc, dashboard_mod._esc)
        self.assertEqual(dashboard_mod.esc("<x>"), "&lt;x&gt;")

    def test_stylesheet_is_module_constant(self):
        self.assertIsInstance(dashboard_mod.STYLESHEET, str)
        self.assertIn("--bg: #0d1117", dashboard_mod.STYLESHEET)
        self.assertIn("</style>", dashboard_mod.STYLESHEET)


class TestWriteRunSummary(DashboardTestCase):
    """Tests for runner.dashboard.write_run_summary (self-contained summary.html)."""

    def _summary(self, target="example.com", findings=None, content=None,
                 origins=None, run_time="2026-11-07 10:00:00", subdomains=3,
                 live_hosts=2, cloudflare=False, **kw):
        out = Path(self._tmp.name) / "summary_out"
        return write_run_summary(
            out, target, findings or [], content or [], origins or [],
            run_time=run_time, subdomains=subdomains, live_hosts=live_hosts,
            cloudflare=cloudflare, **kw,
        )

    def test_writes_summary_with_seeded_finding(self):
        finding = {
            "severity": "high", "template": "sqli", "name": "SQLi in search",
            "url": "https://example.com/search?q=x", "host": "example.com",
            "evidence": "payload",
        }
        path = self._summary(findings=[finding])
        self.assertTrue(path.exists())
        doc = path.read_text()
        self.assertIn("<html", doc)
        self.assertIn("SQLi in search", doc)
        self.assertIn("https://example.com/search?q=x", doc)
        self.assertIn("example.com", doc)

    def test_no_external_resource_refs(self):
        finding = {
            "severity": "medium", "template": "xss", "name": "XSS",
            "url": "https://example.com/a", "host": "example.com", "evidence": "",
        }
        doc = self._summary(findings=[finding]).read_text()
        # Inline scripts (filter DSL) are allowed; external ones are not.
        self.assertNotRegex(doc, r"<script[^>]*\ssrc=")
        self.assertNotRegex(doc, r'(?:src|href)=["\']?https?://')

    def test_empty_findings_state(self):
        doc = self._summary(findings=[], subdomains=0, live_hosts=0).read_text()
        self.assertIn("<html", doc)
        self.assertNotIn("card sev-", doc)

    def test_summary_has_engagement_sections(self):
        f = {"severity": "high", "template": "sqli", "name": "SQLi",
             "url": "https://example.com/x", "host": "example.com"}
        doc = self._summary(findings=[f]).read_text()
        self.assertIn("class=cover", doc)
        self.assertIn("Executive summary", doc)
        self.assertIn("Scope &amp; methodology", doc)
        self.assertIn("Findings", doc)
        self.assertIn("card sev-high", doc)
        self.assertIn("Appendix", doc)

    def test_summary_finding_carries_narrative(self):
        f = {"severity": "high", "template": "sqli", "name": "SQLi",
             "url": "https://example.com/x", "host": "example.com"}
        fp = finding_mod.fingerprint_of("sqli", "example.com", "https://example.com/x")
        nar = {fp: {"description": "DESC-TEXT", "impact": "IMPACT-TEXT",
                    "remediation": "REMED-TEXT", "reference": [], "cvss": "", "cwe": []}}
        ev = {"x": 1}
        with mock.patch.object(dashboard_mod.evidence, "finding_evidence",
                               return_value=[{"curl": "curl -i EVID-CURL",
                                              "request": "", "response": ""}]):
            doc = self._summary(findings=[f], narrative=nar,
                                evidence_index=ev).read_text()
        for needle in ("DESC-TEXT", "IMPACT-TEXT", "REMED-TEXT", "EVID-CURL"):
            self.assertIn(needle, doc)

    def test_summary_zero_findings_renders(self):
        doc = self._summary(findings=[]).read_text()
        self.assertIn("Executive summary", doc)
        self.assertIn("0 findings", doc)

    def test_summary_absent_identity_degrades(self):
        doc = self._summary(findings=[], client=None, engagement=None,
                            prepared_by=None).read_text()
        self.assertNotIn("None", doc)

    def test_summary_origins_and_content_in_appendix(self):
        origins = [{"ip": "1.2.3.4", "status": 200,
                    "sources": ["<b>evil</b>.example.com"]}]
        content = ["/admin", "/<script>x</script>"]
        doc = self._summary(origins=origins, content=content,
                            cloudflare=True).read_text()
        tail = doc[doc.index("Appendix"):]
        self.assertIn("Origin exposure", tail)
        self.assertIn("1.2.3.4", tail)
        self.assertIn("/admin", tail)
        self.assertNotIn("<script>x", doc)
        self.assertIn("&lt;script&gt;x&lt;/script&gt;", tail)
        self.assertNotIn("<b>evil", doc)
        empty = self._summary().read_text()
        self.assertNotIn("Origin exposure", empty)
        self.assertNotIn("Discovered content", empty)

    def test_summary_escapes_hostile_finding(self):
        payload = "<script>alert(1)</script>"
        f = {"severity": "high", "template": "t", "name": payload,
             "url": "", "host": "evil.com"}
        doc = self._summary(findings=[f]).read_text()
        self.assertNotIn("<script>alert(1)", doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", doc)

    def test_summary_count_matches_cards_with_noncanonical_severity(self):
        import re
        fs = [
            {"severity": sev, "template": f"t{i}", "name": f"F{i}",
             "url": f"https://example.com/{i}", "host": "example.com"}
            for i, sev in enumerate(["high", "info", "unknown", "note"])
        ]
        doc = self._summary(findings=fs).read_text()
        cards = len(re.findall(r'<div class="card sev-', doc))
        self.assertEqual(cards, 4)
        self.assertIn("4 findings across", doc)
        tiles = [int(n) for n in re.findall(r'<div class="tile sev-\w+"><b>(\d+)</b>', doc)]
        self.assertEqual(sum(tiles), cards)
        self.assertIn('<div class="tile sev-info"><b>3</b>', doc)
        self.assertIn('<div class="card sev-info"', doc)
        head = doc.split("Headline findings", 1)[1].split("</ul>", 1)[0]
        self.assertIn("F0", head)
        self.assertNotIn("F2", head)
        self.assertNotIn("F3", head)

    def test_scope_section_shows_recon_coverage(self):
        doc = self._summary(findings=[], subdomains=42, live_hosts=7).read_text()
        self.assertIn("Coverage: 42 subdomains, 7 live hosts", doc)


class TestIsCandidate(unittest.TestCase):
    """The triage split rule: candidate = crit/high/medium OR panel: (any sev)."""

    def _f(self, severity, template):
        return {"severity": severity, "template": template, "name": "x",
                "url": "", "host": "", "evidence": ""}

    def test_panel_at_info_is_candidate(self):
        self.assertTrue(dashboard_mod._is_candidate(self._f("info", "panel:admin")))

    def test_plain_info_nuclei_is_not_candidate(self):
        self.assertFalse(dashboard_mod._is_candidate(self._f("info", "some-cve")))

    def test_medium_high_critical_are_candidates(self):
        for sev in ("critical", "high", "medium"):
            self.assertTrue(dashboard_mod._is_candidate(self._f(sev, "some-cve")), sev)

    def test_low_non_panel_is_not_candidate(self):
        self.assertFalse(dashboard_mod._is_candidate(self._f("low", "xss")))

    def test_recon_prefixes_are_not_candidates(self):
        for tmpl in ("tls:weak", "nikto:1", "dork:gh", "api-endpoint",
                     "tech-detect:nginx", "nmap:80/tcp", "waf:cf"):
            self.assertFalse(
                dashboard_mod._is_candidate(self._f("info", tmpl)), tmpl)


class TestOrderCandidates(unittest.TestCase):
    """panel: floats to the top, then critical -> high -> medium."""

    def _f(self, severity, template, name):
        return {"severity": severity, "template": template, "name": name,
                "url": "", "host": "", "evidence": ""}

    def test_panel_sorts_ahead_of_higher_severity_non_panel(self):
        high = self._f("high", "sqli", "HIGH")
        panel = self._f("info", "panel:admin", "PANEL")
        ordered = dashboard_mod._order_candidates([high, panel])
        self.assertEqual(ordered[0]["name"], "PANEL")

    def test_non_panel_sorted_by_severity(self):
        medium = self._f("medium", "a", "MED")
        critical = self._f("critical", "b", "CRIT")
        ordered = dashboard_mod._order_candidates([medium, critical])
        self.assertEqual([f["name"] for f in ordered], ["CRIT", "MED"])


class TestVerdictLine(unittest.TestCase):
    """The prose assertion at the top of the report."""

    def _f(self, severity, template="x"):
        return {"severity": severity, "template": template, "name": "n",
                "url": "", "host": "", "evidence": ""}

    def test_counts_candidates_and_top_severity(self):
        line = dashboard_mod._verdict_line(
            [self._f("high"), self._f("medium")], origins=[],
            cloudflare=False, subdomains=10)
        self.assertIn("candidate", line.lower())
        self.assertIn("high", line.lower())

    def test_mentions_exposed_panel(self):
        line = dashboard_mod._verdict_line(
            [self._f("info", "panel:admin")], origins=[],
            cloudflare=False, subdomains=10)
        self.assertIn("panel", line.lower())

    def test_origin_behind_cloudflare_always_surfaces_with_ip(self):
        line = dashboard_mod._verdict_line(
            [], origins=[{"ip": "1.2.3.4", "status": 200, "sources": []}],
            cloudflare=True, subdomains=10)
        self.assertIn("cloudflare", line.lower())
        self.assertIn("1.2.3.4", line)

    def test_quiet_run_fallback(self):
        line = dashboard_mod._verdict_line(
            [], origins=[], cloudflare=False, subdomains=48)
        self.assertIn("no candidates", line.lower())
        self.assertIn("48", line)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class ScreenshotGridTests(unittest.TestCase):
    def test_grid_embeds_pngs_as_constrained_base64(self):
        with tempfile.TemporaryDirectory() as d:
            shots = Path(d) / "screenshots"
            shots.mkdir()
            (shots / "a.example.com_443.png").write_bytes(b"\x89PNG\r\n\x1a\nDATA")
            html = dashboard_mod._screenshots_html(Path(d))
        self.assertIn("data:image/png;base64,", html)
        self.assertIn("a.example.com_443", html)
        self.assertIn("max-width", html)

    def test_grid_empty_without_screenshots(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(dashboard_mod._screenshots_html(Path(d)), "")

    def test_grid_skips_oversized_and_caps_count(self):
        with tempfile.TemporaryDirectory() as d:
            shots = Path(d) / "screenshots"
            shots.mkdir()
            for i in range(30):
                (shots / f"h{i:02d}_80.png").write_bytes(b"\x89PNG")
            (shots / "big_80.png").write_bytes(b"0" * (dashboard_mod.SHOT_MAX_BYTES + 1))
            html = dashboard_mod._screenshots_html(Path(d))
        self.assertEqual(html.count("<img"), dashboard_mod.SHOT_MAX_COUNT)
        self.assertNotIn("big_80", html)

    def test_summary_includes_grid(self):
        with tempfile.TemporaryDirectory() as d:
            shots = Path(d) / "screenshots"
            shots.mkdir()
            (shots / "a.example.com_443.png").write_bytes(b"\x89PNG")
            out = write_run_summary(d, "example.com", [], [], [], run_time="t", subdomains=0,
                                    live_hosts=0, cloudflare=False)
            self.assertIn("a.example.com_443", out.read_text())


class ScreenshotGalleryTests(unittest.TestCase):
    def _gallery(self, findings=None, names=("a.example.com_443", "b.example.com_80")):
        with tempfile.TemporaryDirectory() as d:
            shots = Path(d) / "screenshots"
            shots.mkdir()
            for n in names:
                (shots / f"{n}.png").write_bytes(b"\x89PNG\r\n\x1a\nDATA")
            return dashboard_mod._screenshots_html(Path(d), findings)

    def test_gallery_controls_and_assets(self):
        html = self._gallery()
        for needle in ('id="brg"', 'id="brg-status"', 'id="brg-text"',
                       'id="brg-modal"', "localStorage", "brg-reviewed"):
            self.assertIn(needle, html)
        self.assertEqual(html.count("<img"), 2)

    def test_gallery_no_external_references(self):
        html = self._gallery()
        for bad in ("http://", "https://", "fetch(", "XMLHttpRequest", "<link"):
            self.assertNotIn(bad, html)

    def test_localstorage_is_guarded(self):
        html = self._gallery()
        self.assertIn("try{", html.replace(" ", ""))
        self.assertIn("catch", html)

    def test_status_class_from_finding_data(self):
        findings = [
            {"template": "screenshot:a.example.com:443", "status_code": 404},
            {"template": "screenshot:b.example.com:80", "status": "200"},
        ]
        html = self._gallery(findings)
        self.assertIn('data-status-class="4xx"', html)
        self.assertIn('data-status-class="2xx"', html)

    def test_status_class_unknown_when_absent(self):
        html = self._gallery()
        self.assertIn('data-status-class="unknown"', html)

    def test_item_attributes_escaped(self):
        html = self._gallery(names=("x_80",))
        self.assertIn('data-name="x_80"', html)
        self.assertIn('data-key="x_80"', html)

    def test_run_id_attribute(self):
        with tempfile.TemporaryDirectory() as d:
            run = Path(d) / "example.com" / "20260101"
            (run / "screenshots").mkdir(parents=True)
            (run / "screenshots" / "a_80.png").write_bytes(b"\x89PNG")
            html = dashboard_mod._screenshots_html(run)
        self.assertIn('data-run-id="example.com/20260101"', html)


def _summary_html(findings):
    with tempfile.TemporaryDirectory() as d:
        out = write_run_summary(d, "example.com", findings, [], [], run_time="t",
                                subdomains=0, live_hosts=0, cloudflare=False)
        return out.read_text()


class FindingsFilterMarkupTests(unittest.TestCase):
    FINDINGS = [
        {"severity": "high", "template": "panel:grafana", "name": "Grafana",
         "host": "a.example.com", "url": "https://a.example.com:8443/login"},
        {"severity": "low", "template": "tls:weak-cipher", "name": "TLS",
         "host": "b.example.com", "url": "http://b.example.com/"},
    ]

    def test_rows_carry_data_attributes(self):
        html = _summary_html(self.FINDINGS)
        self.assertIn('data-host="a.example.com"', html)
        self.assertIn('data-port="8443"', html)
        self.assertIn('data-severity="high"', html)
        self.assertIn('data-template="panel:grafana"', html)
        self.assertIn('data-category="panel"', html)
        self.assertIn('data-status="new"', html)
        self.assertIn('data-port="80"', html)
        self.assertIn('data-category="tls"', html)

    def test_attributes_are_escaped(self):
        f = [{"severity": "high", "template": 't"><script>x', "name": "n",
              "host": 'h"><b>', "url": ""}]
        html = _summary_html(f)
        self.assertNotIn('data-host="h"><b>', html)
        self.assertIn("&quot;", html)

    def test_filter_box_and_script_present_offline(self):
        html = _summary_html(self.FINDINGS)
        for needle in ('id="brf-q"', 'id="brf-err"', "BRFilterDSL"):
            self.assertIn(needle, html)
        for bad in ("fetch(", "XMLHttpRequest", "<link", "src=\"http"):
            self.assertNotIn(bad, html)

    def test_no_filter_box_without_findings(self):
        self.assertNotIn('id="brf-q"', _summary_html([]))

    def test_assets_expose_dsl(self):
        from runner import _report_assets as a
        self.assertIn("BRFilterDSL", a.FILTER_DSL_JS)
        self.assertIn("globalThis", a.FILTER_DSL_JS)
        for field in ("host", "port", "severity", "template", "category", "status"):
            self.assertIn(field, a.FILTER_DSL_JS)


class FilterDslJsTests(unittest.TestCase):
    """Run the node:test suite against the JS shipped in _report_assets."""

    def test_node_suite(self):
        import os
        import shutil
        import subprocess
        node = shutil.which("node")
        if node is None:
            self.skipTest("node not on PATH")
        from runner import _report_assets as a
        suite = Path(__file__).resolve().parent / "js" / "filter_dsl.test.mjs"
        with tempfile.TemporaryDirectory() as d:
            js = Path(d) / "filter_dsl.js"
            js.write_text(a.FILTER_DSL_JS)
            env = dict(os.environ, BR_FILTER_DSL_JS=str(js))
            r = subprocess.run([node, "--test", str(suite)], env=env,
                               capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
