"""Tests for the engagement-report template, stylesheet and render helpers."""

import re

from runner import engagement_report as er


def test_stylesheet_is_self_contained():
    css = er.ENGAGEMENT_STYLESHEET
    assert "http://" not in css and "https://" not in css
    assert "@media print" in css
    assert "data:font" in css
    for tok in ("--sev-critical:#ff3d81", "--sev-high:#ff8a3d", "--sev-medium:#f2c230",
                "--sev-low:#6aa8ff", "--sev-info:#a3a3a0"):
        assert tok in css


def test_cover_embeds_logo_both_themes():
    html = er.render_cover("app.acme.com", client="Acme", engagement="Ext", prepared_by="me",
                           team=None, run_time="2026-11-24")
    assert len(re.findall(r'data:image/svg\+xml;base64,', html)) == 2
    assert 'class=rev' in html and 'class=ink' in html
    assert 'html[data-pdf-theme="dark"]' in er.ENGAGEMENT_STYLESHEET
    assert ".coverlogo .ink{display:none;}" in er.ENGAGEMENT_STYLESHEET
    assert "STRASSER" in html
    assert "None" not in html


def test_cover_degrades_without_optional_fields():
    html = er.render_cover("t.example", client=None, engagement=None, prepared_by=None,
                           team="", run_time=None)
    assert "None" not in html and "t.example" in html


def test_cover_shows_resolved_target_ip():
    html = er.render_cover("app.acme.com", client="Acme", engagement="Ext",
                           prepared_by="me", team=None, run_time="2026-11-24",
                           target_ip="203.0.113.9")
    assert "Target IP" in html and "203.0.113.9" in html


def test_cover_shows_unresolved_when_no_ip():
    html = er.render_cover("app.acme.com", target_ip=None)
    assert "Target IP" in html and "unresolved" in html
    assert "None" not in html


def test_repro_wraps():
    css = er.ENGAGEMENT_STYLESHEET
    m = re.search(r"\.repro\{[^}]*\}", css)
    assert "white-space:pre-wrap" in m.group(0)
    assert "word-break:break-all" in m.group(0)


def test_render_finding_escapes_scan_text():
    html = er.render_finding(
        {"name": "<script>x", "severity": "high", "url": "http://a/<b>"},
        {"description": "<img src=x>", "impact": "", "remediation": "", "reference": [],
         "cvss": "7.5", "cwe": ["CWE-79"]},
        [{"curl": "curl 'x' <y>", "request": "", "response": ""}],
    )
    assert "&lt;script&gt;x" in html
    assert "<script>" not in html and "<img src=x>" not in html
    assert "&lt;y&gt;" in html and "CWE-79" in html


def test_exec_summary_and_scope_and_appendix():
    s = er.render_exec_summary({"critical": 1, "high": 2, "info": 0}, [{"title": "<b>SQLi"}])
    assert "sev-critical" in s and "&lt;b&gt;SQLi" in s
    sc = er.render_scope_methodology("a.com", ["nuclei", "<x>"], [{"target": "legacy", "reason": "deny"}])
    assert "nuclei" in sc and "&lt;x&gt;" in sc and "legacy" in sc
    ap = er.render_appendix({"run_id": "r<1>"}, "<div>raw</div>")
    assert "r&lt;1&gt;" in ap and "<div>raw</div>" in ap


def test_exec_summary_uses_ai_paragraphs_and_label():
    s = er.render_exec_summary({"high": 1}, [{"title": "H"}],
                               ai_paragraphs=["Para <one>", "Para two"], ai_label="AI suggestion")
    assert "Para &lt;one&gt;" in s and "Para two" in s
    assert "AI suggestion" in s
    assert "across the in-scope assets" not in s
    assert "<li>H</li>" in s


def test_exec_summary_without_ai_unchanged():
    assert er.render_exec_summary({"high": 1}, []) == er.render_exec_summary(
        {"high": 1}, [], ai_paragraphs=None, ai_label=None)
    assert "AI suggestion" not in er.render_exec_summary({"high": 1}, [])


def test_finding_ai_fields_labelled_and_escaped():
    nar = {"description": "d", "impact": "<script>alert(1)</script>", "remediation": "fix",
           "ai": ["impact"], "ai_label": "AI suggestion"}
    html = er.render_finding({"name": "n", "severity": "high"}, nar, [])
    assert "&lt;script&gt;" in html and "<script>" not in html
    assert html.count("AI suggestion") == 1  # only the overlaid field is labelled
    plain = er.render_finding({"name": "n", "severity": "high"},
                              {"description": "d", "impact": "i"}, [])
    assert "AI suggestion" not in plain


def test_render_document_is_self_contained():
    doc = er.render_document(title="T <1>", body="<p>hi</p>")
    assert doc.startswith("<!doctype html>") and "<p>hi</p>" in doc
    assert "T &lt;1&gt;" in doc
    assert "http://" not in doc and "https://" not in doc


def test_cluster_card_lists_assets_and_links_to_finding_cards():
    cluster = {"cluster_id": "c" * 40, "template": "t", "category": "nuclei",
               "title": "Bad <thing>", "fps": ["aaa", "bbb"], "hosts": ["a.com", "b.com"]}
    members = {
        "aaa": {"severity": "low", "url": "https://a.com/<x>", "host": "a.com"},
        "bbb": {"severity": "high", "url": "https://b.com/", "host": "b.com"},
    }
    html = er.render_cluster(cluster, members)
    assert "2 affected assets" in html
    assert "Bad &lt;thing&gt;" in html and "https://a.com/&lt;x&gt;" in html
    assert 'href="#f-aaa"' in html and 'href="#f-bbb"' in html
    assert 'class="card cluster sev-high"' in html  # worst member wins


def test_finding_card_anchor():
    finding = {"name": "n", "severity": "high"}
    assert 'id="f-abc123"' in er.render_finding(finding, {}, [], anchor="f-abc123")
    assert " id=" not in er.render_finding(finding, {}, [])


def _summary_html(tmp_path, findings):
    from runner import dashboard

    return dashboard.write_run_summary(
        tmp_path, "a.com", findings, [], None, run_time=None, subdomains=2,
        live_hosts=2, cloudflare=False).read_text()


def test_summary_html_groups_clusters_and_keeps_finding_cards(tmp_path):
    findings = [{"template": "t", "host": h, "url": f"https://{h}/x", "severity": "high",
                 "name": "Shared bug"} for h in ("a.com", "b.com")]
    html = _summary_html(tmp_path, findings)
    assert html.count("2 affected assets") == 1
    targets = re.findall(r'href="#(f-[0-9a-f]{12})"', html)
    assert len(targets) == 2
    for anchor in targets:
        assert html.count(f'id="{anchor}"') == 1
    assert html.index("2 affected assets") < html.index(f'id="{targets[0]}"')


def test_summary_html_has_no_cluster_card_for_single_host(tmp_path):
    findings = [{"template": "t", "host": "a.com", "url": "https://a.com/x",
                 "severity": "high", "name": "Solo"}]
    assert "affected asset" not in _summary_html(tmp_path, findings)
