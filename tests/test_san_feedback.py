"""Certificate SAN -> subdomain feedback: pure filtering."""
import json

from runner import san_feedback


def _write(tmp_path, services):
    (tmp_path / "nmap_services.json").write_text(json.dumps({"v": 1, "services": services}))


def test_read_sans_missing_or_bad_file(tmp_path):
    assert san_feedback.read_sans(tmp_path) == []
    (tmp_path / "nmap_services.json").write_text("{not json")
    assert san_feedback.read_sans(tmp_path) == []


def test_read_sans_collects_and_normalizes(tmp_path):
    _write(tmp_path, [
        {"ip": "1.1.1.1", "port": 443, "cert": {"cn": "a", "sans": ["*.Dev.Example.com", "WWW.example.com."]}},
        {"ip": "1.1.1.1", "port": 80},
        {"ip": "2.2.2.2", "port": 8443, "cert": {"sans": ["api.example.com", 5, ""]}},
    ])
    assert san_feedback.read_sans(tmp_path) == [
        ("dev.example.com", "1.1.1.1"), ("www.example.com", "1.1.1.1"),
        ("api.example.com", "2.2.2.2")]


def test_normalize_strips_wildcard_and_case():
    assert san_feedback.normalize("*.Foo.Example.COM") == "foo.example.com"
    assert san_feedback.normalize(" x.example.com. ") == "x.example.com"
    assert san_feedback.normalize("*.*.x.com") == "*.x.com"  # only one level stripped; invalid -> dropped later


def test_domain_candidates_scope_dedupe_cap():
    names = ["a.example.com", "A.example.com", "*.cloudfront.net", "example.com",
             "evil-example.com", "known.example.com", "b.example.com", "denied.example.com"]
    out = san_feedback.domain_candidates(
        names, "example.com", existing=["known.example.com"],
        allowed=lambda h: h != "denied.example.com")
    assert out == ["a.example.com", "b.example.com"]


def test_domain_candidates_excludes_apex_and_junk():
    out = san_feedback.domain_candidates(
        ["example.com", "*.x.example.com", "bad name.example.com", "*.*.example.com"],
        "example.com", existing=[], allowed=lambda h: True)
    assert out == ["x.example.com"]


def test_domain_candidates_cap():
    names = [f"h{i}.example.com" for i in range(80)]
    out = san_feedback.domain_candidates(names, "example.com", [], lambda h: True)
    assert len(out) == san_feedback.MAX_NEW == 50
    assert out[0] == "h0.example.com"


def test_san_category_registered_as_recon():
    from runner import categories
    c = categories.classify("san-lead:dev.example.com")
    assert c.key == "san" and c.recon and c.label == "Certificate SAN leads"


def test_lead_findings_for_ip_targets(tmp_path):
    _write(tmp_path, [
        {"ip": "1.2.3.4", "port": 443, "cert": {"sans": ["*.Dev.example.com", "10.0.0.1", "app.example.com"]}},
        {"ip": "1.2.3.5", "port": 443, "cert": {"sans": ["app.example.com"]}},
    ])
    out = san_feedback.lead_findings(tmp_path)
    assert [f["template"] for f in out] == ["san-lead:dev.example.com", "san-lead:app.example.com"]
    f = out[0]
    assert f["severity"] == "info" and f["host"] == "1.2.3.4" and f["url"] == "1.2.3.4"
    assert "dev.example.com" in f["name"]


def test_lead_findings_cap(tmp_path):
    _write(tmp_path, [{"ip": "1.2.3.4", "port": 443,
                       "cert": {"sans": [f"h{i}.example.com" for i in range(80)]}}])
    assert len(san_feedback.lead_findings(tmp_path)) == 50
