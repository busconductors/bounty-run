"""CLI parser: engagement identity flags for the report cover page."""
import json

from runner import cli


def test_parse_engagement_identity_args():
    p = cli.build_parser()
    d = p.parse_args(["example.com"])
    assert d.client is None and d.engagement is None
    assert d.prepared_by is None and d.team is None
    a = p.parse_args(["example.com", "--client", "Acme Corp",
                      "--engagement", "Q4 External Assessment",
                      "--prepared-by", "J. Doe", "--team", "STRASSER"])
    assert a.client == "Acme Corp"
    assert a.engagement == "Q4 External Assessment"
    assert a.prepared_by == "J. Doe"
    assert a.team == "STRASSER"


def test_finish_threads_context_into_summary(tmp_path):
    import argparse
    from types import SimpleNamespace

    from runner import evidence, scope

    outdir = tmp_path
    try:
        f = {"template": "exposed-panel", "host": "a.example.com",
             "url": "https://a.example.com/admin", "severity": "high",
             "name": "Exposed admin panel"}
        fp = cli.finding.fingerprint_of(f["template"], f["host"], f["url"])
        (outdir / "nuclei.jsonl").write_text(json.dumps({
            "template-id": f["template"], "host": f["host"], "matched-at": f["url"],
            "info": {"description": "Admin console reachable without auth"}}) + "\n")
        st = cli.RunState("example.com", findings=[f])
        st.provenance[fp] = "nuclei"
        scope.log().clear()
        scope.log().record("host", "evil.other.net", "dork")
        evidence.reset()
        store = evidence.EvidenceStore(outdir)
        evidence.activate(store)
        req = SimpleNamespace(method="GET", url=f["url"], headers={}, body=None)
        resp = SimpleNamespace(url=f["url"], status_code=200, headers={},
                               content=b"admin", text="admin")
        store.record(req, resp, finding=f)
        args = argparse.Namespace(client=None, engagement=None, prepared_by=None,
                                  team=None, no_track=True)
        rc = cli._finish(args, "example.com", outdir, set(), st)
        assert rc == 0
        html = (outdir / "summary.html").read_text()
        assert "nuclei" in html                 # provenance appendix
        assert "evil.other.net" in html         # out-of-scope drop
        assert "Stages executed" in html
        assert "curl" in html                   # evidence repro
        assert "Admin console reachable without auth" in html  # narrative
    finally:
        evidence.reset()
        scope.log().clear()


def _run_san_pipeline(tmp_path, monkeypatch, services, *, args_extra=(), probe=None, nmap=True):
    """Run _pipeline for example.com with nmap stubbed to write ``services``."""
    from unittest import mock

    args = cli.build_parser().parse_args(
        ["example.com", *(["--nmap"] if nmap else []),
         "--skip", "panel,secret,cors,param,api,cf,origin,dork,tls,nikto,vuln,content,"
         "headers,tech,headi,metis,noauth", *args_extra])
    st = cli.RunState("example.com")
    probes = []

    def fake_nmap(target, outdir, rows, origins, **kw):
        (outdir / "nmap_services.json").write_text(
            json.dumps({"v": 1, "services": services}))
        return []

    def fake_live(subs, outdir, **kw):
        probes.append(list(subs))
        if probe is not None:
            return probe(subs)
        return [{"host": h, "status": 200, "server": "", "cloudflare": False} for h in subs]

    waf = mock.Mock(return_value=[])
    with mock.patch.object(cli.stages, "live_hosts", side_effect=fake_live), \
         mock.patch.object(cli.stages, "subdomain_enum", return_value=["www.example.com"]), \
         mock.patch.object(cli.nmap_scan, "nmap_scan", side_effect=fake_nmap), \
         mock.patch.object(cli.waf_scan, "waf_scan", waf), \
         mock.patch.object(cli.dork_scan, "dork_scan", return_value=[]), \
         mock.patch.object(cli.stages, "vuln_scan", return_value=[]), \
         mock.patch.object(cli.stages, "content_discovery", return_value=[]), \
         mock.patch.object(cli, "write_summary"), mock.patch.object(cli.report, "write_findings_report"):
        cli._pipeline(args, "example.com", tmp_path, set(args.skip.split(",")), st)
    return st, probes, waf


_SAN_SERVICES = [{"ip": "93.184.216.34", "port": 443, "proto": "tcp", "cert": {
    "cn": "example.com",
    "sans": ["*.dev.example.com", "www.example.com", "x.cloudfront.net", "app.example.com"]}}]


def test_san_feedback_probes_delta_and_feeds_downstream(tmp_path):
    st, probes, waf = _run_san_pipeline(tmp_path, None, _SAN_SERVICES)
    # first probe = live stage (all subs); second = SAN delta only
    assert probes[1] == ["dev.example.com", "app.example.com"]
    assert st.subs == ["www.example.com", "dev.example.com", "app.example.com"]
    assert {r["host"] for r in st.rows} >= {"dev.example.com", "app.example.com"}
    assert waf.call_args.kwargs["hosts"] == ["www.example.com", "dev.example.com", "app.example.com"]


def test_san_feedback_only_live_names_reach_downstream(tmp_path):
    def probe(subs):
        return [{"host": h, "status": 0 if h == "dev.example.com" else 200,
                 "server": "", "cloudflare": False} for h in subs]
    st, probes, waf = _run_san_pipeline(tmp_path, None, _SAN_SERVICES, probe=probe)
    assert "app.example.com" in waf.call_args.kwargs["hosts"]
    assert "dev.example.com" not in waf.call_args.kwargs["hosts"]
    assert "dev.example.com" in st.subs  # still recorded


def test_san_feedback_skipped_when_nmap_skipped(tmp_path):
    st, probes, waf = _run_san_pipeline(tmp_path, None, _SAN_SERVICES, nmap=False)
    assert len(probes) == 1
    assert st.subs == ["www.example.com"]


def test_san_feedback_respects_scope_deny(tmp_path):
    from runner import scope
    scope.set_active(scope.Scope("example.com", deny=(scope.parse_rule("app.example.com"),)))
    try:
        st, probes, _ = _run_san_pipeline(tmp_path, None, _SAN_SERVICES)
    finally:
        scope._active = None
    assert probes[1] == ["dev.example.com"]


def test_ip_target_emits_san_leads_not_probes(tmp_path):
    from unittest import mock
    services = [{"ip": "10.0.0.5", "port": 443, "cert": {"sans": ["*.corp.example.com", "a.example.org"]}}]
    args = cli.build_parser().parse_args(
        ["10.0.0.5", "--allow-private", "--nmap",
         "--skip", "panel,secret,cors,param,api,waf,dork,tls,nikto,vuln,content,headers,tech,headi,metis,noauth"])
    spec = cli.classify_target("10.0.0.5")
    st = cli.RunState(spec.value)

    def fake_nmap(target, outdir, rows, origins, **kw):
        (outdir / "nmap_services.json").write_text(json.dumps({"v": 1, "services": services}))
        return []

    live = mock.Mock(return_value=[{"host": "10.0.0.5", "status": 200, "server": "", "cloudflare": False}])
    with mock.patch.object(cli.stages, "live_hosts", live), \
         mock.patch.object(cli.nmap_scan, "nmap_scan", side_effect=fake_nmap), \
         mock.patch.object(cli, "write_summary"), mock.patch.object(cli.report, "write_findings_report"):
        cli._pipeline(args, spec.value, tmp_path, set(args.skip.split(",")), st, spec=spec)
    assert live.call_count == 1  # the seed probe only; SAN names are not probed
    leads = [f["template"] for f in st.findings if f["template"].startswith("san-lead:")]
    assert leads == ["san-lead:corp.example.com", "san-lead:a.example.org"]
