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


_WEB_SERVICES = [
    {"ip": "93.184.216.34", "port": 80, "proto": "tcp", "name": "http", "tunnel": ""},
    {"ip": "93.184.216.34", "port": 8080, "proto": "tcp", "name": "http", "tunnel": ""},
    {"ip": "93.184.216.34", "port": 8443, "proto": "tcp", "name": "https", "tunnel": ""},
    {"ip": "8.8.4.4", "port": 9000, "proto": "tcp", "name": "http", "tunnel": ""},
]


def _run_service_map_pipeline(tmp_path, services, *, nmap=True, in_scope=("93.184.216.34",)):
    from unittest import mock

    args = cli.build_parser().parse_args(
        ["example.com", *(["--nmap"] if nmap else []), "--noauth",
         "--skip", "panel,secret,cors,param,api,cf,origin,dork,waf,tls,nikto,content,"
         "headers,headi,metis,ports"])
    st = cli.RunState("example.com")

    def fake_nmap(target, outdir, rows, origins, **kw):
        (outdir / "nmap_services.json").write_text(json.dumps({"v": 1, "services": services}))
        return []

    rows = [{"host": "www.example.com", "ip": ip, "status": 200, "server": "", "cloudflare": False}
            for ip in in_scope]
    m = {name: mock.Mock(return_value=[]) for name in ("vuln", "tech", "noauth")}
    with mock.patch.object(cli.stages, "live_hosts", return_value=rows), \
         mock.patch.object(cli.stages, "subdomain_enum", return_value=["www.example.com"]), \
         mock.patch.object(cli.nmap_scan, "nmap_scan", side_effect=fake_nmap), \
         mock.patch.object(cli.stages, "_host_allowed", return_value=True), \
         mock.patch.object(cli.stages, "vuln_scan", m["vuln"]), \
         mock.patch.object(cli.tech_scan, "tech_scan", m["tech"]), \
         mock.patch.object(cli.noauth_scan, "noauth_scan", m["noauth"]), \
         mock.patch.object(cli, "write_summary"), mock.patch.object(cli.report, "write_findings_report"):
        cli._pipeline(args, "example.com", tmp_path, set(args.skip.split(",")), st)
    return st, m


def test_nmap_web_ports_routed_to_vuln_tech_noauth(tmp_path):
    from runner import scope
    scope.set_active(scope.Scope("example.com"))
    try:
        st, m = _run_service_map_pipeline(tmp_path, _WEB_SERVICES)
    finally:
        scope._active = None
    urls = ["http://93.184.216.34:8080/", "https://93.184.216.34:8443/"]
    assert st.web_urls == urls  # 8.8.4.4 is not an IP nmap scanned -> dropped
    assert m["vuln"].call_args.kwargs["extra_targets"] == urls
    assert m["tech"].call_args.kwargs["extra_urls"] == urls
    assert m["noauth"].call_args.kwargs["units"] == [
        ("93.184.216.34", 80, False), ("93.184.216.34", 8080, False), ("93.184.216.34", 8443, True)]


def test_service_map_explicit_deny_beats_scanned_ip(tmp_path):
    from runner import scope
    scope.set_active(scope.from_args("example.com", deny=["93.184.216.34"]))
    try:
        st, m = _run_service_map_pipeline(tmp_path, _WEB_SERVICES)
    finally:
        scope._active = None
    assert st.web_urls == []
    assert "units" not in m["noauth"].call_args.kwargs


def test_service_map_noop_without_nmap(tmp_path):
    st, m = _run_service_map_pipeline(tmp_path, _WEB_SERVICES, nmap=False)
    assert st.web_urls == []
    assert "extra_targets" not in m["vuln"].call_args.kwargs
    assert "extra_urls" not in m["tech"].call_args.kwargs
    assert "units" not in m["noauth"].call_args.kwargs


def test_service_map_noop_when_no_services(tmp_path):
    st, m = _run_service_map_pipeline(tmp_path, [])
    assert st.web_urls == []
    assert "extra_targets" not in m["vuln"].call_args.kwargs
    assert "units" not in m["noauth"].call_args.kwargs


def _run_shots_pipeline(tmp_path, argv, *, services=None):
    from unittest import mock

    args = cli.build_parser().parse_args(
        ["example.com", *argv, "--skip",
         "panel,secret,cors,param,api,cf,origin,dork,waf,tls,nikto,content,headers,headi,metis,vuln,tech,ports"])
    st = cli.RunState("example.com")

    def fake_nmap(target, outdir, rows, origins, **kw):
        (outdir / "nmap_services.json").write_text(json.dumps({"v": 1, "services": services or []}))
        return []

    rows = [{"host": "www.example.com", "ip": "93.184.216.34", "status": 200, "server": "",
             "cloudflare": False, "url": "https://www.example.com/"}]
    shots = mock.Mock(return_value=[])
    with mock.patch.object(cli.stages, "live_hosts", return_value=rows), \
         mock.patch.object(cli.stages, "subdomain_enum", return_value=["www.example.com"]), \
         mock.patch.object(cli.nmap_scan, "nmap_scan", side_effect=fake_nmap), \
         mock.patch.object(cli.stages, "_host_allowed", return_value=True), \
         mock.patch.object(cli.screenshot_scan, "screenshot_scan", shots), \
         mock.patch.object(cli, "write_summary"), mock.patch.object(cli.report, "write_findings_report"):
        cli._pipeline(args, "example.com", tmp_path, set(args.skip.split(",")), st)
    return st, shots


def test_shots_runs_only_when_opted_in(tmp_path):
    _, shots = _run_shots_pipeline(tmp_path, [])
    assert not shots.called


def test_shots_gets_rows_cap_and_flags(tmp_path):
    _, shots = _run_shots_pipeline(tmp_path, ["--shots", "--shots-full-page", "--max-hosts", "500"])
    assert shots.call_args.args[2][0]["host"] == "www.example.com"
    kw = shots.call_args.kwargs
    assert kw["max_hosts"] == 20 and kw["full_page"] is True and "extra_urls" not in kw


def test_shots_small_max_hosts_wins(tmp_path):
    _, shots = _run_shots_pipeline(tmp_path, ["--shots", "--max-hosts", "5"])
    assert shots.call_args.kwargs["max_hosts"] == 5


def test_shots_gets_nmap_web_urls(tmp_path):
    from runner import scope
    scope.set_active(scope.Scope("example.com"))
    try:
        _, shots = _run_shots_pipeline(tmp_path, ["--shots", "--nmap"], services=_WEB_SERVICES)
    finally:
        scope._active = None
    assert shots.call_args.kwargs["extra_urls"] == ["http://93.184.216.34:8080/", "https://93.184.216.34:8443/"]



def _run_svcenum_pipeline(tmp_path, argv, *, services=None):
    from unittest import mock

    args = cli.build_parser().parse_args(
        ["example.com", *argv, "--skip",
         "panel,secret,cors,param,api,cf,origin,dork,waf,tls,nikto,content,headers,headi,metis,vuln,tech,ports,shots"])
    st = cli.RunState("example.com")

    def fake_nmap(target, outdir, rows, origins, **kw):
        (outdir / "nmap_services.json").write_text(json.dumps({"v": 1, "services": services or []}))
        return []

    rows = [{"host": "www.example.com", "ip": "93.184.216.34", "status": 200, "server": "",
             "cloudflare": False, "url": "https://www.example.com/"}]
    svc = mock.Mock(return_value=[])
    with mock.patch.object(cli.stages, "live_hosts", return_value=rows), \
         mock.patch.object(cli.stages, "subdomain_enum", return_value=["www.example.com"]), \
         mock.patch.object(cli.nmap_scan, "nmap_scan", side_effect=fake_nmap), \
         mock.patch.object(cli.stages, "_host_allowed", return_value=True), \
         mock.patch.object(cli.svc_enum, "svc_enum", svc), \
         mock.patch.object(cli, "write_summary"), mock.patch.object(cli.report, "write_findings_report"):
        cli._pipeline(args, "example.com", tmp_path, set(args.skip.split(",")), st)
    return svc


def test_svcenum_runs_only_when_opted_in(tmp_path):
    assert not _run_svcenum_pipeline(tmp_path, []).called


def test_svcenum_gets_checks_flag_and_nmap_services(tmp_path):
    svcs = [{"ip": "93.184.216.34", "port": 389, "proto": "tcp", "name": "ldap"}]
    svc = _run_svcenum_pipeline(tmp_path, ["--svcenum", "--svcenum-checks", "dns,smb", "--nmap"], services=svcs)
    kw = svc.call_args.kwargs
    assert svc.call_args.args[0] == "example.com"
    assert kw["checks"] == "dns,smb" and kw["services"] == svcs and callable(kw["allowed"])


def test_svcenum_without_nmap_has_no_services(tmp_path):
    kw = _run_svcenum_pipeline(tmp_path, ["--svcenum"]).call_args.kwargs
    assert "services" not in kw and kw["checks"] is None
