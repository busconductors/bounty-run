"""Pipeline seeding for ip/cidr targets: seed hosts, domain-only skips, fallbacks."""
from unittest import mock

from runner import cli


def _run_pipeline(tmp_path, target, live_rows=None, extra=()):
    spec = cli.classify_target(target)
    args = cli.build_parser().parse_args(
        [target, "--allow-private", "--skip", "panel,secret,cors,param,api", *extra])
    st = cli.RunState(spec.value)
    m = {}
    with mock.patch.object(cli.stages, "live_hosts", return_value=live_rows or []) as m["live"], \
         mock.patch.object(cli.stages, "subdomain_enum", return_value=[]) as m["subs"], \
         mock.patch.object(cli.stages, "cloudflare_detect", return_value={"cloudflare": False}) as m["cf"], \
         mock.patch.object(cli.stages, "origin_hunt", return_value=[]) as m["origin"], \
         mock.patch.object(cli.dork_scan, "dork_scan", return_value=[]) as m["dork"], \
         mock.patch.object(cli.waf_scan, "waf_scan", return_value=[]) as m["waf"], \
         mock.patch.object(cli.stages, "vuln_scan", return_value=[]) as m["vuln"], \
         mock.patch.object(cli.stages, "content_discovery", return_value=[]) as m["content"], \
         mock.patch.object(cli.stages, "content_discovery_hosts", return_value=[]) as m["content_hosts"], \
         mock.patch.object(cli.events, "mark_skipped") as m["skipped"], \
         mock.patch.object(cli.events, "enabled", return_value=True), \
         mock.patch.object(cli, "write_summary"), mock.patch.object(cli.report, "write_findings_report"):
        cli._pipeline(args, spec.value, tmp_path, set(args.skip.split(",")), st, spec=spec)
    return st, m


def test_cidr_seed_skips_domain_stages_and_probes_hosts(tmp_path):
    st, m = _run_pipeline(tmp_path, "10.0.0.0/30")
    for name in ("subs", "cf", "origin", "dork"):
        assert not m[name].called, name
    assert m["live"].call_args.args[0] == ["10.0.0.1", "10.0.0.2"]
    assert st.subs == ["10.0.0.1", "10.0.0.2"]
    assert m["skipped"].called


def test_seed_content_discovery_only_on_live_hosts(tmp_path):
    rows = [{"host": "10.0.0.2", "status": 200}, {"host": "10.0.0.1", "status": 0}]
    st, m = _run_pipeline(tmp_path, "10.0.0.0/30", live_rows=rows)
    assert m["content_hosts"].called and not m["content"].called
    assert m["content_hosts"].call_args.args[0] == ["10.0.0.2"]


def test_seed_content_skipped_when_no_host_live(tmp_path):
    st, m = _run_pipeline(tmp_path, "10.0.0.0/30")
    assert not m["content_hosts"].called and not m["content"].called


def test_ip_seed_probes_single_host(tmp_path):
    st, m = _run_pipeline(tmp_path, "10.0.0.5")
    assert m["live"].call_args.args[0] == ["10.0.0.5"]
    assert not m["subs"].called


def test_fallback_uses_seed_hosts_not_cidr_string(tmp_path):
    st, m = _run_pipeline(tmp_path, "10.0.0.0/30")
    assert m["waf"].call_args.kwargs["hosts"] == ["10.0.0.1", "10.0.0.2"]
    assert m["vuln"].call_args.kwargs["fallback_hosts"] == ["10.0.0.1", "10.0.0.2"]
    assert "10.0.0.0/30" not in m["waf"].call_args.kwargs["hosts"]


def test_domain_run_unchanged(tmp_path):
    spec = cli.classify_target("example.com")
    args = cli.build_parser().parse_args(["example.com", "--skip", "panel,secret,cors"])
    st = cli.RunState("example.com")
    with mock.patch.object(cli.stages, "live_hosts", return_value=[]), \
         mock.patch.object(cli.stages, "subdomain_enum", return_value=["example.com"]) as se, \
         mock.patch.object(cli.stages, "cloudflare_detect", return_value={"cloudflare": False}) as cf, \
         mock.patch.object(cli.dork_scan, "dork_scan", return_value=[]) as dork, \
         mock.patch.object(cli.waf_scan, "waf_scan", return_value=[]) as waf, \
         mock.patch.object(cli.stages, "vuln_scan", return_value=[]) as vuln, \
         mock.patch.object(cli.stages, "content_discovery", return_value=[]), \
         mock.patch.object(cli, "write_summary"), mock.patch.object(cli.report, "write_findings_report"):
        cli._pipeline(args, "example.com", tmp_path, set(args.skip.split(",")), st, spec=spec)
    assert se.called and cf.called and dork.called
    assert waf.call_args.kwargs["hosts"] == ["example.com"]
    assert "fallback_hosts" not in vuln.call_args.kwargs
