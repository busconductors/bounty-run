"""Tests for runner/portdisc_scan.py (naabu discovery)."""
import ipaddress
import shlex
from unittest import mock

import pytest

from runner import portdisc_scan as pd
from runner import stages


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    monkeypatch.setattr(pd.utils, "log", lambda *a, **k: None)
    monkeypatch.setattr(pd.utils, "warn", lambda *a, **k: None)
    stages.reset_seed()
    yield
    stages.reset_seed()


def test_parse_json_lines():
    text = "\n".join([
        '{"ip":"1.2.3.4","port":80,"protocol":"tcp"}',
        '{"host":"x","ip":"1.2.3.4","port":{"Port":443,"Protocol":"tcp"}}',
        '{"ip":"5.6.7.8","port":"22"}',
        "[INF] noise", "{bad json", '{"ip":"nope","port":1}', '{"ip":"9.9.9.9"}',
    ])
    assert pd.parse_output(text) == {"1.2.3.4": {"80", "443"}, "5.6.7.8": {"22"}}


def test_parse_ignores_unrequested_ips():
    text = '{"ip":"1.2.3.4","port":80}\n{"ip":"6.6.6.6","port":80}'
    assert pd.parse_output(text, {"1.2.3.4"}) == {"1.2.3.4": {"80"}}


def test_missing_tool_falls_back_without_skipping_nmap():
    with mock.patch.object(pd.utils, "have", return_value=False), \
         mock.patch("runner.events.mark_skipped") as ms, \
         mock.patch.object(pd.utils, "warn") as warn, \
         mock.patch.object(pd.utils, "run") as run:
        assert pd.discover(["8.8.8.8"]) is None
    ms.assert_not_called()  # the parent nmap stage still runs: never report it skipped
    assert "tool missing: naabu" in warn.call_args[0][0]
    run.assert_not_called()


def test_command_and_salvage_on_nonzero_exit():
    seen = {}

    def fake_run(cmd, timeout=0, on_line=None, **kw):
        seen["cmd"] = shlex.join(cmd)
        for ln in ('{"ip":"8.8.8.8","port":53}', '{"ip":"8.8.8.8","port":443}'):
            on_line(ln)
        return ""  # run() yields nothing useful after a crash; lines were streamed

    with mock.patch.object(pd.utils, "have", return_value=True), \
         mock.patch.object(pd, "_host_allowed", return_value=True), \
         mock.patch.object(pd.utils, "run", side_effect=fake_run):
        out = pd.discover(["8.8.8.8"])
    assert out == {"8.8.8.8": {"53", "443"}}
    cmd = seen["cmd"]
    assert cmd.startswith("naabu -json -list ")
    assert "-top-ports 1000 -rate 1000 -silent" in cmd and "-p -" not in cmd


def test_full_uses_all_ports_and_returned_text_is_parsed():
    seen = {}

    def fake_run(cmd, timeout=0, on_line=None, **kw):
        seen["cmd"] = shlex.join(cmd)
        return '{"ip":"8.8.8.8","port":8080}\n'

    with mock.patch.object(pd.utils, "have", return_value=True), \
         mock.patch.object(pd, "_host_allowed", return_value=True), \
         mock.patch.object(pd.utils, "run", side_effect=fake_run):
        out = pd.discover(["8.8.8.8"], full=True)
    assert "-p -" in seen["cmd"] and "-top-ports" not in seen["cmd"]
    assert out == {"8.8.8.8": {"8080"}}


def test_targets_pass_scope_guard():
    with mock.patch.object(pd, "_host_allowed", side_effect=lambda ip: ip != "10.0.0.1"):
        assert pd.discovery_targets(["10.0.0.1", "8.8.8.8", "8.8.8.8"]) == ["8.8.8.8"]


def test_seed_sweep_respects_host_allowed_and_cap():
    stages.set_seed_networks([ipaddress.ip_network("10.1.0.0/16")])
    # seed authorised -> real guard allows these private hosts
    ips = pd.discovery_targets([])
    assert len(ips) == pd.MAX_DISCOVERY_IPS == 1024
    assert ips[0] == "10.1.0.1"
    # an unauthorised private IP is never added
    assert pd.discovery_targets(["192.168.1.1"])[0] == "10.1.0.1"
    assert "192.168.1.1" not in pd.discovery_targets(["192.168.1.1"])


def test_seed_sweep_drops_hosts_the_guard_rejects():
    stages.set_seed_networks([ipaddress.ip_network("10.2.0.0/29")])
    with mock.patch.object(pd, "_host_allowed", side_effect=lambda ip: ip != "10.2.0.3"):
        ips = pd.seed_ips()
    assert "10.2.0.3" not in ips and "10.2.0.1" in ips


def test_no_targets_means_no_run():
    with mock.patch.object(pd.utils, "have", return_value=True), \
         mock.patch.object(pd.utils, "run") as run:
        assert pd.discover(["10.9.9.9"]) == {}
    run.assert_not_called()


@pytest.mark.parametrize("full,ports", [(False, ["-top-ports", "1000"]), (True, ["-p", "-"])])
def test_naabu_argv_keeps_spaced_list_path_whole(tmp_path, monkeypatch, full, ports):
    spaced = tmp_path / "tmp dir"
    spaced.mkdir()
    monkeypatch.setattr(pd.tempfile, "tempdir", str(spaced))
    with mock.patch.object(pd.utils, "have", return_value=True), \
         mock.patch.object(pd, "_host_allowed", return_value=True), \
         mock.patch.object(pd.utils, "run", return_value="") as run:
        pd.discover(["8.8.8.8"], full=full)
    cmd = run.call_args.args[0]
    assert cmd[3].startswith(str(spaced))
    assert cmd == ["naabu", "-json", "-list", cmd[3], *ports, "-rate", "1000", "-silent"]
