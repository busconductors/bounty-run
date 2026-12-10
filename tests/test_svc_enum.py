"""Tests for runner/svc_enum (scaffold, selection, dispatcher). No network, no subprocess."""
import types

import pytest

from runner import events, svc_enum


def _mod(name, calls, *, requires=(), findings=None, **extra):
    def check(host, port, timeout, **kw):
        calls.append((name, host, port, kw))
        return findings if findings is not None else [
            {"severity": "info", "template": f"svc:{name}:x", "host": host, "url": f"{name}://{host}:{port}"}]
    return types.SimpleNamespace(__name__=f"runner.svc_enum.{name}", check=check, REQUIRES=requires, **extra)


@pytest.fixture
def reg(monkeypatch):
    mods, calls = {}, []
    monkeypatch.setattr(svc_enum, "REGISTRY", {})
    monkeypatch.setattr(svc_enum, "_load", lambda name: mods[name])

    def add(name, **kw):
        svc_enum.REGISTRY[name] = name
        mods[name] = _mod(name, calls, **kw)
        return mods[name]
    return add, calls


SERVICES = [
    {"ip": "93.184.216.34", "port": 389, "proto": "tcp", "name": "ldap"},
    {"ip": "93.184.216.34", "port": 445, "proto": "tcp", "name": "microsoft-ds"},
    {"ip": "93.184.216.35", "port": 2049, "proto": "tcp", "name": "nfs"},
    {"ip": "93.184.216.34", "port": 80, "proto": "tcp", "name": "http"},
]


@pytest.fixture(autouse=True)
def _no_events_skip(monkeypatch):
    skipped = []
    monkeypatch.setattr(events, "mark_skipped", lambda r: skipped.append(r))
    return skipped


def test_dispatcher_routes_services_to_their_checks(reg, tmp_path):
    add, calls = reg
    add("ldap"), add("nfs"), add("smb")
    out = svc_enum.svc_enum("example.com", tmp_path, services=SERVICES, allowed=lambda ip: True)
    assert sorted((c[0], c[1], c[2]) for c in calls) == [
        ("ldap", "93.184.216.34", 389), ("nfs", "93.184.216.35", 2049), ("smb", "93.184.216.34", 445)]
    assert len(out) == 3  # http service is not routed anywhere


def test_dispatcher_honours_scope_guard(reg, tmp_path):
    add, calls = reg
    add("ldap")
    svc_enum.svc_enum("example.com", tmp_path, services=SERVICES, allowed=lambda ip: ip.endswith(".35"))
    assert calls == []


def test_max_hosts_caps_units_per_check(reg, tmp_path):
    add, calls = reg
    add("ldap")
    many = [{"ip": f"93.184.216.{i}", "port": 389, "proto": "tcp", "name": "ldap"} for i in range(1, 30)]
    svc_enum.svc_enum("example.com", tmp_path, services=many, allowed=lambda ip: True, max_hosts=5)
    assert len(calls) == 5


class TestSelection:
    def test_default_is_all_available(self, reg):
        add, _ = reg
        add("ldap"), add("nfs")
        assert svc_enum.parse_checks(None) == ["ldap", "nfs"]
        assert svc_enum.parse_checks("") == ["ldap", "nfs"]

    def test_subset_case_and_whitespace(self, reg):
        add, _ = reg
        add("ldap"), add("nfs")
        assert svc_enum.parse_checks(" NFS , nfs,") == ["nfs"]

    def test_unimplemented_and_unknown_ignored_consistently(self, reg):
        add, _ = reg
        add("ldap")
        assert svc_enum.parse_checks("ldap,smb,bogus") == ["ldap"]
        assert svc_enum.parse_checks("smb,bogus") == []

    def test_flag_limits_what_runs(self, reg, tmp_path):
        add, calls = reg
        add("ldap"), add("nfs")
        svc_enum.svc_enum("example.com", tmp_path, services=SERVICES, allowed=lambda ip: True, checks="nfs")
        assert {c[0] for c in calls} == {"nfs"}

    def test_nothing_valid_selected_is_skipped(self, reg, tmp_path, _no_events_skip):
        add, calls = reg
        add("ldap")
        assert svc_enum.svc_enum("example.com", tmp_path, services=SERVICES, checks="smb") == []
        assert calls == [] and _no_events_skip


class TestMissingBinary:
    def test_only_that_check_is_skipped(self, reg, tmp_path, monkeypatch):
        add, calls = reg
        add("ldap", requires=("ldapsearch",)), add("nfs")
        monkeypatch.setattr(svc_enum.utils, "have", lambda b: b != "ldapsearch")
        out = svc_enum.svc_enum("example.com", tmp_path, services=SERVICES, allowed=lambda ip: True)
        assert {c[0] for c in calls} == {"nfs"} and len(out) == 1

    def test_all_missing_skips_stage(self, reg, tmp_path, monkeypatch, _no_events_skip):
        add, calls = reg
        add("ldap", requires=("ldapsearch",))
        monkeypatch.setattr(svc_enum.utils, "have", lambda b: False)
        assert svc_enum.svc_enum("example.com", tmp_path, services=SERVICES, allowed=lambda ip: True) == []
        assert calls == [] and "tool missing" in _no_events_skip[0]


class TestNoOp:
    def test_no_services_and_no_discovery_is_skipped(self, reg, tmp_path, _no_events_skip):
        add, calls = reg
        add("ldap")
        assert svc_enum.svc_enum("example.com", tmp_path) == []
        assert calls == [] and _no_events_skip

    def test_discover_replaces_service_map_and_gets_zone(self, reg, tmp_path):
        add, calls = reg
        add("dns", discover=lambda zone, t: [(f"ns1.{zone}", 53)], ZONE_AWARE=True)
        svc_enum.svc_enum("example.com", tmp_path, services=[
            {"ip": "93.184.216.34", "port": 53, "proto": "tcp", "name": "domain"}],
            allowed=lambda ip: True)
        assert calls == [("dns", "ns1.example.com", 53, {"zone": "example.com"})]

    def test_discover_not_called_for_ip_targets(self, reg, tmp_path, _no_events_skip):
        add, calls = reg
        add("dns", discover=lambda zone, t: pytest.fail("must not run"), ZONE_AWARE=True)
        assert svc_enum.svc_enum("93.184.216.34", tmp_path) == []
        assert _no_events_skip


def test_broken_check_does_not_kill_stage(reg, tmp_path):
    add, calls = reg
    bad = add("ldap")
    bad.check = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
    add("nfs")
    out = svc_enum.svc_enum("example.com", tmp_path, services=SERVICES, allowed=lambda ip: True)
    assert [f["template"] for f in out] == ["svc:nfs:x"]


@pytest.mark.parametrize("t,zone", [("example.com", "example.com"), ("Example.COM.", "example.com"),
                                    ("93.184.216.34", None), ("10.0.0.0/8", None), ("localhost", None)])
def test_target_zone(t, zone):
    assert svc_enum.target_zone(t) == zone
