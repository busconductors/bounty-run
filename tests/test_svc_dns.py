"""Tests for runner/svc_enum/dns.py. dig is always mocked: no DNS is ever queried."""
import subprocess

import pytest

from runner import svc_enum
from runner.svc_enum import dns

AXFR_OK = """\
; <<>> DiG 9.18.1 <<>> @ns1.example.com example.com AXFR
example.com.\t3600\tIN\tSOA\tns1.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com.\t3600\tIN\tNS\tns1.example.com.
www.example.com.\t3600\tIN\tA\t93.184.216.34
example.com.\t3600\tIN\tSOA\tns1.example.com. admin.example.com. 1 7200 3600 1209600 3600
;; XFR size: 4 records (messages 1, bytes 200)
"""
AXFR_REFUSED = """\
; <<>> DiG 9.18.1 <<>> @ns1.example.com example.com AXFR
; (1 server found)
;; global options: +cmd
; Transfer failed.
"""
RESOLVER_OPEN = """\
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4242
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1

;; ANSWER SECTION:
example.com.\t300\tIN\tA\t93.184.216.34
"""
RESOLVER_CLOSED = """\
;; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 7
;; flags: qr rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1
"""
AUTH_ONLY = """\
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 8
;; flags: qr aa rd; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
"""


class FakeDig:
    """Replaces dns._dig; answers by query type and records every argv."""

    def __init__(self, axfr="", resolver="", version="", ns="ns1.example.com.\nns2.example.com.\n"):
        self.calls, self.axfr, self.resolver, self.version, self.ns = [], axfr, resolver, version, ns

    def __call__(self, args, timeout):
        self.calls.append(list(args))
        if "AXFR" in args:
            return self.axfr
        if "NS" in args:
            return self.ns
        if "version.bind" in args:
            return self.version
        return self.resolver

    def axfr_calls(self):
        return [c for c in self.calls if "AXFR" in c]


@pytest.fixture
def fake(monkeypatch):
    def install(**kw):
        f = FakeDig(**kw)
        monkeypatch.setattr(dns, "_dig", f)
        return f
    monkeypatch.setattr(dns, "_host_allowed", lambda ip: True)
    monkeypatch.setattr(dns, "_resolve", lambda h: "93.184.216.34")
    return install


class TestParsers:
    def test_axfr_success(self):
        assert len(dns.parse_axfr(AXFR_OK)) == 4

    def test_axfr_refused(self):
        assert dns.parse_axfr(AXFR_REFUSED) == []

    def test_axfr_empty_and_single_record(self):
        assert dns.parse_axfr("") == []
        assert dns.parse_axfr("example.com. 1 IN SOA a. b. 1 2 3 4 5\n") == []

    def test_open_resolver(self):
        assert dns.is_open_resolver(RESOLVER_OPEN) is True
        assert dns.is_open_resolver(RESOLVER_CLOSED) is False
        assert dns.is_open_resolver(AUTH_ONLY) is False
        assert dns.is_open_resolver("") is False

    def test_version(self):
        assert dns.parse_version('"9.16.1-Ubuntu"\n') == "9.16.1-Ubuntu"
        assert dns.parse_version("") is None


class TestCheck:
    def test_axfr_finding(self, fake):
        f = fake(axfr=AXFR_OK)
        out = dns.check("ns1.example.com", 53, 10, zone="example.com")
        assert [(x["template"], x["severity"]) for x in out] == [("svc:dns:axfr", "high")]
        assert out[0]["host"] == "example.com" and out[0]["url"] == "dns://ns1.example.com:53"
        assert "4 records" in out[0]["evidence"]
        assert f.axfr_calls() == [["-p", "53", "@ns1.example.com", "example.com", "AXFR"]]

    def test_axfr_refused_no_finding(self, fake):
        fake(axfr=AXFR_REFUSED)
        assert dns.check("ns1.example.com", 53, 10, zone="example.com") == []

    def test_open_resolver_finding(self, fake):
        fake(resolver=RESOLVER_OPEN)
        out = dns.check("ns1.example.com", 53, 10, zone="example.com")
        assert [(x["template"], x["severity"]) for x in out] == [("svc:dns:open-resolver", "medium")]

    def test_version_bind_finding(self, fake):
        fake(version='"9.16.1"\n')
        out = dns.check("ns1.example.com", 53, 10, zone="example.com")
        assert [(x["template"], x["severity"]) for x in out] == [("svc:dns:version-bind", "info")]
        assert "9.16.1" in out[0]["evidence"]

    def test_all_three(self, fake):
        fake(axfr=AXFR_OK, resolver=RESOLVER_OPEN, version='"x"')
        out = dns.check("ns1.example.com", 53, 10, zone="example.com")
        assert [x["template"] for x in out] == ["svc:dns:axfr", "svc:dns:open-resolver", "svc:dns:version-bind"]

    def test_no_zone_never_attempts_axfr(self, fake):
        f = fake(axfr=AXFR_OK)
        assert dns.check("ns1.example.com", 53, 10) == []
        assert f.axfr_calls() == []

    def test_hostile_host_rejected_before_dig(self, fake):
        f = fake(axfr=AXFR_OK)
        assert dns.check("ns1.example.com; rm -rf /", 53, 10, zone="example.com") == []
        assert f.calls == []


class TestDiscover:
    def test_ns_records_become_units(self, fake):
        fake()
        assert dns.discover("example.com", 10) == [("ns1.example.com", 53), ("ns2.example.com", 53)]

    def test_non_public_ns_dropped(self, fake, monkeypatch):
        fake()
        monkeypatch.setattr(dns, "_host_allowed", lambda ip: False)
        assert dns.discover("example.com", 10) == []

    def test_garbage_ns_lines_ignored(self, fake):
        fake(ns=";; connection timed out\nns1.example.com.\n$(id)\n")
        assert dns.discover("example.com", 10) == [("ns1.example.com", 53)]

    def test_invalid_zone(self, fake):
        f = fake()
        assert dns.discover("not a zone", 10) == []
        assert f.calls == []


class TestOutOfZone:
    def test_axfr_only_for_target_zone_against_its_ns(self, fake, tmp_path, monkeypatch):
        f = fake(axfr=AXFR_OK)
        monkeypatch.setattr(svc_enum.utils, "have", lambda b: True)
        # an nmap-found resolver on an unrelated IP must never get a transfer request
        services = [{"ip": "93.184.216.99", "port": 53, "proto": "tcp", "name": "domain"}]
        out = svc_enum.svc_enum("example.com", tmp_path, services=services,
                                allowed=lambda ip: True, checks="dns")
        assert {x["template"] for x in out} == {"svc:dns:axfr"}
        axfr = f.axfr_calls()
        assert sorted(c[2] for c in axfr) == ["@ns1.example.com", "@ns2.example.com"]
        assert all(c[3] == "example.com" for c in axfr)
        assert not any("93.184.216.99" in " ".join(c) for c in f.calls)

    def test_ip_target_runs_nothing(self, fake, tmp_path, monkeypatch):
        f = fake(axfr=AXFR_OK)
        monkeypatch.setattr(svc_enum.utils, "have", lambda b: True)
        assert svc_enum.svc_enum("93.184.216.34", tmp_path, checks="dns") == []
        assert f.calls == []


class TestDigSubprocess:
    def test_argv_no_shell_and_timeout(self, monkeypatch):
        seen = {}

        def run(cmd, **kw):
            seen.update(cmd=cmd, kw=kw)
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")
        monkeypatch.setattr(dns.subprocess, "run", run)
        assert dns._dig(["@ns1.example.com", "example.com", "AXFR"], 10) == "ok"
        assert seen["cmd"][0] == "dig" and isinstance(seen["cmd"], list)
        assert seen["kw"]["timeout"] == 10 and not seen["kw"].get("shell")

    def test_timeout_returns_none(self, monkeypatch):
        def run(cmd, **kw):
            raise subprocess.TimeoutExpired(cmd, 1)
        monkeypatch.setattr(dns.subprocess, "run", run)
        assert dns._dig(["x"], 1) is None


def test_dig_missing_skips_dns_only(tmp_path, monkeypatch):
    monkeypatch.setattr(svc_enum.utils, "have", lambda b: False)
    called = []
    monkeypatch.setattr(dns, "_dig", lambda *a: called.append(a))
    assert svc_enum.svc_enum("example.com", tmp_path, checks="dns") == []
    assert called == []
