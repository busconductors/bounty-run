"""Tests for runner/svc_enum/ldap.py. ldapsearch is always mocked: no LDAP is ever queried."""
import subprocess

import pytest

from runner import svc_enum
from runner.svc_enum import ldap

ROOTDSE = """\
# extended LDIF
dn:
namingContexts: DC=corp,DC=example,DC=com
namingContexts: CN=Configuration,DC=corp,DC=example,DC=com
defaultNamingContext: DC=corp,DC=example,DC=com
dnsHostName: dc01.corp.example.com
serverName: CN=DC01,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=corp,DC=example,DC=com

# search result
result: 0 Success
"""
ROOTDSE_NO_DEFAULT = """\
dn:
namingContexts: dc=example,dc=org
namingContexts: cn=config

result: 0 Success
"""
SEARCH_OK = """\
dn: DC=corp,DC=example,DC=com
objectClass: top
dc: corp

dn: CN=Users,DC=corp,DC=example,DC=com
objectClass: container

# search result
result: 0 Success
"""
SEARCH_DENIED = """\
# search result
result: 50 Insufficient access
text: 000004DC: LdapErr: DSID-0C090A71, in order to perform this operation a successful bind must be completed
"""
BIND_REQUIRED = "ldap_bind: Strong(er) authentication required (8)\n"


class FakeLdap:
    """Replaces ldap._ldapsearch; answers rootDSE vs. subtree search, records argv."""

    def __init__(self, root="", search=""):
        self.calls, self.root, self.search = [], root, search

    def __call__(self, args, timeout):
        self.calls.append(list(args))
        base = args[args.index("-b") + 1]
        return self.root if base == "" else self.search

    def searches(self):
        return [c for c in self.calls if c[c.index("-b") + 1] != ""]


@pytest.fixture
def fake(monkeypatch):
    def install(**kw):
        f = FakeLdap(**kw)
        monkeypatch.setattr(ldap, "_ldapsearch", f)
        return f
    return install


class TestParsers:
    def test_rootdse(self):
        d = ldap.parse_rootdse(ROOTDSE)
        assert d["defaultnamingcontext"] == ["DC=corp,DC=example,DC=com"]
        assert d["dnshostname"] == ["dc01.corp.example.com"]
        assert len(d["namingcontexts"]) == 2

    def test_rootdse_empty_and_errors(self):
        assert ldap.parse_rootdse("") == {}
        assert ldap.parse_rootdse(BIND_REQUIRED) == {}
        assert ldap.parse_rootdse(SEARCH_DENIED) == {}

    def test_count_entries(self):
        assert ldap.count_entries(SEARCH_OK) == 2
        assert ldap.count_entries(SEARCH_DENIED) == 0
        assert ldap.count_entries("") == 0


class TestUrl:
    @pytest.mark.parametrize("port,url", [
        (389, "ldap://10.0.0.5:389"), (3268, "ldap://10.0.0.5:3268"),
        (636, "ldaps://10.0.0.5:636"), (3269, "ldaps://10.0.0.5:3269"),
    ])
    def test_scheme_by_port(self, port, url):
        assert ldap.url_for("10.0.0.5", port) == url

    def test_ipv6_bracketed(self):
        assert ldap.url_for("2001:db8::1", 389) == "ldap://[2001:db8::1]:389"


class TestCheck:
    def test_anon_bind_only(self, fake):
        fake(root=ROOTDSE, search=SEARCH_DENIED)
        out = ldap.check("10.0.0.5", 389, 10)
        assert [(x["template"], x["severity"]) for x in out] == [("svc:ldap:anon-bind", "medium")]
        f = out[0]
        assert f["host"] == "10.0.0.5" and f["url"] == "ldap://10.0.0.5:389"
        assert "dc01.corp.example.com" in f["evidence"]
        assert "DC=corp,DC=example,DC=com" in f["evidence"]

    def test_anon_search_positive(self, fake):
        f = fake(root=ROOTDSE, search=SEARCH_OK)
        out = ldap.check("10.0.0.5", 389, 10)
        assert [(x["template"], x["severity"]) for x in out] == [
            ("svc:ldap:anon-bind", "medium"), ("svc:ldap:anon-search", "high")]
        assert "2 entr" in out[1]["evidence"]
        s = f.searches()[0]
        assert s[s.index("-b") + 1] == "DC=corp,DC=example,DC=com"
        assert s[s.index("-z") + 1] == "5"

    def test_falls_back_to_first_naming_context(self, fake):
        f = fake(root=ROOTDSE_NO_DEFAULT, search=SEARCH_OK)
        out = ldap.check("10.0.0.5", 389, 10)
        assert out[-1]["template"] == "svc:ldap:anon-search"
        s = f.searches()[0]
        assert s[s.index("-b") + 1] == "dc=example,dc=org"

    def test_bind_required_no_findings_and_no_search(self, fake):
        f = fake(root=BIND_REQUIRED, search=SEARCH_OK)
        assert ldap.check("10.0.0.5", 389, 10) == []
        assert f.searches() == []

    def test_unreachable_none(self, fake, monkeypatch):
        monkeypatch.setattr(ldap, "_ldapsearch", lambda a, t: None)
        assert ldap.check("10.0.0.5", 389, 10) == []

    def test_ldaps_used_for_636(self, fake):
        f = fake(root=ROOTDSE)
        out = ldap.check("10.0.0.5", 636, 10)
        assert out[0]["url"] == "ldaps://10.0.0.5:636"
        assert all(c[c.index("-H") + 1] == "ldaps://10.0.0.5:636" for c in f.calls)

    def test_no_credential_options_ever(self, fake):
        f = fake(root=ROOTDSE, search=SEARCH_OK)
        ldap.check("10.0.0.5", 389, 10)
        for c in f.calls:
            assert "-x" in c
            assert not {"-D", "-w", "-W", "-y", "-Y", "-U", "-R"} & set(c)

    def test_hostile_host_rejected(self, fake):
        f = fake(root=ROOTDSE)
        assert ldap.check("10.0.0.5; id", 389, 10) == []
        assert ldap.check("-H", 389, 10) == []
        assert f.calls == []


class TestSubprocess:
    def test_argv_no_shell_timeout_and_nettimeout(self, monkeypatch):
        seen = {}

        def run(cmd, **kw):
            seen.update(cmd=cmd, kw=kw)
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")
        monkeypatch.setattr(ldap.subprocess, "run", run)
        assert ldap._ldapsearch(["-x", "-H", "ldap://h:389"], 10) == "ok"
        cmd = seen["cmd"]
        assert cmd[0] == "ldapsearch" and isinstance(cmd, list)
        assert seen["kw"]["timeout"] > 0 and not seen["kw"].get("shell")
        assert "nettimeout=10" in cmd and cmd[cmd.index("-l") + 1] == "10"

    def test_timeout_returns_none(self, monkeypatch):
        def run(cmd, **kw):
            raise subprocess.TimeoutExpired(cmd, 1)
        monkeypatch.setattr(ldap.subprocess, "run", run)
        assert ldap._ldapsearch(["x"], 1) is None

    def test_oserror_returns_none(self, monkeypatch):
        def run(cmd, **kw):
            raise OSError("boom")
        monkeypatch.setattr(ldap.subprocess, "run", run)
        assert ldap._ldapsearch(["x"], 1) is None

    def test_stdout_none_on_timeout_is_handled(self, monkeypatch):
        monkeypatch.setattr(ldap, "_ldapsearch", lambda a, t: None)
        assert ldap.check("10.0.0.5", 3268, 1) == []


class TestStage:
    def test_routed_ldap_ports_run_check(self, fake, tmp_path, monkeypatch):
        f = fake(root=ROOTDSE, search=SEARCH_OK)
        monkeypatch.setattr(svc_enum.utils, "have", lambda b: True)
        services = [{"ip": "93.184.216.34", "port": 636, "proto": "tcp", "name": "ldapssl"}]
        out = svc_enum.svc_enum("example.com", tmp_path, services=services,
                                allowed=lambda ip: True, checks="ldap")
        assert {x["template"] for x in out} == {"svc:ldap:anon-bind", "svc:ldap:anon-search"}
        assert f.calls

    def test_ldapsearch_missing_skips_ldap_only(self, tmp_path, monkeypatch):
        monkeypatch.setattr(svc_enum.utils, "have", lambda b: False)
        called = []
        monkeypatch.setattr(ldap, "_ldapsearch", lambda *a: called.append(a))
        assert svc_enum.svc_enum("example.com", tmp_path, checks="ldap") == []
        assert called == []

    def test_registered(self):
        assert "ldap" in svc_enum.available()
