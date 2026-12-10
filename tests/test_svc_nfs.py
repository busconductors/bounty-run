"""Tests for runner/svc_enum/nfs.py. showmount is always mocked: no NFS server is queried."""
import subprocess

import pytest

from runner import svc_enum
from runner.svc_enum import nfs

SHOWMOUNT = """\
Export list for 10.0.0.5:
/srv/backups   10.0.0.0/24,192.168.1.7
/home          *
/data          (everyone)
/opt/web       web1.example.com,everyone
"""
HEADER_ONLY = "Export list for 10.0.0.5:\n"


def cp(stdout="", stderr="", rc=0):
    return subprocess.CompletedProcess(["showmount"], rc, stdout, stderr)


@pytest.fixture(autouse=True)
def _fresh():
    nfs.reset()
    yield
    nfs.reset()


@pytest.fixture
def run(monkeypatch):
    calls = []

    def install(result=None, exc=None):
        def fake(cmd, **kw):
            calls.append((list(cmd), kw))
            if exc:
                raise exc
            return result
        monkeypatch.setattr(nfs.subprocess, "run", fake)
        return calls
    return install


class TestParse:
    def test_exports(self):
        assert nfs.parse_exports(SHOWMOUNT) == [
            ("/srv/backups", "10.0.0.0/24,192.168.1.7"), ("/home", "*"),
            ("/data", "(everyone)"), ("/opt/web", "web1.example.com,everyone")]

    def test_header_only_and_empty(self):
        assert nfs.parse_exports(HEADER_ONLY) == []
        assert nfs.parse_exports("") == []

    def test_rpc_errors_have_no_exports(self):
        assert nfs.parse_exports("clnt_create: RPC: Program not registered\n") == []
        assert nfs.parse_exports("rpc mount export: RPC: Unable to receive; errno = Connection refused\n") == []

    def test_is_world(self):
        assert nfs.is_world("*") and nfs.is_world("(everyone)") and nfs.is_world("a,everyone")
        assert nfs.is_world("10.0.0.0/24,*")
        assert not nfs.is_world("10.0.0.0/24,192.168.1.7")


class TestCheck:
    def test_findings_and_severity(self, run):
        calls = run(cp(SHOWMOUNT))
        out = nfs.check("10.0.0.5", 2049, 10)
        assert calls[0][0] == ["showmount", "-e", "10.0.0.5"]
        assert [(f["severity"], f["name"].split(": ")[-1]) for f in out] == [
            ("medium", "10.0.0.5:/srv/backups"), ("high", "10.0.0.5:/home"),
            ("high", "10.0.0.5:/data"), ("high", "10.0.0.5:/opt/web")]
        f = out[0]
        assert f["template"] == "svc:nfs:export" and f["host"] == "10.0.0.5"
        assert f["url"] == "nfs://10.0.0.5:2049/srv/backups"
        assert "10.0.0.0/24,192.168.1.7" in f["evidence"]
        assert "world" in out[1]["evidence"].lower()

    @pytest.mark.parametrize("res", [
        cp("", "clnt_create: RPC: Program not registered\n", 1),
        cp("", "rpc mount export: RPC: Unable to receive; errno = Connection refused\n", 1),
        cp(SHOWMOUNT, "", 1),
        cp(HEADER_ONLY),
    ])
    def test_errors_no_finding(self, run, res):
        run(res)
        assert nfs.check("10.0.0.5", 111, 10) == []

    def test_timeout_and_oserror(self, run):
        run(exc=subprocess.TimeoutExpired("showmount", 15))
        assert nfs.check("10.0.0.5", 111, 10) == []
        nfs.reset()
        run(exc=OSError("nope"))
        assert nfs.check("10.0.0.5", 111, 10) == []

    def test_bad_host(self, run):
        calls = run(cp(SHOWMOUNT))
        assert nfs.check("a b; rm -rf /", 2049, 10) == []
        assert nfs.check("-oProxy", 2049, 10) == []
        assert calls == []

    def test_dedupe_111_and_2049(self, run):
        calls = run(cp(SHOWMOUNT))
        first = nfs.check("10.0.0.5", 111, 10)
        second = nfs.check("10.0.0.5", 2049, 10)
        assert len(first) == 4 and second == []
        assert len(calls) == 1
        assert nfs.check("10.0.0.6", 2049, 10) != []
        assert len(calls) == 2


def test_registered():
    assert svc_enum.REGISTRY["nfs"] == "nfs"
    assert nfs.REQUIRES == ("showmount",)
