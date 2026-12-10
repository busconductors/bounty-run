"""Tests for runner/svc_enum/smb.py. smbclient is always mocked: no SMB server is queried."""
import subprocess

import pytest

from runner import svc_enum
from runner.svc_enum import smb

LISTING = """\
Disk|public|Public files
Disk|backups|
Disk|ADMIN$|Remote Admin
Disk|C$|Default share
Printer|print$|Printer Drivers
IPC|IPC$|Remote IPC
Server|FILESRV|samba
Workgroup|WORKGROUP|FILESRV
"""


def cp(stdout="", stderr="", rc=0):
    return subprocess.CompletedProcess(["smbclient"], rc, stdout, stderr)


@pytest.fixture(autouse=True)
def _fresh():
    smb.reset()
    yield
    smb.reset()


@pytest.fixture
def run(monkeypatch):
    calls = []

    def install(result=None, exc=None):
        def fake(cmd, **kw):
            calls.append((list(cmd), kw))
            if exc:
                raise exc
            if callable(result):
                return result(list(cmd))
            return result
        monkeypatch.setattr(smb.subprocess, "run", fake)
        return calls
    return install


class TestParse:
    def test_shares_and_ignored_lines(self):
        names = [n for _, n, _ in smb.parse_shares(LISTING)]
        assert names == ["public", "backups", "ADMIN$", "C$", "print$", "IPC$"]

    def test_empty_and_errors(self):
        assert smb.parse_shares("") == []
        assert smb.parse_shares("session setup failed: NT_STATUS_ACCESS_DENIED\n") == []

    def test_default_shares(self):
        for n in ("IPC$", "print$", "ADMIN$", "C$", "d$", "ipc$"):
            assert smb.is_default(n)
        assert not smb.is_default("public") and not smb.is_default("data$")

    def test_clean_share(self):
        assert smb.clean_share("public") == "public"
        assert smb.clean_share("my share") == "my share"
        for bad in ("a/b", "a\\b", "-x", "a\nb", "a\x00b", "", "x" * 100):
            assert smb.clean_share(bad) is None


class TestCheck:
    def test_null_session_and_shares(self, run):
        calls = run(cp(LISTING))
        out = [f for f in smb.check("10.0.0.5", 445, 10) if "readable" not in f["template"]]
        assert [f["template"] for f in out] == [
            "svc:smb:null-session", "svc:smb:share:public", "svc:smb:share:backups"]
        assert out[0]["severity"] == "high"
        shares = out[1:]
        assert all(f["severity"] == "medium" for f in shares)
        assert shares[0]["url"] == "smb://10.0.0.5:445/public"
        assert shares[0]["host"] == "10.0.0.5"
        cmd, kw = calls[0]
        assert cmd[0] == "smbclient" and "-N" in cmd and "-g" in cmd
        assert cmd[cmd.index("-L") + 1] == "//10.0.0.5"
        assert cmd[cmd.index("-p") + 1] == "445"

    def test_no_credentials_in_argv_or_env(self, run, monkeypatch):
        monkeypatch.setenv("PASSWD", "hunter2")
        monkeypatch.setenv("USER", "alice")
        calls = run(cp(LISTING))
        smb.check("10.0.0.5", 139, 10)
        cmd, kw = calls[0]
        assert "-U" not in cmd and "-A" not in cmd and not any("%" in a for a in cmd)
        assert "PASSWD" not in kw["env"] and kw["env"].get("USER", "") == ""
        assert "hunter2" not in " ".join(cmd)
        assert cmd[cmd.index("-p") + 1] == "139"

    def test_denied_no_findings(self, run):
        for err in ("session setup failed: NT_STATUS_ACCESS_DENIED",
                    "session setup failed: NT_STATUS_LOGON_FAILURE"):
            smb.reset()
            run(cp("", err, 1))
            assert smb.check("10.0.0.5", 445, 10) == []

    def test_timeout_and_oserror(self, run):
        run(exc=subprocess.TimeoutExpired("smbclient", 5))
        assert smb.check("10.0.0.5", 445, 5) == []
        smb.reset()
        run(exc=FileNotFoundError("smbclient"))
        assert smb.check("10.0.0.5", 445, 5) == []

    def test_dedupe_139_and_445(self, run):
        calls = run(cp(LISTING))
        assert smb.check("10.0.0.5", 445, 10)
        assert smb.check("10.0.0.5", 139, 10) == []
        assert len([c for c, _ in calls if "-L" in c]) == 1

    def test_bad_host(self, run):
        calls = run(cp(LISTING))
        assert smb.check("not-an-ip; rm", 445, 10) == [] and not calls

    def test_ipv6_url(self, run):
        run(cp("Disk|public|x\n"))
        out = smb.check("2001:db8::1", 445, 10)
        assert out[1]["url"] == "smb://[2001:db8::1]:445/public"

    def test_registered(self):
        assert "smb" in svc_enum.available()


def ls_result(readable):
    def fn(cmd):
        if "-L" in cmd:
            return cp(LISTING)
        share = cmd[cmd.index("-c") - 1].rsplit("/", 1)[1]
        if share in readable:
            return cp("  .   D  0  Mon Jan  1 00:00:00 2024\n  ..  D  0  Mon Jan  1 00:00:00 2024\n")
        return cp("", "tree connect failed: NT_STATUS_ACCESS_DENIED", 1)
    return fn


class TestProbe:
    def test_readable_finding(self, run):
        calls = run(ls_result({"public"}))
        out = smb.check("10.0.0.5", 445, 10)
        assert [f["template"] for f in out] == [
            "svc:smb:null-session", "svc:smb:share:public", "svc:smb:share:backups",
            "svc:smb:readable"]
        rd = out[-1]
        assert rd["severity"] == "medium" and rd["url"] == "smb://10.0.0.5:445/public"
        probes = [c for c, _ in calls if "-c" in c]
        assert len(probes) == 2
        for cmd in probes:
            assert cmd[cmd.index("-c") + 1] == "ls" and "-N" in cmd
            assert any(a == "//10.0.0.5/public" or a == "//10.0.0.5/backups" for a in cmd)

    def test_denied_ls_no_readable(self, run):
        run(ls_result(set()))
        assert not [f for f in smb.check("10.0.0.5", 445, 10) if f["template"] == "svc:smb:readable"]

    def test_ls_timeout_no_readable(self, run, monkeypatch):
        def fake(cmd, **kw):
            if "-c" in cmd:
                raise subprocess.TimeoutExpired(cmd, 5)
            return cp(LISTING)
        monkeypatch.setattr(smb.subprocess, "run", fake)
        out = smb.check("10.0.0.5", 445, 5)
        assert len(out) == 3

    def test_unsafe_share_never_probed(self, run):
        calls = run(lambda cmd: cp("Disk|-evil|x\nDisk|a/b|x\nDisk|ok|x\n"))
        smb.check("10.0.0.5", 445, 10)
        probed = [a for c, _ in calls if "-c" in c for a in c if a.startswith("//")]
        assert probed == ["//10.0.0.5/ok"]

    def test_probe_cap(self, run):
        listing = "".join(f"Disk|s{i}|\n" for i in range(40))
        calls = run(lambda cmd: cp(listing))
        smb.check("10.0.0.5", 445, 10)
        assert len([c for c, _ in calls if "-c" in c]) == smb.MAX_SHARES

    def test_no_write_verbs_ever(self, run):
        import re
        calls = run(ls_result({"public", "backups"}))
        out = smb.check("10.0.0.5", 445, 10)
        assert any(f["template"] == "svc:smb:readable" for f in out)
        pat = re.compile(r"mkdir|put|rmdir|del|rm\b|rename|get|mput|mget|write", re.I)
        for cmd, kw in calls:
            assert kw.get("shell") is not True
            assert "-U" not in cmd and "-A" not in cmd and not any("%" in a for a in cmd)
            if "-c" in cmd:
                assert cmd[cmd.index("-c") + 1] == "ls"
            for a in cmd:
                if a != "smbclient":
                    assert not pat.search(a), a
