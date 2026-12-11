import signal
import subprocess
from unittest import mock

from runner import proctree


class _Proc:
    pid = 4242

    def __init__(self, exited=None):
        self.exited = exited
        self.killed = False
        self.sent = []

    def poll(self):
        return self.exited

    def kill(self):
        self.killed = True

    def send_signal(self, sig):
        self.sent.append(sig)


def test_posix_group_kwargs_and_killpg(monkeypatch):
    monkeypatch.setattr(proctree.sys, "platform", "linux")
    assert proctree.group_kwargs() == {"start_new_session": True}
    with mock.patch.object(proctree.os, "killpg") as killpg:
        proctree.kill_tree(_Proc(), signal.SIGTERM)
    killpg.assert_called_once_with(4242, signal.SIGTERM)


def test_posix_falls_back_to_the_process_when_the_group_is_gone(monkeypatch):
    monkeypatch.setattr(proctree.sys, "platform", "linux")
    proc = _Proc()
    with mock.patch.object(proctree.os, "killpg", side_effect=ProcessLookupError):
        proctree.kill_tree(proc, proctree.SIGKILL)
    assert proc.sent == [proctree.SIGKILL]


def test_windows_uses_taskkill_on_the_tree(monkeypatch):
    monkeypatch.setattr(proctree.sys, "platform", "win32")
    assert "start_new_session" not in proctree.group_kwargs()
    proc = _Proc()
    with mock.patch.object(proctree.subprocess, "run",
                           return_value=subprocess.CompletedProcess([], 0)) as run:
        proctree.kill_tree(proc, proctree.SIGKILL)
    argv = run.call_args.args[0]
    assert argv[0].endswith("taskkill.exe")
    assert argv[1:] == ["/F", "/T", "/PID", "4242"]
    assert not proc.killed


def test_windows_kills_the_process_when_taskkill_fails(monkeypatch):
    monkeypatch.setattr(proctree.sys, "platform", "win32")
    proc = _Proc()
    with mock.patch.object(proctree.subprocess, "run", side_effect=OSError):
        proctree.kill_tree(proc, proctree.SIGKILL)
    assert proc.killed


def test_windows_leaves_an_exited_process_alone(monkeypatch):
    monkeypatch.setattr(proctree.sys, "platform", "win32")
    with mock.patch.object(proctree.subprocess, "run") as run:
        proctree.kill_tree(_Proc(exited=0), proctree.SIGKILL)
    run.assert_not_called()
