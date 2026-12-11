"""Start a child so its whole process tree can be killed later.

POSIX: the child leads its own session and the process group is signalled.
Windows has no process groups to signal, so ``taskkill /T`` walks the tree.
"""
import os
import signal
import subprocess
import sys

# signal.SIGKILL does not exist on Windows; kill_tree is forceful there anyway.
SIGKILL = getattr(signal, "SIGKILL", signal.SIGTERM)

# WINDOWS-ONLY values: subprocess defines these names only on Windows.
_CREATE_NEW_PROCESS_GROUP = 0x00000200
_CREATE_NO_WINDOW = 0x08000000
_TASKKILL_TIMEOUT_S = 10


def group_kwargs() -> dict:
    """``subprocess.Popen`` keywords that put the child in its own group."""
    if sys.platform == "win32":  # WINDOWS-ONLY branch
        return {"creationflags": _CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def kill_tree(proc: subprocess.Popen, sig: int) -> None:
    """Signal ``proc`` and everything it started. Never raises on a gone process.

    On Windows ``sig`` is ignored: the tree is force-killed. taskkill cannot walk
    the tree of a root that already exited, so its orphans are not reached.
    """
    if sys.platform == "win32":  # WINDOWS-ONLY branch
        _taskkill(proc)
        return
    try:
        os.killpg(proc.pid, sig)
    except (ProcessLookupError, OSError):
        if proc.poll() is None:
            try:
                proc.send_signal(sig)
            except OSError:
                pass


def _taskkill(proc: subprocess.Popen) -> None:
    """WINDOWS-ONLY: ``taskkill /F /T /PID``, falling back to ``proc.kill``."""
    if proc.poll() is not None:
        return
    # Full path: a bare name would be searched for in the current directory first.
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
    try:
        done = subprocess.run([exe, "/F", "/T", "/PID", str(proc.pid)],
                              stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=_TASKKILL_TIMEOUT_S, check=False,
                              creationflags=_CREATE_NO_WINDOW)
        if done.returncode == 0:
            return
    except (OSError, subprocess.SubprocessError):
        pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
