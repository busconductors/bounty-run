"""SMB sub-check: null-session share listing with ``smbclient -N -L //<ip> -g``.

Listing only (``ls`` per share, never any other -c command). No credentials are ever passed (``-N`` = no password; the
environment is scrubbed of USER/PASSWD so nothing leaks into the session), and
nothing is written to the target. smbclient takes one address per run, so ports
139 and 445 on one host would repeat the same listing; a thread-safe per-host
claim (with a TTL, as in nfs.py) makes each host queried once.
"""
import ipaddress
import os
import re
import subprocess
import threading
import time

from runner import utils

REQUIRES = ("smbclient",)
DEDUPE_TTL = 600.0
MAX_SHARES = 20
MAX_NAME = 80

_lock = threading.Lock()
_seen: dict[str, float] = {}
_DRIVE_RE = re.compile(r"^[a-z]\$$", re.I)
_DEFAULT = {"ipc$", "print$", "admin$"}


def reset() -> None:
    with _lock:
        _seen.clear()


def _claim(host: str) -> bool:
    """True if this call should query ``host`` (first within the TTL)."""
    now = time.monotonic()
    with _lock:
        t = _seen.get(host)
        if t is not None and now - t < DEDUPE_TTL:
            return False
        _seen[host] = now
        return True


def _clean_host(s) -> str | None:
    h = str(s or "").strip().strip("[]")
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        return None


def _env() -> dict:
    """Environment with no ambient credentials: anonymous user, no password."""
    env = {k: v for k, v in os.environ.items()
           if k not in ("PASSWD", "PASSWD_FILE", "USER", "LOGNAME", "USERNAME")}
    env["USER"] = ""
    return env


def parse_shares(output: str) -> list[tuple[str, str, str]]:
    """``[(type, name, comment)]`` from ``smbclient -g`` output.

    Only Disk/Printer/IPC lines count; Server/Workgroup lines and error text are ignored.
    """
    out = []
    for line in (output or "").splitlines():
        parts = line.rstrip("\r").split("|", 2)
        if len(parts) < 2 or parts[0] not in ("Disk", "Printer", "IPC") or not parts[1]:
            continue
        out.append((parts[0], parts[1], parts[2] if len(parts) > 2 else ""))
    return out


def is_default(name: str) -> bool:
    n = (name or "").lower()
    return n in _DEFAULT or bool(_DRIVE_RE.match(n))


def clean_share(name) -> str | None:
    """The share name if safe to put in ``//ip/<name>``, else None (target-controlled input)."""
    n = str(name or "")
    if (not n or len(n) > MAX_NAME or n.startswith("-") or "/" in n or "\\" in n
            or any(ord(c) < 32 or ord(c) == 127 for c in n)):
        return None
    return n


def _readable(h: str, port: int, share: str, t: int) -> bool:
    """True if an anonymous ``ls`` on the share succeeds. The ONLY -c command is ``ls``."""
    try:
        r = subprocess.run(["smbclient", "-N", "-t", str(t), "-p", str(port),
                            f"//{h}/{share}", "-c", "ls"],
                           capture_output=True, text=True, timeout=t + 5, check=False,
                           env=_env())
    except (subprocess.TimeoutExpired, OSError) as e:
        utils.warn(f"smb: share probe failed: {type(e).__name__}")
        return False
    return r.returncode == 0 and "NT_STATUS_" not in (r.stdout or "")


def check(host, port, timeout):
    h = _clean_host(host)
    if not h or not _claim(h):
        return []
    port = int(port)
    t = max(1, int(timeout))
    try:
        r = subprocess.run(["smbclient", "-N", "-g", "-t", str(t), "-p", str(port),
                            "-L", f"//{h}"],
                           capture_output=True, text=True, timeout=t + 5, check=False,
                           env=_env())
    except (subprocess.TimeoutExpired, OSError) as e:
        utils.warn(f"smb: smbclient failed: {type(e).__name__}")
        return []
    if r.returncode != 0:
        return []
    listed = parse_shares(r.stdout)
    if not listed:
        return []
    uh = f"[{h}]" if ":" in h else h
    base = f"smb://{uh}:{port}"
    names = [n for typ, n, _ in listed
             if typ == "Disk" and not is_default(n) and clean_share(n)]
    findings = [{
        "severity": "high", "template": "svc:smb:null-session",
        "name": f"SMB null session allows share listing: {h}:{port}",
        "host": h, "url": base,
        "evidence": f"smbclient -N -L listed {len(listed)} entr{'y' if len(listed) == 1 else 'ies'}"}]
    comments = {n: c for _, n, c in listed}
    for n in names[:MAX_SHARES]:
        findings.append({
            "severity": "medium", "template": f"svc:smb:share:{n}",
            "name": f"SMB share listed anonymously: {h}:{port}/{n}",
            "host": h, "url": f"{base}/{n}",
            "evidence": (f"comment: {comments[n]}" if comments.get(n) else "share listed")[:500]})
    for n in names[:MAX_SHARES]:
        if _readable(h, port, n, t):
            findings.append({
                "severity": "medium", "template": "svc:smb:readable",
                "name": f"SMB share readable anonymously: {h}:{port}/{n}",
                "host": h, "url": f"{base}/{n}",
                "evidence": "anonymous directory listing (ls) succeeded"})
    return findings
