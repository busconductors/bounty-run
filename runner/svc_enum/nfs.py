"""NFS sub-check: list exports with ``showmount -e <ip>``.

Listing only: nothing is mounted and no uid is spoofed. showmount takes just an
address, so ports 111 and 2049 on one host would produce identical results;
a thread-safe per-host claim (with a TTL so a later run in the same process
re-queries) makes each ``host:export`` appear once.
"""
import ipaddress
import subprocess
import threading
import time

from runner import utils

REQUIRES = ("showmount",)
DEDUPE_TTL = 600.0

_lock = threading.Lock()
_seen: dict[str, float] = {}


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


def parse_exports(output: str) -> list[tuple[str, str]]:
    """``[(path, clients)]`` from ``showmount -e`` output; error text yields ``[]``."""
    out = []
    for line in (output or "").splitlines():
        if not line.startswith("/"):
            continue
        parts = line.split(None, 1)
        out.append((parts[0], parts[1].strip() if len(parts) > 1 else ""))
    return out


def is_world(clients: str) -> bool:
    return any(c.strip().lower() in ("*", "(everyone)", "everyone")
               for c in (clients or "").split(","))


def check(host, port, timeout):
    h = _clean_host(host)
    if not h or not _claim(h):
        return []
    port = int(port)
    t = max(1, int(timeout))
    try:
        r = subprocess.run(["showmount", "-e", h], capture_output=True, text=True,
                           timeout=t, check=False)
    except (subprocess.TimeoutExpired, OSError) as e:
        utils.warn(f"nfs: showmount failed: {type(e).__name__}")
        return []
    if r.returncode != 0:
        return []
    uh = f"[{h}]" if ":" in h else h
    findings = []
    for path, clients in parse_exports(r.stdout):
        world = is_world(clients)
        findings.append({
            "severity": "high" if world else "medium",
            "template": "svc:nfs:export",
            "name": f"NFS export listed: {h}:{path}",
            "host": h, "url": f"nfs://{uh}:{port}{path}",
            "evidence": (f"clients: {clients or '(none listed)'}"
                         + (" (world-accessible)" if world else ""))[:500]})
    return findings
