"""Service map: nmap-discovered services -> follow-up scan routing (pure data).

Input is ``nmap_services.json`` (see :mod:`runner.nmap_scan`). Nothing here
touches the network; scope/SSRF guards are injected as an ``allowed(ip)``
callable by the caller.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from runner import utils

# nmap service name -> bucket.
NAMES: dict[str, str] = {
    "http": "http", "http-alt": "http", "http-proxy": "http",
    "https": "https", "ssl/http": "https", "https-alt": "https",
    "domain": "dns", "dns": "dns",
    "ldap": "ldap", "ldaps": "ldap", "ssl/ldap": "ldap",
    "nfs": "nfs", "nfs_acl": "nfs", "rpcbind": "nfs",
    "microsoft-ds": "smb", "netbios-ssn": "smb", "smb": "smb",
}

# Fallback when nmap gave no usable name: port -> bucket.
SERVICES: dict[int, str] = {
    80: "http", 8000: "http", 8008: "http", 8080: "http", 8081: "http",
    8888: "http", 3000: "http", 5000: "http", 9000: "http", 9090: "http",
    443: "https", 8443: "https", 9443: "https", 7443: "https", 4443: "https",
    53: "dns",
    389: "ldap", 636: "ldap", 3268: "ldap", 3269: "ldap",
    2049: "nfs", 111: "nfs",
    445: "smb", 139: "smb",
}

# bucket -> future svcenum sub-check.
CHECKS: dict[str, str] = {"dns": "dns", "ldap": "ldap", "nfs": "nfs", "smb": "smb"}

_DEFAULT_PORT = {"http": 80, "https": 443}


def read_services(outdir) -> list[dict]:
    """Records from ``nmap_services.json``; missing/garbled/wrong version -> []."""
    p = Path(outdir) / "nmap_services.json"
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text())
        if data.get("v") != 1:
            utils.warn(f"service map: unsupported nmap_services.json version {data.get('v')!r}")
            return []
        services = data.get("services") or []
    except (OSError, ValueError, AttributeError):
        utils.warn("service map: unreadable nmap_services.json — ignoring")
        return []
    return [s for s in services if isinstance(s, dict)] if isinstance(services, list) else []


def _port(svc) -> int | None:
    p = svc.get("port") if isinstance(svc, dict) else None
    return p if isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536 else None


def bucket_for(svc: dict) -> str | None:
    """Bucket for one service record (name first, then port); None if unknown."""
    if not isinstance(svc, dict):
        return None
    name = str(svc.get("name") or "").strip().lower()
    tunnel = str(svc.get("tunnel") or "").strip().lower()
    b = NAMES.get(name)
    if b is None:
        port = _port(svc)
        b = SERVICES.get(port) if port is not None else None
    if b == "http" and tunnel == "ssl":
        b = "https"
    return b


def _usable(svcs, allowed):
    for s in svcs or []:
        port = _port(s)
        ip = str(s.get("ip") or "").strip() if isinstance(s, dict) else ""
        if port is None or not ip or s.get("proto", "tcp") != "tcp":
            continue
        if allowed is not None and not allowed(ip):
            continue
        yield ip, port, s


def web_endpoints(services, allowed: Callable[[str], bool] | None = None) -> list[tuple[str, int, bool]]:
    """``(ip, port, is_https)`` for every http-ish service (default ports included); deduped."""
    out: list[tuple[str, int, bool]] = []
    for ip, port, s in _usable(services, allowed):
        b = bucket_for(s)
        if b in _DEFAULT_PORT and (ip, port, b == "https") not in out:
            out.append((ip, port, b == "https"))
    return out


def web_urls(services, allowed: Callable[[str], bool] | None = None) -> list[str]:
    """``http(s)://ip:port/`` for http-ish services off their default port; deduped."""
    out: list[str] = []
    for ip, port, https in web_endpoints(services, allowed):
        scheme = "https" if https else "http"
        if port == _DEFAULT_PORT[scheme]:
            continue
        url = f"{scheme}://{f'[{ip}]' if ':' in ip else ip}:{port}/"
        if url not in out:
            out.append(url)
    return out


def checks_for(services, allowed: Callable[[str], bool] | None = None) -> dict[str, list[tuple[str, int]]]:
    """``{check: [(ip, port)]}`` for services that map to a svcenum sub-check."""
    out: dict[str, list[tuple[str, int]]] = {}
    for ip, port, s in _usable(services, allowed):
        check = CHECKS.get(bucket_for(s) or "")
        if check and (ip, port) not in out.setdefault(check, []):
            out[check].append((ip, port))
    return out
