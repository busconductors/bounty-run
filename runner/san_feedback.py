"""Certificate SAN -> subdomain feedback (pure filtering).

nmap's ssl-cert NSE output (``nmap_services.json``) often names hostnames that
passive enumeration missed. This module only reads and filters those names;
probing and wiring live in :mod:`runner.cli`.
"""
from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable, Iterable
from pathlib import Path

MAX_NEW = 50

_LABEL = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")


def normalize(name) -> str:
    """Lower-case, trim, drop a trailing dot and one leading ``*.``."""
    n = str(name).strip().lower().rstrip(".")
    if n.startswith("*."):
        n = n[2:]
    return n


def _valid_hostname(n: str) -> bool:
    return bool(n) and len(n) <= 253 and all(_LABEL.match(p) for p in n.split("."))


def read_sans(outdir) -> list[tuple[str, str]]:
    """``(normalized_name, ip)`` pairs from ``nmap_services.json``, deduped, in order."""
    try:
        data = json.loads((Path(outdir) / "nmap_services.json").read_text())
        services = data.get("services") or []
    except (OSError, ValueError, AttributeError):
        return []
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for svc in services:
        cert = svc.get("cert") if isinstance(svc, dict) else None
        if not isinstance(cert, dict):
            continue
        for raw in cert.get("sans") or []:
            if not isinstance(raw, str):
                continue
            n = normalize(raw)
            if n and n not in seen:
                seen.add(n)
                out.append((n, str(svc.get("ip") or "")))
    return out


def domain_candidates(names: Iterable[str], target: str, existing: Iterable[str],
                      allowed: Callable[[str], bool], cap: int = MAX_NEW) -> list[str]:
    """New in-scope subdomains of ``target``: valid, scope-allowed, not already known."""
    target = target.lower().rstrip(".")
    known = {e.lower() for e in existing}
    out: list[str] = []
    for raw in names:
        n = normalize(raw)
        if (n in known or not n.endswith("." + target) or not _valid_hostname(n)
                or not allowed(n)):
            continue
        known.add(n)
        out.append(n)
        if len(out) >= cap:
            break
    return out


def _is_ip(n: str) -> bool:
    try:
        ipaddress.ip_address(n)
    except ValueError:
        return False
    return True


def lead_findings(outdir, cap: int = MAX_NEW) -> list[dict]:
    """``info`` ``san-lead:<name>`` findings for IP/CIDR targets (names are not probed).

    Anchored to the IP that presented the certificate, so the in-scope guard
    judges the scanned host, not the unvetted name.
    """
    out: list[dict] = []
    for name, ip in read_sans(outdir):
        if _is_ip(name) or not _valid_hostname(name):
            continue
        out.append({
            "severity": "info",
            "template": f"san-lead:{name}",
            "name": f"Certificate SAN lead: {name} (cert on {ip})",
            "url": ip,
            "host": ip,
        })
        if len(out) >= cap:
            break
    return out
