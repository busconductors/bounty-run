"""naabu fast port discovery (child stage ``ports`` of nmap).

Sweeps a set of already-authorised IPs for open ports so nmap's slow
``-sV -sC`` pass only has to look at hosts that actually answer. This module
only discovers; it never widens scope: every address it is asked to probe must
pass ``_host_allowed`` (globally routable or inside an authorised seed network).

    ports = discover(ips)            # {ip: {port, ...}} or None if naabu is missing
"""
import ipaddress
import itertools
import json
import os
import tempfile

from runner import stages, utils
from runner.stages import _host_allowed

# Bound runtime: never hand naabu more than this many addresses in one run.
MAX_DISCOVERY_IPS = 1024


def seed_ips(limit: int = MAX_DISCOVERY_IPS) -> list[str]:
    """Hosts of the authorised seed networks (scope-guarded), at most ``limit``."""
    out: list[str] = []
    for net in list(stages._seed_networks):
        hosts = net.hosts() if net.num_addresses > 1 else iter([net.network_address])
        for h in itertools.islice(hosts, limit - len(out)):
            ip = str(h)
            if _host_allowed(ip):
                out.append(ip)
        if len(out) >= limit:
            break
    return out


def discovery_targets(ips: list[str]) -> list[str]:
    """Candidate IPs plus the authorised seed sweep; deduped, guarded, capped."""
    seen: set[str] = set()
    out: list[str] = []
    for ip in itertools.chain(ips, seed_ips()):
        if ip and ip not in seen and _host_allowed(ip):
            seen.add(ip)
            out.append(ip)
            if len(out) >= MAX_DISCOVERY_IPS:
                break
    return out


def _parse_line(line: str) -> tuple[str, str] | None:
    """One naabu ``-json`` line -> (ip, port), or None when it is not a result."""
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    port = obj.get("port")
    if isinstance(port, dict):  # older naabu: {"port": {"Port": 80, ...}}
        port = port.get("Port")
    ip = obj.get("ip") or obj.get("host")
    if not ip or isinstance(port, bool) or not isinstance(port, (int, str)):
        return None
    try:
        ipaddress.ip_address(ip)
        int(port)
    except ValueError:
        return None
    return str(ip), str(int(port))


def parse_output(text: str, allowed: set[str] | None = None) -> dict[str, set[str]]:
    """Parse naabu JSON lines into ``{ip: {ports}}``; ignore unrequested IPs."""
    result: dict[str, set[str]] = {}
    for line in text.splitlines():
        hit = _parse_line(line)
        if hit is None:
            continue
        ip, port = hit
        if allowed is not None and ip not in allowed:
            continue
        result.setdefault(ip, set()).add(port)
    return result


def discover(ips: list[str], full: bool = False,
             timeout: int = 900) -> dict[str, set[str]] | None:
    """Run naabu over ``ips`` (+ authorised seed hosts); return ``{ip: {ports}}``.

    ``None`` means naabu is unavailable: the caller falls back to nmap-only.
    The parent ``nmap`` stage still runs, so it is not marked skipped. Whatever naabu printed before a non-zero
    exit or a timeout is kept.
    """
    utils.log("naabu port discovery")
    if not utils.have("naabu"):
        utils.warn("tool missing: naabu — falling back to nmap-only scan")
        return None
    targets = discovery_targets(ips)
    if not targets:
        return {}
    allowed = set(targets)
    fd, tmp = tempfile.mkstemp(prefix="naabu_", suffix=".txt")
    lines: list[str] = []
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write("\n".join(targets) + "\n")
        ports = ["-p", "-"] if full else ["-top-ports", "1000"]
        utils.log(f"  discovering {len(targets)} IP(s) [naabu {' '.join(ports)} -rate 1000]")
        text = utils.run(
            ["naabu", "-json", "-list", tmp, *ports, "-rate", "1000", "-silent"],
            timeout=timeout, on_line=lines.append)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    found = parse_output("\n".join(lines) or text or "", allowed)
    utils.log(f"naabu: {sum(len(v) for v in found.values())} open port(s) "
              f"on {len(found)} IP(s)")
    return found
