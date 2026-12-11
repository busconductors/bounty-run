"""nmap port-scan stage (Phase 8).

Turns the IPs we already hold (live hosts + origin candidates + the target) into
service/port intelligence. Default: `-T4 -sT -sV -sC --top-ports 1000 --open`
(finishes in minutes). We use a connect scan (`-sT`) rather than SYN (`-sS`):
raw SYN sockets are blocked behind VPN lockdown modes (e.g. Mullvad), which makes
`-sS` fail with EPERM and return nothing. `full=True` opts into a deeper
`--top-ports 10000` scan split into two phases — a fast discovery pass, then
`-sV -sC` only on the open ports — so a deep scan returns results instead of
timing out on filtered hosts.

Flow:
  1. Collect candidate IPs: resolve each live host in `rows`, each origin's `ip`,
     plus _resolve(target). Keep only publicly-routable IPs, dedupe, cap at 32.
  2. Run nmap once over all IPs, writing XML via -oX.
  3. Parse the XML and emit one finding per open port.

    from runner.nmap_scan import nmap_scan
    findings = nmap_scan("example.com", outdir, rows, origins)
"""
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from runner import events, portdisc_scan, utils
from runner.stages import _host_allowed, _resolve

# Ports whose exposure is worth a bump to low severity; everything else is info.
SENSITIVE_PORTS = {21, 22, 23, 25, 111, 139, 445, 1433, 2049, 3306, 5432, 5900,
                   5985, 5986, 6379, 9200, 9300, 11211, 27017, 27018, 2375, 2376, 3389}

# Bound runtime: never scan more than this many IPs in a single run.
MAX_IPS = 32


def _candidate_ips(target: str, rows: list[dict] | None,
                   origins: list[dict] | None, cap: int | None = MAX_IPS) -> list[str]:
    """Public, deduped IPs from live hosts + origin candidates + the target."""
    ips: list[str] = []
    seen: set[str] = set()

    def add(ip: str) -> None:
        if ip and ip not in seen and _host_allowed(ip):
            seen.add(ip)
            ips.append(ip)

    for r in rows or []:
        if r.get("status"):
            host = r.get("host")
            if host:
                add(_resolve(host))
    for o in origins or []:
        add(o.get("ip") or "")
    add(_resolve(target))

    return ips[:cap]


def nmap_scan(target: str, outdir: Path, rows: list[dict] | None = None,
              origins: list[dict] | None = None, timeout: int = 900,
              full: bool = False, naabu: bool = False) -> list[dict]:
    """Run a medium-aggressive nmap scan over collected IPs; return port findings."""
    utils.log("nmap port scan")
    if not utils.have("nmap"):
        utils.warn("nmap not found — skipping port scan")
        events.mark_skipped("tool missing: nmap")
        return []

    discovered: dict[str, set[str]] | None = None
    if naabu:
        # naabu sweeps the candidates plus any authorised seed hosts (scope-guarded
        # inside portdisc_scan); only IPs it finds open go on to -sV -sC.
        discovered = portdisc_scan.discover(
            _candidate_ips(target, rows, origins, cap=None), full=full, timeout=timeout)
        if discovered is not None:
            ips = [ip for ip in discovered if discovered[ip]][:MAX_IPS]
            if not ips:
                utils.log("naabu: 0 open ports")
                (Path(outdir) / "nmap_open_ports.txt").write_text("")
                return []
    if discovered is None:
        ips = _candidate_ips(target, rows, origins)
        if not ips:
            utils.warn("no routable IPs — skipping port scan")
            return []

    xml_path = Path(outdir) / "nmap.xml"
    if discovered is not None:
        port_list = _sorted_port_list({ip: discovered[ip] for ip in ips})
        utils.log(f"  service/version scan of {len(ips)} IP(s) [{port_list}]")
        utils.run(
            ["nmap", "-T4", "-sT", "-sV", "-sC", "-p", port_list, "--open",
             "-oX", str(xml_path), *ips],
            timeout=timeout,
        )
    elif full:
        # Two-phase: a single `-p- -sV -sC` shot is too slow on filtered hosts
        # and gets SIGKILL'd by the runner timeout (0 findings). Do the full-port
        # SYN discovery first (with a per-host timeout below the runner's so nmap
        # finishes gracefully and writes complete XML), then -sV/-sC only on the
        # ports that actually came back open.
        host_timeout = max(timeout - 60, 60)
        utils.log(f"  phase 1/2: deep scan of {len(ips)} IP(s) [-T4 -sT --top-ports 10000 --open]")
        utils.run(
            ["nmap", "-T4", "-sT", "--top-ports", "10000", "--open", "--max-retries", "2",
             "--host-timeout", f"{host_timeout}s", "-oX", str(xml_path), *ips],
            timeout=timeout,
        )
        open_ports = _open_ports_from_xml(xml_path)
        if not open_ports:
            utils.log("nmap: 0 open ports (full scan completed)")
            (Path(outdir) / "nmap_open_ports.txt").write_text("")
            return []
        port_list = _sorted_port_list(open_ports)
        utils.log(f"  phase 2/2: service/version scan of open ports [{port_list}]")
        utils.run(
            ["nmap", "-T4", "-sT", "-sV", "-sC", "-p", port_list, "--open",
             "-oX", str(xml_path), *ips],
            timeout=timeout,
        )
    else:
        utils.log(f"  scanning {len(ips)} IP(s) [-T4 -sT -sV -sC --top-ports 1000]")
        utils.run(
            ["nmap", "-T4", "-sT", "-sV", "-sC", "--top-ports", "1000", "--open",
             "-oX", str(xml_path), *ips],
            timeout=timeout,
        )

    if not xml_path.exists():
        utils.warn("nmap produced no XML — skipping port scan")
        return []

    try:
        root = ET.fromstring(xml_path.read_text(errors="replace"))
    except ET.ParseError as e:
        utils.warn(f"nmap XML parse failed: {e} — skipping port scan")
        return []

    findings, raw_lines = _parse_hosts(root)
    (Path(outdir) / "nmap_open_ports.txt").write_text("\n".join(raw_lines) + "\n")
    (Path(outdir) / "nmap_services.json").write_text(
        json.dumps({"v": 1, "services": _parse_services(root)}, indent=2) + "\n")
    utils.log(f"nmap: {len(findings)} open port(s) across {len(ips)} IP(s)")
    return findings


def _open_ports_from_xml(xml_path: Path) -> dict[str, set[str]]:
    """Return ip -> set of open portids parsed from an nmap XML file."""
    if not xml_path.exists():
        return {}
    try:
        root = ET.fromstring(xml_path.read_text(errors="replace"))
    except ET.ParseError:
        return {}
    open_ports: dict[str, set[str]] = {}
    for host in root.findall("host"):
        ip = _host_ip(host)
        ports = host.find("ports")
        if ports is None:
            continue
        for port in ports.findall("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            open_ports.setdefault(ip, set()).add(port.get("portid", ""))
    return open_ports


def _sorted_port_list(open_ports: dict[str, set[str]]) -> str:
    """Comma-joined, numerically-sorted unique open port ids across all hosts."""
    ids = {p for ports in open_ports.values() for p in ports}
    try:
        ids = sorted(ids, key=int)
    except (TypeError, ValueError):
        ids = sorted(ids)
    return ",".join(ids)


def _parse_hosts(root: ET.Element) -> tuple[list[dict], list[str]]:
    """Walk the nmap XML tree; return (findings, raw open-port lines)."""
    findings: list[dict] = []
    raw_lines: list[str] = []
    for host in root.findall("host"):
        ip = _host_ip(host)
        ports = host.find("ports")
        if ports is None:
            continue
        for port in ports.findall("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            f, raw = _port_finding(ip, port, _host_os_match(host))
            findings.append(f)
            raw_lines.append(raw)
    return findings, raw_lines


def _host_ip(host: ET.Element) -> str:
    """Return the host's IPv4/IPv6 address (first address element as fallback)."""
    addrs = host.findall("address")
    for addr in addrs:
        if addr.get("addrtype") in ("ipv4", "ipv6"):
            return addr.get("addr", "")
    return addrs[0].get("addr", "") if addrs else ""


def _evidence_suffix(rec: dict) -> list[str]:
    """Compact NSE/OS fragments, e.g. ['title: Admin', 'cert CN=x SAN=3']."""
    parts: list[str] = []
    if rec.get("http_title"):
        parts.append(f"title: {rec['http_title']}")
    cert = rec.get("cert")
    if cert:
        bits = [f"CN={cert['cn']}"] if cert.get("cn") else []
        if cert.get("sans"):
            bits.append(f"SAN={len(cert['sans'])}")
        if bits:
            parts.append("cert " + " ".join(bits))
    smb = rec.get("smb")
    if smb:
        who = "/".join(x for x in (smb.get("computer"), smb.get("domain")) if x)
        parts.append("smb: " + " ".join(x for x in (smb.get("os"), who) if x))
    osm = rec.get("os_match")
    if osm:
        parts.append(f"os: {osm['name']} ({osm['accuracy']}%)")
    return parts


def _port_finding(ip: str, port: ET.Element,
                  os_match: dict | None = None) -> tuple[dict, str]:
    """Build one finding + its greppable raw line from a `<port state=open>`."""
    portid = port.get("portid", "")
    proto = port.get("protocol", "")
    service = port.find("service")
    name = (service.get("name") if service is not None else "") or ""
    product = (service.get("product") if service is not None else "") or ""
    version = (service.get("version") if service is not None else "") or ""
    evidence = " | ".join(
        [p for p in (f"{product} {version}".strip(),) if p]
        + _evidence_suffix(_service_record(ip, port, os_match)))

    try:
        sensitive = int(portid) in SENSITIVE_PORTS
    except ValueError:
        sensitive = False

    finding = {
        "severity": "low" if sensitive else "info",
        "template": f"nmap:{portid}/{proto}",
        "name": f"Open port {portid}/{proto} — {name}",
        "url": ip,
        "host": ip,
        "evidence": evidence,
    }
    raw = f"{ip}:{portid}/{proto} {name} {version}".rstrip()
    return finding, raw


_SAN_DNS_RE = re.compile(r"DNS:\s*([^,\s]+)")


def _elem_text(node: ET.Element | None, key: str) -> str:
    """Text of the direct `<elem key=...>` child of `node` (or '')."""
    if node is None:
        return ""
    for e in node.findall("elem"):
        if e.get("key") == key:
            return (e.text or "").strip()
    return ""


def _parse_http_title(script: ET.Element) -> str:
    out = (script.get("output") or "").strip()
    return out.splitlines()[0].strip() if out else ""


def _parse_ssl_cert(script: ET.Element) -> dict:
    """cn / SAN DNS names / notAfter from structured tables, else `output=` text."""
    cn = _elem_text(script.find("table[@key='subject']"), "commonName")
    not_after = _elem_text(script.find("table[@key='validity']"), "notAfter")
    sans: list[str] = []
    ext = script.find("table[@key='extensions']")
    if ext is not None:
        for t in ext.findall("table"):
            if "subject alternative name" in _elem_text(t, "name").lower():
                sans = _SAN_DNS_RE.findall(_elem_text(t, "value"))
    out = script.get("output") or ""
    if not cn:
        m = re.search(r"commonName=([^/\n,]+)", out)
        cn = m.group(1).strip() if m else ""
    if not sans:
        m = re.search(r"Subject Alternative Name:([^\n]*)", out)
        sans = _SAN_DNS_RE.findall(m.group(1)) if m else []
    if not not_after:
        m = re.search(r"Not valid after:\s*(\S+)", out)
        not_after = m.group(1) if m else ""
    if not (cn or sans or not_after):
        return {}
    return {"cn": cn, "sans": sans, "not_after": not_after}


def _parse_smb(script: ET.Element) -> dict:
    os_, comp, dom = (_elem_text(script, "os"), _elem_text(script, "computer_name"),
                      _elem_text(script, "domain_name"))
    out = script.get("output") or ""
    for cur, label in ((os_, "OS"), (comp, "Computer name"), (dom, "Domain name")):
        if not cur:
            m = re.search(rf"^\s*{label}:\s*(.+?)\s*$", out, re.M)
            val = m.group(1) if m else ""
            if label == "OS":
                os_ = val
            elif label == "Computer name":
                comp = val
            else:
                dom = val
    if not (os_ or comp or dom):
        return {}
    return {"os": os_, "computer": comp, "domain": dom}


def _service_record(ip: str, port: ET.Element,
                    os_match: dict | None = None) -> dict:
    """One `nmap_services.json` record from a `<port>`; absent data -> absent keys."""
    svc = port.find("service")

    def attr(k: str) -> str:
        return (svc.get(k) or "") if svc is not None else ""

    try:
        portnum: int | str = int(port.get("portid", ""))
    except ValueError:
        portnum = port.get("portid", "")
    rec: dict = {"ip": ip, "port": portnum, "proto": port.get("protocol", ""),
                 "name": attr("name"), "tunnel": attr("tunnel"),
                 "product": attr("product"), "version": attr("version")}
    parsers = {"http-title": ("http_title", _parse_http_title),
               "ssl-cert": ("cert", _parse_ssl_cert),
               "smb-os-discovery": ("smb", _parse_smb)}
    for script in port.findall("script"):
        entry = parsers.get(script.get("id", ""))
        if entry is None:
            continue
        key, fn = entry
        try:
            val = fn(script)
        except Exception as e:  # noqa: BLE001 - never fail the stage on odd NSE output
            utils.warn(f"nmap: skipping malformed {script.get('id')} on {ip}:{rec['port']}: {e}")
            continue
        if val:
            rec[key] = val
        elif key != "http_title":
            utils.warn(f"nmap: skipping empty/malformed {script.get('id')} on {ip}:{rec['port']}")
    if os_match:
        rec["os_match"] = os_match
    return rec


def _host_os_match(host: ET.Element) -> dict | None:
    """Best `<os><osmatch>` (first listed) as {name, accuracy}, or None."""
    om = host.find("os/osmatch")
    if om is None or not om.get("name"):
        return None
    try:
        acc = int(om.get("accuracy", ""))
    except ValueError:
        acc = 0
    return {"name": om.get("name", ""), "accuracy": acc}


def _parse_services(root: ET.Element) -> list[dict]:
    """Service records for every open port in the nmap XML tree."""
    out: list[dict] = []
    for host in root.findall("host"):
        ip = _host_ip(host)
        ports = host.find("ports")
        if ports is None:
            continue
        osm = _host_os_match(host)
        for port in ports.findall("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            out.append(_service_record(ip, port, osm))
    return out
