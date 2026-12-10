"""DNS sub-check: zone transfer, open resolver and version.bind on the target's own name servers.

Read-only ``dig`` queries only. AXFR is attempted solely for the target's own
zone against that zone's NS records; it is never attempted for any other name.
Findings carry the zone as ``host`` (so scope filtering sees the target) and the
name server in ``url`` (``dns://ns:53``).
"""
import re
import subprocess

from runner import utils
from runner.stages import _host_allowed, _resolve

REQUIRES = ("dig",)
ZONE_AWARE = True
MAX_NS = 8
PROBE_NAME = "example.com"  # a name no target NS should be authoritative for

_NAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")


def _clean_name(s) -> str | None:
    n = str(s or "").strip().lower().rstrip(".")
    return n if _NAME_RE.match(n) else None


def _dig(args, timeout) -> str | None:
    """Run ``dig`` (argv, no shell); stdout, or None on timeout/spawn failure."""
    cmd = ["dig", *args, f"+time={max(1, int(timeout // 2))}", "+tries=1"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (subprocess.TimeoutExpired, OSError) as e:
        utils.warn(f"dns: dig failed: {type(e).__name__}")
        return None
    return r.stdout


def discover(zone, timeout):
    """``[(ns_host, 53)]`` for the zone's own NS records that pass the SSRF guard."""
    zone = _clean_name(zone)
    if not zone:
        return []
    out = _dig(["+short", "NS", zone], timeout) or ""
    units: list[tuple[str, int]] = []
    for line in out.splitlines():
        ns = _clean_name(line)
        if not ns or (ns, 53) in units:
            continue
        if not _host_allowed(_resolve(ns)):
            utils.warn(f"dns: name server {ns} resolves to a non-public address — skipping")
            continue
        units.append((ns, 53))
        if len(units) >= MAX_NS:
            break
    return units


# -- parsers -----------------------------------------------------------------
def parse_axfr(output: str) -> list[str]:
    """Record lines of a successful transfer; ``[]`` if refused/failed/empty."""
    records = []
    for line in (output or "").splitlines():
        if "transfer failed" in line.lower():
            return []
        if line.strip() and not line.lstrip().startswith(";"):
            records.append(line.strip())
    return records if len(records) >= 2 else []


def is_open_resolver(output: str) -> bool:
    """Recursion offered to us: NOERROR, ``ra`` set, not authoritative, with answers."""
    text = output or ""
    flags = re.search(r";; flags:([^;]*);.*?ANSWER:\s*(\d+)", text)
    if not flags or not re.search(r"status:\s*NOERROR", text):
        return False
    words = flags.group(1).split()
    return "ra" in words and "aa" not in words and int(flags.group(2)) > 0


def parse_version(output: str) -> str | None:
    m = re.search(r'"([^"]+)"', output or "")
    return m.group(1).strip() if m else None


# -- checks ------------------------------------------------------------------
def check(host, port, timeout, zone=None):
    ns, port = _clean_name(host), int(port)
    if not ns:
        return []
    base = ["-p", str(port), f"@{ns}"]
    url = f"dns://{ns}:{port}"
    fhost = _clean_name(zone) or ns
    findings: list[dict] = []

    def finding(sev, issue, name, evidence):
        return {"severity": sev, "template": f"svc:dns:{issue}", "name": name,
                "host": fhost, "url": url, "evidence": evidence}

    zone = _clean_name(zone)
    if zone:  # own zone only; with no zone, AXFR is never attempted
        recs = parse_axfr(_dig([*base, zone, "AXFR"], timeout) or "")
        if recs:
            findings.append(finding(
                "high", "axfr", f"DNS zone transfer (AXFR) allowed: {zone} via {ns}",
                f"{len(recs)} records transferred; first: {'; '.join(recs[:3])}"[:500]))
    if is_open_resolver(_dig([*base, PROBE_NAME, "A"], timeout) or ""):
        findings.append(finding("medium", "open-resolver", f"Open DNS resolver: {ns}",
                                f"recursive answer for {PROBE_NAME} from {ns}:{port}"))
    ver = parse_version(_dig([*base, "version.bind", "CHAOS", "TXT", "+short"], timeout) or "")
    if ver:
        findings.append(finding("info", "version-bind", f"DNS version disclosure: {ns}",
                                f"version.bind = {ver}"))
    return findings
