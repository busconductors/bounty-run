"""LDAP sub-check: anonymous rootDSE read and bounded anonymous subtree search.

Read-only ``ldapsearch`` with simple anonymous auth (``-x``) only. There is no
credential path: no bind DN, password, SASL or Kerberos options are ever built.
ldaps:// is used for 636 and 3269, ldap:// for everything else.
"""
import ipaddress
import re
import subprocess

from runner import utils

REQUIRES = ("ldapsearch",)
LDAPS_PORTS = (636, 3269)
SEARCH_LIMIT = 5
ROOTDSE_ATTRS = ("namingContexts", "defaultNamingContext", "dnsHostName",
                 "serverName", "ldapServiceName")

_HOST_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?)*$")


def _clean_host(s) -> str | None:
    h = str(s or "").strip().lower().strip("[]").rstrip(".")
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        pass
    return h if _HOST_RE.match(h) else None


def url_for(host, port) -> str:
    scheme = "ldaps" if int(port) in LDAPS_PORTS else "ldap"
    h = f"[{host}]" if ":" in str(host) else host
    return f"{scheme}://{h}:{int(port)}"


def _ldapsearch(args, timeout) -> str | None:
    """Run ``ldapsearch`` (argv, no shell); stdout+stderr, or None on timeout/spawn failure."""
    t = max(1, int(timeout))
    cmd = ["ldapsearch", *args, "-o", f"nettimeout={t}", "-l", str(t)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=t + 5, check=False)
    except (subprocess.TimeoutExpired, OSError) as e:
        utils.warn(f"ldap: ldapsearch failed: {type(e).__name__}")
        return None
    return (r.stdout or "") + (r.stderr or "")


# -- parsers -----------------------------------------------------------------
def parse_rootdse(output: str) -> dict[str, list[str]]:
    """Lower-cased attribute -> values from the rootDSE LDIF; ``{}`` if nothing usable."""
    wanted = {a.lower() for a in ROOTDSE_ATTRS}
    out: dict[str, list[str]] = {}
    for line in (output or "").splitlines():
        key, sep, val = line.partition(":")
        key = key.strip().lower()
        if sep and key in wanted and val.strip():
            out.setdefault(key, []).append(val.strip())
    return out


def count_entries(output: str) -> int:
    return sum(1 for line in (output or "").splitlines()
               if line.lower().startswith("dn:") and line[3:].strip())


# -- check -------------------------------------------------------------------
def check(host, port, timeout):
    h = _clean_host(host)
    if not h:
        return []
    port = int(port)
    url = url_for(h, port)
    base = ["-x", "-H", url]

    def finding(sev, issue, name, evidence):
        return {"severity": sev, "template": f"svc:ldap:{issue}", "name": name,
                "host": h, "url": url, "evidence": evidence[:500]}

    dse = parse_rootdse(_ldapsearch([*base, "-s", "base", "-b", "", *ROOTDSE_ATTRS], timeout))
    if not dse:
        return []
    ctxs = dse.get("namingcontexts", [])
    default_nc = (dse.get("defaultnamingcontext") or ctxs or [None])[0]
    parts = []
    for label, key in (("dnsHostName", "dnshostname"), ("serverName", "servername"),
                       ("defaultNamingContext", "defaultnamingcontext")):
        if dse.get(key):
            parts.append(f"{label}={dse[key][0]}")
    if ctxs:
        parts.append("namingContexts=" + "; ".join(ctxs[:5]))
    findings = [finding("medium", "anon-bind", f"LDAP anonymous bind allowed: {h}:{port}",
                        "anonymous rootDSE read: " + ", ".join(parts))]
    if default_nc:
        out = _ldapsearch([*base, "-s", "sub", "-b", default_nc, "-z", str(SEARCH_LIMIT),
                           "(objectClass=*)", "dn"], timeout)
        n = count_entries(out)
        if n:
            findings.append(finding(
                "high", "anon-search", f"LDAP anonymous search returns entries: {h}:{port}",
                f"{n} entries returned (limit {SEARCH_LIMIT}) under {default_nc}"))
    return findings
