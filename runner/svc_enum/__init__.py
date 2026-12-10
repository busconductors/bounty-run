"""Service enumeration stage (``svcenum``): read-only checks of exposed services.

Sub-check contract: ``runner/svc_enum/<name>.py`` exposes
``check(host, port, timeout) -> list[dict]`` returning findings whose template
is ``svc:<name>:<issue>``. Optional module attributes:

* ``REQUIRES`` - tuple of binaries; if one is missing only this sub-check is
  skipped, never the stage.
* ``discover(zone, timeout) -> [(host, port)]`` - replaces the nmap service
  map as the source of units (DNS resolves the target's own NS records).
* ``ZONE_AWARE`` - ``check`` additionally receives ``zone=<target domain>``.

Everything here is read-only: no privilege escalation, no writes to targets.
"""
import importlib
import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor, as_completed

from runner import events, service_map, utils

# check name -> module under runner.svc_enum (implemented sub-checks only).
REGISTRY: dict[str, str] = {"dns": "dns", "ldap": "ldap", "nfs": "nfs", "smb": "smb"}

# Every name the flag documents; nfs/smb land in later milestones.
KNOWN = ("dns", "ldap", "nfs", "smb")

DEFAULT_TIMEOUT = 15
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")


def available() -> tuple[str, ...]:
    return tuple(REGISTRY)


def parse_checks(spec) -> list[str]:
    """Selected implemented checks from ``--svcenum-checks``.

    ``None``/empty -> every available check. Unknown or not-yet-implemented
    names are ignored with a warning (never an error), so one spelling works
    across engine versions.
    """
    avail = available()
    if spec is None or not str(spec).strip():
        return list(avail)
    out: list[str] = []
    for raw in str(spec).split(","):
        name = raw.strip().lower()
        if not name or name in out:
            continue
        if name in avail:
            out.append(name)
        elif name in KNOWN:
            utils.warn(f"svcenum: check {name!r} is not implemented yet — ignoring")
        else:
            utils.warn(f"svcenum: unknown check {name!r} — ignoring "
                       f"(known: {', '.join(KNOWN)})")
    return out


def _load(name: str):
    return importlib.import_module(f"runner.svc_enum.{REGISTRY[name]}")


def target_zone(target) -> str | None:
    """The target as a DNS zone name, or None for IP/CIDR/garbage targets."""
    t = str(target or "").strip().lower().rstrip(".")
    if not t or "/" in t:
        return None
    try:
        ipaddress.ip_address(t.strip("[]"))
        return None
    except ValueError:
        pass
    return t if _DOMAIN_RE.match(t) else None


def dispatch(selected, mods, zone, services, allowed, timeout, max_hosts):
    """``[(check, host, port)]`` units for the selected, runnable checks."""
    routed = service_map.checks_for(services, allowed) if services else {}
    units: list[tuple[str, str, int]] = []
    for name in selected:
        mod = mods[name]
        if hasattr(mod, "discover"):
            found = list(mod.discover(zone, timeout) or []) if zone else []
        else:
            found = routed.get(service_map.CHECKS.get(name, name), [])
        seen: set[tuple[str, int]] = set()
        for host, port in found:
            if (host, port) in seen or len(seen) >= max_hosts:
                continue
            seen.add((host, port))
            units.append((name, host, port))
    return units


def _run_unit(mod, host, port, timeout, zone):
    kw = {"zone": zone} if getattr(mod, "ZONE_AWARE", False) else {}
    try:
        return list(mod.check(host, port, timeout, **kw) or [])
    except (events.RunCancelled, events.StageSkipped):
        raise
    except Exception as e:  # noqa: BLE001 - one broken check must not kill the stage
        utils.warn(f"svcenum: {mod.__name__.rsplit('.', 1)[-1]} {host}:{port} failed: {e}")
        return []


def svc_enum(target, outdir, services=None, allowed=None, checks=None,
             max_hosts=20, workers=4, timeout=DEFAULT_TIMEOUT, proxy=None):
    """Run the selected sub-checks; returns findings (templates ``svc:<name>:<issue>``)."""
    utils.log("service enumeration")
    selected = parse_checks(checks)
    mods = {}
    for name in selected:
        mod = _load(name)
        missing = [b for b in getattr(mod, "REQUIRES", ()) if not utils.have(b)]
        if missing:
            utils.warn(f"svcenum: {name} needs {', '.join(missing)} — skipping this check")
            continue
        mods[name] = mod
    if not mods:
        reason = ("tool missing for every selected check" if selected
                  else "no implemented checks selected")
        utils.warn(f"svcenum: {reason} — skipping")
        events.mark_skipped(reason)
        return []
    if proxy is not None:
        utils.warn("svcenum: checks run DIRECT, not through --proxy (out of scope)")

    zone = target_zone(target)
    units = dispatch(list(mods), mods, zone, services, allowed, timeout,
                     max(1, int(max_hosts)))
    if not units:
        utils.warn("svcenum: no nmap services or name servers to enumerate — skipping")
        events.mark_skipped("no services to enumerate")
        return []

    stage = events.current_stage() or "svcenum"
    results: dict[int, list[dict]] = {}
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(_run_unit, mods[n], h, p, timeout, zone): i
                   for i, (n, h, p) in enumerate(units)}
        done = 0
        try:
            for fut in as_completed(futures):
                results[futures[fut]] = fut.result()
                done += 1
                events.progress(stage, done, len(units))
        except (events.RunCancelled, events.StageSkipped):
            pool.shutdown(wait=True, cancel_futures=True)
            raise
    findings = [f for i in range(len(units)) for f in results.get(i, [])]
    utils.log(f"svcenum: {len(findings)} finding(s) from {len(units)} unit(s)")
    return findings
