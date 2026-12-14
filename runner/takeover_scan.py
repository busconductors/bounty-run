"""Takeover stage: dangling/unclaimed third-party subdomain targets.

Two NON-overlapping flavors, both false-positive-disciplined:

1. Resolving host whose CNAME points at a known provider AND whose served body
   carries that provider's "unclaimed" fingerprint (``ipintel.TAKEOVER_BODIES``).
   Merely pointing at a provider is never a finding.
2. Dangling host (``subs_dangling.jsonl``: CNAME -> NXDOMAIN/SERVFAIL) whose CNAME
   target is a claimable provider name that ``dig`` confirms is unregistered
   (NXDOMAIN). Skipped under a proxy (dig cannot tunnel).

Both run a random-sibling wildcard control and suppress on a match. Never claims
the resource.
"""
from __future__ import annotations

import json
import re
import secrets
from pathlib import Path

from . import events, evidence, ipintel, utils
from .exposure_scan import _fetch, _host_ok, _text
from .stages import _in_domain

_STATUS_RE = re.compile(r"status:\s*([A-Z]+)")
_CLAIM = tuple((re.compile(p), svc, key, nx) for p, svc, key, nx in ipintel.CLAIMABLE_PROVIDERS)


def _records(path: Path):
    if not path.exists():
        return
    for line in path.read_text(errors="replace").splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and rec.get("host"):
            yield rec


def _cnames(rec) -> list[str]:
    c = rec.get("cname") or []
    if isinstance(c, str):
        c = [c]
    return [x.lower().rstrip(".") for x in c if isinstance(x, str) and x]


def _provider_for(cnames, need_nx=False):
    for c in cnames:
        for rx, svc, key, nx in _CLAIM:
            if rx.search(c) and (nx or not need_nx):
                return c, svc, key
    return None


def _sibling(host: str) -> str:
    """Random never-registered label under the same parent zone."""
    parent = host.split(".", 1)[1] if host.count(".") >= 2 else host
    return f"zz{secrets.token_hex(6)}.{parent}"


def _body_hit(body: str, key: str) -> bool:
    return any(prov == key and needle in body for needle, prov in ipintel.TAKEOVER_BODIES)


def _fetch_body(host: str, proxy):
    for scheme in ("https", "http"):
        r = _fetch(f"{scheme}://{host}/", proxy)
        if r is not None:
            return r
    return None


def _emit(host, svc, name, url, out):
    f = {"severity": "high", "template": f"takeover:{svc}", "name": name,
         "url": url, "host": host}
    out.append(f)
    evidence.attach(f, url)


def _flavor1(outdir: Path, proxy, out: list[dict], seen: set):
    for rec in _records(outdir / "subs_resolved.jsonl"):
        host = rec["host"].lower().rstrip(".")
        hit = _provider_for(_cnames(rec))
        if not hit or host in seen or not _host_ok(host):
            continue
        cname, svc, key = hit
        r = _fetch_body(host, proxy)
        if r is None or not _body_hit(_text(r[2]), key):
            continue
        ctl = _fetch_body(_sibling(host), proxy)
        if ctl is not None and _body_hit(_text(ctl[2]), key):
            continue  # wildcard: every sibling shows the same page
        seen.add(host)
        _emit(host, svc, f"Subdomain takeover candidate: unclaimed {svc} resource "
              f"(CNAME {cname})", f"https://{host}/", out)


def _dig(name: str, rtype: str) -> str:
    return utils.run(["dig", "+time=3", "+tries=1", "+noall", "+comments", "+answer",
                      name, rtype], timeout=15) or ""


def _status(txt: str) -> str:
    m = _STATUS_RE.search(txt)
    return m.group(1) if m else ""


def _flavor2(outdir: Path, proxy, out: list[dict], seen: set, target: str):
    recs = list(_records(outdir / "subs_dangling.jsonl"))
    if not recs:
        return
    if proxy:
        utils.log("takeover: skipping NXDOMAIN confirm under proxy (dig cannot tunnel)")
        return
    if not utils.have("dig"):
        utils.log("takeover: dig absent - skipping NXDOMAIN confirm")
        return
    for rec in recs:
        host = rec["host"].lower().rstrip(".")
        hit = _provider_for(_cnames(rec), need_nx=True)
        # Scope-gate only: a dangling host has no IP, so _host_ok would reject it.
        if not hit or host in seen or not _in_domain(host, target):
            continue
        cname, svc, _key = hit
        if _status(_dig(cname, "A")) != "NXDOMAIN":
            continue  # target registered (or lookup failed): not claimable
        ctl = _dig(_sibling(host), "CNAME")
        if _status(ctl) not in ("NXDOMAIN", "NOERROR"):
            continue  # control unverifiable (timeout/SERVFAIL/REFUSED): fail closed
        if _provider_for([ln.split()[-1].lower().rstrip(".") for ln in ctl.splitlines()
                          if " CNAME " in ln]):
            continue  # wildcard CNAME: siblings dangle identically
        seen.add(host)
        _emit(host, svc, f"Subdomain takeover candidate: dangling CNAME to unregistered "
              f"{svc} name ({cname})", f"https://{host}/", out)


def takeover_scan(target: str, outdir: Path, proxy=None) -> list[dict]:
    """Emit ``takeover:<service>`` (high) for unclaimed/claimable provider targets."""
    utils.log("takeover scan (provider unclaimed fingerprints + dangling CNAMEs)")
    outdir = Path(outdir)
    out: list[dict] = []
    seen: set = set()
    for fn in (_flavor1, _flavor2):
        try:
            if fn is _flavor2:
                fn(outdir, proxy, out, seen, target)
            else:
                fn(outdir, proxy, out, seen)
        except (events.RunCancelled, events.StageSkipped):
            raise
        except Exception as e:  # noqa: BLE001 - dead source never raises
            utils.warn(f"takeover: {fn.__name__}: {e}")
    utils.log(f"takeover scan: {len(out)} finding(s)")
    return out
