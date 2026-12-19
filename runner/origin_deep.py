"""Deeper origin discovery for Cloudflare-fronted targets (Phase 4, capability A).

Uses certificate-transparency history (crt.sh, failing over to Cert Spotter) to
find subdomains whose certificates leaked the real origin IP before Cloudflare
was added in front of them. Each surviving candidate IP is graded by
:mod:`runner.ipintel` (range feeds, ASN/WHOIS metadata, active checks with
negative controls) exactly like :func:`stages.origin_hunt`; only CONFIRMED rows
are admitted into scan scope.

Manual (NOT automated — needs API keys) fingerprints that also work here:

    shodan search ssl.cert.subject.CN:"<target>"
    shodan search hostname:<target>
    censys search "<target>"

Run these by hand when CT logs alone do not surface the origin.
"""
import ipaddress
import json
import os
import re
import time
from pathlib import Path

from . import ipintel, passive_dns, stages, utils
from . import proxy as proxymod

_RETRY_ATTEMPTS = 2        # live crt.sh tries before failing over
_RETRY_DELAY = 3           # seconds between tries (tests zero it)
_CACHE_TTL = 6 * 3600      # a cache this fresh short-circuits the network


def _is_global(ip: str) -> bool:
    """True if ``ip`` is a global (non-private, non-loopback, etc.) address."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _cache_path(target: str) -> Path:
    """Persistent per-target cache (shared ipintel cache root, survives runs)."""
    safe = "".join(c if c.isalnum() or c in ".-" else "_" for c in target)
    return ipintel.cache_dir() / "certsh" / f"{safe}.json"


def _read_cache(target: str, fresh_only: bool):
    """Cached ``(source, subs)`` for ``target`` or None; never raises."""
    try:
        d = json.loads(_cache_path(target).read_text())
        if d.get("target") != target or not d.get("subs"):
            return None
        if fresh_only and time.time() - float(d.get("ts", 0)) > _CACHE_TTL:
            return None
        return str(d.get("source", "crtsh")), list(d["subs"])
    except (OSError, ValueError, TypeError, AttributeError):
        return None


def _write_cache(target: str, source: str, subs: set) -> None:
    try:
        path = _cache_path(target)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(
            {"target": target, "ts": time.time(), "source": source,
             "subs": sorted(subs)}))
    except OSError:
        pass


def _in_scope(name: str, tgt: str) -> str:
    """Normalised ``name`` if it is the target or one of its subdomains, else ''."""
    name = name.strip().lower()
    if name.startswith("*."):
        name = name[2:].strip()
    return name if (name == tgt or name.endswith("." + tgt)) else ""


def _curl_json(url: str, proxy):
    """GET ``url`` via curl; parsed JSON or None. Never raises."""
    px = (proxy.args_for("curl") or []) if proxy is not None else []
    try:
        body = utils.run(["curl", "-sS", "--connect-timeout", "10", "--max-time", "30",
                          *px, url], timeout=40, **proxymod.run_kw(proxy))
        return json.loads(body) if body and body.strip() else None
    except Exception:  # noqa: BLE001 - a dead data source must never abort the stage
        return None


def _crtsh_subs(tgt: str, proxy) -> set:
    url = f"https://crt.sh/?q=%25.{tgt}&output=json"
    for attempt in range(_RETRY_ATTEMPTS):
        data = _curl_json(url, proxy)
        if isinstance(data, list):
            subs = set()
            for item in data:
                nv = item.get("name_value") if isinstance(item, dict) else None
                if isinstance(nv, str):
                    subs.update(n for n in (_in_scope(x, tgt) for x in nv.splitlines()) if n)
            if subs:
                return subs
        if attempt + 1 < _RETRY_ATTEMPTS and _RETRY_DELAY:
            time.sleep(_RETRY_DELAY)
    return set()


def _certspotter_subs(tgt: str, proxy) -> set:
    data = _curl_json("https://api.certspotter.com/v1/issuances?domain="
                      f"{tgt}&include_subdomains=true&expand=dns_names", proxy)
    subs = set()
    if isinstance(data, list):
        for item in data:
            names = item.get("dns_names") if isinstance(item, dict) else None
            for x in names if isinstance(names, list) else []:
                if isinstance(x, str):
                    n = _in_scope(x, tgt)
                    if n:
                        subs.add(n)
    return subs


def certsh_candidates(target: str, outdir: Path, proxy=None) -> dict[str, list[str]]:
    """CT-log subdomains of ``target`` resolved to non-Cloudflare global IPs.

    crt.sh first (retried), then Cert Spotter's keyless API, then a stale on-disk
    cache. Returns ``{ip: ["crtsh:<sub>" | "certspotter:<sub>"]}``; ``{}`` (never
    an exception) when every source is dead.
    """
    tgt = target.strip().lower()
    try:
        cached = _read_cache(tgt, fresh_only=True)
        if cached:
            source, subs = cached[0], set(cached[1])
            utils.log(f"  {len(subs)} subdomain(s) from fresh {source} cache")
        else:
            source, subs = "crtsh", _crtsh_subs(tgt, proxy)
            if not subs:
                utils.warn("  crt.sh returned no usable data — trying Cert Spotter")
                source, subs = "certspotter", _certspotter_subs(tgt, proxy)
            if subs:
                _write_cache(tgt, source, subs)
            else:
                cached = _read_cache(tgt, fresh_only=False)
                if not cached:
                    utils.warn("  crt.sh and Cert Spotter both empty — no CT candidates")
                    return {}
                source, subs = cached[0], set(cached[1])
                utils.warn(f"  CT sources down — using stale {source} cache")
            utils.log(f"  {len(subs)} unique subdomain(s) from {source}")

        # Load Cloudflare ranges up front — a false positive would poison results.
        pk = proxymod.run_kw(proxy)
        ranges = stages._cloudflare_ranges(**pk)
        utils.log(f"  loaded {len(ranges)} Cloudflare ranges (AS13335)")
        if not ranges:
            utils.warn("  could not load Cloudflare ranges — aborting deep origin "
                       "discovery (would false-positive)")
            return {}

        candidates: dict[str, list[str]] = {}
        for sub in sorted(subs):
            for ip in stages._resolve_all(sub):
                if not (_is_global(ip) and not stages._is_cloudflare(ip, ranges)):
                    continue
                # A CT name may CNAME out to a SaaS/CDN (status -> statuspage.io);
                # that IP is the provider's, not the origin.
                why = stages._third_party_reason(sub, target)
                if why:
                    utils.log(f"  skip {ip} ({sub}): {why}")
                    continue
                candidates.setdefault(ip, []).append(f"{source}:{sub}")
        return candidates
    except Exception as e:  # noqa: BLE001 - never raise on a dead source
        utils.warn(f"  CT candidate discovery failed: {e}")
        return {}


_LEAK_LABELS = ("mail", "ftp", "cpanel", "direct", "origin", "dev", "staging",
                "old", "www2", "webmail", "smtp", "vpn")
_SPF_MAX_DEPTH = 3       # include: chain depth below the root record
_SPF_MAX_LOOKUPS = 10    # RFC 7208 DNS-lookup ceiling; also bounds include fan-out
_SPF_MAX_CIDR_ADDRS = 16  # wider ip4: ranges are shared netblocks, not one origin
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _dig(rtype: str, name: str) -> list[str]:
    """``dig +short`` lines for ``name``. Argv list; [] when dig is absent/dead.

    dig speaks raw DNS and cannot use the HTTP proxy (same as ipintel/stages),
    so ``proxy`` is deliberately not applied here.
    """
    if not utils.have("dig"):
        return []
    out = utils.run(["dig", "+short", "+time=3", "+tries=1", rtype, name], timeout=15)
    return [ln.strip() for ln in (out or "").splitlines() if ln.strip()]


def _dig_a(host: str) -> list[str]:
    return [ln for ln in _dig("A", host) if _IPV4_RE.match(ln)]


def _txt_records(name: str) -> list[str]:
    recs = []
    for line in _dig("TXT", name):
        parts = re.findall(r'"((?:[^"\\]|\\.)*)"', line)
        if parts:
            recs.append("".join(parts))
    return recs


def _spf_ips(domain: str, depth: int = 0, seen=None, budget=None) -> list[tuple[str, str]]:
    """``[(ip, "spf:<mechanism>")]`` from ``domain``'s SPF, following include:
    up to ``_SPF_MAX_DEPTH`` levels and ``_SPF_MAX_LOOKUPS`` lookups, no loops."""
    seen = set() if seen is None else seen
    budget = [_SPF_MAX_LOOKUPS] if budget is None else budget
    if depth > _SPF_MAX_DEPTH or domain in seen or budget[0] <= 0:
        return []
    seen.add(domain)
    budget[0] -= 1
    found: list[tuple[str, str]] = []
    for rec in _txt_records(domain):
        if not rec.lower().startswith("v=spf1"):
            continue
        for tok in rec.split()[1:]:
            tok = tok.lstrip("+")
            low = tok.lower()
            if low.startswith("ip4:"):
                try:
                    net = ipaddress.ip_network(tok[4:], strict=False)
                except ValueError:
                    continue
                if net.version != 4:
                    continue
                if net.num_addresses > _SPF_MAX_CIDR_ADDRS:
                    utils.log(f"  skip {tok}: range too wide for a single origin")
                    continue
                hosts = list(net.hosts()) or [net.network_address]
                found.extend((str(h), f"spf:{tok}") for h in hosts)
            elif low.startswith("include:"):
                found.extend(_spf_ips(tok[8:].rstrip(".").lower(), depth + 1, seen, budget))
    return found


def dns_record_leak_candidates(target: str, outdir: Path, proxy=None) -> dict[str, list[str]]:
    """Origin candidates from DNS records that usually bypass the CDN.

    MX host A records (``mx:<host>``), SPF ``ip4:`` / bounded ``include:`` chain
    IPs (``spf:<mechanism>``) and direct-connect labels (``label:<name>``).
    Returns ``{ip: [hint]}``; ``{}`` (never an exception) when dig is missing or
    every lookup fails. Under a ``proxy`` it SKIPS (returns {}): dig cannot
    tunnel an HTTP proxy, and an unproxied dig would leak the real IP.
    """
    tgt = target.strip().lower()
    if proxy is not None:
        utils.log("  skipping DNS-record leak candidates under proxy - dig cannot "
                  "tunnel and would leak the origin IP to the target's nameservers")
        return {}
    try:
        if not utils.have("dig"):
            utils.warn("  dig not found — skipping DNS-record leak candidates")
            return {}
        cands: dict[str, list[str]] = {}

        def add(ip: str, hint: str) -> None:
            if _is_global(ip):
                have = cands.setdefault(ip, [])
                if hint not in have:
                    have.append(hint)

        for host in stages._mx_hosts(tgt):
            for ip in _dig_a(host):
                add(ip, f"mx:{host}")
        for ip, hint in _spf_ips(tgt):
            add(ip, hint)
        for label in _LEAK_LABELS:
            for ip in _dig_a(f"{label}.{tgt}"):
                add(ip, f"label:{label}")
        utils.log(f"  {len(cands)} DNS-record leak candidate IP(s)")
        return cands
    except Exception as e:  # noqa: BLE001 - never raise on a dead source
        utils.warn(f"  DNS-record leak discovery failed: {e}")
        return {}


def _merge_candidates(*dicts: dict[str, list[str]]) -> dict[str, list[str]]:
    """Union of ``{ip: [hint]}`` dicts, hints deduped in first-seen order."""
    out: dict[str, list[str]] = {}
    for d in dicts:
        for ip, hints in (d or {}).items():
            have = out.setdefault(ip, [])
            have.extend(h for h in hints if h not in have)
    return out


_CDNCHECK_TIMEOUT = 60
_CDNCHECK_BATCH = 200
_CDN_TAGS = ("[cdn]", "[waf]")


def cdncheck_filter(candidates: dict[str, list[str]]) -> dict[str, list[str]]:
    """Drop IPs that projectdiscovery ``cdncheck`` says are CDN/WAF edges.

    Optional tool: when ``cdncheck`` is absent (or errors / prints nothing
    parseable) the input is returned unchanged. Argv list, no shell. Cloud-only
    ("[cloud]") hits are kept - a cloud-hosted origin is still an origin.
    """
    if not candidates or not utils.have("cdncheck"):
        return candidates
    ips = sorted(candidates)
    edges: set[str] = set()
    try:
        for i in range(0, len(ips), _CDNCHECK_BATCH):
            batch = ips[i:i + _CDNCHECK_BATCH]
            out = utils.run(["cdncheck", "-i", ",".join(batch), "-silent", "-nc", "-duc"],
                            timeout=_CDNCHECK_TIMEOUT)
            for ln in (out or "").splitlines():
                parts = ln.split()
                if parts and parts[0] in candidates and any(t in ln.lower() for t in _CDN_TAGS):
                    edges.add(parts[0])
    except Exception as e:  # noqa: BLE001 - optional tool; never abort the run
        utils.warn(f"  cdncheck failed ({e}) - skipping CDN pre-filter")
        return candidates
    if edges:
        utils.log(f"  cdncheck dropped {len(edges)} CDN/WAF edge IP(s)")
    return {ip: h for ip, h in candidates.items() if ip not in edges}


def _provider_keys() -> dict[str, str]:
    """Passive-DNS provider keys from the environment (values never logged)."""
    keys = {}
    for name, var in (("virustotal", "VIRUSTOTAL_API_KEY"),
                      ("securitytrails", "SECURITYTRAILS_API_KEY")):
        v = os.environ.get(var, "").strip()
        if v:
            keys[name] = v
    return keys


def origin_deep(target: str, outdir: Path, cf_result: dict, proxy=None,
                kj_refresh: bool = False) -> list[dict]:
    """Discover non-Cloudflare origin IPs for ``target`` via a candidate fan-out.

    Sources: CT logs, DNS-record leaks, passive/historical DNS and the
    kaeferjaeger SNI dataset. They are merged, CDN-edge filtered
    (:func:`cdncheck_filter`) and graded by ONE :func:`stages.classify_candidates`
    call - the classifier is the gate; only CONFIRMED rows reach scan scope.

    ``kj_refresh`` (default False) is the opt-in seam for downloading the large
    kaeferjaeger dataset; by default it is read cached-only so a scan never blocks.

    Returns ``list[{"ip", "sources", "status", "remote_ip", "tier", "reason",
    ...}]`` - the same shape as :func:`stages.origin_hunt`, so ``cli.py`` can
    merge the two lists.
    """
    utils.log(f"deep origin discovery: CT logs, DNS records, passive DNS, SNI ({target})")
    merged = _merge_candidates(
        certsh_candidates(target, outdir, proxy),
        dns_record_leak_candidates(target, outdir, proxy),
        passive_dns.passive_dns_candidates(target, outdir, proxy, keys=_provider_keys()),
        passive_dns.kaeferjaeger_candidates(target, outdir, proxy, refresh=kj_refresh),
    )
    merged = cdncheck_filter(merged)
    if not merged:
        return []
    # CT hints carry a "crtsh:"/"certspotter:" prefix; the artifact wants the bare
    # subdomain there. Other hints (mx:, spf:, label:, pdns:, sni:) keep provenance.
    candidates = {ip: [h.split(":", 1)[1] if h.startswith(("crtsh:", "certspotter:")) else h
                       for h in hints]
                  for ip, hints in merged.items()}

    # Grade each candidate (shared ranges, metadata, active verification).
    rows = stages.classify_candidates(target, candidates, proxy)

    # Write the artifact + log counts.
    outfile = outdir / "origin_deep.txt"
    stages.write_origin_file(outfile, rows)
    utils.log(f"  {len(rows)} deep origin candidate(s) -> {outfile.name}")
    stages.log_origin_rows(rows)
    return rows
