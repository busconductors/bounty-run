"""Bounty Runner CLI — orchestrate the recon pipeline."""
import argparse
import collections
import ipaddress
import os
import re
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path

from . import (
    __version__,
    api_endpoints,
    banner,
    categories,
    dashboard,
    dork_scan,
    events,
    evidence,
    exposure_scan,
    finding,
    headi_scan,
    http_headers,
    httpclient,
    ipintel,
    metis_check,
    nikto_scan,
    nmap_scan,
    noauth_scan,
    origin_deep,
    panel_detect,
    param_scan,
    paths,
    proxy,
    regen,
    report,
    san_feedback,
    scope,
    screenshot_scan,
    secret_scan,
    service_map,
    stage_registry,
    stages,
    svc_enum,
    takeover_scan,
    tech_scan,
    tls_scan,
    tracker,
    utils,
    waf_scan,
)
from . import (
    narrative as narrative_mod,
)

#: Checkout default only (kept for compatibility); runtime code uses paths.data_root().
REPO_OUTPUTS = Path(__file__).resolve().parent.parent / "outputs"

# Pipeline stage metadata lives in runner.stage_registry; re-exported here so the
# existing names (and the Go TUI parity test) keep working unchanged.
TOTAL_STAGES = stage_registry.TOTAL_STAGES
# Event stage ids, in pipeline order (same names as --skip).
STAGE_IDS = stage_registry.STAGE_IDS
# Stages that only run when their opt-in flag (same name) is set.
OPT_IN_STAGES = stage_registry.OPT_IN_STAGES
# argparse severity choices, derived from runner.finding (excludes "unknown").
SEVERITIES = tuple(
    s.value for s in finding.Severity if s is not finding.Severity.UNKNOWN
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bounty-run",
        description="Recon orchestrator for bug bounty — chains your arsenal into one sweep.",
    )
    p.add_argument("target", help="target domain (e.g. example.com)")
    p.add_argument("-o", "--output-dir", help="output directory (default: <repo>/outputs/<target>/<ts>)")
    p.add_argument("--amass", action="store_true", help="also run amass passive enum (needs API keys to be useful)")
    p.add_argument("--findomain", action="store_true",
                   help="also run findomain passive enum in the subs stage (opt-in)")
    p.add_argument("--resolvers", metavar="PATH",
                   help="resolver list for dnsx resolution (default: cached trickest list)")
    p.add_argument("--dns-rate", type=_positive_int, default=500, metavar="N",
                   help="DNS queries per second for resolution (default 500; try 300 on VPN)")
    p.add_argument("--no-subs-cache", action="store_true",
                   help="disable the per-target union cache for the subs stage")
    p.add_argument("--timeout", type=_positive_int, default=8, help="HTTP probe timeout in seconds (default 8)")
    p.add_argument("--threads", type=_positive_int, default=30, help="concurrent HTTP probe threads (default 30)")
    p.add_argument("--intensity", choices=("passive", "active", "intrusive"), default="intrusive",
                   help="capability ceiling: passive (OSINT only), active (normal probes), "
                        "intrusive (fuzz/inject/portscan; default — reproduces today's run)")
    p.add_argument("--no-oast", action="store_true",
                   help="disable out-of-band (interactsh) interaction in nuclei (adds -ni)")
    p.add_argument("--allow-auth", action="store_true",
                   help="permit authenticated-request stages (reserved; none use it yet)")
    p.add_argument("--scope-allow", action="append", metavar="PATTERN", default=[],
                   help="in-scope rule (repeatable): host, *.wildcard, CIDR, or re:<regex>")
    p.add_argument("--scope-deny", action="append", metavar="PATTERN", default=[],
                   help="out-of-scope rule (repeatable); deny wins over allow")
    p.add_argument("--scope-file", metavar="PATH",
                   help="scope rules file, one per line; a leading '!' marks a deny rule")
    p.add_argument("--proxy", metavar="URL", type=_proxy_arg,
                   help="route the HTTP stages through this proxy: http://, https:// (TLS to "
                        "the proxy itself — most users want http://), socks5:// or socks5h:// "
                        "host:port, creds percent-encoded. nmap + DNS stay direct; tools that "
                        "cannot use the proxy are skipped. Env fallback: BOUNTY_RUN_PROXY")
    p.add_argument("--user-agent", metavar="STR", help="override the HTTP User-Agent header")
    p.add_argument("--header", action="append", metavar="K: V", default=[],
                   help="extra HTTP header to send on every in-process request (repeatable)")
    p.add_argument("--rate-limit", type=float, metavar="RPS",
                   help="max in-process requests per second per host")
    p.add_argument("--retries", type=_nonneg_int, default=0, metavar="N",
                   help="retry transient HTTP failures N times (default 0)")
    p.add_argument("--verify-tls", action="store_true",
                   help="verify TLS certificates on in-process requests (off by default)")
    p.add_argument("--no-evidence", action="store_true",
                   help="do not capture request/response evidence under evidence/")
    p.add_argument("--evidence-unredacted", action="store_true",
                   help="store evidence without redacting secrets/auth headers (use with care)")
    p.add_argument("--evidence-max-body", type=_positive_int, default=256_000, metavar="N",
                   help="cap stored response bodies at N bytes (default 256000)")
    p.add_argument("--max-hosts", type=_positive_int, default=1000, help="cap on hosts to probe (default 1000)")
    p.add_argument("--allow-private", action="store_true",
                   help="authorize an IP/CIDR seed in private/internal address space "
                        "(RFC1918, loopback, link-local, CGNAT)")
    p.add_argument("--allow-public", action="store_true",
                   help="authorize a public CIDR block seed (more than one host)")
    p.add_argument("--wordlist", default=paths.default_wordlist(),
                   help="ffuf content-discovery wordlist (default: dirb/common.txt; on Windows "
                        "bounty-run\\wordlists\\common.txt under LOCALAPPDATA)")
    p.add_argument("--skip",
                   help="comma-separated stages to skip: subs,live,cf,origin,origin_deep,vuln,content,"
                        "param,secret,headers,cors,tech,api,metis,headi,nmap,panel,waf,dork,tls,nikto,noauth,ports,shots,svcenum,exposure,takeover")
    p.add_argument("--metis", action="store_true", help="also run the Metis autocheck CVE sweep (off by default)")
    p.add_argument("--headi", action="store_true",
                   help="also run the headi header-injection scan (off by default; intrusive)")
    p.add_argument("--nmap", action="store_true", help="also run the nmap port scan (off by default; intrusive)")
    p.add_argument("--tls", action="store_true",
                   help="also run the sslyze TLS/SSL deep scan (off by default; slow)")
    p.add_argument("--nikto", action="store_true",
                   help="also run the nikto web-server scan (off by default; intrusive, slow)")
    p.add_argument("--noauth", action="store_true",
                   help="probe discovered hosts for unauthenticated admin/API/debug interfaces")
    p.add_argument("--shots", action="store_true",
                   help="also screenshot live web hosts (headless Chromium via Playwright or "
                        "chromium --screenshot; off by default)")
    p.add_argument("--shots-full-page", action="store_true",
                   help="with --shots, capture the full scrollable page instead of the viewport")
    p.add_argument("--svcenum", action="store_true",
                   help="also run read-only service enumeration checks (DNS zone transfer / open "
                        "resolver / version.bind on the target's name servers; off by default; intrusive)")
    p.add_argument("--svcenum-checks", metavar="LIST",
                   help="with --svcenum, comma-separated sub-checks: dns,ldap,nfs,smb "
                        "(default: all available; unknown or unimplemented names are ignored)")
    p.add_argument("--nmap-full", action="store_true",
                   help="with --nmap, scan all 65535 ports (-p-) instead of top-1000")
    p.add_argument("--naabu", action="store_true",
                   help="with --nmap, discover open ports with naabu first and run "
                        "nmap -sV -sC only on those (off by default; intrusive)")
    p.add_argument("--max-param-urls", type=_positive_int, default=50,
                   help="cap on sqlmap param URLs (default 50)")
    p.add_argument("--nuclei-severity", default="info,low,medium,high,critical",
                   help="nuclei severity filter (default: info,low,medium,high,critical — "
                        "info carries tech-detection and missing-header output)")
    p.add_argument("--nuclei-c", type=_positive_int, default=25,
                   help="nuclei concurrency (default 25; auto-clamped by available RAM)")
    p.add_argument("--nuclei-timeout", type=_positive_int, default=1800,
                   help="nuclei timeout in seconds (default 1800 — a full all-templates "
                        "sweep across origin IPs can take 15-30+ minutes)")
    p.add_argument("--refresh-ipintel", action="store_true",
                   help="force a refresh of the cached provider IP-range feeds used to "
                        "classify origin IPs (~/.cache/bounty-run/ipintel)")
    p.add_argument("--ipintel-offline", action="store_true",
                   help="classify origin IPs from the cached range feeds only: no feed "
                        "refresh, no ASN/RDAP/PTR lookups")
    p.add_argument("--interactive", action="store_true",
                   help="prompt for output directory + engagement name (-o skips the prompts)")
    p.add_argument("--no-banner", action="store_true", help="suppress the startup banner")
    p.add_argument("--no-track", action="store_true", help="do not ingest findings into the tracker DB")
    p.add_argument("--events", metavar="PATH",
                   help="write a JSON-lines event log to PATH (for monitoring the run)")
    p.add_argument("--client", metavar="NAME", default=None,
                   help="client/organization name shown on the report cover")
    p.add_argument("--engagement", metavar="NAME", default=None,
                   help="engagement/assessment name shown on the report cover")
    p.add_argument("--prepared-by", metavar="NAME", default=None,
                   help="report author shown on the report cover")
    p.add_argument("--team", metavar="NAME", default=None,
                   help="team/firm name on the report (default: STRASSER)")
    return p


def PLANNED_STAGES(args, skip: set[str]) -> list[str]:
    """Ordered stage ids that will run (origin included provisionally)."""
    return stage_registry.planned(args, skip)


def _positive_int(value: str) -> int:
    """argparse type: integer that must be >= 1."""
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("must be >= 1")
    if n < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return n


def _proxy_arg(value: str) -> str:
    """argparse type: a valid proxy URL (kept as the string the user gave)."""
    try:
        proxy.parse(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e))
    return value.strip()


def _nonneg_int(value: str) -> int:
    """argparse type: integer that must be >= 0."""
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("must be >= 0")
    if n < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return n


def _redact_flags(flags: dict) -> dict:
    """Strip credentials from flags before they reach run.json.

    Removes ``user:pass@`` from a proxy URL and masks ``Authorization``/``Cookie``
    header values.
    """
    out = dict(flags)
    proxy = out.get("proxy")
    if isinstance(proxy, str) and "@" in proxy:
        scheme, _, rest = proxy.partition("://")
        if "@" in rest:
            rest = rest.split("@", 1)[1]
        out["proxy"] = f"{scheme}://{rest}" if scheme else rest
    headers = out.get("header")
    if isinstance(headers, list):
        masked = []
        for h in headers:
            if isinstance(h, str) and ":" in h:
                k, _, _v = h.partition(":")
                if k.strip().lower() in ("authorization", "cookie"):
                    masked.append(f"{k}: ***")
                    continue
            masked.append(h)
        out["header"] = masked
    return out


def write_summary(outdir: Path, target: str, subs: list[str], rows: list[dict], cf: dict, origins: list[dict]) -> None:
    live = [r for r in rows if r["status"]]
    cf_hosts = [r["host"] for r in live if r["cloudflare"]]
    lines = [
        f"# Bounty Runner — {target}",
        "",
        f"**Target IP: `{cf.get('ip') or 'unresolved'}`**",
        "",
        f"- Run time: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- Subdomains: {len(subs)}",
        f"- Live hosts: {len(live)}",
        f"- Cloudflare on target: {'**YES**' if cf['cloudflare'] else 'no'}",
    ]
    if cf_hosts:
        lines.append(f"- Cloudflare-fronted hosts ({len(cf_hosts)}): {', '.join(cf_hosts[:10])}")
    lines += [
        "",
        "## Live hosts",
        "",
    ]
    lines += [f"- `{r['host']}` — {r.get('ip') or '?'} — {r['status']} — {r['server']}" for r in live]
    if origins:
        lines += [
            "",
            "## Origin candidates (behind Cloudflare)",
            "",
        ]
        lines += [f"- `{r['ip']}` — HTTP {r['status']} — via {', '.join(r['sources'])}"
                  + (f" — {r['tier']}: {r.get('reason', '')}" if r.get("tier") else "")
                  for r in origins]
    lines.append("")
    (outdir / "SUMMARY.md").write_text("\n".join(lines))
    utils.log(f"summary -> {outdir / 'SUMMARY.md'}")


def _normalize_target(raw: str) -> str:
    """Coerce user input to a bare hostname; return '' if invalid."""
    t = raw.strip().lower()
    if "://" in t:
        t = t.split("://", 1)[1]
    t = t.split("/", 1)[0].split(":", 1)[0].rstrip(".")
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", t):
        return ""
    return t


@dataclass(frozen=True)
class TargetSpec:
    kind: str  # "domain" | "ip" | "cidr" | "invalid"
    value: str
    network: "ipaddress.IPv4Network | None" = None


def classify_target(raw: str) -> TargetSpec:
    """Classify user input as a domain, IPv4 address, IPv4 CIDR, or invalid."""
    t = (raw or "").strip()
    try:
        ip = ipaddress.ip_address(t)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.version != 4:
            return TargetSpec("invalid", t)
        return TargetSpec("ip", str(ip), ipaddress.ip_network(f"{ip}/32"))
    if "/" in t:
        try:
            net = ipaddress.ip_network(t, strict=False)
        except ValueError:
            net = None
        if net is not None:
            if net.version != 4:
                return TargetSpec("invalid", t)
            return TargetSpec("cidr", str(net), net)
    if ":" in t and "://" not in t and t.count(":") > 1:
        return TargetSpec("invalid", t)  # IPv6-looking, never a hostname
    host = _normalize_target(t)
    if not host:
        return TargetSpec("invalid", t)
    try:
        ipaddress.ip_address(host)  # dotted-quad leftovers (bad CIDR, ip:port)
        return TargetSpec("invalid", t)
    except ValueError:
        pass
    return TargetSpec("domain", host)


_PRIVATE_SEED_SPACE = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16"))


def _seed_touches_private(net) -> bool:
    return any(net.overlaps(p) for p in _PRIVATE_SEED_SPACE)


def _seed_touches_public(net) -> bool:
    return not any(net.subnet_of(p) for p in _PRIVATE_SEED_SPACE)


def _seed_gate_error(spec: TargetSpec, args) -> str:
    """Authorization gates for an ip/cidr seed; '' when it may proceed."""
    net = spec.network
    if _seed_touches_private(net) and not args.allow_private:
        return (f"{spec.value} is private/internal address space;"
                " scanning it requires --allow-private")
    if _seed_touches_public(net) and net.num_addresses > 1 and not args.allow_public:
        return (f"{spec.value} is a public CIDR block;"
                " scanning it requires --allow-public")
    if net.num_addresses > args.max_hosts:
        return (f"{spec.value} is a {net.num_addresses}-address block, exceeding --max-hosts "
                f"({args.max_hosts}) — narrow the range or raise --max-hosts")
    return ""


def _merge_origins_by_ip(origins: list[dict]) -> list[dict]:
    """Merge origin entries sharing the same ip, concatenating their sources.

    When two stages graded the same IP differently the most conservative tier
    wins (SHARED < REJECTED < LIKELY < CONFIRMED), so a disagreement can never
    widen the scan scope.
    """
    merged: dict[str, dict] = {}
    order: list[str] = []
    for o in origins:
        ip = o.get("ip")
        if ip is None:
            continue
        if ip in merged:
            merged[ip] = ipintel.merge_rows(merged[ip], o)
            for src in o.get("sources", []):
                if src not in merged[ip]["sources"]:
                    merged[ip]["sources"].append(src)
        else:
            merged[ip] = dict(o)
            merged[ip]["sources"] = list(o.get("sources", []))
            order.append(ip)
    return [merged[ip] for ip in order]


def _sanitize_name(name: str, target: str) -> str:
    """Make an engagement name safe as a single folder name; fall back to target."""
    clean = re.sub(r"[^A-Za-z0-9._-]", "-", name or "").strip(".-")
    return clean or target


def _resolve_dir(raw: str) -> Path:
    """Empty => <repo>/outputs; otherwise expanduser, relative paths against CWD."""
    raw = (raw or "").strip()
    if not raw:
        return paths.data_root()
    return Path(os.path.expanduser(raw)).resolve()


def _resolve_outdir(target: str, output_dir=None, interactive: bool = False,
                    input_fn=input, ts=None) -> Path:
    """Compute the run output directory.

    -o wins outright (exact path, no prompts, nothing appended).  With
    --interactive, prompt for directory + engagement name; EOFError => defaults.
    """
    if output_dir:
        return Path(os.path.expanduser(output_dir))
    ts = ts or time.strftime("%Y%m%d-%H%M%S")
    if not interactive:
        return paths.data_root() / target / ts
    raw_dir, raw_name = "", ""
    try:
        raw_dir = input_fn("Output directory [outputs]: ")
        raw_name = input_fn(f"Engagement name [{target}]: ")
    except EOFError:
        pass
    return _resolve_dir(raw_dir) / _sanitize_name(raw_name, target) / ts


def _finding_title(f: dict) -> str:
    return f.get("name") or f.get("template") or ""


def _severity_cell(sev: str) -> str:
    return utils.colorize(sev, utils.SEVERITY_COLOR.get(sev, "90"))


def print_findings_table(findings: list[dict]) -> None:
    """Print a `severity | title | url` table of deduped findings."""
    unique = report.dedupe(findings)
    if not unique:
        print("no findings")
        return
    rows = [(f.get("severity", "unknown") or "unknown", _finding_title(f), f.get("url", "") or "")
            for f in unique]
    w_sev = max(len("severity"), *(len(r[0]) for r in rows))
    w_title = max(len("title"), *(len(r[1]) for r in rows))
    print(f"{'severity'.ljust(w_sev)} | {'title'.ljust(w_title)} | url")
    print(f"{'-' * w_sev}-+-{'-' * w_title}-+-{'-' * 3}")
    for sev, title, url in rows:
        # pad before colorizing so ANSI escapes don't break alignment
        print(f"{_severity_cell(sev) + ' ' * (w_sev - len(sev))} | {title.ljust(w_title)} | {url}")


def ingest_findings(target: str, findings: list[dict]) -> int:
    """Upsert deduped findings into the tracker, keyed on fingerprint.

    Known findings only get ``last_seen``/``seen_count`` bumped.  Returns the
    number of newly added rows.  Never raises — DB failures are warned and swallowed.
    """
    added = 0
    try:
        for f in report.dedupe(findings):
            template = f.get("template", "") or ""
            url = f.get("url", "") or ""
            fp = f.get("fingerprint") or finding.fingerprint_of(
                template, f.get("host", "") or "", url)
            if tracker.upsert_finding(target, fp, f.get("name") or template,
                                      f.get("severity", "unknown"), url,
                                      template=template):
                added += 1
    except Exception as e:  # never crash a completed scan
        utils.warn(f"tracker ingest failed: {e}")
    return added


@dataclass
class RunState:
    """Results gathered so far; enough for a (partial) report at any point."""
    target: str
    subs: list = field(default_factory=list)
    rows: list = field(default_factory=list)
    cf: dict = field(default_factory=dict)
    origins: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    content: list = field(default_factory=list)
    start: float = field(default_factory=lambda: time.monotonic())
    summary_written: bool = False
    # finding fingerprint -> the stage id that first produced it
    provenance: dict = field(default_factory=dict)
    # nmap-found http(s)://ip:port/ URLs off default ports (consumed by vuln/tech/shots)
    web_urls: list = field(default_factory=list)

    def __post_init__(self):
        self.subs = self.subs or [self.target]
        self.cf = self.cf or {"target": self.target, "cloudflare": False, "evidence": []}


def _emit_findings(findings: list[dict]) -> None:
    """Emit one `finding` event per finding dict (no-op when events are off)."""
    for f in findings:
        events.finding(str(f.get("severity") or "unknown").lower(),
                       f.get("template") or "", f.get("host") or "",
                       f.get("url") or "",
                       f.get("name") or f.get("template") or "")


_SEED_SKIPPED_STAGES = ("subs", "cf", "origin", "origin_deep", "dork")


def _seed_hosts(spec) -> list[str]:
    """Hosts an ip/cidr seed expands to; empty for a domain (or no spec)."""
    if spec is None or spec.kind not in ("ip", "cidr"):
        return []
    if spec.kind == "ip":
        return [spec.value]
    return [str(h) for h in spec.network.hosts()]


def _pipeline(args, target: str, outdir: Path, skip: set[str], st: RunState,
              spec=None) -> None:
    SPEC = stage_registry.SPEC
    seed_hosts = _seed_hosts(spec)
    if seed_hosts:
        # Domain-only stages make no sense for a raw IP/CIDR seed: report them
        # skipped, then run the pipeline from the expanded host list.
        for sid in _SEED_SKIPPED_STAGES:
            if events.enabled():
                with events.stage(sid):
                    events.mark_skipped("ip/cidr seed: domain-only stage")
        skip = set(skip) | set(_SEED_SKIPPED_STAGES)
        st.subs = list(seed_hosts)

    def ok(sid: str) -> bool:
        """Whether a stage runs under the current skip set, opt-in flags and gate."""
        return stage_registry.stage_allowed(SPEC[sid], args, skip)[0]

    def _hdr(sid: str) -> None:
        spec = SPEC[sid]
        utils.stage_header(spec.num, TOTAL_STAGES, spec.title)

    def keep(new, stage_id):
        """Drop findings outside the active scope; log the drops.

        Only enforced when ``cli.main`` set an explicit scope, so direct-call
        tests are unaffected. ``dork:`` findings are the target's own pages
        found via search, so they are checked on URL only.
        """
        if not scope.is_active():
            return new
        s = scope.active()
        kept = []
        for f in new:
            template = f.get("template")
            if categories.classify(template).key == "dork":
                allowed = s.url_allowed(f.get("url") or "")
            else:
                host, url = f.get("host"), f.get("url")
                allowed = s.host_allowed(host) if host else True
                if allowed and url and str(url).split("://", 1)[0] in ("http", "https"):
                    allowed = s.url_allowed(url)
            if allowed:
                kept.append(f)
            else:
                scope.log().record("finding", f.get("url") or f.get("host") or "", stage_id)
        return kept

    def record_prov(new, stage_id):
        """Stamp finding provenance (fingerprint -> stage) without mutating dicts."""
        for f in new:
            fp = finding.fingerprint_of(f.get("template"), f.get("host"), f.get("url"))
            st.provenance.setdefault(fp, stage_id)
        return new

    # An opt-in stage explicitly requested but blocked by the intensity ceiling
    # is reported (never silently dropped). Only reachable below the default
    # intrusive ceiling, so default stdout/events are unaffected.
    for sid in STAGE_IDS:
        spec = SPEC[sid]
        if not (spec.opt_in_flag and getattr(args, spec.opt_in_flag, False)):
            continue
        allowed, reason = stage_registry.stage_allowed(spec, args, skip)
        if not allowed and reason and reason.startswith("intensity:"):
            utils.warn(f"{sid}: {reason} — skipping")
            if events.enabled():
                with events.stage(sid):
                    events.mark_skipped(reason)

    # Run-level proxy: passed only to HTTP stages that shell out to tools
    # (in-process requests already go through httpclient). Passed only when
    # set, so proxy-less call signatures are exactly as before.
    pcfg = proxy.from_args(args)
    pkw = {"proxy": pcfg} if pcfg else {}

    if ok("subs"):
        with events.stage("subs") as sc:
            _hdr("subs")
            st.subs = stages.subdomain_enum(
                target, outdir, skip_amass=not args.amass, **pkw,
                findomain=getattr(args, "findomain", False),
                active=stage_registry.ceiling(args) >= stage_registry.Tier.ACTIVE,
                resolvers=getattr(args, "resolvers", None),
                dns_rate=getattr(args, "dns_rate", 500),
                cache_dir=(None if getattr(args, "no_subs_cache", False)
                           else paths.data_root() / target / ".cache"),
            )
            sc.counts["subdomains"] = len(st.subs)
    if ok("panel"):
        with events.stage("panel") as sc:
            _hdr("panel")
            new = record_prov(keep(panel_detect.panel_detect(target, outdir, st.subs), "panel"), "panel")
            st.findings += new
            _emit_findings(new)
            sc.counts["findings"] = len(new)
    if ok("live"):
        with events.stage("live") as sc:
            _hdr("live")
            st.rows = stages.live_hosts(st.subs, outdir, timeout=args.timeout,
                                        threads=args.threads, max_hosts=args.max_hosts)
            sc.counts["live"] = len([r for r in st.rows if r["status"]])
    live = [r["host"] for r in st.rows if r["status"]] or seed_hosts or [target]
    if ok("cf"):
        with events.stage("cf") as sc:
            _hdr("cf")
            st.cf = stages.cloudflare_detect(target, outdir)
            sc.counts["cloudflare"] = int(bool(st.cf["cloudflare"]))

    ipintel.configure(offline=getattr(args, "ipintel_offline", False),
                      refresh=getattr(args, "refresh_ipintel", False))
    if ok("origin"):
        if st.cf["cloudflare"]:
            with events.stage("origin") as sc:
                _hdr("origin")
                st.origins = stages.origin_hunt(target, outdir, st.cf, **pkw)
                if ok("origin_deep"):
                    st.origins = st.origins + origin_deep.origin_deep(target, outdir, st.cf, **pkw)
                sc.counts["origins"] = len(_merge_origins_by_ip(st.origins))
        elif events.enabled():
            with events.stage("origin"):
                events.mark_skipped("no cloudflare")
    st.origins = _merge_origins_by_ip(st.origins)
    # Scope gate: only CONFIRMED origin IPs become nmap/nuclei targets and are
    # admitted into scope (so their findings are not dropped by the in-scope
    # guard). LIKELY / REJECTED / SHARED rows stay in the report for manual
    # review; a misclassification then costs a review, not a third-party scan.
    scan_origins = ipintel.scan_targets(st.origins)
    held = [o["ip"] for o in st.origins
            if isinstance(o, dict) and o.get("ip") and o not in scan_origins
            and o.get("tier") != ipintel.SHARED]
    if held:
        utils.warn(f"origin IPs held for manual review (not scanned): {', '.join(held)}")
    if scope.is_active():
        origin_ips = [o["ip"] for o in scan_origins]
        if origin_ips:
            scope.set_active(scope.active().with_hosts(origin_ips))

    def scan(stage_id, fn, *a, **kw):
        spec = SPEC[stage_id]
        with events.stage(stage_id) as sc:
            utils.stage_header(spec.num, TOTAL_STAGES, spec.title)
            new = record_prov(keep(fn(*a, **kw), stage_id), stage_id)
            st.findings += new
            _emit_findings(new)
            sc.counts["findings"] = len(new)

    def _nmap_direct(*a, **kw):
        utils.warn("nmap: runs DIRECT, not through --proxy (out of scope)")
        if kw.get("naabu"):
            utils.warn("naabu: runs DIRECT, not through --proxy (out of scope)")
        return nmap_scan.nmap_scan(*a, **kw)

    def _san_feedback() -> list[dict]:
        """Probe new in-scope subdomains named in certificate SANs (delta only).

        IP/CIDR targets have no parent domain: names become ``san-lead:`` info
        findings and are never probed.
        """
        if seed_hosts:
            return san_feedback.lead_findings(outdir)
        s = scope.active() if scope.is_active() else None
        names = [n for n, _ip in san_feedback.read_sans(outdir)]
        fresh = san_feedback.domain_candidates(
            names, target, st.subs, (lambda h: s.host_allowed(h)) if s else (lambda h: True))
        if not fresh:
            return []
        live_file = outdir / "live_hosts.txt"
        prior = live_file.read_text() if live_file.exists() else ""
        rows = stages.live_hosts(fresh, outdir, timeout=args.timeout,
                                 threads=args.threads, max_hosts=args.max_hosts)
        if prior:  # live_hosts() rewrites the file with the delta only
            live_file.write_text(prior.rstrip("\n") + "\n" + live_file.read_text())
        st.subs = st.subs + fresh
        st.rows = st.rows + rows
        utils.log(f"SAN feedback: {len(fresh)} new in-scope names, "
                  f"{len([r for r in rows if r['status']])} live")
        return []

    def _nmap_and_san(*a, **kw):
        findings = (_nmap_direct if pcfg else nmap_scan.nmap_scan)(*a, **kw)
        return findings + _san_feedback()

    web_units: list[tuple[str, int, bool]] = []
    svc_ctx: dict = {}

    def _route_nmap_services() -> None:
        """Route nmap-found web ports to vuln/tech/noauth (and later shots).

        Only IPs nmap was allowed to scan (live-row IPs, confirmed origins, the
        seed) that also pass the SSRF and scope guards are used; they are then
        admitted into the active scope so their findings are not dropped.
        """
        services = service_map.read_services(outdir)
        if not services:
            return
        known = {r.get("ip") for r in st.rows if r.get("ip")} | {o["ip"] for o in scan_origins} \
            | set(seed_hosts)
        s = scope.active() if scope.is_active() else None

        def allowed(ip: str) -> bool:
            if not stages._host_allowed(ip) or (s is not None and s.denies_host(ip)):
                return False  # an explicit deny always wins over "nmap scanned it"
            return s is None or s.host_allowed(ip) or ip in known

        svc_ctx.update(services=services, allowed=allowed)
        web_units.extend(service_map.web_endpoints(services, allowed))
        st.web_urls = service_map.web_urls(services, allowed)
        if s is not None and web_units:
            scope.set_active(s.with_hosts(sorted({u[0] for u in web_units})))
        if st.web_urls:
            utils.log(f"service map: {len(st.web_urls)} extra web endpoint(s) from nmap")

    if ok("nmap"):
        scan("nmap", _nmap_and_san,
             target, outdir, st.rows, scan_origins, full=args.nmap_full,
             **({"naabu": True} if ok("ports") else {}))
        live = [r["host"] for r in st.rows if r["status"]] or seed_hosts or [target]
        _route_nmap_services()

    host_cap = min(args.max_hosts, 20)
    if ok("waf"):
        scan("waf", waf_scan.waf_scan,
             target, outdir, hosts=live, max_hosts=host_cap, **pkw)
    if ok("dork"):
        scan("dork", dork_scan.dork_scan, target, outdir)
    if ok("tls"):
        scan("tls", tls_scan.tls_scan,
             target, outdir, hosts=live, max_hosts=host_cap, **pkw)
    if ok("nikto"):
        scan("nikto", nikto_scan.nikto_scan,
             target, outdir, hosts=live, max_hosts=host_cap, **pkw)

    write_summary(outdir, target, st.subs, st.rows, st.cf, st.origins)
    st.summary_written = True

    if ok("vuln"):
        with events.stage("vuln") as sc:
            _hdr("vuln")
            new = record_prov(keep(stages.vuln_scan(
                target, outdir, st.rows, severity=args.nuclei_severity,
                concurrency=args.nuclei_c, timeout=args.nuclei_timeout,
                origins=scan_origins, oast=stage_registry.oast_enabled(args), **pkw,
                **({"fallback_hosts": seed_hosts} if seed_hosts else {}),
                **({"extra_targets": st.web_urls} if st.web_urls else {})), "vuln"), "vuln")
            st.findings += new
            sc.counts["findings"] = len(new)
            report.write_findings_report(outdir, target, st.findings, [], origins=st.origins)

    if ok("content"):
        with events.stage("content") as sc:
            _hdr("content")
            if seed_hosts:
                # Only genuinely-live hosts: never ffuf a whole dead block.
                live_only = [r["host"] for r in st.rows if r["status"]]
                if live_only:
                    st.content = stages.content_discovery_hosts(
                        live_only, outdir, args.wordlist, **pkw)
                else:
                    utils.warn("no live hosts in seed block — skipping content discovery")
            else:
                st.content = stages.content_discovery(
                    target, outdir, args.wordlist, **pkw)
            sc.counts["content"] = len(st.content)

    if ok("api"):
        scan("api", api_endpoints.api_endpoints_scan,
             target, outdir, max_hosts=min(args.max_hosts, 20), **pkw)
    if ok("param"):
        scan("param", param_scan.param_scan,
             target, outdir, args.max_param_urls, **pkw)
    if ok("secret"):
        scan("secret", secret_scan.secret_scan, target, outdir)
    if ok("metis"):
        scan("metis", metis_check.metis_check, target, outdir, live, **pkw)

    if ok("headers"):
        scan("headers", http_headers.security_headers_scan,
             target, outdir, live, **pkw)
    if ok("cors"):
        scan("cors", http_headers.cors_scan, target, outdir, live)
    if ok("tech"):
        scan("tech", tech_scan.tech_scan, target, outdir, live, **pkw,
             **({"extra_urls": st.web_urls} if st.web_urls else {}))
    if ok("headi"):
        scan("headi", headi_scan.headi_scan,
             target, outdir, st.rows, **pkw)
    if ok("noauth"):
        scan("noauth", noauth_scan.noauth_scan, target, outdir, live, **pkw,
             **({"units": web_units} if web_units else {}))
    if ok("shots"):
        scan("shots", screenshot_scan.screenshot_scan, target, outdir, st.rows, **pkw,
             max_hosts=min(args.max_hosts, 20),
             full_page=getattr(args, "shots_full_page", False),
             **({"extra_urls": st.web_urls} if st.web_urls else {}))
    if ok("svcenum"):
        scan("svcenum", svc_enum.svc_enum, target, outdir, **pkw, **svc_ctx,
             checks=getattr(args, "svcenum_checks", None), max_hosts=host_cap)
    if ok("exposure"):
        scan("exposure", exposure_scan.exposure_scan, target, outdir, **pkw)
    if ok("takeover"):
        scan("takeover", takeover_scan.takeover_scan, target, outdir, **pkw)


def _wafw00f_has_socks() -> bool:
    """Best-effort: whether wafw00f's interpreter can import PySocks."""
    import shutil
    import subprocess
    w = shutil.which("wafw00f")
    if not w:
        return True
    try:
        first = Path(w).read_text(errors="replace").splitlines()[0]
    except (OSError, IndexError):
        return True
    if not first.startswith("#!"):
        return True
    interp = first[2:].strip().split()
    try:
        return subprocess.run([*interp, "-c", "import socks"], capture_output=True,
                              timeout=10, env=paths.child_env()).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return True


def render_reports(outdir: Path, target: str, *, subs, rows, cf, origins, findings,
                   content, provenance, skip, duration_s, client=None, engagement=None,
                   prepared_by=None, team=None, out_of_scope=None, evidence_index=None,
                   run_time=None) -> int:
    """Write FINDINGS.md, findings.json, findings.index.json and summary.html.

    Pure local rendering: no network, no tool execution, no tracker/evidence/events
    side effects. Shared by ``_finish`` and ``bounty-run report``. Returns the
    unique finding count.
    """
    m = report.build_metrics(target, subs, rows, cf, origins, findings, content, duration_s, skip)
    n_findings = report.write_findings_report(outdir, target, findings, content, origins=origins, metrics=m)
    meta = narrative_mod.extract_nuclei_narrative(outdir)
    # Optional AI overlay (<outdir>/ai/); absent on ordinary runs.
    ai_narr = narrative_mod.load_overlay(outdir, "narrative.json")
    by_fp = ai_narr.get("by_fp") if ai_narr else None
    by_fp = by_fp if isinstance(by_fp, dict) else {}
    ai_summary = narrative_mod.load_overlay(outdir, "summary.json")
    narrative = {}
    for f in findings:
        fp = finding.fingerprint_of(f.get("template"), f.get("host"), f.get("url"))
        narrative[fp] = narrative_mod.narrative_for(f, meta.get(fp), by_fp.get(fp))
    dashboard.write_run_summary(outdir, target, findings, content, origins,
                                run_time=run_time,
                                target_ip=cf.get("ip"),
                                subdomains=len(subs),
                                live_hosts=len([r for r in rows if r['status']]),
                                cloudflare=cf['cloudflare'],
                                client=client, engagement=engagement,
                                prepared_by=prepared_by, team=team,
                                narrative=narrative,
                                provenance=collections.Counter(provenance.values()),
                                out_of_scope=out_of_scope,
                                evidence_index=evidence_index,
                                stages=[sid for sid in STAGE_IDS if sid not in skip],
                                metrics=m, ai_summary=ai_summary)
    return n_findings


def _finish(args, target: str, outdir: Path, skip: set[str], st: RunState) -> int:
    """Write the final (or partial) report, summary and tracker entries."""
    # a cancel inside the origin stage leaves st.origins unmerged
    st.origins = _merge_origins_by_ip(st.origins)
    subs, rows, cf, origins = st.subs, st.rows, st.cf, st.origins
    findings, content = st.findings, st.content
    if not st.summary_written:  # only on a run cancelled before the summary point
        write_summary(outdir, target, subs, rows, cf, origins)
        st.summary_written = True

    store = evidence.active()
    if store is not None:
        evidence.ingest_nuclei(store, outdir)
        evidence.link_tool_artifacts(store, report.dedupe(findings), outdir)
        store.flush()

    duration_s = time.monotonic() - st.start
    out_of_scope = [{"target": it["value"],
                     "reason": it.get("stage") or it.get("kind") or "out of scope"}
                    for it in scope.log().items()]
    evidence_index = store.index() if store is not None else None
    run_time = time.strftime('%Y-%m-%d %H:%M:%S')
    n_findings = render_reports(
        outdir, target, subs=subs, rows=rows, cf=cf, origins=origins,
        findings=findings, content=content, provenance=st.provenance, skip=skip,
        duration_s=duration_s, client=args.client, engagement=args.engagement,
        prepared_by=args.prepared_by, team=args.team, out_of_scope=out_of_scope,
        evidence_index=evidence_index, run_time=run_time)
    regen.write_state(outdir, {
        "target": target, "subs": subs, "rows": rows, "cf": cf, "origins": origins,
        "findings": findings, "content": content, "provenance": st.provenance,
        "skip": sorted(skip), "duration_s": duration_s,
        "flags_redacted": _redact_flags({k: v for k, v in vars(args).items()
                                         if k != "events"}),
        "client": args.client, "engagement": args.engagement,
        "prepared_by": args.prepared_by, "team": args.team,
        # beyond the contract keys: inputs the renderers read that are not
        # reloadable from disk
        "out_of_scope": out_of_scope, "run_time": run_time,
        "evidence_index": evidence_index,
    })

    print_findings_table(findings)

    if not args.no_track:
        added = ingest_findings(target, findings)
        if added:
            utils.log(f"tracker: {added} new finding(s) recorded")

    if n_findings:
        utils.log(f"{n_findings} unique finding(s) -> {outdir / 'FINDINGS.md'}")
    if cf["cloudflare"]:
        if origins:
            utils.log(f"origin candidates found — check {outdir / 'origin_candidates.txt'} "
                      f"and {outdir / 'origin_deep.txt'}")
        else:
            utils.warn("no origin candidates surfaced — try crt.sh history + Shodan next")

    utils.log(f"results -> {outdir}")
    utils.log(f"  target IP: {cf.get('ip') or 'unresolved'}")
    utils.log(f"  subdomains {len(subs)} | live {len([r for r in rows if r['status']])} "
              f"| findings {n_findings} | content {len(content)}")
    utils.log("done.")
    return 0


def _totals(findings: list[dict]) -> dict:
    """Unique findings counted by severity."""
    totals = dict.fromkeys(SEVERITIES, 0)
    for f in report.dedupe(findings):
        sev = f.get("severity")
        if sev in totals:
            totals[sev] += 1
    return totals


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    # Parsed first: the variable must leave os.environ on every path, and a bad
    # value must stop the run before anything is created.
    try:
        env_headers = httpclient.headers_from_env()
    except ValueError as e:
        print(f"error: invalid {httpclient.HEADERS_ENV_VAR}: {e}",
              file=__import__("sys").stderr)
        return 2
    target_spec = classify_target(args.target)
    target = target_spec.value
    if target_spec.kind == "invalid":
        print("error: invalid target — use a bare domain (e.g. example.com), "
              "an IPv4 address, or an IPv4 CIDR block (IPv6 is not supported)",
              file=__import__("sys").stderr)
        return 2
    seeded = target_spec.kind in ("ip", "cidr")
    if seeded:
        gate = _seed_gate_error(target_spec, args)
        if gate:
            print(f"error: {gate}", file=__import__("sys").stderr)
            return 2

    allow_rules = list(getattr(args, "scope_allow", None) or [])
    if seeded:
        allow_rules.insert(0, target_spec.value)
    try:
        active_scope = scope.from_args(
            target, allow_rules,
            getattr(args, "scope_deny", None), getattr(args, "scope_file", None))
    except re.error as e:
        print(f"error: invalid scope regex: {e}", file=__import__("sys").stderr)
        return 2
    except OSError as e:
        print(f"error: cannot read scope file: {e}", file=__import__("sys").stderr)
        return 2
    if active_scope.denies_host(target):
        print(f"error: target {target} is excluded by a --scope-deny rule",
              file=__import__("sys").stderr)
        return 2
    scope.set_active(active_scope)
    if seeded:  # only after every gate has passed
        stages.set_seed_networks([target_spec.network])

    # Run-level proxy: --proxy wins, BOUNTY_RUN_PROXY is the fallback (the TUI
    # passes it via env so credentials stay out of world-readable argv).
    stderr = __import__("sys").stderr
    try:
        pcfg = proxy.parse(args.proxy) if args.proxy else proxy.from_env()
    except ValueError as e:
        print(f"error: invalid {proxy.ENV_VAR}: {e}", file=stderr)
        scope.reset()
        stages.reset_seed()
        return 2
    # set_secrets replaces the registered set, so this is the one registration.
    utils.set_secrets((*(pcfg.secrets if pcfg is not None else ()),
                       *httpclient.scrubbable(env_headers.values())))
    if pcfg is not None:
        args.proxy = pcfg.url
        if pcfg.kind == "socks5" and not proxy.have_socks():
            print("error: SOCKS5 needs PySocks: pip install 'requests[socks]' "
                  "(Kali: apt install python3-socks)", file=stderr)
            scope.reset()
            stages.reset_seed()
            utils.set_secrets(())
            return 2
        perr = proxy.preflight(pcfg, target)
        if perr:
            print(f"error: proxy preflight failed — {perr}", file=stderr)
            scope.reset()
            stages.reset_seed()
            utils.set_secrets(())
            return 2
    else:
        ambient = proxy.ambient_env()
        if ambient:
            utils.warn(f"{', '.join(ambient)} set in the environment but --proxy is not: "
                       "some tools will honour it and others will not (half-proxied run). "
                       "Use --proxy for a consistent, fail-closed proxied run.")

    # Configure the process-wide HTTP client (no network I/O here) and enforce
    # scope on every request hop (redirects included).
    httpclient.configure(httpclient.HttpConfig.from_args(args, env_headers))
    httpclient.client().add_request_hook(scope.request_hook)

    try:
        if not args.no_banner:
            banner.print_banner()

        outdir = _resolve_outdir(target.replace("/", "_"), args.output_dir, args.interactive)
        outdir.mkdir(parents=True, exist_ok=True)
        skip = set(x.strip() for x in (args.skip or "").split(",") if x.strip())

        if args.events:
            events_path = Path(args.events)
            events_path.parent.mkdir(parents=True, exist_ok=True)
            events.init(events_path)
            flags = _redact_flags({k: v for k, v in vars(args).items() if k != "events"})
            events.write_run_json(target, flags, __version__)
            events.run_start(target, flags, PLANNED_STAGES(args, skip))

        return _run(args, target, outdir, skip, target_spec)
    except Exception:
        if not env_headers:
            raise
        # An uncaught traceback reaches engine.log unscrubbed: print it here,
        # while the secrets are still registered, with the same exit code.
        stderr.write(utils._redact(traceback.format_exc()))
        return 1
    finally:
        httpclient.client().close()
        if env_headers:  # the process-wide client must not keep them past this run
            httpclient.configure(httpclient.HttpConfig())
        evidence.reset()
        scope.reset()
        stages.reset_seed()
        utils.set_secrets(())
        if args.events:
            events.reset()


def _run(args, target: str, outdir: Path, skip: set[str], spec=None) -> int:
    utils.log(f"Bounty Runner v{__version__} — target: {target}")
    utils.log(f"output dir: {outdir}")
    pcfg = proxy.from_args(args)
    if pcfg is not None:
        utils.log(proxy.banner_line(pcfg))
        if pcfg.kind == "socks5" and not _wafw00f_has_socks():
            utils.warn("wafw00f's interpreter lacks PySocks — waf stage may fail under "
                       "SOCKS (apt install python3-socks)")

    st = RunState(target, start=time.monotonic())
    evidence.activate(evidence.EvidenceStore(
        outdir, redact=not args.evidence_unredacted,
        max_body=args.evidence_max_body, enabled=not args.no_evidence,
        secret_headers=httpclient.client().cfg.secret_headers))
    httpclient.client().add_response_hook(evidence.response_hook)
    report_path, summary_path = str(outdir / "FINDINGS.md"), str(outdir / "SUMMARY.md")
    try:
        try:
            _pipeline(args, target, outdir, skip, st, spec=spec)
        except events.RunCancelled:
            # partial report from whatever the finished stages gathered
            _finish(args, target, outdir, skip, st)
            events.run_end("cancelled", _totals(st.findings), report_path, summary_path)
            return 130
        rc = _finish(args, target, outdir, skip, st)
    except BaseException as e:  # incl. Ctrl-C / SystemExit: no partial report
        events.run_end("failed", _totals(st.findings), report_path, summary_path,
                       error=utils._redact(repr(e)))
        raise
    events.run_end("ok", _totals(st.findings), report_path, summary_path)
    return rc
