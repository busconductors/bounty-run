"""Findings dedupe + report generation."""
import hashlib
import json
import os
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from . import categories, finding
from .metis_check import AUX_EXPLOIT_MAP

# Single source of truth lives in runner.finding; re-exported for callers.
SEVERITY_ORDER = finding.SEVERITY_ORDER


def dedupe(findings: list[dict]) -> list[dict]:
    """Drop duplicate findings (same template on the same host for the same URL)."""
    seen, unique = set(), []
    for f in findings:
        key = (f.get("template"), f.get("host"), f.get("url"))
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


CLUSTERS_VERSION = 1
_ID_SEGMENT = re.compile(
    r"\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)


def _split_url(url: str):
    """urlsplit that also reads schemeless ``host:port/path`` targets as such."""
    return urlsplit(url if "://" in url else "//" + url)


def _cluster_path(url: str) -> str:
    """The URL's path without host or query, numeric/uuid segments collapsed."""
    segments = [s for s in _split_url(url).path.split("/") if s]
    return "/" + "/".join("{id}" if _ID_SEGMENT.fullmatch(s) else s for s in segments)


def _cluster_host(f: dict) -> str:
    """The affected asset: bare lowercased hostname, so ports/schemes don't split it."""
    raw = str(f.get("host") or f.get("url") or "")
    try:
        return _split_url(raw).hostname or raw.lower()
    except ValueError:
        return raw.lower()


def cluster(findings: list[dict]) -> list[dict]:
    """Group findings that likely share a root cause across two or more hosts.

    Two independent groupings: same ``template``, and same ``(category,
    normalised path)``. A finding can therefore sit in more than one cluster;
    groups with identical members are emitted once. ``template`` is ``""`` when
    the members' templates differ. Output does not depend on input order.
    """
    by_template: dict = {}
    by_path: dict = {}
    for f in dedupe(findings):
        template, host, url = (str(f.get(k) or "") for k in ("template", "host", "url"))
        try:
            member = (finding.fingerprint_of(template, host, url), f)
            path = _cluster_path(url)
        except ValueError:  # unparsable URL: nothing stable to key on
            continue
        category = categories.classify(template)
        by_template.setdefault(template, []).append(member)
        if path != "/":  # the site root is shared by every host, not a root cause
            by_path.setdefault((category.key, path), []).append(member)

    out: dict = {}
    groups = [(None, m) for m in by_template.values()]
    groups += [(path, m) for (_, path), m in by_path.items()]
    for path, members in groups:
        hosts = sorted({_cluster_host(f) for _, f in members} - {""})
        if len(hosts) < 2:
            continue
        fps = sorted({fp for fp, _ in members})
        cluster_id = hashlib.sha1("\n".join(fps).encode()).hexdigest()
        if cluster_id in out:  # template groups come first and keep their title
            continue
        templates = {str(f.get("template") or "") for _, f in members}
        template = templates.pop() if len(templates) == 1 else ""
        category = categories.classify(members[0][1].get("template"))
        if path is None:
            names = Counter(str(f.get("name") or template) for _, f in members)
            title = min(names, key=lambda n: (-names[n], n))
        else:
            title = f"{category.label} at {path}"
        worst = min(finding.severity_rank(f.get("severity")) for _, f in members)
        out[cluster_id] = (worst, -len(hosts), title, cluster_id), {
            "cluster_id": cluster_id, "template": template, "category": category.key,
            "title": title, "fps": fps, "hosts": hosts}
    return [c for _, c in sorted(out.values(), key=lambda pair: pair[0])]


def _write_clusters(outdir: Path, findings: list[dict]) -> None:
    """Write clusters.json, atomically."""
    tmp = outdir / "clusters.json.tmp"
    tmp.write_text(json.dumps({"v": CLUSTERS_VERSION, "clusters": cluster(findings)}, indent=2))
    os.replace(tmp, outdir / "clusters.json")


def _metis_module_path(finding: dict) -> str | None:
    """Return the Metis module path for a `metis:<path>` finding, else None."""
    template = finding.get("template") or ""
    if not isinstance(template, str) or not template.startswith("metis:"):
        return None
    return template[len("metis:"):]


def _render_finding_lines(f: dict) -> list[str]:
    """Render one finding's FINDINGS.md block (header + body + blank line)."""
    severity = (f.get("severity") or "unknown").upper()
    lines = [
        f"### [{severity}] {f.get('name') or f.get('template')}",
        f"- URL: {f.get('url')}",
        f"- Template: `{f.get('template')}`",
    ]
    if f.get("evidence"):
        lines.append(f"- Evidence: {f.get('evidence')}")

    module_path = _metis_module_path(f)
    if module_path:
        host = f.get("host") or ""
        lines.append("- Confirm (manual, authorized scope only):")
        lines.append(f"    metis> use {module_path}")
        lines.append(f"    metis> set RHOSTS {host}")
        lines.append("    metis> check")
        exploit = AUX_EXPLOIT_MAP.get(module_path)
        if exploit:
            lines.append(f"    # exploit: {exploit}")
    lines.append("")
    return lines


def build_metrics(target: str, subs: list[str], rows: list[dict], cf: dict,
                  origins: list[dict] | None, findings: list[dict], content: list[str],
                  duration_s: float | None, skip: set[str] | None = None) -> list[tuple[str, str]]:
    """Build the ordered ``(label, value)`` pairs for the executive overview.

    Tallies run over ``report.dedupe(findings)`` so they match the report exactly.
    Category routing is delegated to :mod:`runner.categories`; nuclei findings
    are everything not claimed by a named category, and their severity tally is
    lowercased and emitted in ``SEVERITY_ORDER``.
    """
    findings = dedupe(findings)
    live = [r for r in rows if r.get("status")]
    cf_hosts = [r for r in live if r.get("cloudflare")]

    counts: Counter = Counter()
    sev: Counter = Counter()
    for f in findings:
        cat = categories.classify(f.get("template"))
        if cat is categories.NUCLEI:
            sev[finding.normalize_severity(f.get("severity"))] += 1
        else:
            counts[cat.key] += 1

    def c(key: str) -> str:
        return str(counts.get(key, 0))

    metrics: list[tuple[str, str]] = [
        ("Target", target),
        ("Scan duration", f"{duration_s:.1f}s" if duration_s is not None else "n/a"),
        ("Subdomains", str(len(subs or []))),
        ("Live hosts", str(len(live))),
        ("Cloudflare on target", "yes" if (cf or {}).get("cloudflare") else "no"),
        ("Cloudflare-fronted hosts", str(len(cf_hosts))),
        ("Origin candidates", str(len(origins or []))),
    ]
    for severity in SEVERITY_ORDER:
        if sev.get(severity):
            metrics.append((f"Nuclei findings — {severity}", str(sev[severity])))
    metrics += [
        ("Missing security headers", c("headers_missing")),
        ("Insecure security headers", c("headers_insecure")),
        ("CORS misconfigurations", c("cors")),
        ("Header injection (headi)", c("headi")),
        ("Open ports (nmap)", c("nmap")),
        ("High-value panels (subdomains)", c("panel")),
        ("WAF detections (wafw00f)", c("waf")),
        ("Dork hits (OSINT)", c("dork")),
        ("TLS/SSL issues (sslyze)", c("tls")),
        ("Nikto findings", c("nikto")),
        ("Technologies (whatweb)", c("tech")),
        ("API endpoints (katana)", c("api")),
        ("Secret-exposure", c("secret")),
        ("sqlmap-sqli", c("sqli")),
        ("Metis", c("metis")),
        ("Content discovered", str(len(content or []))),
        ("Total unique findings", str(len(findings))),
        ("Skipped stages", ", ".join(sorted(skip)) if skip else "none"),
    ]
    return metrics


def render_overview(metrics: list[tuple[str, str]]) -> list[str]:
    """Render the ``## Executive Overview`` two-column table from metric pairs."""
    lines = ["## Executive Overview", "", "| Metric | Result |", "| --- | --- |"]
    lines += [f"| {label} | {value} |" for label, value in metrics]
    return lines


def _index_fp(f: dict) -> str | None:
    """A finding's evidence fingerprint; ``None`` if its URL cannot be normalized."""
    try:
        return finding.fingerprint_of(f.get("template"), f.get("host"), f.get("url"))
    except ValueError:
        return None


def _write_findings_index(outdir: Path, findings: list[dict]) -> None:
    """Write fingerprints parallel to findings.json, atomically."""
    tmp = outdir / "findings.index.json.tmp"
    tmp.write_text(json.dumps([_index_fp(f) for f in findings]))
    os.replace(tmp, outdir / "findings.index.json")


def write_findings_report(outdir: Path, target: str, findings: list[dict], content: list[str],
                          origins: list[dict] | None = None, *,
                          metrics: list[tuple[str, str]] | None = None) -> int:
    """Write findings.json (+ index), clusters.json and FINDINGS.md; return count."""
    findings = dedupe(findings)
    findings.sort(key=lambda f: finding.severity_rank(f.get("severity", "unknown")))
    (outdir / "findings.json").write_text(json.dumps(findings, indent=2))
    _write_findings_index(outdir, findings)
    _write_clusters(outdir, findings)

    sev = Counter(f.get("severity", "unknown") for f in findings)
    lines = [f"# Findings — {target}", ""]
    if metrics is not None:
        lines += render_overview(metrics)
        lines.append("")
    if not findings:
        lines.append("_No vulnerabilities found._")
    else:
        lines += ["## Severity", ""]
        for s in ("critical", "high", "medium", "low", "info", "unknown"):
            if sev.get(s):
                lines.append(f"- **{s}**: {sev[s]}")
        lines += ["", "## Vulnerabilities", ""]
        for f in findings:
            lines += _render_finding_lines(f)
    if origins:
        lines += ["", "## Origin candidates (behind Cloudflare)", ""]
        lines += [
            f"- `{o.get('ip', '')}` — HTTP {o.get('status', '')} — via {', '.join(o.get('sources', []))}"
            + (f" — {o['tier']}: {o.get('reason', '')}" if o.get("tier") else "")
            for o in origins
        ]
        lines.append("")
    if content:
        lines += ["## Discovered content", ""]
        lines += [f"- `{p}`" for p in sorted(content)]
    (outdir / "FINDINGS.md").write_text("\n".join(lines))
    return len(findings)
