"""Compare two runs of the same target by finding fingerprint.

``bounty-run diff <runA> <runB>`` joins the runs' ``findings.json`` (with
``findings.index.json`` when present, else fingerprints computed from the rows)
and buckets the result into new / resolved / persisting / severity_changed.
Tracker ``first_seen``/``last_seen`` are attached when the tracker DB has the row.
"""
from __future__ import annotations

import json
import re
import sqlite3
import sys
from pathlib import Path

from . import finding, paths, tracker


class DiffError(Exception):
    """A run directory cannot be compared (unreadable, or targets differ)."""


def _load(run_dir: Path) -> list[tuple[str, dict]]:
    """Return ``[(fingerprint, row)]`` for a run, de-duplicated by fingerprint."""
    try:
        rows = json.loads((run_dir / "findings.json").read_text())
    except (OSError, ValueError) as e:
        raise DiffError(f"{run_dir}: cannot read findings.json ({e})") from e
    if not isinstance(rows, list):
        raise DiffError(f"{run_dir}: findings.json is not a list")
    try:
        index = json.loads((run_dir / "findings.index.json").read_text())
    except (OSError, ValueError):
        index = None
    if not isinstance(index, list) or len(index) != len(rows):
        index = [None] * len(rows)  # legacy run: compute from the rows
    out: dict[str, dict] = {}
    for fp, row in zip(index, rows):
        if not isinstance(row, dict):
            continue
        if not fp:
            try:
                fp = finding.fingerprint_of(row.get("template"), row.get("host"),
                                            row.get("url"))
            except ValueError:
                continue
        out.setdefault(fp, row)
    return list(out.items())


def _target_of(run_dir: Path) -> str | None:
    """The run's target from run_state.json, else the FINDINGS.md heading."""
    try:
        t = json.loads((run_dir / "run_state.json").read_text()).get("target")
        if isinstance(t, str) and t:
            return t
    except (OSError, ValueError, AttributeError):
        pass
    try:
        head = (run_dir / "FINDINGS.md").read_text(errors="replace").splitlines()[0]
    except (OSError, IndexError):
        return None
    m = re.match(r"#\s*Findings\s*[—-]\s*(.+?)\s*$", head)
    return m.group(1) if m else None


def _tracker_seen(db: Path | None, target: str | None) -> dict[str, tuple[str, str]]:
    """fingerprint -> (first_seen, last_seen); read-only, empty on any problem."""
    p = Path(db) if db else (tracker.DEFAULT_DB or paths.data_root() / "tracker.db")
    if not target or not p.is_file():
        return {}
    try:
        conn = sqlite3.connect(f"{p.resolve().as_uri()}?mode=ro", uri=True)
        try:
            rows = conn.execute(
                "SELECT f.fingerprint, f.first_seen, f.last_seen FROM findings f "
                "JOIN targets t ON t.id = f.target_id "
                "WHERE t.domain = ? AND f.fingerprint IS NOT NULL", (target,)).fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return {}
    return {fp: (fs, ls) for fp, fs, ls in rows}


def diff_runs(run_a, run_b, *, force: bool = False, tracker_db=None) -> dict:
    run_a, run_b = Path(run_a), Path(run_b)
    ta, tb = _target_of(run_a), _target_of(run_b)
    if ta and tb and ta != tb and not force:
        msg = f"runs are for different targets ({ta} vs {tb}); pass --force to compare anyway"
        raise DiffError(msg)
    a, b = dict(_load(run_a)), dict(_load(run_b))
    seen = _tracker_seen(tracker_db, tb or ta)

    def entry(fp, row, **extra):
        e = {"fingerprint": fp, "severity": row.get("severity"),
             "template": row.get("template"), "name": row.get("name"),
             "url": row.get("url"), "host": row.get("host"), **extra}
        if fp in seen:
            e["first_seen"], e["last_seen"] = seen[fp]
        return e

    result = {"target_a": ta, "target_b": tb,
              "new": [], "resolved": [], "persisting": [], "severity_changed": []}
    for fp, row in b.items():
        if fp not in a:
            result["new"].append(entry(fp, row))
            continue
        old = finding.normalize_severity(a[fp].get("severity"))
        new = finding.normalize_severity(row.get("severity"))
        if old != new:
            result["severity_changed"].append(
                entry(fp, row, old_severity=a[fp].get("severity"),
                      new_severity=row.get("severity")))
        else:
            result["persisting"].append(entry(fp, row))
    for fp, row in a.items():
        if fp not in b:
            result["resolved"].append(entry(fp, row))
    for bucket in ("new", "resolved", "persisting", "severity_changed"):
        result[bucket].sort(key=lambda e: (finding.severity_rank(e.get("severity") or "unknown"),
                                           e["fingerprint"]))
    return result


def _table(d: dict) -> str:
    lines = []
    for bucket, label in (("new", "NEW"), ("resolved", "RESOLVED"),
                          ("persisting", "PERSISTING"),
                          ("severity_changed", "SEVERITY CHANGED")):
        items = d[bucket]
        lines.append(f"{label} ({len(items)})")
        for e in items:
            sev = e["severity"] or "unknown"
            if bucket == "severity_changed":
                sev = f"{e['old_severity']}->{e['new_severity']}"
            seen = f"  [{e['first_seen']} .. {e['last_seen']}]" if "first_seen" in e else ""
            lines.append(f"  {e['fingerprint']}  {sev:<14} {e['template'] or ''}  "
                         f"{e['url'] or ''}{seen}")
        lines.append("")
    return "\n".join(lines).rstrip()


def main(argv=None) -> int:
    import argparse

    ap = argparse.ArgumentParser(
        prog="bounty-run diff",
        description="Compare two runs of one target by finding fingerprint.")
    ap.add_argument("run_a", help="the older run directory")
    ap.add_argument("run_b", help="the newer run directory")
    ap.add_argument("--json", action="store_true",
                    help="print {new, resolved, persisting, severity_changed} as JSON")
    ap.add_argument("--force", action="store_true",
                    help="compare even when the runs are for different targets")
    ap.add_argument("--tracker-db", default=None, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    try:
        d = diff_runs(args.run_a, args.run_b, force=args.force, tracker_db=args.tracker_db)
    except DiffError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(json.dumps(d) if args.json else _table(d))
    return 0
