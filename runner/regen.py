"""Persisted run state and report regeneration.

``_finish`` saves everything the report writers consume to ``run_state.json``;
``bounty-run report <run-dir>`` loads it and re-renders the report files with
no network access and no tool execution.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

STATE_NAME = "run_state.json"
STATE_VERSION = 1


def _plain(value):
    """Reduce *value* to JSON types so a reload renders identically."""
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        return sorted((_plain(v) for v in value), key=str)
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


def write_state(outdir: Path, state: dict) -> Path:
    """Atomically write ``run_state.json`` (tmp file in the same dir + rename)."""
    from . import utils

    outdir = Path(outdir)
    payload = {"v": STATE_VERSION, **_plain(state)}
    text = utils._redact(json.dumps(payload, indent=2))
    tmp = outdir / (STATE_NAME + ".tmp")
    tmp.write_text(text)
    os.replace(tmp, outdir / STATE_NAME)
    return outdir / STATE_NAME


OUTPUT_NAMES = ("FINDINGS.md", "findings.json", "findings.index.json", "clusters.json",
                "summary.html")


def load_state(run_dir: Path) -> dict | None:
    """Return the parsed state, or None when absent, unreadable or of unknown version."""
    try:
        state = json.loads((Path(run_dir) / STATE_NAME).read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(state, dict) or state.get("v") != STATE_VERSION:
        return None
    return state


def regenerate(run_dir: Path, state: dict) -> list[Path]:
    """Re-render the report files from *state*; local disk only."""
    # Deferred: cli pulls in the whole engine, which the writers do not need to import early.
    from .cli import render_reports

    run_dir = Path(run_dir)
    render_reports(
        run_dir, state["target"], subs=state["subs"], rows=state["rows"],
        cf=state["cf"], origins=state["origins"], findings=state["findings"],
        content=state["content"], provenance=state["provenance"],
        skip=set(state["skip"]), duration_s=state["duration_s"],
        client=state.get("client"), engagement=state.get("engagement"),
        prepared_by=state.get("prepared_by"), team=state.get("team"),
        out_of_scope=state.get("out_of_scope"),
        evidence_index=state.get("evidence_index"), run_time=state.get("run_time"))
    return [run_dir / n for n in OUTPUT_NAMES]


def main(argv=None) -> int:
    import argparse
    import sys

    ap = argparse.ArgumentParser(
        prog="bounty-run report",
        description="Rebuild FINDINGS.md, findings.json, findings.index.json, "
                    "clusters.json and summary.html from a run directory (no network, no tools).")
    ap.add_argument("run_dir", help="a bounty-run output directory")
    ap.add_argument("--json", action="store_true", help='print {"ok":true,"outputs":[...]}')
    args = ap.parse_args(argv)
    run_dir = Path(args.run_dir)
    state = load_state(run_dir)
    if state is None:
        print(f"error: {run_dir}: run predates report regeneration "
              f"(no usable {STATE_NAME})", file=sys.stderr)
        return 2
    outputs = regenerate(run_dir, state)
    if args.json:
        print(json.dumps({"ok": True, "outputs": [str(p) for p in outputs]}))
    else:
        for p in outputs:
            print(p)
    return 0
