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
