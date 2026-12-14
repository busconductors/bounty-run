"""Exposure stage helpers: reconstruct an exposed ``/.git/`` via optional git-dumper."""
from __future__ import annotations

import shutil
from pathlib import Path

from . import utils

DUMP_TIMEOUT_S = 300


def _object_count(tree: Path) -> int:
    objs = tree / ".git" / "objects"
    if not objs.is_dir():
        return 0
    return sum(1 for p in objs.rglob("*") if p.is_file())


def reconstruct_git(base_url: str, dest: Path, max_objects: int = 2000, *,
                    proxy: str | None = None) -> Path | None:
    """Dump an exposed git repo at ``base_url`` into ``dest`` with git-dumper.

    Returns ``dest`` on success, ``None`` when git-dumper or git is absent, the
    dump fails, or it exceeds ``max_objects`` (partial tree is removed). Never
    raises. git-dumper writes only into ``dest``; the caller must pass a
    scratch dir under the run's outdir.
    """
    if not (utils.have("git-dumper") and utils.have("git")):
        return None
    dest = Path(dest)
    cmd = ["git-dumper", base_url, str(dest), "-j", "4", "-t", "10", "-r", "1"]
    if proxy:
        cmd += ["--proxy", proxy]
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        utils.run(cmd, timeout=DUMP_TIMEOUT_S)
        if not dest.is_dir() or _object_count(dest) > max_objects:
            shutil.rmtree(dest, ignore_errors=True)
            return None
    except Exception:  # noqa: BLE001 - optional tool: any failure degrades to None
        shutil.rmtree(dest, ignore_errors=True)
        return None
    return dest
