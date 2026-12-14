"""Exposure stage helpers: reconstruct an exposed ``/.git/`` via optional git-dumper."""
from __future__ import annotations

import shutil
from pathlib import Path

import re

from . import events, utils

DUMP_TIMEOUT_S = 300


def _object_count(tree: Path) -> int:
    objs = tree / ".git" / "objects"
    if not objs.is_dir():
        return 0
    return sum(1 for p in objs.rglob("*") if p.is_file())


def reconstruct_git(base_url: str, dest: Path, max_objects: int = 2000, *,
                    proxy: str | None = None) -> Path | None:
    """Dump an exposed git repo at ``base_url`` into ``dest`` with git-dumper.

    Returns ``dest`` only on positive evidence of a usable repo (``.git/HEAD``
    present and ``git rev-parse HEAD`` yields a SHA). Returns ``None`` when
    git-dumper or git is absent, the URL is not http(s), the dump fails or
    times out (``utils.run`` does not raise for those), or it exceeds
    ``max_objects``. The object budget is checked only AFTER the dump; time and
    disk are bounded by the 300s timeout, not a hard pre-budget.

    ``dest`` must be a caller-owned scratch dir (under the run's outdir); it
    WILL be rmtree'd on any failure. RunCancelled/StageSkipped propagate after
    cleanup.
    """
    if not (utils.have("git-dumper") and utils.have("git")):
        return None
    if not base_url.startswith(("http://", "https://")):
        utils.log(f"exposure: refusing non-http(s) git url {base_url[:60]!r}")
        return None
    dest = Path(dest)
    cmd = ["git-dumper", base_url, str(dest), "-j", "4", "-t", "10", "-r", "1"]
    if proxy:
        cmd += ["--proxy", proxy]
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        utils.run(cmd, timeout=DUMP_TIMEOUT_S)
        ok = (dest / ".git" / "HEAD").is_file() and _object_count(dest) <= max_objects
        if ok:
            sha = utils.run(["git", "-C", str(dest), "rev-parse", "HEAD"], timeout=30)
            ok = bool(re.fullmatch(r"[0-9a-f]{40,64}", (sha or "").strip()))
        if not ok:
            shutil.rmtree(dest, ignore_errors=True)
            return None
    except (events.RunCancelled, events.StageSkipped):
        shutil.rmtree(dest, ignore_errors=True)
        raise
    except Exception:  # noqa: BLE001 - optional tool: any failure degrades to None
        shutil.rmtree(dest, ignore_errors=True)
        return None
    return dest
