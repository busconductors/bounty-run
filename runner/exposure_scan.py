"""Exposure stage: detect/validate exposed ``/.git``, ``.env``, source maps, backups.

A 200 is never trusted: SPAs answer 200 + index.html for every unknown path, so
each probe validates the BODY shape (and rejects HTML) before emitting.
"""
from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path
from urllib.parse import urljoin

from . import events, evidence, utils
from .secret_scan import _SCRIPT_SRC_RE, _is_same_origin, _read_live_hosts, scan_text

DUMP_TIMEOUT_S = 300

FETCH_TIMEOUT = 5
MAX_BODY = 1_000_000          # bytes kept from any probe response
MAX_REQS_PER_HOST = 20        # per-host request cap
MAX_MAPS = 5                  # source maps probed per host
MAX_TREE_FILES = 300          # reconstructed-tree files scanned
MAX_FILE_BYTES = 256 * 1024   # bytes scanned per reconstructed file

_BACKUPS = ("/backup.zip", "/backup.tar.gz", "/backup.sql", "/db.sql",
            "/dump.sql", "/site.zip", "/www.zip", "/database.sql")
_HTML_MARK = re.compile(rb"<!doctype|<html|<head|<body|<script", re.IGNORECASE)
_HEAD_RE = re.compile(r"(ref: refs/\S+|[0-9a-f]{40})")
_ENV_LINE = re.compile(r"(?:export\s+)?[A-Z_][A-Z0-9_]*\s*=")
_SQL_MARK = re.compile(rb"^\s*(--|/\*|CREATE |INSERT |DROP |SET )", re.IGNORECASE)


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


# ---- detection ------------------------------------------------------------

def _host_ok(host: str) -> bool:
    from .stages import _host_allowed, _resolve
    return _host_allowed(_resolve(host))


def _fetch(url: str, proxy: str | None = None):
    """GET ``url`` -> (status, content_type, body_bytes) or None on any failure.

    Goes through the shared httpclient (which honors the configured proxy);
    ``proxy`` is accepted for signature symmetry only.
    """
    try:
        from . import httpclient
        r = httpclient.get(url, timeout=(FETCH_TIMEOUT, FETCH_TIMEOUT),
                           allow_redirects=False)
        return r.status_code, r.headers.get("Content-Type", ""), (r.content or b"")[:MAX_BODY]
    except (events.RunCancelled, events.StageSkipped):
        raise
    except Exception:  # noqa: BLE001 - dead target never raises
        return None


def _is_html(ctype: str, body: bytes) -> bool:
    return "html" in (ctype or "").lower() or bool(_HTML_MARK.search(body[:2048]))


def _text(body: bytes) -> str:
    return body.decode("utf-8", errors="replace")


def _valid_git_head(ctype, body) -> bool:
    if _is_html(ctype, body) or len(body) > 512:
        return False
    return bool(_HEAD_RE.fullmatch(_text(body).strip()))


def _valid_git_config(ctype, body) -> bool:
    return (not _is_html(ctype, body)
            and bool(re.search(r"^\s*\[core\]", _text(body), re.MULTILINE)))


def _valid_env(ctype, body) -> bool:
    if _is_html(ctype, body) or b"\0" in body[:1024]:
        return False
    lines = [ln.strip() for ln in _text(body).splitlines()]
    lines = [ln for ln in lines if ln and not ln.startswith("#")]
    if not lines:
        return False
    good = sum(1 for ln in lines if _ENV_LINE.match(ln))
    return good >= 1 and good * 2 >= len(lines)


def _valid_sourcemap(ctype, body) -> bool:
    if _is_html(ctype, body):
        return False
    try:
        d = json.loads(_text(body))
    except ValueError:
        return False
    return (isinstance(d, dict) and "version" in d and "mappings" in d
            and isinstance(d.get("sources"), list))


def _valid_backup(path: str, ctype, body) -> bool:
    if _is_html(ctype, body) or len(body) < 4:
        return False
    if path.endswith(".zip"):
        return body.startswith(b"PK\x03\x04")
    if path.endswith((".tar.gz", ".tgz")):
        return body.startswith(b"\x1f\x8b")
    if path.endswith(".sql"):
        return bool(_SQL_MARK.match(body[:512]))
    return False


def _tree_files(root: Path):
    """Yield (path, rel) working-tree files first, then selected .git metadata.

    Pruned: .git/objects, .git/hooks, .git/logs (noise / compressed blobs).
    Symlinks are never yielded or followed.
    """
    root = Path(root)
    skip_git = {"objects", "hooks", "logs"}
    for phase in ("work", "git"):
        for dirpath, dirs, files in os.walk(root, followlinks=False):
            d = Path(dirpath)
            in_git = d == root / ".git" or (root / ".git") in d.parents
            if d == root:
                dirs[:] = sorted(x for x in dirs if (x == ".git") == (phase == "git"))
            elif in_git:
                dirs[:] = sorted(x for x in dirs if not (d == root / ".git" and x in skip_git))
            else:
                dirs[:] = sorted(dirs)
            if (phase == "git") != in_git:
                continue
            for fn in sorted(files):
                p = d / fn
                if not p.is_symlink():
                    yield p, p.relative_to(root).as_posix()


def _scan_tree(root: Path, source: str) -> list[dict]:
    """scan_text a reconstructed tree, bounded by file count and bytes/file.

    Working-tree files are preferred over .git metadata; the file cap applies
    during the walk. Each finding's name carries the file's tree-relative path.
    """
    found: list[dict] = []
    seen: set[str] = set()
    n = 0
    for p, rel in _tree_files(root):
        if n >= MAX_TREE_FILES:
            break
        try:
            if not p.is_file():
                continue
            with open(p, "rb") as fh:
                data = fh.read(MAX_FILE_BYTES)
        except OSError:
            continue
        n += 1
        for f in scan_text(data.decode("utf-8", errors="replace"), source):
            if f["name"] not in seen:
                seen.add(f["name"])
                f["name"] = f"{f['name']} (in {rel})"
                found.append(f)
    return found


def _emit(host, template, name, url, severity, out):
    f = {"severity": severity, "template": template, "name": name,
         "url": url, "host": host}
    out.append(f)
    evidence.attach(f, url)
    return f


def _add_secrets(host, found, url, out):
    for sf in found:
        sf["host"] = host
        out.append(sf)
        evidence.attach(sf, url)


def _scan_host(host: str, proxy, scratch: Path) -> list[dict]:
    out: list[dict] = []
    budget = [MAX_REQS_PER_HOST]

    def get(url):
        if budget[0] <= 0:
            return None
        budget[0] -= 1
        r = _fetch(url, proxy)
        return r if r and r[0] == 200 else None

    base = home = None
    for scheme in ("https", "http"):
        budget[0] -= 1
        home = _fetch(f"{scheme}://{host}/", proxy)
        if home is not None:
            base = f"{scheme}://{host}"
            break
    if base is None:
        return out
    home_html = _text(home[2]) if home[0] == 200 and _is_html(home[1], home[2]) else ""

    # .git
    head = get(base + "/.git/HEAD")
    cfg = None
    git_ok = bool(head and _valid_git_head(head[1], head[2]))
    if not git_ok:
        cfg = get(base + "/.git/config")
        git_ok = bool(cfg and _valid_git_config(cfg[1], cfg[2]))
    if git_ok:
        git_url = base + "/.git/"
        secrets: list[dict] = []
        tree = reconstruct_git(git_url, scratch / re.sub(r"[^A-Za-z0-9._-]", "_", host),
                               proxy=proxy)
        if tree is not None:
            try:
                secrets = _scan_tree(tree, git_url)
            finally:
                shutil.rmtree(tree, ignore_errors=True)
            sev = "critical" if secrets else "medium"
            name = "Exposed .git repository (reconstructed)"
        else:
            sev, name = "low", "Exposed .git repository (detected, not reconstructed)"
        _emit(host, "exposure:git", name, git_url + "HEAD", sev, out)
        _add_secrets(host, secrets, git_url, out)

    # .env
    env = get(base + "/.env")
    if env and _valid_env(env[1], env[2]):
        secrets = scan_text(_text(env[2]), base + "/.env")
        _emit(host, "exposure:env", "Exposed .env file", base + "/.env",
              "high" if secrets else "medium", out)
        _add_secrets(host, secrets, base + "/.env", out)

    # source maps referenced by same-origin scripts
    maps = 0
    seen: set[str] = set()
    for src in _SCRIPT_SRC_RE.findall(home_html):
        if maps >= MAX_MAPS or budget[0] <= 0:
            break
        if not _is_same_origin(src, host):
            continue
        url = urljoin(base + "/", src).split("?", 1)[0] + ".map"
        if url in seen:
            continue
        seen.add(url)
        maps += 1
        r = get(url)
        if r and _valid_sourcemap(r[1], r[2]):
            secrets = scan_text(_text(r[2]), url)
            _emit(host, "exposure:sourcemap", "Exposed JavaScript source map", url,
                  "high" if secrets else "low", out)
            _add_secrets(host, secrets, url, out)

    # backups
    for path in _BACKUPS:
        r = get(base + path)
        if r and _valid_backup(path, r[1], r[2]):
            _emit(host, "exposure:backup", f"Exposed backup file ({path})",
                  base + path, "medium", out)
    return out


def exposure_scan(target: str, outdir: Path, proxy=None) -> list[dict]:
    """Probe each live host for exposed sensitive files; emit only validated hits."""
    utils.log("exposure scan (.git/.env/source maps/backups)")
    live = Path(outdir) / "live_hosts.txt"
    if not live.exists():
        utils.warn(f"{live} missing - skipping exposure scan")
        return []
    hosts = [h for h in _read_live_hosts(live) if _host_ok(h)]
    scratch = Path(outdir) / "exposure_tmp"
    findings: list[dict] = []
    stage = events.current_stage() or "exposure"
    try:
        for i, host in enumerate(hosts):
            try:
                findings.extend(_scan_host(host, proxy, scratch))
            except (events.RunCancelled, events.StageSkipped):
                raise
            except Exception as e:  # noqa: BLE001 - one bad host never kills the stage
                utils.warn(f"exposure: {host}: {e}")
            events.progress(stage, i + 1, len(hosts))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    utils.log(f"exposure scan: {len(findings)} finding(s) across {len(hosts)} host(s)")
    return findings
