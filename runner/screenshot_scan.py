"""Web screenshot stage (``shots``): one viewport PNG per live web endpoint.

Capture backends, in preference order:
  1. Playwright (optional, lazily imported; never a hard dependency).
  2. ``chromium --headless --screenshot`` (first binary found on PATH).
Neither present -> the stage is reported skipped, never failed.

Every target passes the SSRF/scope guard (``_host_allowed``) before a browser
is pointed at it. Proxy credentials are handed to the browser only; every log
line goes through :func:`_scrub`.

    findings = screenshot_scan(target, outdir, rows, max_hosts=20)
"""
import asyncio
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

from runner import events, evidence, paths, stages, utils
from runner.stages import _host_allowed, _resolve

VIEWPORT = {"width": 1366, "height": 768}
SETTLE_MS = 2000            # wait after the load event before the shot
NAV_TIMEOUT_MS = 30_000
MAX_WORKERS = 4
MB_PER_WORKER = 300         # rough headless-page RSS budget used to clamp workers
CHROMIUM_BINARIES = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable")
SHOT_DIR = "screenshots"


# -- targets -----------------------------------------------------------------
def _port_of(url: str) -> int:
    parts = urlsplit(url)
    return parts.port or (443 if parts.scheme == "https" else 80)


def _name(host: str, port: int) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", f"{host}_{port}")


def build_targets(rows, extra_urls=None, max_hosts: int = 20) -> list[tuple[str, str, int]]:
    """``(url, host, port)`` for live rows plus extra URLs; guarded, deduped, capped."""
    cap = max(0, min(int(max_hosts), 20))
    out: list[tuple[str, str, int]] = []
    seen: set[tuple[str, int]] = set()

    def add(url: str, host: str, ip: str) -> None:
        port = _port_of(url)
        if len(out) >= cap or not host or (host, port) in seen:
            return
        if not _host_allowed(ip or _resolve(host)):
            return
        seen.add((host, port))
        out.append((url, host, port))

    for r in rows or []:
        if not r.get("status") or not r.get("host"):
            continue
        scheme = urlsplit(r.get("url") or "").scheme
        scheme = scheme if scheme in ("http", "https") else "https"
        add(f"{scheme}://{r['host']}/", r["host"], r.get("ip") or "")
    for u in extra_urls or []:
        host = urlsplit(u).hostname or ""
        add(u, host, "")
    return out


# -- proxy -------------------------------------------------------------------
def playwright_proxy(cfg) -> dict | None:
    """Map a ProxyConfig to Playwright's ``{server, username, password}``."""
    if cfg is None:
        return None
    scheme = "socks5" if cfg.scheme == "socks5h" else cfg.scheme
    out = {"server": f"{scheme}://{cfg.hostport}"}
    if cfg.username is not None:
        out["username"] = cfg.username
        out["password"] = cfg.password or ""
    return out


def _scrub(text, cfg) -> str:
    """Remove every form of the proxy credentials from a log string."""
    text = str(text)
    if cfg is not None:
        for secret in cfg.secrets:
            text = text.replace(secret, "***")
    return text


def _proxy_usable(cfg, backend: str) -> str | None:
    """Reason a backend cannot carry ``cfg`` without leaking, else ``None``."""
    if cfg is None:
        return None
    if backend == "playwright":
        if cfg.kind == "socks5" and cfg.username is not None:
            return "proxy: playwright cannot authenticate to a socks5 proxy"
        return None
    if cfg.username is not None:
        return "proxy: chromium --screenshot cannot authenticate to a proxy"
    return None


# -- backends ----------------------------------------------------------------
def _load_playwright():
    """The Playwright async API module, or ``None`` when it is not installed."""
    try:
        from playwright import async_api
    except ImportError:
        return None
    return async_api


def _windows_browser_paths() -> list[str]:
    """WINDOWS-ONLY: standard Chrome and Edge installs, which are not on PATH."""
    roots = [os.environ.get(v, "") for v in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")]
    return [os.path.join(root, *parts)
            for parts in (("Google", "Chrome", "Application", "chrome.exe"),
                          ("Microsoft", "Edge", "Application", "msedge.exe"))
            for root in roots if root]


def _find_chromium() -> str | None:
    for name in CHROMIUM_BINARIES:
        path = shutil.which(name)
        if path:
            return path
    if sys.platform == "win32":  # WINDOWS-ONLY branch
        return next((p for p in _windows_browser_paths() if os.path.isfile(p)), None)
    return None


def _workers() -> int:
    mem = stages._available_ram_mb()
    if mem <= 0:
        return MAX_WORKERS
    n = max(1, min(MAX_WORKERS, mem // MB_PER_WORKER))
    if n < MAX_WORKERS:
        utils.warn(f"  clamping screenshot workers {MAX_WORKERS} -> {n} ({mem} MiB available)")
    return n


async def _shoot_all(pw_mod, targets, shotdir: Path, proxy_cfg, full_page: bool,
                     workers: int) -> dict[tuple[str, int], Path]:
    sem = asyncio.Semaphore(workers)
    done: dict[tuple[str, int], Path] = {}
    launch_kw = {"headless": True}
    pp = playwright_proxy(proxy_cfg)
    if pp:
        launch_kw["proxy"] = pp
    async with pw_mod.async_playwright() as p:
        browser = await p.chromium.launch(**launch_kw)
        try:
            ctx = await browser.new_context(viewport=VIEWPORT, ignore_https_errors=True)

            async def one(url, host, port):
                path = shotdir / f"{_name(host, port)}.png"
                async with sem:
                    page = await ctx.new_page()
                    try:
                        await page.goto(url, wait_until="load", timeout=NAV_TIMEOUT_MS)
                        await page.wait_for_timeout(SETTLE_MS)
                        await page.screenshot(path=str(path), full_page=full_page)
                        done[(host, port)] = path
                    except Exception as e:  # noqa: BLE001 - one bad page must not stop the rest
                        utils.warn(f"  screenshot {host}:{port} failed: "
                                   f"{_scrub(type(e).__name__ + ': ' + str(e)[:160], proxy_cfg)}")
                    finally:
                        await page.close()

            await asyncio.gather(*(one(*t) for t in targets))
            await ctx.close()
        finally:
            await browser.close()
    return done


def _capture_playwright(pw_mod, targets, shotdir, proxy_cfg, full_page):
    return asyncio.run(_shoot_all(pw_mod, targets, shotdir, proxy_cfg, full_page, _workers()))


def _chromium_argv(binary: str, url: str, path: Path, proxy_cfg, full_page: bool) -> list[str]:
    argv = [binary, "--headless", "--disable-gpu", "--hide-scrollbars",
            "--ignore-certificate-errors", f"--window-size={VIEWPORT['width']},{VIEWPORT['height']}",
            f"--virtual-time-budget={SETTLE_MS}", f"--screenshot={path}"]
    # chromium refuses to start as root otherwise; Windows has no geteuid
    if sys.platform != "win32" and os.geteuid() == 0:
        argv.append("--no-sandbox")
    if proxy_cfg is not None:
        argv.append(f"--proxy-server={proxy_cfg.url_nocreds}")
    argv.append(url)
    return argv


def _capture_chromium(binary, targets, shotdir, proxy_cfg, full_page):
    done: dict[tuple[str, int], Path] = {}
    for url, host, port in targets:
        path = shotdir / f"{_name(host, port)}.png"
        try:
            subprocess.run(_chromium_argv(binary, url, path, proxy_cfg, full_page),
                           capture_output=True, timeout=NAV_TIMEOUT_MS // 1000 + 15, check=False)
        except (subprocess.TimeoutExpired, OSError) as e:
            utils.warn(f"  screenshot {host}:{port} failed: {_scrub(type(e).__name__, proxy_cfg)}")
            continue
        if path.exists() and path.stat().st_size > 0:
            done[(host, port)] = path
    return done


# -- stage -------------------------------------------------------------------
def screenshot_scan(target: str, outdir: Path, rows=None, *, max_hosts: int = 20,
                    proxy=None, full_page: bool = False,
                    extra_urls: list[str] | None = None) -> list[dict]:
    """Screenshot live web endpoints; one ``info`` finding per capture."""
    utils.log("web screenshots")
    paths.reset_dll_search_path()  # the browser is not started through child_env
    pw_mod = _load_playwright()
    chromium = _find_chromium()
    if pw_mod is None and chromium is None:
        utils.warn("playwright and chromium not found — skipping screenshots")
        events.mark_skipped("tool missing: playwright or chromium")
        return []

    targets = build_targets(rows, extra_urls, max_hosts)
    if not targets:
        utils.warn("no routable hosts — skipping screenshots")
        return []

    shotdir = Path(outdir) / SHOT_DIR
    shotdir.mkdir(parents=True, exist_ok=True)
    done: dict[tuple[str, int], Path] = {}
    reasons: list[str] = []

    if pw_mod is not None:
        reason = _proxy_usable(proxy, "playwright")
        if reason:
            reasons.append(reason)
        else:
            try:
                done = _capture_playwright(pw_mod, targets, shotdir, proxy, full_page)
            except Exception as e:  # noqa: BLE001 - e.g. browsers not installed
                utils.warn("playwright unusable ("
                           f"{_scrub(type(e).__name__ + ': ' + str(e)[:160], proxy)}) — trying chromium")
    if not done and chromium is not None:
        reason = _proxy_usable(proxy, "chromium")
        if reason:
            reasons.append(reason)
        else:
            done = _capture_chromium(chromium, targets, shotdir, proxy, full_page)
    if not done and reasons and len(reasons) >= (pw_mod is not None) + (chromium is not None):
        utils.warn(f"{reasons[0]} — skipped to avoid a direct leak")
        events.mark_skipped(reasons[0])
        return []

    store = evidence.active()
    findings: list[dict] = []
    for url, host, port in targets:
        path = done.get((host, port))
        if path is None:
            continue
        f = {"severity": "info", "template": f"screenshot:{host}:{port}",
             "name": f"Screenshot: {host}:{port}", "url": url, "host": host,
             "evidence": f"{SHOT_DIR}/{path.name}"}
        if store is not None:
            store.link(f, [path], note="screenshot")
        findings.append(f)
    utils.log(f"screenshots: {len(findings)}/{len(targets)} captured")
    return findings
