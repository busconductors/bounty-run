"""Passive / historical DNS fan-out for origin discovery.

Each provider yields historical A-record IPs for the target; results are
merged into ``{ip: ["pdns:<provider>", ...]}`` for the origin classifier (the
classifier, not this module, decides what is a real origin).

Providers: Mnemonic PDNS and DNSDumpster (keyless, always tried); VirusTotal
and SecurityTrails (keyed, tried only when ``keys`` carries
``"virustotal"`` / ``"securitytrails"``). Keys are never placed in argv, URLs
or logs: they travel in a 0600 curl config file (``-K <path>``) that is
deleted straight after the request. A provider failure is swallowed.
"""
import ipaddress
import json
import os
import re
import tempfile
import time
from pathlib import Path

from . import ipintel, utils
from . import proxy as proxymod

_CURL = ["curl", "-sS", "-g", "--connect-timeout", "10", "--max-time", "30"]
_DD_URL = "https://dnsdumpster.com/"
_DD_IP = re.compile(r'<td class="col-md-3">\s*(\d{1,3}(?:\.\d{1,3}){3})')


def _global_ip(value) -> str:
    """Normalised IP string if ``value`` is a global address, else ''."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
        return str(ip) if ip.is_global else ""
    except ValueError:
        return ""


def _proxy_args(proxy) -> list[str]:
    return (proxy.args_for("curl") or []) if proxy is not None else []


def _fetch(url: str, proxy, header: str | None = None, text: bool = False):
    """GET ``url``; parsed JSON (or raw text when ``text``). Raises on failure.

    ``header`` ("Name: value", may carry a key) goes through a private curl
    config file so it never reaches argv, the command log or events.
    """
    if header and re.search(r"[\x00-\x1f\x7f]", header):
        raise ValueError("control character in header")  # no curl-config injection
    cfg = None
    args = [*_CURL, *_proxy_args(proxy)]
    try:
        if header:
            fd, cfg = tempfile.mkstemp(prefix="pdns-", suffix=".cfg")
            with os.fdopen(fd, "w") as fh:  # mkstemp creates the file 0600
                safe = header.replace("\\", "\\\\").replace('"', '\\"')
                fh.write(f'header = "{safe}"\n')
            args += ["-K", cfg]
        body = utils.run([*args, url], timeout=40, **proxymod.run_kw(proxy))
    finally:
        if cfg:
            try:
                os.unlink(cfg)
            except OSError:
                pass
    return body if text else json.loads(body)


def _dnsdumpster_html(tgt: str, proxy) -> str:
    """Scrape DNSDumpster (CSRF cookie + form POST). Raises on failure."""
    fd, jar = tempfile.mkstemp(prefix="pdns-", suffix=".jar")
    os.close(fd)
    try:
        page = utils.run([*_CURL, *_proxy_args(proxy), "-c", jar, _DD_URL],
                         timeout=40, **proxymod.run_kw(proxy))
        m = re.search(r"csrfmiddlewaretoken['\"]?\s+value=['\"]([^'\"]+)", page)
        if not m:
            raise ValueError("no csrf token")
        return utils.run([*_CURL, *_proxy_args(proxy), "-b", jar, "-e", _DD_URL,
                          "--data-urlencode", f"csrfmiddlewaretoken={m.group(1)}",
                          "--data-urlencode", f"targetip={tgt}",
                          "--data-urlencode", "user=free", _DD_URL],
                         timeout=40, **proxymod.run_kw(proxy))
    finally:
        try:
            os.unlink(jar)
        except OSError:
            pass


def _mnemonic(tgt, proxy, key):
    data = _fetch(f"https://api.mnemonic.no/pdns/v3/{tgt}?limit=500", proxy)
    rows = data.get("data") if isinstance(data, dict) else None
    return [r.get("answer") for r in rows or []
            if isinstance(r, dict) and str(r.get("rrtype", "")).lower() == "a"]


def _dnsdumpster(tgt, proxy, key):
    return _DD_IP.findall(_dnsdumpster_html(tgt, proxy) or "")


def _virustotal(tgt, proxy, key):
    data = _fetch(f"https://www.virustotal.com/api/v3/domains/{tgt}/resolutions?limit=40",
                  proxy, header=f"x-apikey: {key}")
    rows = data.get("data") if isinstance(data, dict) else None
    return [((r.get("attributes") or {}).get("ip_address"))
            for r in rows or [] if isinstance(r, dict)]


def _securitytrails(tgt, proxy, key):
    data = _fetch(f"https://api.securitytrails.com/v1/history/{tgt}/dns/a",
                  proxy, header=f"APIKEY: {key}")
    rows = data.get("records") if isinstance(data, dict) else None
    return [v.get("ip") for r in rows or [] if isinstance(r, dict)
            for v in r.get("values") or [] if isinstance(v, dict)]


# (name, fn, key name or None for keyless)
_PROVIDERS = (
    ("mnemonic", _mnemonic, None),
    ("dnsdumpster", _dnsdumpster, None),
    ("virustotal", _virustotal, "virustotal"),
    ("securitytrails", _securitytrails, "securitytrails"),
)


def passive_dns_candidates(target: str, outdir: Path, proxy=None,
                           keys: dict[str, str] | None = None) -> dict[str, list[str]]:
    """Historical A-record IPs for ``target`` as ``{ip: ["pdns:<provider>"]}``.

    Never raises; ``{}`` when every provider fails or yields nothing. Keyed
    providers are skipped unless ``keys`` holds their key.
    """
    # outdir is unused here; kept for generator-interface parity.
    tgt = target.strip().lower()
    keys = keys or {}
    out: dict[str, list[str]] = {}
    try:
        for name, fn, key_name in _PROVIDERS:
            key = keys.get(key_name) if key_name else None
            if key and re.search(r"[\x00-\x1f\x7f]", key):
                key = None  # malformed key: treat as absent
            if key_name and not key:
                utils.log(f"  pdns/{name}: skipped, no key")
                continue
            try:
                ips = {ip for ip in map(_global_ip, fn(tgt, proxy, key) or []) if ip}
            except Exception:  # noqa: BLE001 - a dead provider must not abort the rest
                utils.log(f"  pdns/{name}: unavailable")
                continue
            utils.log(f"  pdns/{name}: {len(ips)} IP(s)")
            for ip in sorted(ips):
                out.setdefault(ip, []).append(f"pdns:{name}")
    except Exception:  # noqa: BLE001
        return {}
    return out


# --------------------------------------------------------------------------
# kaeferjaeger SNI dataset: per-cloud-provider dumps of "ip:port -- [SANs]"
# scraped from TLS handshakes. Keyless. Files are large (tens to hundreds of
# MB), so they are cached under ipintel.cache_dir()/kaeferjaeger with a TTL and
# grepped as a stream. Live-verified 2026-12-14 (HTTP 200, line format below).
# If the host moves, update _KJ_BASE / _KJ_FILES only.
_KJ_BASE = "https://kaeferjaeger.gay/sni-ip-ranges"
_KJ_FILES = {  # local cache name -> path under _KJ_BASE
    "amazon.txt": "amazon/ipv4_merged_sni.txt",
    "digitalocean.txt": "digitalocean/ipv4_merged_sni.txt",
    "google.txt": "google/ipv4_merged_sni.txt",
    "microsoft.txt": "microsoft/ipv4_merged_sni.txt",
    "oracle.txt": "oracle/ipv4_merged_sni.txt",
}
_KJ_TTL = 7 * 86400  # the dataset is regenerated roughly weekly
_KJ_MAX_TIME = 300             # per-file curl --max-time (seconds)
_KJ_MAX_BYTES = 600 * 1024 * 1024  # per-file curl --max-filesize cap
_KJ_FAIL_RETRY = 6 * 3600      # a failed refresh is not retried for this long
_KJ_LINE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?\s+--\s+\[(.*)\]\s*$")


def _kj_download(url: str, dest: Path, proxy) -> None:
    """Stream ``url`` to ``dest`` atomically (unique temp file, then rename)."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmpname = tempfile.mkstemp(prefix=dest.name + ".", suffix=".part", dir=dest.parent)
    os.close(fd)
    tmp = Path(tmpname)
    try:
        utils.run([*_CURL, "-f", "--max-time", str(_KJ_MAX_TIME),
                   "--max-filesize", str(_KJ_MAX_BYTES), *_proxy_args(proxy),
                   "-o", str(tmp), url], timeout=_KJ_MAX_TIME + 20, **proxymod.run_kw(proxy))
        if tmp.stat().st_size == 0:
            raise OSError("empty download")
        os.replace(tmp, dest)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def _kj_grep(path: Path, tgt: str, out: dict) -> None:
    dot = "." + tgt
    with open(path, errors="replace") as fh:
        for line in fh:
            if tgt not in line.lower():  # cheap pre-filter; files are huge
                continue
            m = _KJ_LINE.match(line.strip())
            ip = _global_ip(m.group(1)) if m else ""
            if not ip:
                continue
            for san in m.group(2).split():
                s = san.lower()
                bare = s[2:] if s.startswith("*.") else s
                if bare == tgt or bare.endswith(dot):
                    hint = f"sni:{s}"
                    if hint not in out.setdefault(ip, []):
                        out[ip].append(hint)


def _age(path: Path) -> float:
    """Seconds since ``path`` was modified; infinity if absent."""
    try:
        return time.time() - path.stat().st_mtime
    except OSError:
        return float("inf")


def kaeferjaeger_candidates(target: str, outdir: Path, proxy=None,
                            refresh: bool = True) -> dict[str, list[str]]:
    """IPs whose TLS cert SANs cover ``target``, as ``{ip: ["sni:<san>"]}``.

    Refreshes stale/missing provider files best-effort; a stale copy is still
    used when the refresh fails (and a failure is remembered for
    ``_KJ_FAIL_RETRY``). ``refresh=False`` is cached-only: nothing is
    downloaded. Never raises; ``{}`` when offline with no cache.
    """
    tgt = (target or "").strip().lower().rstrip(".")
    if not tgt:
        return {}
    out: dict[str, list[str]] = {}
    try:
        kdir = ipintel.cache_dir() / "kaeferjaeger"
        for name, rel in _KJ_FILES.items():
            path = kdir / name
            marker = path.with_name(name + ".failed")
            if refresh and not (_age(path) < _KJ_TTL or _age(marker) < _KJ_FAIL_RETRY):
                try:
                    _kj_download(f"{_KJ_BASE}/{rel}", path, proxy)
                except Exception:  # noqa: BLE001 - offline: fall back to any cached copy
                    utils.log(f"  kaeferjaeger/{name}: refresh failed")
                    try:
                        marker.parent.mkdir(parents=True, exist_ok=True)
                        marker.touch()
                    except OSError:
                        pass
            if path.is_file():
                try:
                    _kj_grep(path, tgt, out)
                except OSError:
                    continue
        for ip in out:
            out[ip].sort()
    except Exception:  # noqa: BLE001
        return {}
    utils.log(f"  kaeferjaeger: {len(out)} IP(s)")
    return out
