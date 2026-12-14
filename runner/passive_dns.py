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
from pathlib import Path

from . import proxy as proxymod
from . import utils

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
                fh.write('header = "%s"\n' % header.replace("\\", "\\\\").replace('"', '\\"'))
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
