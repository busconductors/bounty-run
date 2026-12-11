"""Tests for runner/screenshot_scan.py. No browser is launched, no network is used."""
import types
from pathlib import Path

import pytest

from runner import events, evidence
from runner import proxy as proxymod
from runner import screenshot_scan as ss


@pytest.fixture(autouse=True)
def _public(monkeypatch):
    monkeypatch.setattr(ss, "_host_allowed", lambda ip: True)
    monkeypatch.setattr(ss, "_resolve", lambda h: "93.184.216.34")
    monkeypatch.setattr(ss.stages, "_available_ram_mb", lambda: 0)


def _rows(n):
    return [{"host": f"h{i}.example.com", "ip": "93.184.216.34", "url": f"https://h{i}.example.com/", "status": 200}
            for i in range(n)]


def _fake_pw(record):
    """A fake playwright.async_api whose pages write a PNG stub."""
    class Page:
        async def goto(self, url, **kw): record["goto"].append((url, kw))
        async def wait_for_timeout(self, ms): record["wait"].append(ms)
        async def screenshot(self, path, full_page):
            Path(path).write_bytes(b"\x89PNG")
            record["full"].append(full_page)
        async def close(self): pass
    class Ctx:
        async def new_page(self): return Page()
        async def close(self): pass
    class Browser:
        async def new_context(self, **kw):
            record["ctx"] = kw
            return Ctx()
        async def close(self): pass
    class Chromium:
        async def launch(self, **kw):
            record["launch"] = kw
            return Browser()
    class P:
        chromium = Chromium()
    class CM:
        async def __aenter__(self): return P()
        async def __aexit__(self, *a): return False
    return types.SimpleNamespace(async_playwright=lambda: CM())


def _rec():
    return {"goto": [], "wait": [], "full": []}


def test_playwright_capture_writes_png_and_finding(tmp_path, monkeypatch):
    rec = _rec()
    monkeypatch.setattr(ss, "_load_playwright", lambda: _fake_pw(rec))
    monkeypatch.setattr(ss, "_find_chromium", lambda: None)
    out = ss.screenshot_scan("example.com", tmp_path, _rows(1))
    assert (tmp_path / "screenshots" / "h0.example.com_443.png").exists()
    assert len(out) == 1 and out[0]["severity"] == "info"
    assert out[0]["template"] == "screenshot:h0.example.com:443"
    assert rec["ctx"]["ignore_https_errors"] is True
    assert rec["ctx"]["viewport"] == {"width": 1366, "height": 768}
    assert rec["goto"][0][1]["wait_until"] == "load" and rec["wait"] == [2000]
    assert rec["full"] == [False]


def test_full_page_flag(tmp_path, monkeypatch):
    rec = _rec()
    monkeypatch.setattr(ss, "_load_playwright", lambda: _fake_pw(rec))
    ss.screenshot_scan("example.com", tmp_path, _rows(1), full_page=True)
    assert rec["full"] == [True]


def test_playwright_absent_falls_back_to_chromium(tmp_path, monkeypatch):
    monkeypatch.setattr(ss, "_load_playwright", lambda: None)
    monkeypatch.setattr(ss.shutil, "which", lambda n: "/usr/bin/chromium" if n == "chromium" else None)
    calls = []

    def fake_run(argv, **kw):
        calls.append(argv)
        shot = [a for a in argv if a.startswith("--screenshot=")][0].split("=", 1)[1]
        Path(shot).write_bytes(b"\x89PNG")
        return types.SimpleNamespace(returncode=0)
    monkeypatch.setattr(ss.subprocess, "run", fake_run)
    out = ss.screenshot_scan("example.com", tmp_path, _rows(2))
    assert len(out) == 2 and calls[0][0] == "/usr/bin/chromium"
    assert "--headless" in calls[0] and "--ignore-certificate-errors" in calls[0]
    assert "--window-size=1366,768" in calls[0]


def test_playwright_launch_failure_falls_back(tmp_path, monkeypatch):
    class Boom:
        def async_playwright(self): raise RuntimeError("browsers not installed")
    monkeypatch.setattr(ss, "_load_playwright", lambda: Boom())
    monkeypatch.setattr(ss, "_find_chromium", lambda: "/usr/bin/chromium")
    monkeypatch.setattr(ss, "_capture_chromium",
                        lambda b, t, d, p, f: {(h, po): d / "x.png" for _, h, po in t})
    (tmp_path / "screenshots").mkdir()
    (tmp_path / "screenshots" / "x.png").write_bytes(b"\x89PNG")
    assert len(ss.screenshot_scan("example.com", tmp_path, _rows(1))) == 1


def test_neither_backend_marks_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(ss, "_load_playwright", lambda: None)
    monkeypatch.setattr(ss.shutil, "which", lambda n: None)
    reasons = []
    monkeypatch.setattr(events, "mark_skipped", reasons.append)
    assert ss.screenshot_scan("example.com", tmp_path, _rows(1)) == []
    assert reasons and "playwright or chromium" in reasons[0]


def test_cap_is_min_of_max_hosts_and_20():
    assert len(ss.build_targets(_rows(50), max_hosts=1000)) == 20
    assert len(ss.build_targets(_rows(50), max_hosts=3)) == 3


def test_extra_urls_appended_deduped_and_guarded(monkeypatch):
    t = ss.build_targets(_rows(1), ["http://1.2.3.4:8080/", "http://1.2.3.4:8080/", "https://h0.example.com/"])
    assert [(h, p) for _, h, p in t] == [("h0.example.com", 443), ("1.2.3.4", 8080)]
    monkeypatch.setattr(ss, "_host_allowed", lambda ip: False)
    assert ss.build_targets(_rows(2), ["http://10.0.0.1:81/"]) == []


def test_dead_rows_ignored():
    assert ss.build_targets([{"host": "a.example.com", "status": 0}]) == []


def test_proxy_mapping():
    cfg = proxymod.parse("http://alice:s3cr%40t@proxy.local:3128")
    assert ss.playwright_proxy(cfg) == {"server": "http://proxy.local:3128",
                                        "username": "alice", "password": "s3cr@t"}
    assert ss.playwright_proxy(proxymod.parse("socks5h://p:1080")) == {"server": "socks5://p:1080"}
    assert ss.playwright_proxy(None) is None


def test_proxy_passed_to_launch_and_never_logged(tmp_path, monkeypatch, capsys):
    rec = _rec()
    monkeypatch.setattr(ss, "_load_playwright", lambda: _fake_pw(rec))
    cfg = proxymod.parse("http://alice:hunter2@proxy.local:3128")
    ss.screenshot_scan("example.com", tmp_path, _rows(1), proxy=cfg)
    assert rec["launch"]["proxy"]["password"] == "hunter2"
    cap = capsys.readouterr()
    assert "hunter2" not in cap.out + cap.err


def test_page_error_is_scrubbed_in_logs(tmp_path, monkeypatch, capsys):
    cfg = proxymod.parse("http://alice:hunter2@proxy.local:3128")

    class BadPage:
        async def goto(self, url, **kw): raise RuntimeError("407 for alice:hunter2")
        async def close(self): pass

    class Ctx:
        async def new_page(self): return BadPage()
        async def close(self): pass
    import asyncio

    class Browser:
        async def new_context(self, **kw): return Ctx()
        async def close(self): pass

    class Chromium:
        async def launch(self, **kw): return Browser()
    class CM:
        async def __aenter__(self): return types.SimpleNamespace(chromium=Chromium())
        async def __aexit__(self, *a): return False
    fake2 = types.SimpleNamespace(async_playwright=lambda: CM())
    done = asyncio.run(ss._shoot_all(fake2, [("https://a/", "a", 443)], tmp_path, cfg, False, 1))
    assert done == {}
    cap = capsys.readouterr()
    assert "hunter2" not in cap.out + cap.err and "failed" in cap.out + cap.err


def test_chromium_fallback_refuses_authenticated_proxy(tmp_path, monkeypatch):
    monkeypatch.setattr(ss, "_load_playwright", lambda: None)
    monkeypatch.setattr(ss, "_find_chromium", lambda: "/usr/bin/chromium")
    ran = []
    monkeypatch.setattr(ss.subprocess, "run", lambda *a, **k: ran.append(a))
    reasons = []
    monkeypatch.setattr(events, "mark_skipped", reasons.append)
    cfg = proxymod.parse("http://alice:hunter2@proxy.local:3128")
    assert ss.screenshot_scan("example.com", tmp_path, _rows(1), proxy=cfg) == []
    assert not ran and reasons and "hunter2" not in reasons[0]


def test_chromium_argv_uses_credential_free_proxy(tmp_path):
    cfg = proxymod.parse("http://proxy.local:3128")
    argv = ss._chromium_argv("/c", "https://a/", tmp_path / "a.png", cfg, False)
    assert "--proxy-server=http://proxy.local:3128" in argv


def test_workers_clamped_by_ram(monkeypatch):
    monkeypatch.setattr(ss.stages, "_available_ram_mb", lambda: 700)
    assert ss._workers() == 2
    monkeypatch.setattr(ss.stages, "_available_ram_mb", lambda: 100)
    assert ss._workers() == 1
    monkeypatch.setattr(ss.stages, "_available_ram_mb", lambda: 0)
    assert ss._workers() == 4


def test_evidence_link_called(tmp_path, monkeypatch):
    monkeypatch.setattr(ss, "_load_playwright", lambda: _fake_pw(_rec()))
    store = evidence.EvidenceStore(tmp_path)
    evidence.activate(store)
    try:
        out = ss.screenshot_scan("example.com", tmp_path, _rows(1))
        idx = store.index()
    finally:
        evidence.reset()
    import json
    fp = evidence.finding_fp(out[0])
    meta = json.loads((tmp_path / "evidence" / fp / "1" / "meta.json").read_text())
    assert idx[fp] and meta["artifacts"] == ["screenshots/h0.example.com_443.png"]


def test_windows_finds_chrome_or_edge_off_path(tmp_path, monkeypatch):
    edge = tmp_path / "Microsoft" / "Edge" / "Application" / "msedge.exe"
    edge.parent.mkdir(parents=True)
    edge.write_text("")
    monkeypatch.setattr(ss.shutil, "which", lambda name: None)
    for var in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
        monkeypatch.setenv(var, str(tmp_path))
    monkeypatch.setattr(ss.sys, "platform", "linux")
    assert ss._find_chromium() is None
    monkeypatch.setattr(ss.sys, "platform", "win32")
    assert ss._find_chromium() == str(edge)


def test_chromium_argv_on_windows_does_not_need_geteuid(tmp_path, monkeypatch):
    monkeypatch.setattr(ss.sys, "platform", "win32")
    monkeypatch.delattr(ss.os, "geteuid")
    argv = ss._chromium_argv("chrome.exe", "https://a.com/", tmp_path / "a.png", None, False)
    assert "--no-sandbox" not in argv
