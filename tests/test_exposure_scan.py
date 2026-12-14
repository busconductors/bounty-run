from pathlib import Path

from runner import exposure_scan, introspect


def _fake_have(present):
    return lambda tool: tool in present


def test_reconstruct_git_absent_tool_returns_none(tmp_path, monkeypatch):
    monkeypatch.setattr(exposure_scan.utils, "have", _fake_have({"git"}))
    called = []
    monkeypatch.setattr(exposure_scan.utils, "run", lambda *a, **k: called.append(a))
    assert exposure_scan.reconstruct_git("http://x/", tmp_path / "d") is None
    assert not called


def test_reconstruct_git_absent_git_returns_none(tmp_path, monkeypatch):
    monkeypatch.setattr(exposure_scan.utils, "have", _fake_have({"git-dumper"}))
    assert exposure_scan.reconstruct_git("http://x/", tmp_path / "d") is None


def test_reconstruct_git_invokes_argv_list_and_returns_tree(tmp_path, monkeypatch):
    monkeypatch.setattr(exposure_scan.utils, "have", _fake_have({"git", "git-dumper"}))
    seen = {}

    def fake_run(cmd, **kw):
        if cmd[0] == "git":
            return "a" * 40 + "\n"
        seen["cmd"], seen["kw"] = cmd, kw
        Path(cmd[2]).mkdir(parents=True, exist_ok=True)
        (Path(cmd[2]) / ".git").mkdir()
        (Path(cmd[2]) / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        return ""

    monkeypatch.setattr(exposure_scan.utils, "run", fake_run)
    dest = tmp_path / "scratch" / "d"
    got = exposure_scan.reconstruct_git("http://x/.git/", dest, proxy="http://p:8080")
    assert got == dest
    assert isinstance(seen["cmd"], list)
    assert seen["cmd"][:3] == ["git-dumper", "http://x/.git/", str(dest)]
    assert "--proxy" in seen["cmd"] and "http://p:8080" in seen["cmd"]


def test_reconstruct_git_failure_returns_none(tmp_path, monkeypatch):
    monkeypatch.setattr(exposure_scan.utils, "have", _fake_have({"git", "git-dumper"}))

    def boom(*a, **k):
        raise RuntimeError("dump failed")

    monkeypatch.setattr(exposure_scan.utils, "run", boom)
    assert exposure_scan.reconstruct_git("http://x/", tmp_path / "d") is None


def test_reconstruct_git_object_budget_exceeded_returns_none(tmp_path, monkeypatch):
    monkeypatch.setattr(exposure_scan.utils, "have", _fake_have({"git", "git-dumper"}))

    def fake_run(cmd, **kw):
        obj = Path(cmd[2]) / ".git" / "objects" / "ab"
        obj.mkdir(parents=True)
        (Path(cmd[2]) / ".git" / "HEAD").write_text("ref: x\n")
        for i in range(5):
            (obj / str(i)).write_text("x")
        return ""

    monkeypatch.setattr(exposure_scan.utils, "run", fake_run)
    assert exposure_scan.reconstruct_git("http://x/", tmp_path / "d", max_objects=3) is None


def test_git_dumper_toolspec_optional_pipx():
    spec = next(t for t in introspect.TOOLS if t.name == "git-dumper")
    assert spec.optional and spec.required_by == ("exposure",)
    assert spec.install_methods == (("pipx", "git-dumper"),)


def test_reconstruct_git_silent_failure_cleans_up(tmp_path, monkeypatch):
    # utils.run returns "" (does not raise) on non-zero exit / timeout
    monkeypatch.setattr(exposure_scan.utils, "have", _fake_have({"git", "git-dumper"}))

    def fake_run(cmd, **kw):
        (Path(cmd[2]) / ".git").mkdir(parents=True)
        return ""

    monkeypatch.setattr(exposure_scan.utils, "run", fake_run)
    dest = tmp_path / "d"
    assert exposure_scan.reconstruct_git("http://x/", dest) is None
    assert not dest.exists()


def test_reconstruct_git_no_sha_cleans_up(tmp_path, monkeypatch):
    monkeypatch.setattr(exposure_scan.utils, "have", _fake_have({"git", "git-dumper"}))

    def fake_run(cmd, **kw):
        if cmd[0] == "git":
            return ""
        (Path(cmd[2]) / ".git").mkdir(parents=True)
        (Path(cmd[2]) / ".git" / "HEAD").write_text("ref: x\n")
        return ""

    monkeypatch.setattr(exposure_scan.utils, "run", fake_run)
    dest = tmp_path / "d"
    assert exposure_scan.reconstruct_git("http://x/", dest) is None
    assert not dest.exists()


def test_reconstruct_git_cancel_propagates_and_cleans(tmp_path, monkeypatch):
    import pytest
    from runner import events
    monkeypatch.setattr(exposure_scan.utils, "have", _fake_have({"git", "git-dumper"}))

    def fake_run(cmd, **kw):
        Path(cmd[2]).mkdir(parents=True)
        raise events.RunCancelled()

    monkeypatch.setattr(exposure_scan.utils, "run", fake_run)
    dest = tmp_path / "d"
    with pytest.raises(events.RunCancelled):
        exposure_scan.reconstruct_git("http://x/", dest)
    assert not dest.exists()


def test_reconstruct_git_rejects_non_http_url(tmp_path, monkeypatch):
    monkeypatch.setattr(exposure_scan.utils, "have", _fake_have({"git", "git-dumper"}))
    monkeypatch.setattr(exposure_scan.utils, "run", lambda *a, **k: 1 / 0)
    assert exposure_scan.reconstruct_git("--upload-pack=x", tmp_path / "d") is None


# ---- Task 8: detect / validate / emit ------------------------------------

import json

HTML = b"<!doctype html><html><head></head><body><div id=app></div></body></html>"
AWS = "AKIA" + "ABCDEFGHIJKLMNOP"  # 16 chars


def _setup(tmp_path, monkeypatch, routes, default=None):
    """routes: {path: (status, ctype, body_bytes)}; unknown -> default or 404."""
    (tmp_path / "live_hosts.txt").write_text("app.example.com\t200\n")
    monkeypatch.setattr(exposure_scan, "_host_ok", lambda h: True)

    def fake_fetch(url, proxy=None):
        path = url.split("app.example.com", 1)[1] or "/"
        if path in routes:
            return routes[path]
        return default or (404, "text/html", b"nope")

    monkeypatch.setattr(exposure_scan, "_fetch", fake_fetch)
    monkeypatch.setattr(exposure_scan, "reconstruct_git", lambda *a, **k: None)


def test_real_git_head_emits_exposure(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch,
           {"/.git/HEAD": (200, "text/plain", b"ref: refs/heads/main\n")})
    fs = exposure_scan.exposure_scan("example.com", tmp_path)
    git = [f for f in fs if f["template"] == "exposure:git"]
    assert len(git) == 1
    assert git[0]["severity"] == "low"  # detected, not reconstructed
    assert git[0]["host"] == "app.example.com"


def test_spa_200_html_emits_nothing(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch, {}, default=(200, "text/html; charset=utf-8", HTML))
    assert exposure_scan.exposure_scan("example.com", tmp_path) == []


def test_spa_html_with_wrong_ctype_still_rejected(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch, {}, default=(200, "text/plain", HTML))
    assert exposure_scan.exposure_scan("example.com", tmp_path) == []


def test_spa_with_script_and_sourcemap_html_rejected(tmp_path, monkeypatch):
    home = b"<html><script src='/app.js'></script></html>"
    _setup(tmp_path, monkeypatch, {"/": (200, "text/html", home)},
           default=(200, "text/html", HTML))
    assert exposure_scan.exposure_scan("example.com", tmp_path) == []


def test_env_with_secret(tmp_path, monkeypatch):
    body = f"APP=prod\nAWS_KEY={AWS}\n".encode()
    _setup(tmp_path, monkeypatch, {"/.env": (200, "text/plain", body)})
    fs = exposure_scan.exposure_scan("example.com", tmp_path)
    env = [f for f in fs if f["template"] == "exposure:env"]
    assert len(env) == 1 and env[0]["severity"] in ("critical", "high")
    assert any(f["template"] == "secret-exposure" for f in fs)


def test_env_without_secret_medium(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch, {"/.env": (200, "text/plain", b"A=1\nB=two\n")})
    fs = exposure_scan.exposure_scan("example.com", tmp_path)
    assert [(f["template"], f["severity"]) for f in fs] == [("exposure:env", "medium")]


def test_sourcemap_valid_and_html_rejected(tmp_path, monkeypatch):
    home = b"<html><script src='/app.js'></script></html>"
    sm = json.dumps({"version": 3, "sources": ["a.ts"], "mappings": "AAAA"}).encode()
    _setup(tmp_path, monkeypatch, {"/": (200, "text/html", home),
                                   "/app.js.map": (200, "application/json", sm)})
    fs = exposure_scan.exposure_scan("example.com", tmp_path)
    assert [f["template"] for f in fs] == ["exposure:sourcemap"]


def test_backup_magic_bytes(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch,
           {"/backup.zip": (200, "application/zip", b"PK\x03\x04" + b"\0" * 50),
            "/backup.tar.gz": (200, "text/html", HTML)})
    fs = exposure_scan.exposure_scan("example.com", tmp_path)
    assert [f["template"] for f in fs] == ["exposure:backup"]


def test_git_reconstructed_secret_is_critical(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch,
           {"/.git/HEAD": (200, "text/plain", b"ref: refs/heads/main\n")})

    def fake_recon(url, dest, *a, **k):
        dest.mkdir(parents=True)
        (dest / "cfg.py").write_text(f"KEY='{AWS}'")
        return dest

    monkeypatch.setattr(exposure_scan, "reconstruct_git", fake_recon)
    fs = exposure_scan.exposure_scan("example.com", tmp_path)
    git = [f for f in fs if f["template"] == "exposure:git"]
    assert git[0]["severity"] == "critical"
    assert any(f["template"] == "secret-exposure" for f in fs)


def _spy(monkeypatch):
    seen = []
    monkeypatch.setattr(exposure_scan, "scan_text",
                        lambda t, s: seen.append(t) or [])
    return seen


def test_reconstructed_scan_file_count_bounded(tmp_path, monkeypatch):
    (tmp_path / "t").mkdir()
    for i in range(exposure_scan.MAX_TREE_FILES + 5):
        (tmp_path / "t" / f"f{i}.txt").write_text("x")
    seen = _spy(monkeypatch)
    exposure_scan._scan_tree(tmp_path / "t", "http://x/.git/")
    assert len(seen) == exposure_scan.MAX_TREE_FILES


def test_reconstructed_scan_per_file_cap(tmp_path, monkeypatch):
    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "a_big.txt").write_text("y" * (exposure_scan.MAX_FILE_BYTES * 2))
    seen = _spy(monkeypatch)
    exposure_scan._scan_tree(tmp_path / "t", "http://x/.git/")
    assert max(len(t) for t in seen) == exposure_scan.MAX_FILE_BYTES


def test_scan_tree_skips_symlink_outside_tree(tmp_path, monkeypatch):
    outside = tmp_path / "outside.txt"
    outside.write_text("OUTSIDE_SECRET")
    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "real.txt").write_text("inside")
    (tmp_path / "t" / "link.txt").symlink_to(outside)
    seen = _spy(monkeypatch)
    exposure_scan._scan_tree(tmp_path / "t", "http://x/.git/")
    assert seen == ["inside"]


def test_scan_tree_skips_git_objects_hooks_logs(tmp_path, monkeypatch):
    t = tmp_path / "t"
    for d in (".git/objects/ab", ".git/hooks", ".git/logs"):
        (t / d).mkdir(parents=True)
        (t / d / "f").write_text("SKIPME")
    (t / ".git" / "config").write_text("CFG")
    (t / "src.py").write_text("SRC")
    seen = _spy(monkeypatch)
    exposure_scan._scan_tree(t, "http://x/.git/")
    assert seen == ["SRC", "CFG"]  # working tree first, then .git metadata


def test_scan_tree_finding_carries_path(tmp_path):
    t = tmp_path / "t"
    (t / "app").mkdir(parents=True)
    (t / "app" / "cfg.py").write_text(f"K='{AWS}'")
    fs = exposure_scan._scan_tree(t, "http://x/.git/")
    assert fs and "app/cfg.py" in fs[0]["name"]


def test_env_rejects_minified_js_like_line():
    assert not exposure_scan._valid_env("text/plain", b"a=1;b=2")


def test_scratch_cleaned_on_success_and_failure(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch,
           {"/.git/HEAD": (200, "text/plain", b"ref: refs/heads/main\n")})

    def recon(url, dest, *a, **k):
        dest.mkdir(parents=True)
        (dest / "x").write_text("1")
        return dest

    monkeypatch.setattr(exposure_scan, "reconstruct_git", recon)
    exposure_scan.exposure_scan("example.com", tmp_path)
    assert not (tmp_path / "exposure_tmp").exists()

    def boom(*a, **k):
        raise exposure_scan.events.RunCancelled()

    monkeypatch.setattr(exposure_scan, "reconstruct_git", boom)
    try:
        exposure_scan.exposure_scan("example.com", tmp_path)
    except exposure_scan.events.RunCancelled:
        pass
    assert not (tmp_path / "exposure_tmp").exists()


def test_dead_host_no_raise(tmp_path, monkeypatch):
    (tmp_path / "live_hosts.txt").write_text("a.example.com\n")
    monkeypatch.setattr(exposure_scan, "_host_ok", lambda h: True)
    monkeypatch.setattr(exposure_scan, "_fetch", lambda *a, **k: None)
    assert exposure_scan.exposure_scan("example.com", tmp_path) == []
    assert exposure_scan.exposure_scan("example.com", tmp_path / "missing") == []
