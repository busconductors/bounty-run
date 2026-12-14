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
        seen["cmd"], seen["kw"] = cmd, kw
        Path(cmd[2]).mkdir(parents=True, exist_ok=True)
        (Path(cmd[2]) / ".git").mkdir()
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
        for i in range(5):
            (obj / str(i)).write_text("x")
        return ""

    monkeypatch.setattr(exposure_scan.utils, "run", fake_run)
    assert exposure_scan.reconstruct_git("http://x/", tmp_path / "d", max_objects=3) is None


def test_git_dumper_toolspec_optional_pipx():
    spec = next(t for t in introspect.TOOLS if t.name == "git-dumper")
    assert spec.optional and spec.required_by == ("exposure",)
    assert spec.install_methods == (("pipx", "git-dumper"),)
