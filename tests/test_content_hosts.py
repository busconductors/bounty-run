from pathlib import Path

from runner import stages

WL = "wl.txt"


def test_content_hosts_aggregates_per_host(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(stages, "_ffuf_host",
                        lambda h, *a, **k: seen.append(k.get("tag")) or [f"{h}:/admin"])
    out = stages.content_discovery_hosts(["10.0.0.1", "10.0.0.2"], tmp_path, WL)
    assert set(out) == {"10.0.0.1:/admin", "10.0.0.2:/admin"}
    assert seen == [True, True]
    assert "10.0.0.1:/admin" in (tmp_path / "content_discovery.txt").read_text()


def test_domain_content_unchanged(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(stages, "_ffuf_host", lambda h, *a, **k: calls.append(h) or [])
    stages.content_discovery("a.com", tmp_path, WL)
    assert calls == ["a.com"]


def test_ffuf_host_tags_paths(monkeypatch, tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("admin\n")
    monkeypatch.setattr(stages.utils, "have", lambda t: True)
    monkeypatch.setattr(stages.utils, "run", lambda *a, **k: "admin\n")
    assert stages._ffuf_host("10.0.0.1", str(wl), tag=True) == ["10.0.0.1:admin"]
    assert stages._ffuf_host("10.0.0.1", str(wl)) == ["admin"]


def test_bailout_writes_no_file_and_warns_once(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(stages, "_ffuf_host", lambda h, *a, **k: calls.append(h))
    assert stages.content_discovery("a.com", tmp_path, WL) == []
    assert stages.content_discovery_hosts(["10.0.0.1", "10.0.0.2"], tmp_path, WL) == []
    assert calls == ["a.com", "10.0.0.1"]
    assert not (tmp_path / "content_discovery.txt").exists()
