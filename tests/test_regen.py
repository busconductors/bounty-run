"""run_state.json persistence and `bounty-run report` regeneration."""
import argparse
import json
from types import SimpleNamespace

import pytest

from runner import cli, evidence, scope

FILES = ("FINDINGS.md", "findings.json", "findings.index.json", "clusters.json",
         "summary.html")
FINDING = {"template": "exposed-panel", "host": "a.example.com",
           "url": "https://a.example.com/admin", "severity": "high",
           "name": "Exposed admin panel"}


def _fp():
    return cli.finding.fingerprint_of(FINDING["template"], FINDING["host"], FINDING["url"])


def make_run(outdir, **ns):
    """Run the real _finish over a small fixture run; return the RunState."""
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "nuclei.jsonl").write_text(json.dumps({
        "template-id": FINDING["template"], "host": FINDING["host"],
        "matched-at": FINDING["url"],
        "info": {"description": "Admin console reachable without auth",
                 "reference": ["https://example.com/ref"],
                 "classification": {"cvss-score": 7.5, "cwe-id": ["CWE-306"]}}}) + "\n")
    st = cli.RunState("example.com", subs=["example.com", "a.example.com"],
                      rows=[{"host": "a.example.com", "ip": "203.0.113.10", "status": 200,
                            "server": "nginx", "cloudflare": False}],
                      cf={"target": "example.com", "cloudflare": False, "ip": "203.0.113.9",
                          "evidence": []},
                      findings=[dict(FINDING), {"template": "tls-weak", "host": "a.example.com",
                                                "url": "a.example.com:443", "severity": "low",
                                                "name": "Weak TLS <b>x</b>"}],
                      content=["/admin", "/login"])
    st.provenance[_fp()] = "nuclei"
    scope.log().clear()
    scope.log().record("host", "evil.other.net", "dork")
    evidence.reset()
    store = evidence.EvidenceStore(outdir)
    evidence.activate(store)
    req = SimpleNamespace(method="GET", url=FINDING["url"], headers={}, body=None)
    resp = SimpleNamespace(url=FINDING["url"], status_code=200, headers={},
                           content=b"admin", text="admin")
    store.record(req, resp, finding=FINDING)
    args = argparse.Namespace(client="Acme", engagement="Q4", prepared_by="J. Doe",
                              team="T", no_track=True, proxy="http://u:p@proxy:8080",
                              header=["Authorization: Bearer s3cret"], events=None, **ns)
    assert cli._finish(args, "example.com", outdir, {"nmap"}, st) == 0
    return st


@pytest.fixture
def run_dir(tmp_path):
    try:
        make_run(tmp_path / "run")
        yield tmp_path / "run"
    finally:
        evidence.reset()
        scope.log().clear()


def test_finish_writes_run_state(run_dir):
    state = json.loads((run_dir / "run_state.json").read_text())
    assert state["v"] == 1
    for k in ("target", "subs", "rows", "cf", "origins", "findings", "content",
              "provenance", "skip", "duration_s", "flags_redacted", "client",
              "engagement", "prepared_by", "team"):
        assert k in state, k
    assert state["target"] == "example.com"
    assert state["skip"] == ["nmap"]
    assert state["provenance"] == {_fp(): "nuclei"}
    assert state["client"] == "Acme"
    assert len(state["findings"]) == 2
    assert not (run_dir / "run_state.json.tmp").exists()


def test_run_state_redacts_credentials(run_dir):
    raw = (run_dir / "run_state.json").read_text()
    assert "s3cret" not in raw
    assert "u:p@" not in raw
    assert json.loads(raw)["flags_redacted"]["proxy"] == "http://proxy:8080"


def _snapshot(run_dir):
    return {n: (run_dir / n).read_bytes() for n in FILES}


def test_report_regenerates_byte_identical(run_dir, capsys):
    from runner import regen

    before = _snapshot(run_dir)
    for n in FILES:
        (run_dir / n).unlink()
    assert regen.main([str(run_dir)]) == 0
    assert _snapshot(run_dir) == before


def test_report_needs_no_network_or_tools(run_dir, monkeypatch):
    import socket
    import subprocess

    from runner import regen

    def boom(*a, **k):
        raise AssertionError("network/tool use during regen")

    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    assert regen.main([str(run_dir)]) == 0


def test_report_missing_state_exits_2(tmp_path, capsys):
    from runner import regen

    (tmp_path / "old").mkdir()
    assert regen.main([str(tmp_path / "old")]) == 2
    assert "run predates report regeneration" in capsys.readouterr().err


def test_report_json_output_shape(run_dir, capsys):
    from runner import regen

    assert regen.main([str(run_dir), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert sorted(p.rsplit("/", 1)[-1] for p in out["outputs"]) == sorted(FILES)


def test_report_dispatched_from_entrypoint(run_dir):
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    r = subprocess.run([sys.executable, str(root / "bounty_run.py"), "report",
                        str(run_dir), "--json"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["ok"] is True


def _write_ai(run_dir, name, payload):
    (run_dir / "ai").mkdir(exist_ok=True)
    (run_dir / "ai" / name).write_text(json.dumps(payload))


def test_overlay_applied_and_labelled(run_dir):
    from runner import regen

    _write_ai(run_dir, "narrative.json", {"v": 1, "by_fp": {_fp(): {
        "description": "AI wrote <i>this</i>", "label": "AI suggestion"}}})
    _write_ai(run_dir, "summary.json", {"v": 1, "paragraphs": ["Exec para <b>1</b>", "Exec para 2"]})
    assert regen.main([str(run_dir)]) == 0
    html = (run_dir / "summary.html").read_text()
    assert "AI wrote &lt;i&gt;this&lt;/i&gt;" in html
    assert "Exec para &lt;b&gt;1&lt;/b&gt;" in html and "Exec para 2" in html
    assert "across the in-scope assets" not in html
    assert "AI suggestion" in html
    assert "Admin console reachable without auth" not in html  # replaced by overlay


def test_bad_overlay_version_ignored_with_warning(run_dir, capsys):
    from runner import regen

    before = (run_dir / "summary.html").read_bytes()
    _write_ai(run_dir, "narrative.json", {"v": 99, "by_fp": {_fp(): {"description": "nope"}}})
    _write_ai(run_dir, "summary.json", {"v": 99, "paragraphs": ["nope"]})
    capsys.readouterr()
    assert regen.main([str(run_dir)]) == 0
    captured = capsys.readouterr()
    assert "ignoring" in (captured.out + captured.err).lower()
    assert (run_dir / "summary.html").read_bytes() == before


def test_corrupt_overlay_ignored(run_dir):
    from runner import regen

    before = (run_dir / "summary.html").read_bytes()
    (run_dir / "ai").mkdir()
    (run_dir / "ai" / "narrative.json").write_text("{not json")
    assert regen.main([str(run_dir)]) == 0
    assert (run_dir / "summary.html").read_bytes() == before
