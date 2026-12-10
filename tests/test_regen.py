"""run_state.json persistence and `bounty-run report` regeneration."""
import argparse
import json
from types import SimpleNamespace

import pytest

from runner import cli, evidence, scope

FILES = ("FINDINGS.md", "findings.json", "findings.index.json", "summary.html")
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
