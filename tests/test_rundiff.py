"""bounty-run diff: compare two runs by fingerprint."""
import json

import pytest

from runner import finding, rundiff, tracker


def _f(template, severity, url, host="a.com"):
    return {"severity": severity, "template": template, "name": template,
            "url": url, "host": host, "evidence": ""}


def _fp(f):
    return finding.fingerprint_of(f["template"], f["host"], f["url"])


def _run(path, target, rows, index=True):
    path.mkdir(parents=True, exist_ok=True)
    (path / "findings.json").write_text(json.dumps(rows))
    if index:
        (path / "findings.index.json").write_text(json.dumps([_fp(r) for r in rows]))
    (path / "run_state.json").write_text(json.dumps({"v": 1, "target": target}))
    return path


@pytest.fixture
def runs(tmp_path):
    keep = _f("keep", "low", "https://a.com/keep")
    chg_old = _f("chg", "low", "https://a.com/chg")
    chg_new = _f("chg", "high", "https://a.com/chg")
    gone = _f("gone", "medium", "https://a.com/gone")
    fresh = _f("fresh", "critical", "https://a.com/fresh")
    a = _run(tmp_path / "a", "a.com", [keep, chg_old, gone])
    b = _run(tmp_path / "b", "a.com", [keep, chg_new, fresh])
    return a, b, {"keep": keep, "gone": gone, "fresh": fresh}


def test_buckets(runs):
    a, b, f = runs
    d = rundiff.diff_runs(a, b)
    assert [e["fingerprint"] for e in d["new"]] == [_fp(f["fresh"])]
    assert [e["fingerprint"] for e in d["resolved"]] == [_fp(f["gone"])]
    assert [e["fingerprint"] for e in d["persisting"]] == [_fp(f["keep"])]
    (sc,) = d["severity_changed"]
    assert (sc["old_severity"], sc["new_severity"]) == ("low", "high")
    assert sc["template"] == "chg"


def test_target_mismatch_refused_unless_force(runs, tmp_path):
    a, _, _ = runs
    c = _run(tmp_path / "c", "other.com", [])
    with pytest.raises(rundiff.DiffError, match="other.com"):
        rundiff.diff_runs(a, c)
    assert rundiff.diff_runs(a, c, force=True)["resolved"]


def test_cli_mismatch_exit_code(runs, tmp_path, capsys):
    a, _, _ = runs
    c = _run(tmp_path / "c", "other.com", [])
    assert rundiff.main([str(a), str(c)]) == 2
    assert "differ" in capsys.readouterr().err
    assert rundiff.main([str(a), str(c), "--force"]) == 0


def test_legacy_run_without_index(tmp_path):
    x = _f("x", "low", "https://a.com/x")
    a = _run(tmp_path / "a", "a.com", [x], index=False)
    b = _run(tmp_path / "b", "a.com", [x], index=True)
    d = rundiff.diff_runs(a, b)
    assert len(d["persisting"]) == 1 and not d["new"] and not d["resolved"]


def test_tracker_first_last_seen(runs, tmp_path):
    a, b, f = runs
    db = tmp_path / "tracker.db"
    conn = tracker.get_db(db)
    tid = tracker._resolve_target_id(conn, "a.com")
    conn.execute("INSERT INTO findings (target_id, title, severity, url, fingerprint, "
                 "first_seen, last_seen) VALUES (?,?,?,?,?,?,?)",
                 (tid, "keep", "low", "u", _fp(f["keep"]), "2026-01-01", "2026-02-02"))
    conn.commit()
    conn.close()
    d = rundiff.diff_runs(a, b, tracker_db=db)
    (p,) = d["persisting"]
    assert (p["first_seen"], p["last_seen"]) == ("2026-01-01", "2026-02-02")
    assert "first_seen" not in d["new"][0]


def test_missing_tracker_db_is_ignored_and_not_created(runs, tmp_path):
    a, b, _ = runs
    db = tmp_path / "nope" / "tracker.db"
    d = rundiff.diff_runs(a, b, tracker_db=db)
    assert "first_seen" not in d["persisting"][0]
    assert not db.exists()


def test_cli_json_and_table(runs, tmp_path, capsys):
    a, b, _ = runs
    db = str(tmp_path / "none.db")
    assert rundiff.main([str(a), str(b), "--json", "--tracker-db", db]) == 0
    out = json.loads(capsys.readouterr().out)
    assert set(out) >= {"new", "resolved", "persisting", "severity_changed"}
    assert rundiff.main([str(a), str(b), "--tracker-db", db]) == 0
    assert "fresh" in capsys.readouterr().out


def test_missing_findings_file(tmp_path):
    assert rundiff.main([str(tmp_path), str(tmp_path)]) == 2
