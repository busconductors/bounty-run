import json

from runner import takeover_scan as ts

S3_BODY = b"<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>"


def _write(outdir, name, recs):
    (outdir / name).write_text("\n".join(json.dumps(r) for r in recs) + "\n")


def _setup(monkeypatch, fetch=None, dig=None, have=True):
    monkeypatch.setattr(ts, "_host_ok", lambda h: True)
    monkeypatch.setattr(ts, "_fetch", fetch or (lambda url, proxy=None: None))
    monkeypatch.setattr(ts.utils, "have", lambda t: have)
    monkeypatch.setattr(ts.utils, "run", dig or (lambda cmd, **k: ""))


def test_flavor1_body_match_emits(tmp_path, monkeypatch):
    _write(tmp_path, "subs_resolved.jsonl",
           [{"host": "assets.example.com", "cname": ["bkt.s3.amazonaws.com"], "a": ["1.2.3.4"]}])

    def fetch(url, proxy=None):
        if url.startswith("https://assets.example.com"):
            return 404, "application/xml", S3_BODY
        return None  # random sibling does not resolve

    _setup(monkeypatch, fetch=fetch)
    out = ts.takeover_scan("example.com", tmp_path)
    assert len(out) == 1
    assert out[0]["template"] == "takeover:s3"
    assert out[0]["severity"] == "high" and out[0]["host"] == "assets.example.com"


def test_flavor1_normal_page_no_finding(tmp_path, monkeypatch):
    _write(tmp_path, "subs_resolved.jsonl",
           [{"host": "pages.example.com", "cname": ["org.github.io"], "a": ["1.2.3.4"]}])
    _setup(monkeypatch, fetch=lambda url, proxy=None: (200, "text/html", b"<html>Welcome</html>"))
    assert ts.takeover_scan("example.com", tmp_path) == []


def test_flavor1_wildcard_sibling_suppresses(tmp_path, monkeypatch):
    _write(tmp_path, "subs_resolved.jsonl",
           [{"host": "assets.example.com", "cname": ["bkt.s3.amazonaws.com"]}])
    _setup(monkeypatch, fetch=lambda url, proxy=None: (404, "text/xml", S3_BODY))
    assert ts.takeover_scan("example.com", tmp_path) == []


def test_flavor1_body_without_provider_cname_no_finding(tmp_path, monkeypatch):
    _write(tmp_path, "subs_resolved.jsonl",
           [{"host": "a.example.com", "cname": ["lb.internal.example.net"]}])
    _setup(monkeypatch, fetch=lambda url, proxy=None: (404, "text/xml", S3_BODY))
    assert ts.takeover_scan("example.com", tmp_path) == []


def _dig(target_status, sibling_cname=False):
    def run(cmd, **k):
        assert isinstance(cmd, list) and cmd[0] == "dig"
        name = cmd[-2]
        if name.endswith("elasticbeanstalk.com"):
            return f";; ->>HEADER<<- opcode: QUERY, status: {target_status}, id: 1\n"
        # sibling control
        if sibling_cname:
            return (";; status: NXDOMAIN\n"
                    "rnd.example.com. 60 IN CNAME x.eu-west-1.elasticbeanstalk.com.\n")
        return ";; status: NXDOMAIN\n"
    return run


def test_flavor2_dangler_claimable_emits(tmp_path, monkeypatch):
    _write(tmp_path, "subs_dangling.jsonl",
           [{"host": "app.example.com", "cname": ["myapp.eu-west-1.elasticbeanstalk.com"]}])
    _setup(monkeypatch, dig=_dig("NXDOMAIN"))
    out = ts.takeover_scan("example.com", tmp_path)
    assert len(out) == 1 and out[0]["template"] == "takeover:elasticbeanstalk"
    assert out[0]["severity"] == "high"


def test_flavor2_target_registered_no_finding(tmp_path, monkeypatch):
    _write(tmp_path, "subs_dangling.jsonl",
           [{"host": "app.example.com", "cname": ["myapp.eu-west-1.elasticbeanstalk.com"]}])
    _setup(monkeypatch, dig=_dig("NOERROR"))
    assert ts.takeover_scan("example.com", tmp_path) == []


def test_flavor2_wildcard_sibling_suppresses(tmp_path, monkeypatch):
    _write(tmp_path, "subs_dangling.jsonl",
           [{"host": "app.example.com", "cname": ["myapp.eu-west-1.elasticbeanstalk.com"]}])
    _setup(monkeypatch, dig=_dig("NXDOMAIN", sibling_cname=True))
    assert ts.takeover_scan("example.com", tmp_path) == []


def test_flavor2_non_provider_cname_no_finding(tmp_path, monkeypatch):
    _write(tmp_path, "subs_dangling.jsonl",
           [{"host": "app.example.com", "cname": ["gone.example.org"]}])
    _setup(monkeypatch, dig=_dig("NXDOMAIN"))
    assert ts.takeover_scan("example.com", tmp_path) == []


def test_flavor2_skipped_under_proxy_and_without_dig(tmp_path, monkeypatch):
    _write(tmp_path, "subs_dangling.jsonl",
           [{"host": "app.example.com", "cname": ["myapp.eu-west-1.elasticbeanstalk.com"]}])
    calls = []
    _setup(monkeypatch, dig=lambda c, **k: calls.append(c) or "")
    assert ts.takeover_scan("example.com", tmp_path, proxy="http://p:1") == []
    assert calls == []
    _setup(monkeypatch, dig=lambda c, **k: calls.append(c) or "", have=False)
    assert ts.takeover_scan("example.com", tmp_path) == []
    assert calls == []


def test_flavor2_works_without_stubbing_host_ok(tmp_path, monkeypatch):
    """Dangling hosts have no IP; real _host_ok would reject them."""
    _write(tmp_path, "subs_dangling.jsonl",
           [{"host": "app.example.com", "cname": ["myapp.eu-west-1.elasticbeanstalk.com"]}])
    _setup(monkeypatch, dig=_dig("NXDOMAIN"))
    monkeypatch.undo()  # drop all stubs, then re-stub only DNS/utils
    monkeypatch.setattr(ts.utils, "have", lambda t: True)
    monkeypatch.setattr(ts.utils, "run", _dig("NXDOMAIN"))
    monkeypatch.setattr("runner.stages._resolve", lambda h: "")
    out = ts.takeover_scan("example.com", tmp_path)
    assert len(out) == 1 and out[0]["template"] == "takeover:elasticbeanstalk"


def test_flavor2_out_of_scope_host_no_finding(tmp_path, monkeypatch):
    _write(tmp_path, "subs_dangling.jsonl",
           [{"host": "app.other.org", "cname": ["myapp.eu-west-1.elasticbeanstalk.com"]}])
    _setup(monkeypatch, dig=_dig("NXDOMAIN"))
    assert ts.takeover_scan("example.com", tmp_path) == []


def test_flavor2_control_unverifiable_fails_closed(tmp_path, monkeypatch):
    _write(tmp_path, "subs_dangling.jsonl",
           [{"host": "app.example.com", "cname": ["myapp.eu-west-1.elasticbeanstalk.com"]}])

    def run(cmd, **k):
        if cmd[-2].endswith("elasticbeanstalk.com"):
            return ";; status: NXDOMAIN\n"
        return ""  # control timed out
    _setup(monkeypatch, dig=run)
    assert ts.takeover_scan("example.com", tmp_path) == []


def test_flavor2_servfail_dangler_no_finding(tmp_path, monkeypatch):
    _write(tmp_path, "subs_dangling.jsonl",
           [{"host": "app.example.com", "cname": ["myapp.eu-west-1.elasticbeanstalk.com"]}])
    _setup(monkeypatch, dig=_dig("SERVFAIL"))
    assert ts.takeover_scan("example.com", tmp_path) == []


def test_flavor1_cross_provider_body_no_finding(tmp_path, monkeypatch):
    _write(tmp_path, "subs_resolved.jsonl",
           [{"host": "pages.example.com", "cname": ["org.github.io"]}])

    def fetch(url, proxy=None):
        return (404, "text/xml", S3_BODY) if "pages.example.com" in url else None
    _setup(monkeypatch, fetch=fetch)
    assert ts.takeover_scan("example.com", tmp_path) == []


def test_missing_inputs_return_empty(tmp_path, monkeypatch):
    _setup(monkeypatch)
    assert ts.takeover_scan("example.com", tmp_path) == []
