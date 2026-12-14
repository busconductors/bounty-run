"""Unit tests for runner.origin_deep (crt.sh deep origin discovery).

Hermetic — no network, no external tools, no DNS. Run with stdlib unittest:

    cd ~/tools/bounty-run && python3 -m unittest discover -s tests -v
    # or directly:
    python3 tests/test_origin_deep.py -v
"""
import ipaddress
import json
import re
import shlex
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

# Make the project root importable regardless of cwd / how the test is invoked.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from runner import origin_deep, stages, utils  # noqa: E402


def crt_json(entries):
    """Serialize a list of crt.sh-style items (each with a name_value string)."""
    return json.dumps(entries)


# A crt.sh payload with wildcards, dupes, out-of-scope names and mixed SANs.
FAKE_CRT = crt_json([
    {"name_value": "*.example.com\nexample.com"},
    {"name_value": "www.example.com\nmail.example.com"},
    {"name_value": "dev.example.com\nother.example.com\nunrelated.org"},
    {"name_value": "*.example.com\nmail.example.com"},          # dupes
    {"name_value": "not-example.org\nwww.not-example.org"},      # out of scope
    {"name_value": ""},                                          # empty SAN
    {"name_value": None},                                        # non-string SAN
])

# Fake resolution: Cloudflare edge IPs live in 1.2.3.0/24.
RESOLVE_MAP = {
    "example.com": "1.2.3.4",       # CF edge
    "www.example.com": "1.2.3.5",   # CF edge
    "mail.example.com": "5.6.7.8",  # real origin
    "dev.example.com": "5.6.7.8",   # same origin (dedupes into one IP)
    "other.example.com": "9.9.9.10",
}
CF_RANGES = [ipaddress.ip_network("1.2.3.0/24")]


def fake_run(cmd, outfile=None, timeout=180):
    """Dispatch on the command: crt.sh -> canned JSON, verify -> 200|ip."""
    if not isinstance(cmd, str):
        cmd = shlex.join(cmd)
    if "crt.sh" in cmd:
        return FAKE_CRT
    if "--resolve" in cmd:
        m = re.search(r"--resolve\s+\S+:443:(\S+)", cmd)
        ip = m.group(1) if m else "1.1.1.1"
        return f"200|{ip}"
    return ""


class OriginDeepTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.outdir = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        self.target = "example.com"
        _d = tempfile.TemporaryDirectory()
        self.addCleanup(_d.cleanup)
        pe = mock.patch.dict("os.environ", {"BOUNTY_RUN_IPINTEL_DIR": _d.name})
        pe.start()
        self.addCleanup(pe.stop)
        self.cachedir = Path(_d.name)
        p0 = mock.patch.object(origin_deep, "_RETRY_DELAY", 0)
        p0.start()
        self.addCleanup(p0.stop)
        # Hermetic: no CNAMEs unless a test says otherwise (name is its own canonical).
        p = mock.patch.object(stages, "_canonical_name", side_effect=lambda h: h)
        self.canonical = p.start()
        self.addCleanup(p.stop)

    def test_crtsh_curl_argv(self):
        with mock.patch.object(utils, "run", return_value="") as run:
            origin_deep.origin_deep(self.target, self.outdir, {})
        self.assertEqual(run.call_args_list[0].args[0], [
            "curl", "-sS", "--connect-timeout", "10", "--max-time", "30",
            "https://crt.sh/?q=%25.example.com&output=json"])

    # --- helpers ---------------------------------------------------------

    def patch_happy_path(self):
        """Patch run/_resolve/_cloudflare_ranges for a full crt.sh round trip."""
        p1 = mock.patch.object(utils, "run", side_effect=fake_run)
        p2 = mock.patch.object(stages, "_resolve", side_effect=lambda h: RESOLVE_MAP.get(h, ""))
        p3 = mock.patch.object(stages, "_cloudflare_ranges", return_value=list(CF_RANGES))
        return p1, p2, p3

    # --- tests -----------------------------------------------------------

    def test_happy_path_returns_rows_with_sources_and_status(self):
        with mock.patch.object(utils, "run", side_effect=fake_run), \
             mock.patch.object(stages, "_resolve", side_effect=lambda h: RESOLVE_MAP.get(h, "")), \
             mock.patch.object(stages, "_cloudflare_ranges", return_value=list(CF_RANGES)):
            rows = origin_deep.origin_deep(self.target, self.outdir, {})

        ips = sorted(r["ip"] for r in rows)
        self.assertEqual(ips, ["5.6.7.8", "9.9.9.10"])
        by_ip = {r["ip"]: r for r in rows}
        self.assertEqual(sorted(by_ip["5.6.7.8"]["sources"]),
                         ["dev.example.com", "mail.example.com"])
        self.assertEqual(by_ip["9.9.9.10"]["sources"], ["other.example.com"])
        for r in rows:
            self.assertEqual(r["status"], "200")
            self.assertEqual(r["remote_ip"], r["ip"])
            # legacy fields kept; ipintel adds the grade + its metadata
            self.assertTrue({"ip", "sources", "status", "remote_ip", "tier", "reason"} <= set(r))

    def test_cloudflare_ips_are_filtered_out(self):
        with mock.patch.object(utils, "run", side_effect=fake_run), \
             mock.patch.object(stages, "_resolve", side_effect=lambda h: RESOLVE_MAP.get(h, "")), \
             mock.patch.object(stages, "_cloudflare_ranges", return_value=list(CF_RANGES)):
            rows = origin_deep.origin_deep(self.target, self.outdir, {})

        ips = {r["ip"] for r in rows}
        # 1.2.3.4 / 1.2.3.5 resolve into the fake CF range and must not appear.
        self.assertNotIn("1.2.3.4", ips)
        self.assertNotIn("1.2.3.5", ips)

    def test_private_and_loopback_ips_are_filtered_out(self):
        resolve_map = {
            "example.com": "10.0.0.1",       # private
            "www.example.com": "127.0.0.1",  # loopback
            "mail.example.com": "192.168.1.1",  # private
            "dev.example.com": "8.8.8.8",    # global (kept)
        }
        with mock.patch.object(utils, "run", side_effect=fake_run), \
             mock.patch.object(stages, "_resolve", side_effect=lambda h: resolve_map.get(h, "")), \
             mock.patch.object(stages, "_cloudflare_ranges", return_value=list(CF_RANGES)):
            rows = origin_deep.origin_deep(self.target, self.outdir, {})

        ips = {r["ip"] for r in rows}
        self.assertEqual(ips, {"8.8.8.8"})

    def test_is_global_helper(self):
        from runner import origin_deep as od
        self.assertTrue(od._is_global("8.8.8.8"))
        self.assertFalse(od._is_global("10.0.0.1"))
        self.assertFalse(od._is_global("127.0.0.1"))
        self.assertFalse(od._is_global("192.168.1.1"))
        self.assertFalse(od._is_global("169.254.169.254"))  # link-local
        self.assertFalse(od._is_global("not-an-ip"))

    def test_duplicate_sans_collapse_into_one_ip_with_multiple_sources(self):
        with mock.patch.object(utils, "run", side_effect=fake_run), \
             mock.patch.object(stages, "_resolve", side_effect=lambda h: RESOLVE_MAP.get(h, "")), \
             mock.patch.object(stages, "_cloudflare_ranges", return_value=list(CF_RANGES)):
            rows = origin_deep.origin_deep(self.target, self.outdir, {})

        self.assertEqual(len(rows), 2)
        origin = next(r for r in rows if r["ip"] == "5.6.7.8")
        self.assertEqual(len(origin["sources"]), 2)

    def test_writes_origin_deep_txt(self):
        with mock.patch.object(utils, "run", side_effect=fake_run), \
             mock.patch.object(stages, "_resolve", side_effect=lambda h: RESOLVE_MAP.get(h, "")), \
             mock.patch.object(stages, "_cloudflare_ranges", return_value=list(CF_RANGES)):
            origin_deep.origin_deep(self.target, self.outdir, {})

        outfile = self.outdir / "origin_deep.txt"
        self.assertTrue(outfile.exists())
        lines = outfile.read_text().splitlines()
        self.assertEqual(len(lines), 2)
        # Format: ip \t status \t sources \t tier \t reason (first three legacy)
        self.assertTrue(any(line.startswith("5.6.7.8\t200\tdev.example.com,mail.example.com\t")
                            for line in lines))
        self.assertTrue(any(line.startswith("9.9.9.10\t200\tother.example.com\t") for line in lines))

    def test_empty_crtsh_body_returns_empty(self):
        with mock.patch.object(utils, "run", return_value=""):
            rows = origin_deep.origin_deep(self.target, self.outdir, {})
        self.assertEqual(rows, [])

    def test_invalid_json_returns_empty(self):
        with mock.patch.object(utils, "run", return_value="<html>not json</html>"):
            rows = origin_deep.origin_deep(self.target, self.outdir, {})
        self.assertEqual(rows, [])

    def test_empty_cloudflare_ranges_returns_empty_and_warns(self):
        with mock.patch.object(utils, "run", side_effect=fake_run), \
             mock.patch.object(stages, "_resolve", side_effect=lambda h: RESOLVE_MAP.get(h, "")), \
             mock.patch.object(stages, "_cloudflare_ranges", return_value=[]), \
             mock.patch.object(utils, "warn") as warn:
            rows = origin_deep.origin_deep(self.target, self.outdir, {})
        self.assertEqual(rows, [])
        self.assertTrue(any("Cloudflare ranges" in c.args[0] for c in warn.call_args_list))

    def test_crtsh_name_cnamed_to_third_party_is_not_a_candidate(self):
        # other.example.com is in-zone but CNAMEs to a SaaS host; its IP is the
        # provider's (shared) infra, not the target origin.
        cnames = {"other.example.com": "example.statuspage.io"}
        self.canonical.side_effect = lambda h: cnames.get(h, h)
        with mock.patch.object(utils, "run", side_effect=fake_run), \
             mock.patch.object(stages, "_resolve", side_effect=lambda h: RESOLVE_MAP.get(h, "")), \
             mock.patch.object(stages, "_cloudflare_ranges", return_value=list(CF_RANGES)):
            rows = origin_deep.origin_deep(self.target, self.outdir, {})
        self.assertEqual({r["ip"] for r in rows}, {"5.6.7.8"})

    def test_crtsh_name_with_unknown_canonical_fails_closed(self):
        self.canonical.side_effect = lambda h: ""
        with mock.patch.object(utils, "run", side_effect=fake_run), \
             mock.patch.object(stages, "_resolve", side_effect=lambda h: RESOLVE_MAP.get(h, "")), \
             mock.patch.object(stages, "_cloudflare_ranges", return_value=list(CF_RANGES)):
            rows = origin_deep.origin_deep(self.target, self.outdir, {})
        self.assertEqual(rows, [])

    def test_non_list_payload_returns_empty(self):
        with mock.patch.object(utils, "run", return_value=json.dumps({"oops": True})):
            rows = origin_deep.origin_deep(self.target, self.outdir, {})
        self.assertEqual(rows, [])


class CertshCandidatesTests(unittest.TestCase):
    """certsh_candidates: crt.sh retry/cache + Cert Spotter failover; never raises."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.outdir = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        _d = tempfile.TemporaryDirectory()
        self.addCleanup(_d.cleanup)
        pe = mock.patch.dict("os.environ", {"BOUNTY_RUN_IPINTEL_DIR": _d.name})
        pe.start()
        self.addCleanup(pe.stop)
        self.cachedir = Path(_d.name)
        for p in (mock.patch.object(origin_deep, "_RETRY_DELAY", 0),
                  mock.patch.object(stages, "_canonical_name", side_effect=lambda h: h),
                  mock.patch.object(stages, "_cloudflare_ranges",
                                    return_value=list(CF_RANGES))):
            p.start()
            self.addCleanup(p.stop)

    def test_certsh_failover_to_certspotter(self):
        spotter = json.dumps([{"dns_names": ["*.example.com", "api.example.com",
                                             "unrelated.org"]}])

        def run(cmd, **kw):
            return spotter if "certspotter" in " ".join(cmd) else ""

        with mock.patch.object(utils, "run", side_effect=run) as runm, \
             mock.patch.object(stages, "_resolve_all",
                               side_effect=lambda h: ["93.184.216.34"] if h == "api.example.com" else []):
            cands = origin_deep.certsh_candidates("example.com", self.outdir)
        self.assertIn("93.184.216.34", cands)
        self.assertEqual(cands["93.184.216.34"], ["certspotter:api.example.com"])
        # crt.sh tried (and retried) before the single Cert Spotter call
        self.assertEqual(runm.call_count, origin_deep._RETRY_ATTEMPTS + 1)
        self.assertIn("crt.sh", runm.call_args_list[0].args[0][-1])
        self.assertIn("certspotter", runm.call_args_list[-1].args[0][-1])

    def test_certsh_empty_does_not_raise(self):
        with mock.patch.object(utils, "run", return_value=""):
            self.assertEqual(origin_deep.certsh_candidates("example.com", self.outdir), {})

    def test_certsh_run_exception_does_not_raise(self):
        with mock.patch.object(utils, "run", side_effect=RuntimeError("boom")):
            self.assertEqual(origin_deep.certsh_candidates("example.com", self.outdir), {})

    def test_certsh_cache_used_when_sources_die(self):
        crt = crt_json([{"name_value": "mail.example.com"}])
        with mock.patch.object(utils, "run", return_value=crt), \
             mock.patch.object(stages, "_resolve_all", return_value=["93.184.216.34"]):
            first = origin_deep.certsh_candidates("example.com", self.outdir)
        self.assertEqual(first, {"93.184.216.34": ["crtsh:mail.example.com"]})
        with mock.patch.object(utils, "run", return_value="") as run, \
             mock.patch.object(stages, "_resolve_all", return_value=["93.184.216.34"]):
            again = origin_deep.certsh_candidates("example.com", self.outdir)
        self.assertEqual(again, first)
        self.assertEqual(run.call_count, 0)  # fresh cache short-circuits the network

    def test_certsh_stale_cache_used_when_both_sources_dead(self):
        path = origin_deep._cache_path("example.com")
        path.parent.mkdir(parents=True, exist_ok=True)
        old = time.time() - origin_deep._CACHE_TTL - 60
        path.write_text(json.dumps({"target": "example.com", "ts": old,
                                    "source": "crtsh", "subs": ["old.example.com"]}))
        with mock.patch.object(utils, "run", return_value="") as run, \
             mock.patch.object(utils, "warn") as warn, \
             mock.patch.object(stages, "_resolve_all", return_value=["93.184.216.34"]):
            got = origin_deep.certsh_candidates("example.com", self.outdir)
        self.assertEqual(got, {"93.184.216.34": ["crtsh:old.example.com"]})
        self.assertGreater(run.call_count, 0)  # TTL expired: network was tried
        self.assertTrue(any("stale" in c.args[0] for c in warn.call_args_list))

    def test_certsh_cache_is_per_target(self):
        a = origin_deep._cache_path("a.com")
        self.assertNotEqual(a, origin_deep._cache_path("b.com"))
        self.assertTrue(str(a).startswith(str(self.cachedir)))

    def test_merge_candidates_unions_hints(self):
        m = origin_deep._merge_candidates({"1.2.3.4": ["a"]},
                                          {"1.2.3.4": ["b", "a"], "5.6.7.8": ["c"]})
        self.assertEqual(sorted(m["1.2.3.4"]), ["a", "b"])
        self.assertEqual(m["5.6.7.8"], ["c"])


    # --- DNS-record leak generator --------------------------------------

    ZONE = {
        ("MX", "example.com"): "10 mx1.mailhost.net.\n0 .",
        ("A", "mx1.mailhost.net"): "8.8.4.4",
        ("TXT", "example.com"): '"v=spf1 ip4:45.33.32.7 include:_spf.vendor.com ~all"',
        ("TXT", "_spf.vendor.com"): '"v=spf1 ip4:93.184.216.0/30 include:example.com -all"',
        ("A", "dev.example.com"): "5.6.7.8",
    }

    def _zone_run(self, zone):
        calls = []

        def run(cmd, outfile=None, timeout=180, **kw):
            calls.append(cmd)
            assert isinstance(cmd, list) and cmd[0] == "dig"
            return zone.get((cmd[-2], cmd[-1]), "")
        return run, calls

    def test_dns_leak_mx_spf_label_hints(self):
        run, calls = self._zone_run(self.ZONE)
        with mock.patch.object(utils, "have", return_value=True), \
             mock.patch.object(utils, "run", side_effect=run):
            got = origin_deep.dns_record_leak_candidates("example.com", self.outdir)
        self.assertEqual(got["8.8.4.4"], ["mx:mx1.mailhost.net"])
        self.assertEqual(got["45.33.32.7"], ["spf:ip4:45.33.32.7"])
        self.assertEqual(got["93.184.216.1"], ["spf:ip4:93.184.216.0/30"])
        self.assertEqual(got["5.6.7.8"], ["label:dev"])

    def test_dns_leak_spf_include_depth_bounded(self):
        zone = {("TXT", f"d{i}.example.com"):
                f'"v=spf1 ip4:45.33.32.{i + 1} include:d{i + 1}.example.com"' for i in range(20)}
        zone[("TXT", "example.com")] = '"v=spf1 include:d0.example.com"'
        run, calls = self._zone_run(zone)
        with mock.patch.object(utils, "have", return_value=True), \
             mock.patch.object(utils, "run", side_effect=run):
            got = origin_deep.dns_record_leak_candidates("example.com", self.outdir)
        self.assertIn("45.33.32.1", got)
        self.assertNotIn("45.33.32.10", got)
        txt = [c for c in calls if c[-2] == "TXT"]
        self.assertLessEqual(len(txt), origin_deep._SPF_MAX_DEPTH + 2)

    def test_dns_leak_no_dig_or_error_returns_empty(self):
        with mock.patch.object(utils, "have", return_value=False):
            self.assertEqual(origin_deep.dns_record_leak_candidates("example.com", self.outdir), {})
        with mock.patch.object(utils, "have", return_value=True), \
             mock.patch.object(utils, "run", side_effect=RuntimeError("boom")):
            self.assertEqual(origin_deep.dns_record_leak_candidates("example.com", self.outdir), {})

    def test_dns_leak_drops_private_ips(self):
        run, _ = self._zone_run({("A", "dev.example.com"): "10.0.0.5"})
        with mock.patch.object(utils, "have", return_value=True), \
             mock.patch.object(utils, "run", side_effect=run):
            self.assertEqual(origin_deep.dns_record_leak_candidates("example.com", self.outdir), {})


class FanOutTests(unittest.TestCase):
    """origin_deep fans out to every generator, CDN-filters, one classify call."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.outdir = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def _patched(self, extra_env=None):
        pd = origin_deep.passive_dns
        ps = [
            mock.patch.object(origin_deep, "certsh_candidates",
                              return_value={"5.5.5.5": ["crtsh:a.example.com"]}),
            mock.patch.object(origin_deep, "dns_record_leak_candidates",
                              return_value={"5.5.5.5": ["mx:mail.example.com"],
                                            "6.6.6.6": ["spf:ip4:6.6.6.6"]}),
            mock.patch.object(pd, "passive_dns_candidates",
                              return_value={"7.7.7.7": ["pdns:virustotal"]}),
            mock.patch.object(pd, "kaeferjaeger_candidates",
                              return_value={"8.8.4.4": ["sni:x.example.com"]}),
            mock.patch.object(stages, "classify_candidates", return_value=[]),
            mock.patch.object(stages, "write_origin_file"),
            mock.patch.object(stages, "log_origin_rows"),
        ]
        return ps

    def test_fanout_merges_into_single_classify_call(self):
        ps = self._patched()
        mocks = [p.start() for p in ps]
        for p in ps:
            self.addCleanup(p.stop)
        with mock.patch.object(utils, "have", return_value=False):  # no cdncheck
            origin_deep.origin_deep("example.com", self.outdir, {})
        classify = mocks[4]
        self.assertEqual(classify.call_count, 1)
        got = classify.call_args.args[1]
        self.assertEqual(got, {
            "5.5.5.5": ["a.example.com", "mx:mail.example.com"],
            "6.6.6.6": ["spf:ip4:6.6.6.6"],
            "7.7.7.7": ["pdns:virustotal"],
            "8.8.4.4": ["sni:x.example.com"],
        })

    def test_kaeferjaeger_cached_only_by_default_and_keys_from_env(self):
        ps = self._patched()
        mocks = [p.start() for p in ps]
        for p in ps:
            self.addCleanup(p.stop)
        env = {"VIRUSTOTAL_API_KEY": "vt-secret", "SECURITYTRAILS_API_KEY": ""}
        with mock.patch.dict("os.environ", env), \
             mock.patch.object(utils, "have", return_value=False):
            origin_deep.origin_deep("example.com", self.outdir, {})
        self.assertIs(mocks[3].call_args.kwargs["refresh"], False)
        self.assertEqual(mocks[2].call_args.kwargs["keys"], {"virustotal": "vt-secret"})
        with mock.patch.object(utils, "have", return_value=False):
            origin_deep.origin_deep("example.com", self.outdir, {}, kj_refresh=True)
        self.assertIs(mocks[3].call_args.kwargs["refresh"], True)

    def test_cdn_edge_dropped_before_classify(self):
        ps = self._patched()
        mocks = [p.start() for p in ps]
        for p in ps:
            self.addCleanup(p.stop)
        with mock.patch.object(utils, "have", return_value=True), \
             mock.patch.object(utils, "run",
                               return_value="7.7.7.7 [waf] [cloudflare]\n5.5.5.5\n"):
            origin_deep.origin_deep("example.com", self.outdir, {})
        self.assertNotIn("7.7.7.7", mocks[4].call_args.args[1])
        self.assertIn("5.5.5.5", mocks[4].call_args.args[1])

    def test_cdncheck_filter_drops_cdn_keeps_others_argv_list(self):
        cands = {"104.16.0.1": ["a"], "5.6.7.8": ["b"]}
        with mock.patch.object(utils, "have", return_value=True), \
             mock.patch.object(utils, "run",
                               return_value="104.16.0.1 [cdn] [cloudflare]\n"
                                            "5.6.7.8 [cloud] [aws]\n") as run:
            out = origin_deep.cdncheck_filter(cands)
        self.assertEqual(out, {"5.6.7.8": ["b"]})
        argv = run.call_args.args[0]
        self.assertIsInstance(argv, list)
        self.assertEqual(argv[0], "cdncheck")

    def test_cdncheck_absent_is_identity(self):
        cands = {"104.16.0.1": ["a"]}
        with mock.patch.object(utils, "have", return_value=False), \
             mock.patch.object(utils, "run") as run:
            self.assertEqual(origin_deep.cdncheck_filter(cands), cands)
        run.assert_not_called()

    def test_cdncheck_error_is_identity(self):
        cands = {"104.16.0.1": ["a"]}
        with mock.patch.object(utils, "have", return_value=True), \
             mock.patch.object(utils, "run", side_effect=RuntimeError("boom")):
            self.assertEqual(origin_deep.cdncheck_filter(cands), cands)


if __name__ == "__main__":
    unittest.main(verbosity=2)
