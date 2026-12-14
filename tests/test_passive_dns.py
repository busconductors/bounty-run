"""Unit tests for runner.passive_dns. Hermetic: the HTTP boundary is mocked."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from runner import passive_dns  # noqa: E402

MNEMONIC = {"data": [
    {"query": "example.com", "answer": "93.184.216.34", "rrtype": "a"},
    {"query": "example.com", "answer": "10.0.0.1", "rrtype": "a"},      # private
    {"query": "example.com", "answer": "ns1.example.com", "rrtype": "ns"},
]}
VT = {"data": [{"attributes": {"ip_address": "8.8.4.4"}},
               {"attributes": {"ip_address": "93.184.216.34"}}]}
ST = {"records": [{"values": [{"ip": "1.1.1.2"}]}]}
KEY = "sekrit-key-123"


def fake(routes):
    """Stand-in for passive_dns._fetch, routed by URL substring."""
    seen = []

    def _f(url, proxy, header=None, text=False):
        seen.append((url, header))
        for frag, val in routes.items():
            if frag in url:
                if isinstance(val, Exception):
                    raise val
                return val
        return None
    return _f, seen


class PassiveDnsTests(unittest.TestCase):
    def run_it(self, routes, keys=None, dd=None):
        f, seen = fake(routes)
        def no_dd(t, p):
            if dd is None:
                raise RuntimeError("dnsdumpster offline")
            return dd
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(passive_dns, "_fetch", f), \
                mock.patch.object(passive_dns, "_dnsdumpster_html", no_dd):
            return passive_dns.passive_dns_candidates("example.com", Path(d), None, keys), seen

    def test_keyless_only_ignores_keyed_providers(self):
        out, seen = self.run_it({"mnemonic": MNEMONIC}, keys={})
        urls = [u for u, _ in seen]
        self.assertTrue(any("mnemonic" in u for u in urls))
        self.assertFalse(any("virustotal" in u or "securitytrails" in u for u in urls))
        self.assertEqual(out, {"93.184.216.34": ["pdns:mnemonic"]})

    def test_provider_error_swallowed_others_contribute(self):
        out, _ = self.run_it({"mnemonic": RuntimeError("HTTP 500"),
                              "virustotal": VT}, keys={"virustotal": KEY})
        self.assertEqual(set(out), {"8.8.4.4", "93.184.216.34"})

    def test_historical_a_record_has_pdns_hint_and_dedupes(self):
        out, _ = self.run_it({"mnemonic": MNEMONIC, "virustotal": VT,
                              "securitytrails": ST},
                             keys={"virustotal": KEY, "securitytrails": KEY})
        self.assertEqual(out["93.184.216.34"], ["pdns:mnemonic", "pdns:virustotal"])
        self.assertEqual(out["1.1.1.2"], ["pdns:securitytrails"])
        self.assertNotIn("10.0.0.1", out)

    def test_key_only_in_header_never_in_url(self):
        _, seen = self.run_it({"virustotal": VT}, keys={"virustotal": KEY})
        for url, _h in seen:
            self.assertNotIn(KEY, url)
        self.assertTrue(any(h and KEY in h for _, h in seen))

    def test_dnsdumpster_html_ips_extracted(self):
        html = '<td class="col-md-3">9.9.9.9<br>'
        out, _ = self.run_it({}, keys={}, dd=html)
        self.assertEqual(out, {"9.9.9.9": ["pdns:dnsdumpster"]})

    def test_total_failure_returns_empty(self):
        out, _ = self.run_it({"mnemonic": RuntimeError("x")}, keys=None)
        self.assertEqual(out, {})


class FetchKeySafetyTests(unittest.TestCase):
    """Real _fetch up to the utils.run boundary: key must stay out of argv."""

    def _drive(self, fail):
        cap = {}

        def fake_run(argv, **kw):
            cap["argv"] = list(argv)
            path = argv[argv.index("-K") + 1]
            cap["path"] = path
            cap["mode"] = os.stat(path).st_mode & 0o777
            cap["content"] = Path(path).read_text()
            if fail:
                raise RuntimeError("curl failed")
            return "{}"

        with mock.patch.object(passive_dns.utils, "run", fake_run):
            if fail:
                with self.assertRaises(RuntimeError):
                    passive_dns._fetch("https://x.test/a", None, header=f"x-apikey: {KEY}")
            else:
                passive_dns._fetch("https://x.test/a", None, header=f"x-apikey: {KEY}")
        self.assertFalse(any(KEY in a for a in cap["argv"]))
        self.assertIn("-g", cap["argv"])
        self.assertEqual(cap["mode"], 0o600)
        self.assertIn(f"x-apikey: {KEY}", cap["content"])
        self.assertFalse(os.path.exists(cap["path"]))

    def test_success_path(self):
        self._drive(fail=False)

    def test_exception_path_still_deletes_file(self):
        self._drive(fail=True)

    def test_control_char_header_rejected(self):
        with mock.patch.object(passive_dns.utils, "run") as r:
            with self.assertRaises(ValueError):
                passive_dns._fetch("https://x.test/a", None, header="k: a\nheader = b")
            r.assert_not_called()

    def test_control_char_key_treated_as_absent(self):
        f, seen = fake({"virustotal": VT})
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(passive_dns, "_fetch", f), \
                mock.patch.object(passive_dns, "_dnsdumpster_html", lambda t, p: ""):
            passive_dns.passive_dns_candidates("example.com", Path(d), None,
                                               {"virustotal": "a\nb"})
        self.assertFalse(any("virustotal" in u for u, _ in seen))


SNI_AWS = (
    "3.4.5.6:443 -- [www.example.com *.example.com other.test]\n"
    "3.4.5.7:443 -- [notexample.com]\n"
    "10.0.0.9:443 -- [example.com]\n"
    "garbage line\n"
)


class KaeferjaegerTests(unittest.TestCase):
    def _run(self, files, fetch=None):
        with tempfile.TemporaryDirectory() as d:
            cache = Path(d) / "cache"
            kdir = cache / "kaeferjaeger"
            kdir.mkdir(parents=True)
            for name, body in files.items():
                (kdir / name).write_text(body)
            with mock.patch.object(passive_dns.ipintel, "cache_dir", lambda: cache), \
                    mock.patch.object(passive_dns, "_kj_download",
                                      fetch or mock.Mock(side_effect=OSError("offline"))):
                return passive_dns.kaeferjaeger_candidates("example.com", Path(d))

    def test_cached_file_maps_ip_with_san_hint(self):
        out = self._run({"amazon.txt": SNI_AWS})
        self.assertEqual(out, {"3.4.5.6": ["sni:*.example.com", "sni:www.example.com"]})

    def test_offline_and_empty_cache_returns_empty(self):
        self.assertEqual(self._run({}), {})

    def test_stale_cache_with_failed_refresh_still_used(self):
        with tempfile.TemporaryDirectory() as d:
            cache = Path(d)
            kdir = cache / "kaeferjaeger"
            kdir.mkdir()
            f = kdir / "amazon.txt"
            f.write_text(SNI_AWS)
            os.utime(f, (1, 1))
            with mock.patch.object(passive_dns.ipintel, "cache_dir", lambda: cache), \
                    mock.patch.object(passive_dns, "_kj_download",
                                      mock.Mock(side_effect=OSError("offline"))):
                out = passive_dns.kaeferjaeger_candidates("example.com", Path(d))
        self.assertIn("3.4.5.6", out)


if __name__ == "__main__":
    unittest.main()
