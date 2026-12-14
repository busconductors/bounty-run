"""Unit tests for runner.passive_dns. Hermetic: the HTTP boundary is mocked."""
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


if __name__ == "__main__":
    unittest.main()
