"""Tests for runner/nmap_scan.py (Phase 8)."""
import json
import shlex
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from runner import nmap_scan
from runner.finding import fingerprint_of

# Two hosts: one with an sensitive (ssh) + an info (https) port, one with a
# closed port that must be ignored.
NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="93.184.216.34" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9p1"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.18.0"/>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="closed"/>
        <service name="http-proxy"/>
      </port>
    </ports>
  </host>
  <host>
    <address addr="198.51.100.7" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class TestCandidateIPs(unittest.TestCase):
    def test_dedupe_and_ssrf_filter(self):
        rows = [
            {"host": "a.example.com", "status": 200},
            {"host": "b.example.com", "status": 200},  # resolves to dup of target
            {"host": "down.example.com", "status": 0},  # no status -> skipped
        ]
        origins = [{"ip": "203.0.113.9"}, {"ip": "10.0.0.5"}]  # second is private

        def fake_resolve(host):
            return {"a.example.com": "93.184.216.34",
                    "b.example.com": "93.184.216.34",
                    "example.com": "93.184.216.34"}.get(host, "")

        def fake_global(ip):
            return not ip.startswith(("10.", "192.168."))

        with mock.patch.object(nmap_scan, "_resolve", side_effect=fake_resolve), \
             mock.patch.object(nmap_scan, "_host_allowed", side_effect=fake_global):
            ips = nmap_scan._candidate_ips("example.com", rows, origins)

        # 93.184.216.34 appears once (dedupe), private 10.0.0.5 dropped.
        self.assertEqual(ips, ["93.184.216.34", "203.0.113.9"])

    def test_cap_at_32(self):
        rows = [{"host": f"h{i}", "status": 200} for i in range(40)]
        with mock.patch.object(nmap_scan, "_resolve", side_effect=lambda h: f"8.8.{h[1:]}.1"), \
             mock.patch.object(nmap_scan, "_host_allowed", return_value=True):
            ips = nmap_scan._candidate_ips("example.com", rows, None)
        self.assertEqual(len(ips), 32)


class TestParsing(unittest.TestCase):
    def _findings(self):
        import xml.etree.ElementTree as ET
        findings, raw = nmap_scan._parse_hosts(ET.fromstring(NMAP_XML))
        return findings, raw

    def test_one_finding_per_open_port(self):
        findings, _ = self._findings()
        # 22, 443, 80 open; 8080 closed -> 3 findings
        self.assertEqual(len(findings), 3)

    def test_template_carries_port_and_proto(self):
        findings, _ = self._findings()
        templates = {f["template"] for f in findings}
        self.assertEqual(templates, {"nmap:22/tcp", "nmap:443/tcp", "nmap:80/tcp"})

    def test_sensitive_port_is_low(self):
        findings, _ = self._findings()
        by_tpl = {f["template"]: f for f in findings}
        self.assertEqual(by_tpl["nmap:22/tcp"]["severity"], "low")   # ssh = sensitive
        self.assertEqual(by_tpl["nmap:443/tcp"]["severity"], "info")  # https = info
        self.assertEqual(by_tpl["nmap:80/tcp"]["severity"], "info")

    def test_finding_schema_fields(self):
        findings, _ = self._findings()
        f = {x["template"]: x for x in findings}["nmap:443/tcp"]
        self.assertEqual(f["url"], "93.184.216.34")
        self.assertEqual(f["host"], "93.184.216.34")
        self.assertEqual(f["name"], "Open port 443/tcp — https")
        self.assertEqual(f["evidence"], "nginx 1.18.0")

    def test_raw_lines(self):
        _, raw = self._findings()
        self.assertIn("93.184.216.34:22/tcp ssh 8.9p1", raw)


class TestNmapScan(unittest.TestCase):
    def test_happy_path_writes_artifacts(self):
        rows = [{"host": "example.com", "status": 200}]
        with TemporaryDirectory() as d:
            outdir = Path(d)

            def fake_run(cmd, timeout=900):
                (outdir / "nmap.xml").write_text(NMAP_XML)
                return ""

            with mock.patch.object(nmap_scan.utils, "have", return_value=True), \
                 mock.patch.object(nmap_scan, "_resolve", return_value="93.184.216.34"), \
                 mock.patch.object(nmap_scan, "_host_allowed", return_value=True), \
                 mock.patch.object(nmap_scan.utils, "log"), \
                 mock.patch.object(nmap_scan.utils, "warn"), \
                 mock.patch.object(nmap_scan.utils, "run", side_effect=fake_run):
                findings = nmap_scan.nmap_scan("example.com", outdir, rows)

            self.assertEqual(len(findings), 3)
            self.assertTrue((outdir / "nmap_open_ports.txt").exists())

    def test_default_uses_top_ports(self):
        rows = [{"host": "example.com", "status": 200}]
        captured = {}
        with TemporaryDirectory() as d:
            outdir = Path(d)

            def fake_run(cmd, timeout=900):
                captured["cmd"] = shlex.join(cmd)
                (outdir / "nmap.xml").write_text(NMAP_XML)
                return ""

            with mock.patch.object(nmap_scan.utils, "have", return_value=True), \
                 mock.patch.object(nmap_scan, "_resolve", return_value="93.184.216.34"), \
                 mock.patch.object(nmap_scan, "_host_allowed", return_value=True), \
                 mock.patch.object(nmap_scan.utils, "log"), \
                 mock.patch.object(nmap_scan.utils, "warn"), \
                 mock.patch.object(nmap_scan.utils, "run", side_effect=fake_run):
                nmap_scan.nmap_scan("example.com", outdir, rows)

        self.assertIn("--top-ports 1000", captured["cmd"])
        self.assertIn("--open", captured["cmd"])
        self.assertNotIn("-p-", captured["cmd"])

    def test_full_uses_all_ports(self):
        rows = [{"host": "example.com", "status": 200}]
        captured = {"cmds": []}
        with TemporaryDirectory() as d:
            outdir = Path(d)

            def fake_run(cmd, timeout=900):
                captured["cmds"].append(shlex.join(cmd))
                (outdir / "nmap.xml").write_text(NMAP_XML)
                return ""

            with mock.patch.object(nmap_scan.utils, "have", return_value=True), \
                 mock.patch.object(nmap_scan, "_resolve", return_value="93.184.216.34"), \
                 mock.patch.object(nmap_scan, "_host_allowed", return_value=True), \
                 mock.patch.object(nmap_scan.utils, "log"), \
                 mock.patch.object(nmap_scan.utils, "warn"), \
                 mock.patch.object(nmap_scan.utils, "run", side_effect=fake_run):
                nmap_scan.nmap_scan("example.com", outdir, rows, full=True)

        # Two phases: SYN discovery over all ports, then service scan on open ports.
        self.assertEqual(len(captured["cmds"]), 2)
        discovery, services = captured["cmds"]
        self.assertIn("--top-ports 10000", discovery)
        self.assertIn("--open", discovery)
        self.assertNotIn("-sV", discovery)
        self.assertIn("-sT", discovery)
        self.assertIn("--max-retries 2", discovery)
        self.assertIn("-sV", services)
        self.assertIn("-sT", services)
        self.assertIn("-p 22,80,443", services)

    def test_full_zero_open_ports_returns_empty(self):
        rows = [{"host": "example.com", "status": 200}]
        empty_xml = '<?xml version="1.0"?><nmaprun></nmaprun>'
        captured = {"cmds": []}
        with TemporaryDirectory() as d:
            outdir = Path(d)

            def fake_run(cmd, timeout=900):
                captured["cmds"].append(shlex.join(cmd))
                (outdir / "nmap.xml").write_text(empty_xml)
                return ""

            with mock.patch.object(nmap_scan.utils, "have", return_value=True), \
                 mock.patch.object(nmap_scan, "_resolve", return_value="93.184.216.34"), \
                 mock.patch.object(nmap_scan, "_host_allowed", return_value=True), \
                 mock.patch.object(nmap_scan.utils, "log"), \
                 mock.patch.object(nmap_scan.utils, "warn"), \
                 mock.patch.object(nmap_scan.utils, "run", side_effect=fake_run):
                findings = nmap_scan.nmap_scan("example.com", outdir, rows, full=True)

            # Only phase 1 runs; nothing open, so no phase 2 service scan.
            self.assertEqual(len(captured["cmds"]), 1)
            self.assertEqual(findings, [])
            self.assertTrue((outdir / "nmap_open_ports.txt").exists())

    def test_missing_nmap_returns_empty(self):
        with mock.patch.object(nmap_scan.utils, "have", return_value=False), \
             mock.patch.object(nmap_scan.utils, "warn"), \
             mock.patch.object(nmap_scan.utils, "log"):
            self.assertEqual(nmap_scan.nmap_scan("example.com", Path("/tmp"), []), [])

    def test_no_ips_returns_empty(self):
        with mock.patch.object(nmap_scan.utils, "have", return_value=True), \
             mock.patch.object(nmap_scan, "_resolve", return_value=""), \
             mock.patch.object(nmap_scan.utils, "warn"), \
             mock.patch.object(nmap_scan.utils, "log"), \
             mock.patch.object(nmap_scan.utils, "run") as run:
            result = nmap_scan.nmap_scan("example.com", Path("/tmp"), None, None)
        self.assertEqual(result, [])
        run.assert_not_called()

    def test_bad_xml_returns_empty(self):
        rows = [{"host": "example.com", "status": 200}]
        with TemporaryDirectory() as d:
            outdir = Path(d)

            def fake_run(cmd, timeout=900):
                (outdir / "nmap.xml").write_text("<nmaprun><host>broken")
                return ""

            with mock.patch.object(nmap_scan.utils, "have", return_value=True), \
                 mock.patch.object(nmap_scan, "_resolve", return_value="93.184.216.34"), \
                 mock.patch.object(nmap_scan, "_host_allowed", return_value=True), \
                 mock.patch.object(nmap_scan.utils, "log"), \
                 mock.patch.object(nmap_scan.utils, "warn"), \
                 mock.patch.object(nmap_scan.utils, "run", side_effect=fake_run):
                findings = nmap_scan.nmap_scan("example.com", outdir, rows)
        self.assertEqual(findings, [])


NSE_FIXTURE = Path(__file__).parent / "fixtures" / "nmap_nse.xml"
NSE_IP = "93.184.216.34"

# Fingerprints computed from template/host/url BEFORE the evidence change.
PRE_CHANGE_FINGERPRINTS = {
    "nmap:80/tcp": "e400350ab6ae",
    "nmap:443/tcp": "10ec508e923c",
    "nmap:445/tcp": "901d1ac34626",
    "nmap:22/tcp": "b374a78a6581",
}


def _nse_services():
    root = ET.fromstring(NSE_FIXTURE.read_text())
    return {s["port"]: s for s in nmap_scan._parse_services(root)}


class TestNseParsing(unittest.TestCase):
    def test_http_title(self):
        svc = _nse_services()
        self.assertEqual(svc[80]["http_title"], "Admin")
        self.assertEqual(svc[443]["http_title"], "Admin Console")

    def test_ssl_cert_structured(self):
        cert = _nse_services()[443]["cert"]
        self.assertEqual(cert["cn"], "x.example.com")
        self.assertEqual(cert["sans"], ["x.example.com", "a.example.com", "b.example.com"])
        self.assertEqual(cert["not_after"], "2027-01-01T00:00:00")

    def test_ssl_cert_text_fallback(self):
        port = ET.fromstring(
            '<port protocol="tcp" portid="8443"><state state="open"/>'
            '<service name="https" tunnel="ssl"/>'
            '<script id="ssl-cert" output="Subject: commonName=t.example.org/organizationName=T\n'
            'Subject Alternative Name: DNS:t.example.org, DNS:u.example.org, IP Address:1.2.3.4\n'
            'Not valid before: 2026-01-01T00:00:00\nNot valid after:  2027-02-02T10:00:00"/></port>')
        cert = nmap_scan._service_record("1.1.1.1", port)["cert"]
        self.assertEqual(cert["cn"], "t.example.org")
        self.assertEqual(cert["sans"], ["t.example.org", "u.example.org"])
        self.assertEqual(cert["not_after"], "2027-02-02T10:00:00")

    def test_smb_os_discovery(self):
        smb = _nse_services()[445]["smb"]
        self.assertEqual(smb, {"os": "Windows Server 2019 Standard 17763",
                               "computer": "FILESRV", "domain": "corp.example.com"})

    def test_smb_text_fallback(self):
        port = ET.fromstring(
            '<port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/>'
            '<script id="smb-os-discovery" output="&#10;  OS: Windows 10 (Windows 10 6.3)&#10;'
            '  Computer name: BOX&#10;  Domain name: lab.local&#10;"/></port>')
        smb = nmap_scan._service_record("1.1.1.1", port)["smb"]
        self.assertEqual(smb, {"os": "Windows 10 (Windows 10 6.3)",
                               "computer": "BOX", "domain": "lab.local"})

    def test_os_match_best(self):
        svc = _nse_services()
        self.assertEqual(svc[22]["os_match"], {"name": "Linux 5.4", "accuracy": 96})

    def test_absent_scripts_give_absent_keys(self):
        rec = _nse_services()[22]
        for k in ("http_title", "cert", "smb"):
            self.assertNotIn(k, rec)
        self.assertEqual((rec["name"], rec["product"], rec["version"], rec["tunnel"]),
                         ("ssh", "OpenSSH", "8.9p1", ""))
        self.assertEqual((rec["ip"], rec["proto"]), (NSE_IP, "tcp"))

    def test_missing_service_element_tolerated(self):
        port = ET.fromstring('<port protocol="tcp" portid="9"><state state="open"/></port>')
        rec = nmap_scan._service_record("1.1.1.1", port)
        self.assertEqual(rec["name"], "")
        self.assertEqual(rec["port"], 9)

    def test_malformed_script_skipped_with_warning(self):
        port = ET.fromstring(
            '<port protocol="tcp" portid="443"><state state="open"/><service name="https"/>'
            '<script id="ssl-cert"><table key="subject"><elem/></table><table><table/></table></script>'
            '<script id="http-title"/></port>')
        with mock.patch.object(nmap_scan.utils, "warn") as w:
            rec = nmap_scan._service_record("1.1.1.1", port)
        self.assertEqual(rec["name"], "https")
        self.assertNotIn("http_title", rec)
        self.assertNotIn("cert", rec)
        self.assertTrue(w.called)


class TestNseEvidenceAndFile(unittest.TestCase):
    def _findings(self):
        root = ET.fromstring(NSE_FIXTURE.read_text())
        findings, _ = nmap_scan._parse_hosts(root)
        return {f["template"]: f for f in findings}

    def test_fingerprints_unchanged(self):
        for tpl, f in self._findings().items():
            self.assertEqual(f["template"], tpl)
            self.assertEqual(f["host"], NSE_IP)
            self.assertEqual(f["url"], NSE_IP)
            self.assertEqual(fingerprint_of(f["template"], f["host"], f["url"]),
                             PRE_CHANGE_FINGERPRINTS[tpl])

    def test_evidence_suffix(self):
        f = self._findings()
        self.assertEqual(f["nmap:443/tcp"]["evidence"],
                         "nginx 1.25 | title: Admin Console | cert CN=x.example.com SAN=3 "
                         "| os: Linux 5.4 (96%)")
        self.assertEqual(f["nmap:80/tcp"]["evidence"],
                         "nginx 1.25 | title: Admin | os: Linux 5.4 (96%)")
        self.assertEqual(f["nmap:445/tcp"]["evidence"],
                         "smb: Windows Server 2019 Standard 17763 FILESRV/corp.example.com "
                         "| os: Linux 5.4 (96%)")

    def test_evidence_plain_without_scripts(self):
        findings, _ = nmap_scan._parse_hosts(ET.fromstring(NMAP_XML))
        by = {f["template"]: f for f in findings}
        self.assertEqual(by["nmap:443/tcp"]["evidence"], "nginx 1.18.0")

    def _run(self, full):
        rows = [{"host": "example.com", "status": 200}]
        xml = NSE_FIXTURE.read_text()
        with TemporaryDirectory() as d:
            outdir = Path(d)

            def fake_run(cmd, timeout=900):
                (outdir / "nmap.xml").write_text(xml)
                return ""

            with mock.patch.object(nmap_scan.utils, "have", return_value=True), \
                 mock.patch.object(nmap_scan, "_resolve", return_value=NSE_IP), \
                 mock.patch.object(nmap_scan, "_host_allowed", return_value=True), \
                 mock.patch.object(nmap_scan.utils, "log"), \
                 mock.patch.object(nmap_scan.utils, "warn"), \
                 mock.patch.object(nmap_scan.utils, "run", side_effect=fake_run):
                nmap_scan.nmap_scan("example.com", outdir, rows, full=full)
            return json.loads((outdir / "nmap_services.json").read_text())

    def test_services_json_default_and_full(self):
        expected = nmap_scan._parse_services(ET.fromstring(NSE_FIXTURE.read_text()))
        for full in (False, True):
            data = self._run(full)
            self.assertEqual(data["v"], 1)
            self.assertEqual(data["services"], expected)
            self.assertEqual({s["port"] for s in data["services"]}, {80, 443, 445, 22})
            c = next(s for s in data["services"] if s["port"] == 443)
            self.assertEqual(set(c["cert"]), {"cn", "sans", "not_after"})


class TestNmapArgv(unittest.TestCase):
    """nmap is run without a shell: an XML path with spaces stays one argument."""

    def _cmds(self, full, discovered=None):
        cmds = []
        with TemporaryDirectory(prefix="bounty run ") as d:
            outdir = Path(d)
            xml = str(outdir / "nmap.xml")

            def fake_run(cmd, timeout=900):
                cmds.append(cmd)
                (outdir / "nmap.xml").write_text(NMAP_XML)
                return ""

            with mock.patch.object(nmap_scan.utils, "have", return_value=True), \
                 mock.patch.object(nmap_scan, "_candidate_ips",
                                   return_value=["1.1.1.1", "2.2.2.2"]), \
                 mock.patch.object(nmap_scan.portdisc_scan, "discover", return_value=discovered), \
                 mock.patch.object(nmap_scan.utils, "log"), \
                 mock.patch.object(nmap_scan.utils, "run", side_effect=fake_run):
                nmap_scan.nmap_scan("example.com", outdir, [], full=full,
                                    naabu=discovered is not None)
        return cmds, xml

    def test_default_argv(self):
        cmds, xml = self._cmds(full=False)
        self.assertEqual(cmds, [[
            "nmap", "-T4", "-sT", "-sV", "-sC", "--top-ports", "1000", "--open",
            "-oX", xml, "1.1.1.1", "2.2.2.2"]])

    def test_full_argv(self):
        cmds, xml = self._cmds(full=True)
        self.assertEqual(cmds, [
            ["nmap", "-T4", "-sT", "--top-ports", "10000", "--open", "--max-retries", "2",
             "--host-timeout", "840s", "-oX", xml, "1.1.1.1", "2.2.2.2"],
            ["nmap", "-T4", "-sT", "-sV", "-sC", "-p", "22,80,443", "--open",
             "-oX", xml, "1.1.1.1", "2.2.2.2"]])

    def test_naabu_fed_argv(self):
        cmds, xml = self._cmds(full=False, discovered={"1.1.1.1": {"443", "80"}})
        self.assertEqual(cmds, [[
            "nmap", "-T4", "-sT", "-sV", "-sC", "-p", "80,443", "--open",
            "-oX", xml, "1.1.1.1"]])


class TestNaabuDiscovery(unittest.TestCase):
    """--naabu: discovery feeds the -sV -sC phase; missing tool falls back."""

    def _go(self, discovered, ips, naabu=True, have=True, full=False):
        cmds = []
        with TemporaryDirectory() as d:
            outdir = Path(d)

            def fake_run(cmd, timeout=900):
                cmds.append(shlex.join(cmd))
                (outdir / "nmap.xml").write_text(NMAP_XML)
                return ""

            with mock.patch.object(nmap_scan.utils, "have", return_value=have), \
                 mock.patch.object(nmap_scan, "_candidate_ips", return_value=ips), \
                 mock.patch.object(nmap_scan.portdisc_scan, "discover",
                                   return_value=discovered) as disc, \
                 mock.patch.object(nmap_scan.utils, "log"), \
                 mock.patch.object(nmap_scan.utils, "warn"), \
                 mock.patch.object(nmap_scan.utils, "run", side_effect=fake_run):
                out = nmap_scan.nmap_scan("example.com", outdir, [], naabu=naabu, full=full)
        return out, cmds, disc

    def test_discovery_feeds_service_scan(self):
        found = {"1.1.1.1": {"443", "80"}, "2.2.2.2": set(), "3.3.3.3": {"22"}}
        out, cmds, _ = self._go(found, ["1.1.1.1", "2.2.2.2", "3.3.3.3"])
        self.assertEqual(len(cmds), 1)
        self.assertIn("-sV -sC -p 22,80,443 --open", cmds[0])
        self.assertTrue(cmds[0].endswith("1.1.1.1 3.3.3.3"))
        self.assertEqual(len(out), 3)

    def test_sv_ips_capped_at_max_ips(self):
        ips = [f"8.8.{i // 250}.{i % 250 + 1}" for i in range(nmap_scan.MAX_IPS + 10)]
        out, cmds, _ = self._go({ip: {"80"} for ip in ips}, ips)
        self.assertEqual(len(cmds[0].split(" -oX ")[1].split()[1:]), nmap_scan.MAX_IPS)

    def test_discovery_sees_uncapped_candidates(self):
        with mock.patch.object(nmap_scan, "_resolve", side_effect=lambda h: h), \
             mock.patch.object(nmap_scan, "_host_allowed", return_value=True):
            rows = [{"host": f"8.8.{i // 250}.{i % 250 + 1}", "status": 200}
                    for i in range(nmap_scan.MAX_IPS + 5)]
            self.assertEqual(len(nmap_scan._candidate_ips("x", rows, None)), nmap_scan.MAX_IPS)
            self.assertGreater(len(nmap_scan._candidate_ips("x", rows, None, cap=None)),
                               nmap_scan.MAX_IPS)

    def test_no_open_ports_skips_nmap(self):
        out, cmds, _ = self._go({"1.1.1.1": set()}, ["1.1.1.1"])
        self.assertEqual((out, cmds), ([], []))

    def test_missing_tool_falls_back_to_nmap_only(self):
        out, cmds, _ = self._go(None, ["1.1.1.1"])
        self.assertEqual(len(cmds), 1)
        self.assertIn("--top-ports 1000", cmds[0])
        self.assertEqual(len(out), 3)

    def test_without_flag_discovery_is_never_called(self):
        _, cmds, disc = self._go(None, ["1.1.1.1"], naabu=False)
        disc.assert_not_called()
        self.assertIn("--top-ports 1000", cmds[0])

    def test_full_passed_to_discovery(self):
        _, _, disc = self._go({"1.1.1.1": {"80"}}, ["1.1.1.1"], full=True)
        self.assertTrue(disc.call_args.kwargs["full"])


if __name__ == "__main__":
    unittest.main()
