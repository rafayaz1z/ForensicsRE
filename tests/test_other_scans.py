"""va-23 (gap G58): reports of Nessus and OpenVAS, read and compared. The samples are hand-made after the public forms."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from test_service_check import run  # noqa: E402

from forensicsre.engines.scan import reports  # noqa: E402

NESSUS = b"""<?xml version="1.0" ?><NessusClientData_v2><Policy/><Report name="x">
<ReportHost name="web"><HostProperties><tag name="host-ip">10.0.0.5</tag><tag name="operating-system">Linux</tag><tag name="Credentialed_Scan">true</tag></HostProperties>
<ReportItem severity="3" port="443" pluginFamily="Web" pluginName="Old server" pluginID="11" protocol="tcp" svc_name="www"><cvss_base_score>7.5</cvss_base_score><cvss3_base_score>8.1</cvss3_base_score><cve>CVE-2026-0001</cve><cve>CVE-2026-0002</cve><solution>Update.</solution></ReportItem>
<ReportItem severity="0" port="0" pluginFamily="General" pluginName="Host seen" pluginID="12" protocol="tcp" svc_name="general"/>
<ReportItem severity="9" port="x" pluginName="Odd" pluginID="13" protocol="tcp"/></ReportHost>
<ReportHost name="10.0.0.6"><ReportItem severity="3" port="443" pluginName="Old server" pluginID="11" protocol="tcp"/></ReportHost></Report></NessusClientData_v2>"""
OPENVAS = b"""<report id="1"><name>n</name><report id="2"><host><ip>10.0.0.5</ip><start>2026-12-01</start><detail><name>best_os_txt</name><value>Linux</value></detail></host><results>
<result id="a"><name>Old server</name><host>10.0.0.5<hostname>web</hostname></host><port>443/tcp</port><nvt oid="1.3.6"><family>Web</family><refs><ref type="cve" id="CVE-2026-0002"/><ref type="url" id="CVE-2020-9999"/></refs><tags>summary=x|solution=Update.</tags></nvt>
<severity>9.8</severity><threat>High</threat><qod><value>80</value></qod><description>text</description></result>
<result id="b"><name>Wrong</name><host>10.0.0.5</host><port>general/tcp</port><nvt oid="1"/><severity>5.0</severity><threat>False Positive</threat></result></results></report></report>"""


class ReaderTests(unittest.TestCase):
    def test_nessus(self):
        got = reports.read(NESSUS)
        first, second = got["hosts"]
        self.assertEqual((first["host"], first["names"], first["login"], second["host"], second["login"]), ("10.0.0.5", ["web"], True, "10.0.0.6", None))
        self.assertEqual([(r["severity"], r["score"], r["port"], len(r["cve"])) for r in first["results"]], [("high", 8.1, 443, 2), ("info", None, 0, 0), ("info", None, 0, 0)])
        self.assertTrue(any("without a known severity" in n for n in got["notes"]))

    def test_openvas(self):
        got = reports.read(OPENVAS)
        rows = got["hosts"][0]["results"]
        self.assertEqual([(r["title"], r["severity"], r["cve"], r["port"], r["quality"], r["solution"]) for r in rows], [("Old server", "critical", ["CVE-2026-0002"], 443, 80, "Update.")])
        self.assertTrue(any("false positive" in n for n in got["notes"]))

    def test_refused(self):
        for data in (b"", b"<nmaprun/>", NESSUS[:300], b"<report/>", b'<!DOCTYPE a [<!ENTITY b "c">]><report/>', "<report/>".encode("utf-16")):
            with self.assertRaises(ValueError, msg=data[:30]):
                reports.read(data)
        for end in range(0, len(OPENVAS), 97):
            try:
                reports.read(OPENVAS[:end])
            except ValueError:
                pass

    def test_our_own_files(self):
        body = {"checks": [{"id": "a.b", "state": "seen", "cve": ["CVE-2026-0001"]}, {"id": "c", "state": "not seen", "cve": ["CVE-2026-0009"]}], "result": {"open": [{"fix": True, "cves": [["CVE-2026-0002", "low"]]}]},
                "rpm_entries": [{"cves": ["CVE-2026-0003"]}], "rows": [{"hits": [{"id": "CVE-2026-0004"}]}], "npm_entries": [{"entries": [{"id": "GHSA-1", "aliases": ["CVE-2026-0005"]}]}]}
        self.assertEqual(sorted(reports.ours(body)), [f"CVE-2026-000{i}" for i in (1, 2, 3, 4, 5)])


class CommandTests(unittest.TestCase):
    def test_import_and_compare(self):
        with tempfile.TemporaryDirectory() as box:
            base = Path(box)
            case = cases.new_case(base / "lab", "OTHER")
            (base / "a.nessus").write_bytes(NESSUS)
            case.evidence.add(base / "a.nessus")
            head = ["--root", str(case.root), "vuln"]
            code, text = run([*head, "import", "--case", "OTHER", "--evidence", "E001"])
            self.assertEqual(code, 0, text)
            found = case.findings.all()
            self.assertEqual([f.severity for f in found], ["info", "high"])
            self.assertEqual((found[1].title, found[1].confidence), ("Nessus reports: Old server", "low"))
            self.assertIn("this tool did not check it", found[1].detail)
            self.assertIn("10.0.0.5:443/tcp, 10.0.0.6:443/tcp", found[1].detail)
            (case.dir / "work" / "vuln-login-001.json").write_text(json.dumps({"checks": [{"id": "x", "state": "seen", "cve": ["CVE-2026-0002", "CVE-2026-0007"]}]}), encoding="utf-8")
            base_args = [*head, "compare", "--case", "OTHER", "--evidence", "E001", "--ours", "vuln-login-001.json"]
            code, text = run(base_args)
            self.assertNotEqual(code, 0)
            self.assertIn("--host", text)
            code, text = run([*base_args, "--host", "web"])
            self.assertEqual(code, 0, text)
            self.assertIn("Same: 1. Only ours: 1. Only Nessus: 1.", text)
            self.assertNotEqual(run([*head, "compare", "--case", "OTHER", "--evidence", "E001", "--ours", "../case.json", "--host", "web"])[0], 0)
            (base / "a.nessus").write_bytes(NESSUS + b" ")
            self.assertIn("has changed", run([*head, "import", "--case", "OTHER", "--evidence", "E001"])[1])


if __name__ == "__main__":
    unittest.main()
