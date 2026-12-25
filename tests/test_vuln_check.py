"""Vulnerability Check (branch vuln-check): read one Nmap XML file with the vulners script. Ids are listed, never judged.

Answer key: the ids and scores are taken a second time from the plain text of the script (attribute "output"), with regular
expressions and no XML reader; the add-on reads the tables. The owner's real scan is checked the same way when it is there."""
import html
import json
import re
import sys
import tempfile
import time
import unittest
from collections import Counter
from pathlib import Path
from xml.sax.saxutils import quoteattr

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre.core import addons, coverage  # noqa: E402
from forensicsre.core.case import Case  # noqa: E402
from forensicsre.engines.scan import nmap  # noqa: E402

REAL = ROOT / "lab" / "demo" / "vuln" / "scan-20261217.xml"
SAYS = ("listed by version match from the vulners database, not tested on the target; "
        "distributions such as Ubuntu backport fixes without changing the version")
ROWS = [("cve", "CVE-2026-0001", "9.4", "false"), ("githubexploit", "9D6C1179-343F-5F43-9E3E-825A965D4E41", "9.8", "true"),
        ("cve", "CVE-2026-0002", "5.0", "false"), ("cve", "CVE-2026-0003", "5.0", "false"),
        ("1dayexploit", "1DAYEXPLOIT:CVE-2026-0001", "9.4", "true"), ("metasploit", "MSF:EXPLOIT-X-", "8.1", "true")]


def vulners(rows, cpe="cpe:/a:openbsd:openssh:10.2p1"):
    text = f"\n  {cpe}: \n" + "\n".join(f"    \t{i}\t{s}\thttps://vulners.com/{t}/{i}" + ("\t*EXPLOIT*" if e == "true" else "") for t, i, s, e in rows)
    tables = "".join(f'<table><elem key="cvss">{s}</elem><elem key="is_exploit">{e}</elem><elem key="type">{t}</elem>'
                     f'<elem key="id">{i}</elem></table>' for t, i, s, e in rows)
    return f'<script id="vulners" output={quoteattr(text, {chr(10): "&#xa;", chr(9): "&#x9;"})}><table key="{cpe}">{tables}</table></script>'


def port(number, inner="", state="open", service='<service name="ssh" product="OpenSSH" version="10.2p1 Ubuntu 2" extrainfo="protocol 2.0"/>'):
    return f'<port protocol="tcp" portid="{number}"><state state="{state}"/>{service}{inner}</port>'


def scan(ports, head="<!DOCTYPE nmaprun>", address="192.0.2.5", extra=""):
    return (f'<?xml version="1.0" encoding="UTF-8"?>{head}<nmaprun scanner="nmap" args="nmap -sV --script vuln -oX s.xml {address}" '
            f'start="1797485128" version="7.98"><hosthint><status state="up"/><address addr="{address}" addrtype="ipv4"/></hosthint>'
            f'<host><status state="up"/><address addr="{address}" addrtype="ipv4"/><hostnames><hostname name="lab.example" type="user"/>'
            f'</hostnames><ports><extraports state="closed" count="997"/>{ports}</ports></host>{extra}'
            f'<runstats><finished time="1797485140" exit="success"/></runstats></nmaprun>').encode()


SAMPLE = scan(port(22, vulners(ROWS)) + port(80, service='<service name="http"/>') + port(443, state="filtered"))


def key(data: bytes) -> list:
    """Second, independent reading: (id, score, exploit?) from the script's plain text."""
    out = []
    for text in re.findall(r'<script id="vulners" output="([^"]*)"', data.decode("utf-8")):
        out += [(i, s, bool(x)) for i, s, x in re.findall(r"^\s*\t([^\t\n]+)\t([\d.]+)\thttps://[^\t\n]+(\t\*EXPLOIT\*)?", html.unescape(text), re.M)]
    return sorted(out)


class ReaderTests(unittest.TestCase):
    def compare(self, data):
        ports = [p for h in nmap.read(data).hosts for p in h.ports]
        mine = [(e.id, e.score, False) for p in ports for e in p.cves] + [(e.id, e.score, True) for p in ports for e in p.exploits]
        self.assertEqual(sorted(mine), key(data))
        return mine

    def test_hosts_ports_services(self):
        s = nmap.read(SAMPLE)
        self.assertEqual((s.scanner_version, s.started, s.finished, s.notes), ("7.98", "2026-12-17T05:25:28+00:00", "2026-12-17T05:25:40+00:00", []))
        (h,) = s.hosts                                                  # the hosthint is not a second host
        self.assertEqual((h.address, h.names, h.state, h.other_ports), ("192.0.2.5", ["lab.example"], "up", {"closed": 997, "filtered": 1}))
        self.assertEqual([(p.number, p.protocol, p.service, p.product, p.version) for p in h.ports],
                         [(22, "tcp", "ssh", "OpenSSH", "10.2p1 Ubuntu 2"), (80, "tcp", "http", "", "")])

    def test_ids_against_the_plain_text(self):
        self.assertEqual(len(self.compare(SAMPLE)), 6)
        p = nmap.read(SAMPLE).hosts[0].ports[0]
        self.assertEqual([(e.id, e.score) for e in p.cves], [("CVE-2026-0001", "9.4"), ("CVE-2026-0002", "5.0"), ("CVE-2026-0003", "5.0")])
        self.assertEqual([e.source for e in p.exploits], ["githubexploit", "1dayexploit", "metasploit"])   # highest score first

    @unittest.skipUnless(REAL.is_file(), "the owner's scan file is not in the repository (lab data)")
    def test_real_scan_against_the_plain_text(self):
        data = REAL.read_bytes()
        mine = self.compare(data)
        self.assertEqual(Counter(e for _, _, e in mine), {False: 28, True: 59})

    def test_same_id_twice_is_counted_once(self):
        s = nmap.read(scan(port(22, vulners(ROWS) + vulners([("cve", "CVE-2026-0002", "7.0", "false")], "cpe:/a:x:y"))))
        self.assertEqual([(e.id, e.score) for e in s.hosts[0].ports[0].cves][1], ("CVE-2026-0002", "7.0"))
        self.assertEqual(len(s.hosts[0].ports[0].cves), 3)

    def test_odd_entries(self):
        rows = [("cve", "not a cve", "5.0", "false"), ("cve", "CVE-2026-0009", "99", "false"), ("cve", "CVE-2026-0010", "x", "false")]
        p = nmap.read(scan(port(22, vulners(rows)))).hosts[0].ports[0]
        self.assertEqual(([e.id for e in p.others], [(e.id, e.score) for e in p.cves]),
                         (["not a cve"], [("CVE-2026-0009", None), ("CVE-2026-0010", None)]))

    def test_not_readable(self):
        bomb = '<!DOCTYPE nmaprun [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;">]>'
        for data, word in ((b"", "XML"), (b"hello", "XML"), (b"<html></html>", "Nmap"), (SAMPLE[:120], "XML"), (b"<html><p>", "XML"),
                           (scan(port(22), head=bomb), "entity"), (b"<a>" * 5000, "deep"),
                           (scan("", head='<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]>'), "entity")):
            with self.subTest(data[:60]), self.assertRaisesRegex(nmap.NotReadable, word):
                nmap.read(data)

    def test_many_entries_end(self):
        start = time.monotonic()
        rows = [("cve", f"CVE-2026-{i:05d}", "5.0", "false") for i in range(20_000)]
        s = nmap.read(scan(port(22, vulners(rows))))
        self.assertEqual(len(s.hosts[0].ports[0].cves), nmap.MAX_IDS)
        self.assertTrue(any(str(nmap.MAX_IDS) in n for n in s.notes))
        self.assertLess(time.monotonic() - start, 30)


class AddonTests(unittest.TestCase):
    def analyze(self, data):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "scan.xml"
        path.write_bytes(data)
        case = Case.create(tmp.name, "VULN-1", examiner="t", title="t", authorized=True)
        case.evidence.add(path)
        module, manifest = addons.load_entry(ROOT, "vulnerability_check")
        result = module.run(case, "E001", root=ROOT, manifest=manifest)
        self.assertEqual(path.read_bytes(), data)
        return case, result, case.findings.all()

    def test_findings(self):
        case, result, found = self.analyze(SAMPLE)
        self.assertEqual([(f.severity, f.confidence, f.tags[0]) for f in found],
                         [("info", "high", "nmap"), ("low", "low", "cve-list"), ("low", "low", "exploit-list"),
                          ("info", "high", "nmap")])          # va-01: the other fields of the scan, always last
        self.assertEqual(found[0].title, "Nmap scan read: 1 host, 2 open ports")
        for must in ("192.0.2.5", "22/tcp", "OpenSSH 10.2p1 Ubuntu 2", "80/tcp", "997 closed", "nmap -sV --script vuln", "2026-12-17 05:25:28 UTC"):
            self.assertIn(must, found[0].detail)
        self.assertIn("3 CVE ids for ssh on 192.0.2.5 port 22/tcp (OpenSSH 10.2p1 Ubuntu 2)", found[1].title)
        self.assertIn("3 exploit database ids for ssh on 192.0.2.5 port 22/tcp", found[2].title)
        self.assertIn("Score 5.0 (2): CVE-2026-0002, CVE-2026-0003", found[1].detail)
        self.assertIn("githubexploit, score 9.8 (1): 9D6C1179-343F-5F43-9E3E-825A965D4E41", found[2].detail)
        self.assertNotIn("1DAYEXPLOIT", found[1].detail)
        data = json.loads((case.dir / "work" / "E001-vulnerability_check-001.json").read_text(encoding="utf-8"))
        self.assertEqual(len(data["scan"]["hosts"][0]["ports"][0]["cves"]), 3)
        self.assertTrue(case.custody.verify()[0])

    def test_every_line_with_ids_says_what_it_is(self):
        _, result, found = self.analyze(SAMPLE)
        texts = [line for f in found for line in (f.title, *f.detail.split("\n"))] + result["summary_text"].split("\n")
        lines = [x for x in texts if re.search(r"CVE-\d|CVE ids|exploit database ids|score \d", x, re.I)]
        self.assertGreater(len(lines), 8)
        for line in lines:
            self.assertIn(SAYS, line)

    def test_the_target_is_never_judged(self):
        for data in (SAMPLE, scan(port(22)), scan("")):
            _, result, found = self.analyze(data)
            for f in found:
                low = " ".join([f.title, f.detail, *f.not_checked, result["summary_text"]]).lower()
                for word in ("vulnerable", "safe", "clean", "malicious", "proof", "affected", "exploitable", "secure"):
                    self.assertNotIn(word, low)

    def test_nothing_listed_is_not_a_result_about_the_target(self):
        found = self.analyze(scan(port(22)))[2]
        self.assertEqual(len(found), 1)
        self.assertIn("No ids are listed in this file. This says nothing about the target", found[0].detail)

    def test_other_scripts_are_named(self):
        found = self.analyze(scan(port(80, '<script id="http-csrf" output="VULNERABLE"/>')))[2]
        self.assertTrue(any("http-csrf" in n for n in found[0].not_checked))

    def test_not_a_scan(self):
        found = self.analyze(b"hello")[2]
        self.assertEqual(len(found), 1)
        self.assertIn("not analyzed", found[0].title)

    def test_board(self):
        row = {r["name"]: r for r in coverage.build_board(ROOT)}["Vulnerability Check"]
        self.assertEqual(row["status"], "partial")
        for must in ("Nmap", "version match", "Not yet", "G58"):
            self.assertIn(must, row["note"])


if __name__ == "__main__":
    unittest.main()
