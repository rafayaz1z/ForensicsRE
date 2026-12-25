"""va-01 (gap G58): every field of an Nmap XML file. v1.xml and v2.xml: scans of our own lab VM by itself (127.0.0.1, 127.0.0.53), 2026-12-19."""
import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre.engines.scan import nmap  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "nmap"


def rows(node):
    yield node.tag, sorted(node.attrib.items()), (node.text or "").strip()
    for c in node:
        yield from rows(c)


def ours(node):
    yield node["tag"], sorted(node["attrs"].items()), node.get("text", "").strip()
    for c in node.get("children", []):
        yield from ours(c)


class FieldTests(unittest.TestCase):
    def test_nothing_is_lost(self):
        for name in ("v1.xml", "v2.xml"):
            data = (DATA / name).read_bytes()
            self.assertEqual(list(ours(nmap.read(data).everything)), list(rows(ET.fromstring(data))), name)

    def test_fields(self):
        host, = nmap.read((DATA / "v1.xml").read_bytes()).hosts
        self.assertEqual([(p.number, p.product, p.method, p.sure) for p in host.ports], [(22, "OpenSSH", "probed", "10"), (631, "CUPS", "probed", "10")])
        self.assertIn("cpe:/a:openbsd:openssh:10.2p1", host.ports[0].cpes)
        self.assertEqual([x[:3] for x in host.not_open], [("53", "tcp", "closed"), ("80", "tcp", "closed"), ("5353", "tcp", "closed")])
        self.assertEqual([n for n, _ in host.ports[1].scripts], ["http-title", "http-server-header", "http-robots.txt"])
        self.assertEqual(host.distance, "0")

    def test_closed_and_unknown_states(self):
        states = {(h.address, p[0], p[2]) for h in nmap.read((DATA / "v2.xml").read_bytes()).hosts for p in h.not_open}
        self.assertIn(("127.0.0.1", "5353", "open|filtered"), states)

    def test_in_a_case(self):
        with tempfile.TemporaryDirectory() as box:
            case = cases.new_case(Path(box))
            item = cases.add_evidence(case, "scan.xml", (DATA / "v1.xml").read_bytes())
            res = cases.analyze(case, item["id"], addon="vulnerability_check")
            found = case.findings.all()
            work = json.loads(Path(res["report_path"]).read_text(encoding="utf-8"))
        self.assertEqual(found[-1].title, "Other fields of the Nmap scan")
        for text in ("80/tcp closed (reset): usually http", "cpe:/a:apple:cups:2.4", "script http-title:", "| Home - CUPS 2.4.16"):
            self.assertIn(text, found[-1].detail)
        self.assertEqual(work["scan"]["everything"]["tag"], "nmaprun")


if __name__ == "__main__":
    unittest.main()
