"""va-03 (gap G58): the offline CVE match. A small NVD file is written here; the real list is compared with vulners in lab/oracle_cve_match.py."""
import gzip
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from test_service_check import run  # noqa: E402

from forensicsre.engines.scan import cvedata  # noqa: E402


def entry(number, text, *nodes, score=7.5, together=False, status="Analyzed"):
    configs = [{"operator": "AND" if together else "OR", "nodes": [{"operator": "OR", "negate": False, "cpeMatch": n} for n in nodes]}] if nodes else []
    return {"cve": {"id": f"CVE-2026-{number}", "published": "2026-01-02T00:00:00", "vulnStatus": status, "descriptions": [{"lang": "en", "value": text}], "configurations": configs,
                    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"version": "3.1", "baseScore": score, "baseSeverity": "HIGH"}}]}}}


def name(version="*", update="*", product="toold", kind="a", vulnerable=True, **limits):
    return {"vulnerable": vulnerable, "criteria": f"cpe:2.3:{kind}:maker:{product}:{version}:{update}:*:*:*:*:*:*", **limits}


ENTRIES = [
    entry(1001, "before", [name(versionEndExcluding="2.5")]), entry(1002, "up to", [name(versionStartIncluding="2.0", versionEndIncluding="2.4.1")]),
    entry(1003, "after", [name(versionStartExcluding="2.4.1")]), entry(1004, "exact p1", [name("2.4.1", "p1")]), entry(1005, "exact p2", [name("2.4.1", "p2")]),
    entry(1006, "every version", [name()]), entry(1007, "on a system only", [name("2.4.1")], [name(product="otheros", kind="o", vulnerable=False)], together=True),
    entry(1008, "no version said", [name("-")]), entry(1009, "A fault in toold through 9.9 lets a user ..."), entry(1010, "other product", [name(product="toolds")]),
    entry(1011, "rejected", [name()], status="Rejected"), entry(1012, "only named near it: toold-extras is bad")]


def index(box, entries=ENTRIES):
    source, target = Path(box) / "nvdcve-2.0-2026.json.gz", Path(box) / "list.sqlite"
    source.write_bytes(gzip.compress(json.dumps({"format": "NVD_CVE", "version": "2.0", "timestamp": "2026-12-18T03:00:00", "vulnerabilities": entries}).encode()))
    books = Path(box) / "files_exploits.csv"
    books.write_text('id,file,description,codes\n77,exploits/x.py,"toold 2.4 - Something",CVE-2026-1001;OSVDB-1\n', encoding="utf-8")
    cvedata.build([source], target, books, workers=1)
    return target


class VersionTests(unittest.TestCase):
    def test_order(self):
        row = ["1.0-alpha1", "1.0-beta2", "1.0-rc1", "1.0", "1.0.1", "1.0.1a", "1.0.1f", "1.0.2", "1.0.10", "1.2", "2", "10.2"]
        for i, a in enumerate(row):
            for j, b in enumerate(row):
                self.assertEqual(cvedata.compare(a, b), (i > j) - (i < j), (a, b))
        self.assertEqual(cvedata.compare("2.4", "2.4.0"), 0)

    def test_names(self):
        self.assertEqual(cvedata.cpe("cpe:/a:openbsd:openssh:10.2p1"), ("openbsd", "openssh", "10.2", "p1"))
        self.assertEqual(cvedata.cpe("cpe:2.3:a:openbsd:openssh:9.3:p1:*:*:*:*:*:*"), ("openbsd", "openssh", "9.3", "p1"))
        self.assertEqual(cvedata.cpe("cpe:/a:apple:cups"), ("apple", "cups", "", ""))
        self.assertEqual(cvedata.cpe(r"cpe:2.3:a:x:a\:b:1.0:*:*:*:*:*:*:*"), ("x", "a:b", "1.0", ""))
        for bad in ("openssh", "cpe:/a", "cpe:/a::x", ""):
            self.assertIsNone(cvedata.cpe(bad), bad)


class MatchTests(unittest.TestCase):
    def setUp(self):
        self.box = tempfile.TemporaryDirectory()
        self.addCleanup(self.box.cleanup)
        self.path = index(self.box.name)
        self.index = cvedata.Index(self.path)
        self.addCleanup(self.index.close)

    def ids(self, version, update=""):
        return [int(h["id"][-4:]) for h in self.index.match("maker", "toold", version, update)["hits"]]

    def test_ranges(self):
        self.assertEqual(sorted(self.ids("2.4.1", "p1")), [1001, 1002, 1004, 1006, 1007])
        self.assertEqual(sorted(self.ids("2.4.1")), [1001, 1002, 1006, 1007])
        self.assertEqual(sorted(self.ids("2.4.2")), [1001, 1003, 1006])
        self.assertEqual(sorted(self.ids("2.5")), [1003, 1006])
        self.assertEqual(sorted(self.ids("1.9")), [1001, 1006])
        self.assertEqual(self.ids(""), [1006])

    def test_conditions_and_reasons(self):
        hits = {h["id"]: h for h in self.index.match("maker", "toold", "2.4.1")["hits"]}
        self.assertEqual(hits["CVE-2026-1007"]["only"], ["only together with: maker otheros"])
        self.assertEqual(hits["CVE-2026-1002"]["why"], "listed versions: from 2.0 and up to 2.4.1")
        self.assertEqual(hits["CVE-2026-1001"]["exploit_entries"], ["EDB-77 toold 2.4 - Something"])
        self.assertTrue(all(h["meaning"] == cvedata.SAYS for h in hits.values()))

    def test_short_version(self):
        """A service that says only "2.4" can be 2.4.0 or 2.4.9."""
        hits = {h["id"][-4:]: h["only"] for h in self.index.match("maker", "toold", "2.4")["hits"]}
        self.assertIn("cannot be decided", hits["1002"][0])
        self.assertEqual(hits["1006"], [])
        self.assertEqual({h["id"][-4:]: h["only"] for h in self.index.match("maker", "toold", "2.4.1")["hits"]}["1002"], [])

    def test_what_cannot_match_is_said(self):
        self.assertEqual(self.index.match("maker", "toold", "2.4.1")["without_version"], ["CVE-2026-1008"])
        self.assertEqual(self.index.only_in_text("toold"), ["CVE-2026-1009"])
        self.assertEqual((self.index.info["entries"], self.index.info["without_product_list"]), (11, 2))

    def test_nothing_is_overwritten(self):
        with self.assertRaisesRegex(ValueError, "exists already"):
            cvedata.build([Path(self.box.name) / "nvdcve-2.0-2026.json.gz"], self.path)

    def test_wrong_files(self):
        bad = Path(self.box.name) / "x.sqlite"
        bad.write_bytes(b"nothing")
        for path in (bad, Path(self.box.name) / "missing"):
            with self.assertRaises(ValueError):
                cvedata.Index(path)

    def test_command(self):
        with tempfile.TemporaryDirectory() as box:
            case = cases.new_case(Path(box))
            base = ["--root", str(case.root), "vuln", "match", "--case", case.case_id, "--data", str(self.path)]
            code, text = run([*base, "--cpe", "cpe:/a:maker:toold:2.4.1p1", "--cpe", "cpe:/a:maker:unknown:1"])
            first, second = case.findings.all()
            self.assertEqual(run([*base, "--cpe", "toold"])[0], 2)
            self.assertEqual(run(base)[0], 2)
        self.assertEqual(code, 0, text)
        self.assertEqual(first.title, "5 CVE entries for toold 2.4.1 p1 on the given name: possible, based on the version; not tested on the target")
        self.assertEqual((first.severity, first.confidence), ("low", "low"))
        self.assertIn("to be read by a person: CVE-2026-1009", first.detail)
        self.assertIn("not in the list at all", second.detail)
        self.assertIn("does not mean that the program has no weakness", second.detail)
        for word in ("vulnerable", "confirmed", " safe"):
            self.assertNotIn(word, (first.title + first.detail + second.detail).lower())


if __name__ == "__main__":
    unittest.main()
