"""va-09 (gap G58): Debian's security tracker and OSV next to NVD, with small made-up lists. Real lists: lab/oracle_second_lists.py."""
import json
import sys
import tempfile
import unittest
import zipfile
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from test_cve_match import ENTRIES, index  # noqa: E402,F401
import test_cve_match as base  # noqa: E402

from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.scan import cvedata, secondlists  # noqa: E402


def sid(status, fixed=""):
    return {"description": "made up", "releases": {"sid": {"status": status, **({"fixed_version": fixed} if fixed else {})}}}


DEBIAN = {"toold": {"CVE-2026-9001": sid("resolved", "1:2.5-1"), "CVE-2026-9002": sid("resolved", "1.0-1"), "CVE-2026-9003": sid("open"),
                    "CVE-2026-9004": sid("resolved", "0"), "CVE-2026-9005": sid("resolved", "2.0+dfsg-4"), "TEMP-1": sid("open")}}
OSV = [{"id": "PYSEC-1", "aliases": ["CVE-2026-1"], "summary": "first", "affected": [{"package": {"ecosystem": "PyPI", "name": "Some_Pack"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2"}, {"introduced": "2.0"}, {"fixed": "2.0.3"}]}], "versions": ["1.0", "1.1"]}]},
       {"id": "PYSEC-2", "summary": "only a list", "affected": [{"package": {"ecosystem": "PyPI", "name": "some.pack"}, "versions": ["5.0"]}]},
       {"id": "PYSEC-3", "withdrawn": "2026-01-01", "affected": [{"package": {"ecosystem": "PyPI", "name": "some-pack"}, "versions": ["1.0"]}]},
       {"id": "PYSEC-4", "summary": "last", "affected": [{"package": {"ecosystem": "PyPI", "name": "some-pack"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "3"}, {"last_affected": "3.1"}]}]}]}]


def build(box):
    box = Path(box)
    (box / "deb.json").write_text(json.dumps(DEBIAN), encoding="utf-8")
    with zipfile.ZipFile(box / "osv.zip", "w") as z:
        for e in OSV:
            z.writestr(e["id"] + ".json", json.dumps(e))
    (box / "nvdcve-2.0-2026.json").write_text(json.dumps({"format": "NVD_CVE", "version": "2.0", "timestamp": "2026-12-19T00:00:00", "vulnerabilities": ENTRIES}), encoding="utf-8")
    info = cvedata.build([box / "nvdcve-2.0-2026.json"], box / "index", debian=box / "deb.json", osv=box / "osv.zip")
    return box / "index", info


class SecondListTests(unittest.TestCase):
    def test_debian_versions(self):
        for text, want in (("1:10.5p1-1", ("10.5p1", "1")), ("2.0+dfsg-4", ("2.0", "4")), ("3.1", ("3.1", "")), ("1.2~rc1-2", ("1.2", "2"))):
            self.assertEqual(secondlists.upstream(text), want)

    def test_debian_and_osv(self):
        with tempfile.TemporaryDirectory() as box:
            path, info = build(box)
            self.assertEqual((info["sources"]["deb.json"]["entries"], info["sources"]["osv.zip"]["entries"]), (5, 3))
            with closing(cvedata.Index(path)) as x:
                got = secondlists.debian(x.db, "toolmaker", "toold", "2.0")
                self.assertEqual(([c for c, _ in got["later"]], got["open"], [c for c, _ in got["same"]], got["not_affected"]),
                                 (["CVE-2026-9001"], ["CVE-2026-9003"], ["CVE-2026-9005"], ["CVE-2026-9004"]))
                self.assertIsNone(secondlists.debian(x.db, "nobody", "nothing", "1"))
                ids = lambda v: [h["id"] for h in secondlists.python(x.db, "Some.Pack", v)]  # noqa: E731
                self.assertEqual([ids(v) for v in ("1.0", "1.2", "2.0.2", "2.0.3", "5.0", "3.1", "3.1.1", "2.0rc1")], [["PYSEC-1"], [], ["PYSEC-1"], [], ["PYSEC-2"], ["PYSEC-4"], [], []])
                self.assertEqual(secondlists.python(x.db, "some-pack", "1.0")[0]["fixed"], "1.2")

    def test_order_of_python_versions(self):
        order = ["1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0+local", "1.0.post1", "1.1", "1!0.1"]
        keys = [secondlists.pep440(v) for v in order]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(secondlists.pep440("1.0.0"), secondlists.pep440("1.0"))
        self.assertIsNone(secondlists.pep440("not a version"))

    def test_finding_shows_both_lists(self):
        with tempfile.TemporaryDirectory() as box:
            path, _ = build(box)
            case = cases.new_case(Path(box) / "c", "SECOND")
            vulncheck.match(case, Path(vulncheck.__file__).resolve().parent.parent, [("here", ("toolmaker", "toold", "2.0", ""))], path)
            text = case.findings.all()[0].detail
            self.assertIn("Second list, Debian security tracker, package toold: 1 entries were repaired in a later version than 2.0, 1 have no repair yet", text)
            self.assertIn("Only Debian: ", text)
            self.assertIn("It does not say since which version", text)

    def test_wrong_files(self):
        with tempfile.TemporaryDirectory() as box:
            path = Path(box) / "x.json"
            path.write_text("{}", encoding="utf-8")
            with self.assertRaises(ValueError):
                secondlists.add_debian(None, path)


if __name__ == "__main__":
    unittest.main()
