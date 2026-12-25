"""va-22 (gap G58): RPM packages against the lists of Fedora, Rocky Linux, AlmaLinux and Red Hat."""
import gzip
import json
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import test_more_packages as more  # noqa: E402

from forensicsre import cli, vulncheck  # noqa: E402
from forensicsre.engines.scan import cvedata, rpmlists  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
UPDATE = """<?xml version="1.0"?><updates><update type="%s"><id>FEDORA-1</id><title>bash</title><issued date="2026-12-01 00:00:00"/><release>Fedora 43</release><severity>Important</severity>
<description>repairs CVE-2026-1111</description><references><reference title="CVE-2026-2222 x"/></references><pkglist><collection>
<package name="bash" version="5.3" release="1.fc43" epoch="2" arch="src"/><package name="bash" version="5.3" release="1.fc43" epoch="2" arch="x86_64"/><package name="bash" version="5.3" release="1.fc43" epoch="2" arch="i686"/>
</collection></pkglist></update></updates>"""


def osv(path, *rows):
    with zipfile.ZipFile(path, "w") as z:
        for i, (eco, name, fixed, purl) in enumerate(rows):
            z.writestr(f"{i}.json", json.dumps({"id": f"RLSA-{i}", "modified": "2026-12-01T", "summary": "Important: x", "upstream": ["CVE-2026-1"], "affected": [
                {"package": {"ecosystem": eco, "name": name, "purl": purl}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}))


class OrderTests(unittest.TestCase):
    def test_known_pairs(self):
        for a, b, want in (("1.0", "1.0", 0), ("1.0", "2.0", -1), ("2.0.1a", "2.0.1", 1), ("5.5p10", "5.5p1", 1), ("10xyz", "10.1xyz", -1), ("xyz10", "xyz10.1", -1), ("1.0~rc1", "1.0", -1), ("1.0~rc1", "1.0~rc2", -1),
                           ("1.0^", "1.0", 1), ("1.0^git1", "1.01", -1), ("1.0^20160101", "1.0.1", -1), ("1.0~rc1^git1", "1.0~rc1", 1), ("a", "1", -1), ("1.05", "1.5", 0), ("2_0", "2.0", 0), ("4.999.9", "5.0", -1)):
            self.assertEqual((rpmlists.compare(a, b), rpmlists.compare(b, a)), (want, -want), (a, b))
        self.assertEqual(rpmlists.newer(("1", "1", "1"), ("0", "9", "9")), 1)
        self.assertEqual(rpmlists.split("1:3.5.10-1.el9_9"), ("1", "3.5.10", "1.el9_9"))


class ListTests(unittest.TestCase):
    def setUp(self):
        box = tempfile.TemporaryDirectory()
        self.addCleanup(box.cleanup)
        self.box = Path(box.name)

    def index(self, *files):
        cvedata.build([], self.box / "index", rpm=list(files))
        return str(self.box / "index")

    def hits(self, data, version_id, ident="rocky", release="1.el9"):
        with closing(sqlite3.connect(data)) as db:
            return rpmlists.match(db, [{"name": "bash", "epoch": "2", "version": "5.2", "release": release, "arch": "x86_64"}], {"ID": ident, "VERSION_ID": version_id})

    def test_rocky(self):
        eco = "Rocky Linux:9"
        osv(self.box / "r.zip", (eco, "bash", "2:5.2-2.el9", ""), (eco, "bash", "9:1-1", "x?distro=rocky-linux-9-sig-cloud"), (eco, "bash", "1:9-9.el9", ""), (eco, "bash", "2:6-1.module+el9+1", ""), ("Rocky Linux:8", "bash", "3:1-1", ""),
            ("Red Hat:rhel_aus:9.2::baseos", "bash", "3:1-1", ""))
        data = self.index(self.box / "r.zip")
        got = self.hits(data, "9.9")
        self.assertEqual([(h["id"], h["installed"], h["fixed"], h["severity"]) for h in got], [("RLSA-0", "2:5.2-1.el9", "2:5.2-2.el9", "Important")])
        with self.assertRaisesRegex(ValueError, "no list for"):
            self.hits(data, "9.2", "rhel")

    def test_fedora(self):
        (self.box / "u.xml.gz").write_bytes(gzip.compress((UPDATE % "security").encode()))
        got = self.hits(self.index(self.box / "u.xml.gz"), "43", "fedora")
        self.assertEqual([(h["id"], h["cves"], h["fixed"]) for h in got], [("FEDORA-1", ["CVE-2026-1111", "CVE-2026-2222"], "2:5.3-1.fc43")])

    def test_refused(self):
        for name, text in (("a.xml", UPDATE % "bugfix"), ("b.xml", "<html/>"), ("c.xml", '<!DOCTYPE x [<!ENTITY a "b">]><updates/>'), ("d.xml", "<updates><update"), ("e.zip", "PK")):
            (self.box / name).write_text(text, encoding="utf-8")
            with closing(sqlite3.connect(":memory:")) as db:
                db.executescript(rpmlists.TABLES)
                with self.assertRaises(ValueError, msg=name):
                    rpmlists.add(db, self.box / name)

    def test_finding(self):
        base = more.system(self.box)
        (base / "etc/os-release").write_text('ID=rocky\nVERSION_ID="9.9"\nPRETTY_NAME="Rocky Linux 9.9"\n', encoding="utf-8")
        osv(self.box / "r.zip", ("Rocky Linux:9", "bash", "2:5.2-2.el9", ""))
        out = self.box / "cli-index"
        self.assertEqual(cli.main(["vuln", "data", "--rpm", str(self.box / "r.zip"), "--out", str(out)]), 0)
        case = cases.new_case(self.box / "c", "RPM")
        vulncheck.check_more_packages(case, ROOT, str(base), str(out))
        found = next(f for f in case.findings.all() if f.title.startswith("RPM"))
        self.assertEqual(found.title, "RPM packages: 1 entries for 1 of 1 packages name a newer, repaired package")
        self.assertIn("bash 2:5.2-1.el9, repaired in 2:5.2-2.el9: RLSA-0 (Important) CVE-2026-1", found.detail)
        self.assertTrue(any("not repaired yet" in x for x in found.not_checked))


if __name__ == "__main__":
    unittest.main()
