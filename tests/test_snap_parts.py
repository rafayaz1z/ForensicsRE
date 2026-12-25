"""vx-05 (gap G58): the packages inside snaps, and the squashfs reader. tests/data/squashfs was made with mksquashfs from harmless files of our own;
real snaps against the mounted files and OpenSCAP: docs/oracle/snaps-2026-12-20.txt."""
import hashlib
import io
import json
import random
import shutil
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.disk import squashfs  # noqa: E402
from forensicsre.engines.scan import cvedata, snapparts  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "squashfs"
BIG = "c2d089efb0b4e5c6366003334703acf950e21532db4da23f2b448f7c9f1bf4b1"
LIST = """<?xml version="1.0"?><oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:l="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
<generator><timestamp>2026-12-01T00:00:00</timestamp></generator><definitions>
<definition class="inventory" id="d1"><metadata><title>Check that Ubuntu 24.04 LTS (noble) is installed.</title></metadata></definition>
<definition class="patch" id="d2"><metadata><title>USN-1-1 -- one vulnerability</title><description>It could be made to crash. Update Instructions: x</description>
<advisory><cve priority="medium" cvss_score="5.5">CVE-2026-0001</cve></advisory></metadata><criteria><criterion test_ref="t1"/></criteria></definition></definitions>
<tests><l:dpkginfo_test id="t1"><l:object object_ref="o1"/><l:state state_ref="s1"/></l:dpkginfo_test></tests>
<objects><l:dpkginfo_object id="o1"><l:name>libone1</l:name></l:dpkginfo_object></objects>
<states><l:dpkginfo_state id="s1"><l:evr datatype="debian_evr_string" operation="less than">0:1.0-2</l:evr></l:dpkginfo_state></states></oval_definitions>"""


class SquashfsTests(unittest.TestCase):
    def test_each_packing(self):
        for kind in ("xz", "lzo", "gzip", "zstd", "lz4", "lzma"):
            if kind == "zstd" and sys.version_info < (3, 14):
                continue
            with self.subTest(kind), open(DATA / f"tool-{kind}.snap", "rb") as handle:
                image = squashfs.Image(handle)
                self.assertEqual(image.kind, kind)
                self.assertIn(b"libtwo=2:3.1", image.read("snap/manifest.yaml"))
                self.assertEqual(hashlib.sha256(image.read("lib/big.bin")).hexdigest(), BIG)
                for i in (0, 1, 150, 299):
                    self.assertEqual(image.read(f"lib/f{i:03}"), f"file {i}\n".encode() * i)
                self.assertEqual(image.read("lib/link"), image.read("snap/manifest.yaml"))
                self.assertEqual([image.read(p) for p in ("lib/broken", "lib/loop", "lib", "no/such", "lib/f001/x")], [None] * 5)

    def test_what_is_not_read_says_so(self):
        strange = bytearray((DATA / "tool-lz4.snap").read_bytes())
        strange[20:22] = b"\x09\0"                                        # a kind of packing that does not exist
        with self.assertRaisesRegex(squashfs.NotRead, "packed with 9, which is not read"):
            squashfs.Image(io.BytesIO(bytes(strange)))
        for data in (b"", b"hsqs", bytes(200)):
            with self.assertRaises(squashfs.NotRead):
                squashfs.Image(io.BytesIO(data))

    def test_damaged_images(self):
        rng = random.Random(9)
        for kind in ("xz", "lzo", "gzip", "lz4", "lzma"):
            good = (DATA / f"tool-{kind}.snap").read_bytes()
            for _ in range(60):
                bad = bytearray(good[:rng.randrange(96, len(good))] if rng.random() < 0.3 else good)
                for _ in range(4):
                    bad[rng.randrange(8, len(bad))] = rng.randrange(256)
                try:
                    squashfs.Image(io.BytesIO(bytes(bad))).read("lib/big.bin")
                except (ValueError, struct.error, IndexError):
                    pass


class PartsTests(unittest.TestCase):
    def test_lists(self):
        listed = "Desired=Unknown\n||/ Name Version\nii  base-files  13ubuntu10.4  amd64  x\nii  libc6:amd64  2.39-0ubuntu8.3  amd64  x\nrc  gone  1  amd64 x\n"
        manifest = "parts:\n  a:\n    stage-packages:\n    - no=1\nprimed-stage-packages:\n- libone1=1.0-1\n- 'libc6=2.39-0ubuntu8.3'\n- libc6=2.40\narchitectures:\n- amd64=1\n"
        got = snapparts.packages(manifest, listed)
        self.assertEqual({n: [v[0] for v in r] for n, r in got.items()}, {"base-files": ["13ubuntu10.4"], "libc6": ["2.39-0ubuntu8.3", "2.40"], "libone1": ["1.0-1"]})

    def test_mounted_and_packed(self):
        with tempfile.TemporaryDirectory() as box:
            base = Path(box)
            (base / "snap/open/7/meta").mkdir(parents=True)
            (base / "snap/open/7/meta/snap.yaml").write_text("name: open\nversion: '9'\n", encoding="utf-8")
            (base / "snap/open/current").write_text("7", encoding="utf-8")
            (base / "snap/lost").mkdir()
            (base / "snap/lost/current").write_text("3", encoding="utf-8")
            (base / "var/lib/snapd/snaps").mkdir(parents=True)
            for name in ("tool_4", "tool_12", "other_2"):
                shutil.copy(DATA / "tool-xz.snap", base / f"var/lib/snapd/snaps/{name}.snap")
            (base / "var/lib/snapd/snaps/bad_1.snap").write_bytes(b"hsqs" + bytes(200))
            (base / "var/lib/snapd/state.json").write_text(json.dumps({"data": {"snaps": {"tool": {"current": "4"}}}}), encoding="utf-8")
            rows, notes = snapparts.read(base)
        got = {r["name"]: (r["revision"], r["version"], r["release"], len(r["packages"]), r["from"]) for r in rows}
        self.assertEqual(got, {"open": ("7", "9", "", 0, "mounted snap"), "lost": ("3", "", "", 0, ""), "tool": ("4", "1.5", "noble", 2, "file tool_4.snap"), "other": ("2", "1.5", "noble", 2, "file other_2.snap"),
                               "bad": ("1", "", "", 0, "")})
        text = "\n".join(notes)
        for part in ("the snap lost is neither mounted", "the snap bad could not be read: only squashfs 4", "which revision of other is in use is not recorded"):
            self.assertIn(part, text)
        self.assertNotIn("which revision of tool", text)

    def test_findings(self):
        with tempfile.TemporaryDirectory() as box:
            case, base = cases.new_case(Path(box)), Path(box) / "copy"
            (base / "var/lib/snapd/snaps").mkdir(parents=True)
            shutil.copy(DATA / "tool-lzo.snap", base / "var/lib/snapd/snaps/tool_4.snap")
            path = Path(box) / "com.ubuntu.noble.usn.oval.xml"
            path.write_text(LIST, encoding="utf-8")
            got = vulncheck.check_snaps(case, cases.ROOT, str(base), [str(path)], None)
            none = vulncheck.check_snaps(case, cases.ROOT, str(base), [], None)
            found = case.findings.all()
            self.assertIsNone(vulncheck.check_snaps(case, cases.ROOT, str(Path(box) / "nothing"), [], None))
        self.assertEqual(found[0].title, "Snaps: 1 installed, 1 compared, 1 hold packages with a newer, repaired version")
        self.assertEqual(found[1].title, "Snap tool: 1 known weakness entry, repaired in a newer package than the one inside")
        self.assertIn("libone1: inside 1.0-1, repaired in 0:1.0-2", found[1].detail)
        self.assertIn("sudo snap refresh tool", found[1].detail)
        self.assertEqual(len(got["findings"]), 2)
        self.assertIn("no list for Ubuntu noble was given", "\n".join(none["lines"]))

    def test_an_index_without_a_cve_list_says_nothing_about_programs(self):
        """reva-final-11: "0 entries in the CVE list" was printed although the index held only OSV's lists."""
        with tempfile.TemporaryDirectory() as box:
            box = Path(box)
            case, base = cases.new_case(box), box / "copy"
            (base / "snap/firefox/7/meta").mkdir(parents=True)
            (base / "snap/firefox/7/meta/snap.yaml").write_text("name: firefox\nversion: 154.0-1\n", encoding="utf-8")
            (base / "snap/firefox/current").write_text("7", encoding="utf-8")
            with zipfile.ZipFile(box / "Go-all.zip", "w") as z:
                z.writestr("GO-1.json", json.dumps({"id": "GO-1", "modified": "2026-12-01T00:00:00Z", "affected": [{"package": {"ecosystem": "Go", "name": "a/b"}}]}))
            cvedata.build([], box / "index.db", osv=[box / "Go-all.zip"])
            text = "\n".join(vulncheck.check_snaps(case, cases.ROOT, str(base), [], str(box / "index.db"))["lines"])
        self.assertIn("own version 154.0 as mozilla firefox: not compared: the index holds no CVE list", text)
        self.assertNotIn("0 entries", text)

    def test_the_right_list_is_chosen(self):
        lists = ["x/com.ubuntu.noble.usn.oval.xml.bz2", "x/com.ubuntu.resolute.usn.oval.xml.bz2"]
        self.assertEqual(vulncheck._fitting(lists, "resolute"), lists[1])
        self.assertEqual(vulncheck._fitting(lists[:1], "resolute"), lists[0])
        with self.assertRaisesRegex(ValueError, "none of the given lists"):
            vulncheck._fitting(lists, "jammy")


if __name__ == "__main__":
    unittest.main()
