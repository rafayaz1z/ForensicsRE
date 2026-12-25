"""AmCache (Amcache.hve; branch win-04). Hives are built here; nothing comes from a real computer."""
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from hive_builder import build_hive, filetime, sz  # noqa: E402

from forensicsre.core import addons, coverage  # noqa: E402
from forensicsre.engines.windows import amcache, regf  # noqa: E402
from forensicsre.engines.windows.regf import iso  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

T0 = 1_790_000_000
SHA = "da39a3ee5e6b4b0d3255bfef95601890afd80709"


def key(values=(), time=0, **keys):
    return {"values": list(values), "keys": keys, "time": filetime(time) if time else 0}


def text(**values):
    return [(n, 1, sz(v)) if isinstance(v, str) else (n, 11, struct.pack("<Q", v)) for n, v in values.items()]


def tree(files=None, programs=None, **more):
    files = {
        "tool.exe|1": key(text(ProgramId="0000aa", FileId="0000" + SHA, LowerCaseLongPath="c:\\users\\lab\\tool.exe", Name="tool.exe", Publisher="", Size=5000,
                               LinkDate="08/02/2019 22:00:40", ProductName="", Version="1.0"), T0),
        "cmd.exe|2": key(text(ProgramId="0000bb", FileId="0000" + "ab" * 20, LowerCaseLongPath="c:\\windows\\system32\\cmd.exe", Size="0x7fac0"), T0 + 60),
        "big.iso|3": key(text(FileId="", LowerCaseLongPath="e:\\big.exe", Size=40_000_000), T0 - 60),
        "nothing|4": key(text(Name="no path"))} if files is None else files
    programs = {"0000aa": key(text(ProgramId="0000aa", Name="My Tool", Version="1.0", Publisher="Me", InstallDate="12/01/2026 10:00:00",
                                   RootDirPath="c:\\users\\lab", Source="AddRemoveProgram"), T0 + 1)} if programs is None else programs
    return key(Root=key(**{"InventoryApplicationFile": key(**files), "InventoryApplication": key(**programs), **more}))


def root(t):
    return regf.Hive(build_hive(t)).root


class ReaderTests(unittest.TestCase):
    def test_files_and_programs(self):
        self.assertTrue(amcache.looks_like(root(tree())))
        a = amcache.read(root(tree()))
        self.assertEqual([f["path"] for f in a["files"]], ["c:\\windows\\system32\\cmd.exe", "c:\\users\\lab\\tool.exe", "e:\\big.exe"])      # newest first
        f = a["files"][1]
        self.assertEqual((f["sha1"], f["noted"], f["size"], f["linked"], f["program"], f["version"]), (SHA, iso(filetime(T0)), 5000, "08/02/2019 22:00:40", "My Tool", "1.0"))
        self.assertEqual((a["files"][0]["size"], a["files"][0]["program"]), (0x7FAC0, None))
        self.assertIsNone(a["files"][2]["sha1"])
        p = a["programs"][0]
        self.assertEqual((p["name"], p["publisher"], p["installed"], p["folder"], p["noted"]), ("My Tool", "Me", "12/01/2026 10:00:00", "c:\\users\\lab", iso(filetime(T0 + 1))))
        self.assertTrue(any("1 file entry without a path" in n for n in a["notes"]))

    def test_hash_only_when_it_has_the_right_form(self):
        for bad in ("0001" + SHA, "0000zz" + SHA[2:], SHA, "0000" + SHA + "00"):
            a = amcache.read(root(tree({"a": key(text(FileId=bad, LowerCaseLongPath="c:\\a"))}, {})))
            self.assertIsNone(a["files"][0]["sha1"], bad)

    def test_old_layout_is_said(self):
        old = key(Root=key(File=key(**{"{g}": key(a=key(), b=key())}), Programs=key(x=key())))
        self.assertTrue(amcache.looks_like(root(old)))
        a = amcache.read(root(old))
        self.assertEqual(a["files"], [])
        self.assertTrue(any("older layout" in n and "2 files" in n for n in a["notes"]))

    def test_other_hives(self):
        for t in (key(), key(Root=key(Other=key())), key(Select=key())):
            self.assertFalse(amcache.looks_like(root(t)))


class AddonTests(unittest.TestCase):
    def analyse(self, data):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        case = cases.new_case(Path(t.name) / "base")
        p = Path(t.name) / "Amcache.hve"
        p.write_bytes(data)
        ev = case.evidence.add(p)["id"]
        module, manifest = addons.load_entry(cases.ROOT, "windows_activity")
        out = module.run(case, ev, manifest=manifest)
        found = case.findings.all()
        for f in found:
            self.assertTrue(f.not_checked, f.title)
            self.assertEqual(verdict_words("\n".join([f.title, f.detail, *f.not_checked])), [], f.title)
        return found, out["summary_text"], json.loads(Path(out["report_path"]).read_text(encoding="utf-8"))

    def test_findings(self):
        found, text_, work = self.analyse(build_hive(tree()))
        self.assertEqual([f.title for f in found], ["Program files Windows listed on this computer (AmCache): 3 files, 2 with SHA-1; this does not show that they ran",
                                                    "Installed programs in AmCache: 1 program"])
        d = found[0].detail
        self.assertLess(d.index("tool.exe"), d.index("cmd.exe"))
        self.assertIn(SHA, d)
        self.assertIn("first 31 MB", d)
        self.assertIn("first noted", d)
        self.assertEqual(found[0].event_time, iso(filetime(T0 + 60)))
        self.assertIn("My Tool", found[1].detail)
        self.assertIn("AmCache", text_)
        self.assertEqual(len(work["amcache"]["files"]), 3)

    def test_empty(self):
        found, _, _ = self.analyse(build_hive(tree({}, {})))
        self.assertEqual(len(found), 1)
        self.assertIn("0 files", found[0].title)

    def test_board(self):
        self.assertIn("AmCache", json.loads((ROOT / "addons/windows_activity/addon.json").read_text(encoding="utf-8"))["description"])
        self.assertEqual((ROOT / "docs/COVERAGE_BOARD.md").read_text(encoding="utf-8"), coverage.render_markdown(coverage.build_board(ROOT)))


if __name__ == "__main__":
    unittest.main()
