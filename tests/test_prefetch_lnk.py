"""Prefetch files and shortcuts (branch prefetch-lnk): small files built in tests/prefetch_builder.py, and buffers that
Windows itself compressed (tests/data/xpress_windows.json, made by lab/oracle_xpress.py)."""
import base64
import json
import random
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from prefetch_builder import build_lnk, build_pf, pack_literals  # noqa: E402

from forensicsre.core import addons, coverage  # noqa: E402
from forensicsre.core.case import Case  # noqa: E402
from forensicsre.engines.windows import lnk, prefetch, xpress  # noqa: E402
from forensicsre.engines.windows.regf import NotReadable  # noqa: E402

C, STICK = "\\VOLUME{01dd8e8716de3a93-0fedcba9}", "\\VOLUME{0000000000000000-1234abcd}"
FILES = (C + "\\WINDOWS\\SYSTEM32\\NTDLL.DLL", C + "\\WINDOWS\\SYSTEM32\\NOTEPAD.EXE", STICK + "\\DOCS\\GAPS.MD",
         C + "\\USERS\\LAB\\DESKTOP\\TEST.TXT", C + "\\USERS\\LAB\\APPDATA\\LOCAL\\X.DAT",
         C + "\\USERS\\LAB\\MUSIC\\DESKTOP.INI")
VOLUMES = ((STICK, None, 0x1234ABCD), (C, "2026-12-18 00:31:14", 0x0FEDCBA9))
WORDS = ("safe", "clean", "malicious", "proof", "proves")


def pf(**kw):
    return build_pf(**{"files": FILES, "volumes": VOLUMES, **kw})


class XpressTests(unittest.TestCase):
    def test_buffers_compressed_by_windows(self):
        plain = [bytes(range(97, 123)) * 12, b"abc" * 30000, b"\0" * 70000 + bytes(range(256))]
        rows = json.loads((ROOT / "tests/data/xpress_windows.json").read_text(encoding="utf-8"))
        for want, row in zip(plain, rows, strict=True):
            self.assertEqual(xpress.decompress(base64.b64decode(row["packed"]), len(want)), want, row["plain"])

    def test_more_than_one_block(self):
        data = random.Random(3).randbytes(150_000)
        self.assertEqual(xpress.decompress(pack_literals(data), len(data)), data)

    def test_damaged_data_is_refused(self):
        good = pack_literals(b"hello world!")
        for bad in (b"", good[:200], bytes(256) + b"abcd", b"\x11" * 256 + bytes(20), good[:258]):
            with self.assertRaises(NotReadable):
                xpress.decompress(bad, 12)
        row = json.loads((ROOT / "tests/data/xpress_windows.json").read_text(encoding="utf-8"))[1]
        with self.assertRaises(NotReadable):                # a match that is longer than the stated size
            xpress.decompress(base64.b64decode(row["packed"]), 1000)


class PrefetchTests(unittest.TestCase):
    def test_fields(self):
        for kw in ({}, {"packed": False}, {"old30": True}, {"version": 31}, {"version": 26}):
            with self.subTest(kw):
                p = prefetch.read(pf(**kw))
                self.assertEqual((p.name, p.run_count, p.hash), ("NOTEPAD.EXE", 5, "C5670914"))
                self.assertEqual(p.times, ["2026-12-18T10:03:10+00:00", "2026-12-18T10:00:35+00:00"])
                self.assertEqual(p.last_run, "2026-12-18T10:03:10+00:00")
                self.assertEqual(p.files, list(FILES))
                self.assertEqual(p.volumes, [
                    {"device": STICK, "serial": "1234-ABCD", "created": None},
                    {"device": C, "serial": "0FED-CBA9", "created": "2026-12-18T00:31:14+00:00"}])
                self.assertEqual(p.program, FILES[1])
                self.assertEqual(p.interesting, [FILES[2], FILES[3]])
                self.assertEqual(p.notes, [])

    def test_windows_7_has_one_time(self):
        p = prefetch.read(pf(version=23, times=("2026-12-18 10:03:10",), packed=False))
        self.assertEqual((p.run_count, p.times), (5, ["2026-12-18T10:03:10+00:00"]))

    def test_the_newest_time_need_not_be_the_first(self):
        p = prefetch.read(pf(times=("2026-12-18 10:00:54", "2026-12-18 10:01:01")))
        self.assertEqual(p.last_run, "2026-12-18T10:01:01+00:00")

    def test_refused(self):
        raw = bytearray(pf(packed=False))
        raw[0] = 99
        for bad, word in ((bytes(raw), "version 99"), (b"MAM\x04" + struct.pack("<I", 1 << 31) + bytes(400), "size"),
                          (b"MAM\x03" + bytes(400), "compress"), (pf()[:300], ""), (b"MAM\x04", ""), (b"", "")):
            with self.assertRaises(NotReadable) as e:
                prefetch.read(bad)
            self.assertIn(word, str(e.exception))

    def test_damage_is_said_and_never_crashes(self):
        raw = bytearray(pf(packed=False))
        struct.pack_into("<I", raw, 108, 0xFFFFFF00)
        p = prefetch.read(bytes(raw))
        self.assertEqual((p.run_count, p.volumes), (5, []))
        self.assertTrue(any("volume" in n for n in p.notes))
        r, start = random.Random(5), time.monotonic()
        for source in (pf(packed=False), pf()):
            for _ in range(400):
                b = bytearray(source)
                for _ in range(r.randint(1, 8)):
                    b[r.randrange(len(b))] = r.randrange(256)
                try:
                    prefetch.read(bytes(b[:r.randint(1, len(b))] if r.random() < .3 else b))
                except NotReadable:
                    pass
        self.assertLess(time.monotonic() - start, 60)


class ShortcutTests(unittest.TestCase):
    def test_file_on_a_stick(self):
        s = lnk.read(build_lnk("E:\\docs\\GAPS.md", drive=2, serial=0x1234ABCD, label="STICK", size=127327,
                               workdir="E:\\docs", machine="lab-pc"))
        self.assertEqual((s.target, s.drive_type, s.serial, s.label), ("E:\\docs\\GAPS.md", "removable", "1234-ABCD", "STICK"))
        self.assertEqual((s.size, s.folder, s.machine, s.working_dir), (127327, False, "lab-pc", "E:\\docs"))
        self.assertEqual((s.created, s.modified, s.accessed), ("2026-12-18T09:59:56+00:00",) * 3)
        self.assertEqual(s.notes, [])

    def test_folder_unicode_network_and_address(self):
        s = lnk.read(build_lnk("C:\\Users\\اردو", unicode_path=True, attributes=0x10, relative="..\\x"))
        self.assertEqual((s.target, s.folder, s.drive_type, s.relative), ("C:\\Users\\اردو", True, "fixed", "..\\x"))
        s = lnk.read(build_lnk(network=("\\\\SERVER\\share", "dir\\a.txt")))
        self.assertEqual((s.target, s.share), ("\\\\SERVER\\share\\dir\\a.txt", "\\\\SERVER\\share"))
        s = lnk.read(build_lnk(uri="ms-gamingoverlay://kglcheck/", times=(None,) * 3))
        self.assertEqual((s.target, s.created, s.drive_type), ("ms-gamingoverlay://kglcheck/", None, None))

    def test_no_target(self):
        self.assertIsNone(lnk.read(build_lnk()).target)

    def test_letters_outside_ascii_in_the_old_text_form_are_said(self):
        self.assertTrue(any("letters" in n for n in lnk.read(build_lnk("C:\\caf\xe9.txt")).notes))

    def test_refused_and_damaged(self):
        for bad in (b"", b"L\0\0\0" + bytes(100), build_lnk("C:\\a")[:60]):
            with self.assertRaises(NotReadable):
                lnk.read(bad)
        self.assertTrue(lnk.read(build_lnk("C:\\a.txt")[:100]).notes)
        good, r = build_lnk("C:\\a.txt", relative="x", workdir="y", machine="m", uri="u:"), random.Random(6)
        for _ in range(3000):
            b = bytearray(good)
            for _ in range(r.randint(1, 8)):
                b[r.randrange(len(b))] = r.randrange(256)
            try:
                lnk.read(bytes(b))
            except NotReadable:
                pass


class AddonTests(unittest.TestCase):
    def run_on(self, data, name):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (tmp / name).write_bytes(data)
        case = Case.create(tmp, "PF-1", examiner="t", title="t", authorized=True)
        case.evidence.add(tmp / name)
        module, manifest = addons.load_entry(ROOT, "windows_activity")
        out = module.run(case, "E001", root=ROOT, manifest=manifest)
        work = json.loads((case.dir / "work" / "E001-windows_activity-001.json").read_text(encoding="utf-8"))
        self.assertTrue(case.custody.verify()[0])
        self.assertEqual((tmp / name).read_bytes(), data)
        found = case.findings.all()
        for f in found:
            self.assertTrue(f.not_checked)
            self.assertFalse([w for w in WORDS if w in f"{f.title} {f.detail} {f.not_checked}".lower().split()])
        return found, out["summary_text"], work

    def test_prefetch(self):
        found, text, work = self.run_on(pf(), "NOTEPAD.EXE-C5670914.pf")
        self.assertEqual([f.title for f in found], ["Windows recorded runs of a program: NOTEPAD.EXE, 5 runs, last 2026-12-18 10:03:10 UTC"])
        f = found[0]
        self.assertEqual((f.event_time, f.severity, f.tags), ("2026-12-18T10:03:10+00:00", "info", ["prefetch", "program-run"]))
        for part in ("2026-12-18 10:00:35 UTC", "1234-ABCD", "0FED-CBA9", "GAPS.MD", "TEST.TXT"):
            self.assertIn(part, f.detail)
        self.assertNotIn("X.DAT", f.detail)
        self.assertNotIn("\\DESKTOP.INI", f.detail)          # Windows puts one into most folders: said, not listed
        self.assertIn("desktop.ini", f.detail)
        self.assertIn("who started", " ".join(f.not_checked))
        self.assertIn("GAPS.MD", text)
        self.assertEqual((work["prefetch"]["run_count"], len(work["prefetch"]["files"])), (5, 6))

    def test_one_run(self):
        self.assertIn("1 run, last", self.run_on(pf(runs=1, times=("2026-12-18 10:03:10",)), "a.pf")[0][0].title)

    def test_shortcut(self):
        found, text, work = self.run_on(build_lnk("E:\\docs\\GAPS.md", drive=2, serial=0x1234ABCD, label="STICK"), "GAPS.md.lnk")
        self.assertEqual(found[0].title, "Shortcut points to a file: E:\\docs\\GAPS.md, removable drive STICK, volume serial 1234-ABCD")
        self.assertEqual((found[0].event_time, found[0].severity), (None, "low"))
        self.assertEqual(found[0].tags, ["shortcut", "removable-drive"])
        self.assertIn("when the shortcut was made or used", " ".join(found[0].not_checked))
        self.assertEqual(work["shortcut"]["serial"], "1234-ABCD")
        found, _, _ = self.run_on(build_lnk("C:\\Users", attributes=0x10), "Users.lnk")
        self.assertEqual((found[0].title, found[0].severity), ("Shortcut points to a folder: C:\\Users, fixed drive, volume serial 0FED-CBA9", "info"))

    def test_shortcut_without_a_path(self):
        found, _, _ = self.run_on(build_lnk(), "The Internet.lnk")
        self.assertEqual(found[0].title, "Shortcut read: no file or folder path is stored in it")

    def test_damaged_files_are_not_analyzed(self):
        for data, name in ((b"MAM\x04" + bytes(50), "x.pf"), (build_lnk("C:\\a")[:40], "x.lnk")):
            self.assertEqual(self.run_on(data, name)[0][0].title, "Windows file not analyzed")

    def test_board(self):
        m = json.loads((ROOT / "addons/windows_activity/addon.json").read_text(encoding="utf-8"))
        self.assertEqual(m["version"], "0.9.1")
        self.assertEqual((ROOT / "docs/COVERAGE_BOARD.md").read_text(encoding="utf-8"),
                         coverage.render_markdown(coverage.build_board(ROOT)))


if __name__ == "__main__":
    unittest.main()
