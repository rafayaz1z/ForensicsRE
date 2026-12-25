"""Jump lists (branch win-02): every file is built here byte by byte; nothing comes from a real computer."""
import json
import random
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from document_builders import ole  # noqa: E402
from hive_builder import filetime  # noqa: E402
from prefetch_builder import LNK_ID, build_lnk, wide  # noqa: E402

from forensicsre.core import addons, coverage  # noqa: E402
from forensicsre.engines.windows import jumplist, recycle  # noqa: E402
from forensicsre.engines.windows.regf import NotReadable, iso  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

T0 = 1_790_000_000
NOTEPAD = "9b9cdc69c1c24e2b"


def entry(number, path, time=T0, host="lab-pc", pin=-1, count=3, version=4):
    head = bytes(72) + host.encode().ljust(16, b"\0") + struct.pack("<IIfQi", number, 0, 1.0, filetime(time) if time else 0, pin)
    if version > 1:
        return head + struct.pack("<iIQH", -1, count, 0, len(path)) + wide(path) + bytes(4)
    return head + struct.pack("<H", len(path)) + wide(path)


def dest_list(*entries, version=4, count=None, pinned=0):
    return struct.pack("<IIIfQQ", version, len(entries) if count is None else count, pinned, 1.0, 9, 9) + b"".join(entries)


def automatic(version=4, **more):
    e = lambda *a, **k: entry(*a, version=version, **k)
    return ole({"1": build_lnk("C:\\Users\\lab\\plan.txt", machine="lab-pc"),
                "a": build_lnk("E:\\geheim\\list.xlsx", drive=2, serial=0x1234ABCD, label="STICK"),
                "DestList": dest_list(e(10, "E:\\geheim\\list.xlsx", T0 + 60), e(1, "C:\\Users\\lab\\plan.txt", pin=0), version=version, pinned=1), **more})


def custom(*categories):
    return struct.pack("<III", 2, len(categories), 0) + b"".join(c + b"\xab\xfb\xbf\xba" for c in categories)


def group(name, *links):
    body = b"".join(LNK_ID.join((b"", x)) for x in links)
    lead = struct.pack("<I", 2) if name is None else struct.pack("<IH", 0, len(name)) + wide(name)
    return lead + struct.pack("<I", len(links)) + body


class AutomaticTests(unittest.TestCase):
    def test_both_layouts(self):
        for version in (1, 3, 4):
            with self.subTest(version=version):
                j = jumplist.read(automatic(version), NOTEPAD + ".automaticDestinations-ms")
                self.assertEqual((j["kind"], j["version"], j["app_id"]), ("automatic", version, NOTEPAD))
                self.assertIn("Notepad", j["app_name"])
                first, second = j["entries"]
                self.assertEqual((first["path"], first["time"], first["host"], first["number"], first["pinned"]),
                                 ("E:\\geheim\\list.xlsx", iso(filetime(T0 + 60)), "lab-pc", 10, False))
                self.assertEqual(first["count"], None if version == 1 else 3)
                self.assertEqual((first["link"]["target"], first["link"]["drive_type"], first["link"]["serial"]), ("E:\\geheim\\list.xlsx", "removable", "1234-ABCD"))
                self.assertTrue(second["pinned"])
                self.assertEqual(j["notes"], [])

    def test_links_without_an_entry_and_entries_without_a_link(self):
        j = jumplist.read(ole({"7": build_lnk("C:\\old.txt"), "DestList": dest_list(entry(2, "C:\\new.txt"))}), "x")
        self.assertEqual([x["target"] for x in j["links_only"]], ["C:\\old.txt"])
        self.assertIsNone(j["entries"][0]["link"])
        self.assertTrue(any("not in the list" in n for n in j["notes"]))

    def test_unknown_program(self):
        for name in ("0123456789abcdef.automaticDestinations-ms", "renamed.bin"):
            j = jumplist.read(automatic(), name)
            self.assertIsNone(j["app_name"])
        self.assertIsNone(j["app_id"])

    def test_empty_list(self):
        self.assertEqual(jumplist.read(ole({"DestList": b""}), "x")["entries"], [])

    def test_refused(self):
        for bad in (ole({"WordDocument": b"x" * 600}), ole({"DestList": dest_list()})[:700], b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(600)):
            with self.assertRaises(NotReadable):
                jumplist.read(bad, "x")

    def test_damage_is_said(self):
        cut = dest_list(entry(1, "C:\\a"), entry(2, "C:\\b"))[:-20]
        j = jumplist.read(ole({"DestList": cut}), "x")
        self.assertEqual(len(j["entries"]), 1)
        self.assertTrue(any("cut short" in n for n in j["notes"]))
        j = jumplist.read(ole({"1": b"no link", "DestList": dest_list(entry(1, "C:\\a"), version=77)}), "x")
        self.assertTrue(any("version 77" in n for n in j["notes"]))
        self.assertTrue(any("shortcut" in n for n in j["notes"]))
        self.assertTrue(any("states 9 entries" in n for n in jumplist.read(ole({"DestList": dest_list(entry(1, "C:\\a"), count=9)}), "x")["notes"]))


class CustomTests(unittest.TestCase):
    def test_groups(self):
        data = custom(group("Häufig", build_lnk("C:\\a.txt", relative="..\\a"), build_lnk("C:\\b.txt", machine="lab-pc")), struct.pack("<II", 1, 2), group(None, build_lnk("C:\\t.exe")))
        self.assertTrue(jumplist.looks_like(data))
        self.assertFalse(recycle.looks_like(data))
        j = jumplist.read(data, NOTEPAD + ".customDestinations-ms")
        self.assertEqual((j["kind"], [e["group"] for e in j["entries"]]), ("custom", ["Häufig", "Häufig", "tasks"]))
        self.assertEqual([e["path"] for e in j["entries"]], ["C:\\a.txt", "C:\\b.txt", "C:\\t.exe"])
        self.assertEqual({e["time"] for e in j["entries"]}, {None})
        self.assertEqual(j["notes"], [])

    def test_empty(self):
        self.assertEqual(jumplist.read(struct.pack("<III", 2, 0, 0), "x")["entries"], [])

    def test_unknown_item_stops_the_reading_and_is_said(self):
        body = struct.pack("<II", 2, 2) + bytes(range(16)) + b"??" + LNK_ID + build_lnk("C:\\t.exe")
        j = jumplist.read(custom(body), "x")
        self.assertEqual(j["entries"], [])
        self.assertTrue(any("unknown kind" in n for n in j["notes"]))

    def test_other_files_are_not_taken_for_one(self):
        for data in (b"", b"\2\0\0\0", struct.pack("<III", 2, 1, 0) + bytes(40), b"regf" + bytes(600)):
            self.assertFalse(jumplist.looks_like(data))


class DamageTests(unittest.TestCase):
    def test_random_damage_never_crashes(self):
        r = random.Random(7)
        for good in (automatic(), automatic(1), custom(group("A", build_lnk("C:\\a.txt")), group(None, build_lnk("C:\\t.exe")))):
            for _ in range(700):
                b = bytearray(good)
                for _ in range(r.randint(1, 8)):
                    b[r.randrange(len(b))] = r.randrange(256)
                try:
                    jumplist.read(bytes(b[:r.randint(1, len(b))] if r.random() < .3 else b), "x")
                except NotReadable:
                    pass


class AddonTests(unittest.TestCase):
    def analyse(self, name, data):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        case = cases.new_case(Path(t.name) / "base")
        p = Path(t.name) / name
        p.write_bytes(data)
        ev = case.evidence.add(p)["id"]
        module, manifest = addons.load_entry(cases.ROOT, "windows_activity")
        out = module.run(case, ev, manifest=manifest)
        self.assertEqual(p.read_bytes(), data)
        self.assertTrue(case.custody.verify()[0])
        found = case.findings.all()
        for f in found:
            self.assertTrue(f.not_checked, f.title)
            self.assertEqual(verdict_words("\n".join([f.title, f.detail, *f.not_checked])), [], f.title)
        return found, out["summary_text"], json.loads(Path(out["report_path"]).read_text(encoding="utf-8"))

    def test_automatic(self):
        found, text, work = self.analyse(NOTEPAD + ".automaticDestinations-ms", automatic())
        self.assertEqual(found[0].title, "Jump list of Notepad 64-bit: 2 entries, newest 2026-09-21 14:14:20 UTC")
        self.assertEqual((found[0].event_time, found[0].confidence, found[0].tags), (iso(filetime(T0 + 60)), "medium", ["jump-list", "recent-files"]))
        for must in ("C:\\Users\\lab\\plan.txt", "pinned", NOTEPAD, "lab-pc"):
            self.assertIn(must, found[0].detail)
        self.assertEqual(found[1].title, "Jump list names files outside the fixed drives: 1 entry")
        self.assertEqual(found[1].severity, "low")
        self.assertIn("1234-ABCD", found[1].detail)
        self.assertIn("who", " ".join(found[0].not_checked))
        self.assertIn("2 entries", text)
        self.assertEqual(len(work["jump_list"]["entries"]), 2)

    def test_custom_and_empty(self):
        found, _, _ = self.analyse("abc.customDestinations-ms", custom(group(None, build_lnk("C:\\t.exe"))))
        self.assertEqual(found[0].title, "Jump list of a program that is not named: 1 entry, no times stored")
        self.assertEqual(len(found), 1)
        found, _, _ = self.analyse("abc.automaticDestinations-ms", ole({"DestList": b""}))
        self.assertIn("0 entries", found[0].title)
        self.assertIn("does not mean", found[0].detail)

    def test_other_ole_file(self):
        self.assertEqual(self.analyse("a.doc", ole({"WordDocument": b"x" * 600}))[0][0].title, "Windows file not analyzed")

    def test_board(self):
        self.assertIn("jump lists", json.loads((ROOT / "addons/windows_activity/addon.json").read_text(encoding="utf-8"))["description"])
        self.assertEqual((ROOT / "docs/COVERAGE_BOARD.md").read_text(encoding="utf-8"), coverage.render_markdown(coverage.build_board(ROOT)))


if __name__ == "__main__":
    unittest.main()
