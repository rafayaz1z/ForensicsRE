"""Shell items and shellbags (branch win-05)."""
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
import shell_builder as b  # noqa: E402
from hive_builder import build_hive, filetime  # noqa: E402
from prefetch_builder import LNK_ID  # noqa: E402

from forensicsre.core import addons, coverage  # noqa: E402
from forensicsre.engines.windows import lnk, regf, shellbags, shellitem  # noqa: E402
from forensicsre.engines.windows.regf import iso  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

T0 = 1_790_000_000
NTUSER = "Software\\Microsoft\\Windows\\Shell\\BagMRU"
USRCLASS = "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU"


def tree():
    return {(1, b.root()): {(0, b.volume("E:\\")): {(0, b.entry("Geheime Pläne")): {}}, (1, b.volume("C:\\")): {(0, b.entry("Users")): {}}},
            (0, b.root(b.NETWORK)): {(0, b.network("\\\\NAS", 0x42)): {(0, b.network("\\\\NAS\\share", about="Microsoft Network")): {(0, b.entry("Projekt")): {}}}},
            (2, b.known_folder()): {}}


def hive(path=USRCLASS, node=None, extra=()):
    leaf = b.bag(tree() if node is None else node, T0)
    for part in reversed(path.split("\\")):
        leaf = {"values": [], "keys": {part: leaf}}
    leaf["keys"].update({n: {"values": [], "keys": {}} for n in extra})
    return build_hive(leaf)


class ItemTests(unittest.TestCase):
    def one(self, raw):
        found = shellitem.decode(raw)
        self.assertTrue(found["known"], raw)
        return found

    def test_kinds(self):
        for raw, kind, name in ((b.root(), "root", "This PC"), (b.volume("E:\\"), "drive", "E:"), (b.network("\\\\NAS\\share"), "network", "\\\\NAS\\share"),
                                (b.known_folder(), "root", "Downloads"), (b.removable("F:\\"), "drive", "F:"), (b.phone(), "phone", "Galaxy"),
                                (b.phone_folder(), "phone folder", "DCIM"), (b.zip_folder(), "zip folder", "inner"), (b.address(), "address", "ftp://10.0.0.7/"), (b.page(), "page", "Desktop Background"),
                                (b.root("12345678-0000-0000-0000-000000000000"), "root", "{12345678-0000-0000-0000-000000000000}")):
            with self.subTest(kind=kind, name=name):
                f = self.one(raw)
                self.assertEqual((f["kind"], f["name"]), (kind, name))
        self.assertTrue(self.one(b.removable())["removable"])
        self.assertEqual(self.one(b.network("\\\\NAS\\share", about="Microsoft Network"))["about"], "Microsoft Network")

    def test_folder_entry_of_every_version(self):
        for version in (3, 7, 8, 9):
            f = self.one(b.entry("Ein langer Name ä", version))
            self.assertEqual((f["kind"], f["name"], f["modified"], f["created"], f["accessed"]), ("folder", "Ein langer Name ä", b.WHEN_TEXT, b.WHEN_TEXT, b.WHEN_TEXT))
            self.assertEqual((f["mft_entry"], f["mft_sequence"]), (1234, 5) if version > 3 else (None, None))
        f = self.one(b.own_folder("Application Data"))
        self.assertEqual((f["kind"], f["name"], f["modified"], f["size"], f["mft_entry"]), ("folder", "Application Data", b.WHEN_TEXT, 0, 1234))
        self.assertEqual(self.one(b.entry("a.zip", folder=False))["kind"], "file")
        self.assertIsNone(self.one(b.entry("x", when=bytes(4)))["modified"])

    def test_unknown_items_are_said(self):
        for raw in (b.item(b"\x99" + bytes(20)), b.item(b"\0"), b.item(b"\0\0" + bytes(30)), b.item(b"\x1f\x50" + bytes(3))):
            f = shellitem.decode(raw)
            self.assertFalse(f["known"])
            self.assertIn("unknown", f["name"])

    def test_lists_and_paths(self):
        for raw, path in ((b.root() + b.volume("E:\\") + b.entry("a") + b.entry("b.txt", folder=False), "E:\\a\\b.txt"), (b.root() + b.volume("E:\\"), "E:\\"),
                          (b.root(b.NETWORK) + b.network("\\\\N\\s") + b.entry("x"), "\\\\N\\s\\x"), (b.known_folder() + b.entry("x"), "Downloads\\x"),
                          (b.root() + b.phone() + b.phone_folder(), "This PC\\Galaxy\\DCIM"), (b.root(), "This PC")):
            self.assertEqual(shellitem.path(shellitem.items(raw + b"\0\0")), path)
        self.assertEqual(shellitem.items(b"\xff\xff12"), [])

    def test_shortcut_with_items_only(self):
        ids = b.root() + b.volume("E:\\") + b.entry("plan.txt", folder=False) + b"\0\0"
        data = struct.pack("<I16sII3QIIIHHII", 0x4C, LNK_ID, 0x81, 0x20, 0, 0, 0, 5, 0, 1, 0, 0, 0, 0) + struct.pack("<H", len(ids)) + ids + bytes(4)
        self.assertEqual(lnk.read(data).target, "E:\\plan.txt")

    def test_random_damage(self):
        r = random.Random(4)
        for good in (b.entry("abc"), b.network("\\\\N\\s", about="x"), b.known_folder(), b.removable(), b.phone(), b.phone_folder(), b.zip_folder(), b.own_folder(), b.page(), b.address(), b.volume()):
            for _ in range(500):
                d = bytearray(good)
                for _ in range(r.randint(1, 5)):
                    d[r.randrange(2, len(d))] = r.randrange(256)
                shellitem.decode(bytes(d[:r.randint(1, len(d))] if r.random() < .3 else d))


class BagTests(unittest.TestCase):
    def test_tree(self):
        for path in (USRCLASS, NTUSER):
            s = shellbags.read(regf.Hive(hive(path)).root)
            rows = {f["path"]: f for f in s["folders"]}
            self.assertEqual(list(rows), ["This PC", "E:\\", "E:\\Geheime Pläne", "C:\\", "C:\\Users", "Network", "\\\\NAS", "\\\\NAS\\share", "\\\\NAS\\share\\Projekt", "Downloads"])
            f = rows["E:\\Geheime Pläne"]
            self.assertEqual((f["key_written"], f["last_opened"], f["modified"], f["bag"]), (iso(filetime(T0 - 300)), iso(filetime(T0 - 200)), b.WHEN_TEXT, "BagMRU\\1\\0\\0"))
            self.assertIsNone(rows["C:\\"]["last_opened"])                   # not the newest one below its parent
            self.assertEqual(rows["This PC"]["last_opened"], iso(filetime(T0)))
            self.assertEqual(s["notes"], [])

    def test_places(self):
        self.assertEqual([shellbags.place(p) for p in ("E:\\x", "C:\\", "\\\\NAS\\s", "Downloads", "This PC\\Galaxy\\DCIM")], ["drive E:", None, "network", None, None])

    def test_none(self):
        self.assertIsNone(shellbags.read(regf.Hive(build_hive({"values": [], "keys": {}})).root))

    def test_unknown_item_and_damage(self):
        s = shellbags.read(regf.Hive(hive(node={(0, b.item(b"\x99" + bytes(9))): {(0, b.entry("x")): {}}})).root)
        self.assertTrue(any("1 folder item" in n for n in s["notes"]))
        self.assertIn("unknown", s["folders"][0]["path"])
        self.assertEqual(len(s["folders"]), 2)


class AddonTests(unittest.TestCase):
    def analyse(self, data, name="UsrClass.dat"):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        case = cases.new_case(Path(t.name) / "base")
        p = Path(t.name) / name
        p.write_bytes(data)
        ev = case.evidence.add(p)["id"]
        module, manifest = addons.load_entry(cases.ROOT, "windows_activity")
        out = module.run(case, ev, manifest=manifest)
        found = case.findings.all()
        for f in found:
            self.assertTrue(f.not_checked, f.title)
            self.assertEqual(verdict_words("\n".join([f.title, f.detail, *f.not_checked])), [], f.title)
        return found, out["summary_text"], json.loads(Path(out["report_path"]).read_text(encoding="utf-8"))

    def test_usrclass(self):
        found, text, work = self.analyse(hive())
        self.assertEqual([f.title for f in found], ["Folders this user looked at in Windows Explorer (shellbags): 10 folders",
                                                    "Shellbags name folders on other drives, phones or the network: 5 folders"])
        self.assertEqual((found[1].severity, found[1].tags), ("low", ["registry", "shellbags", "other-drives"]))
        for must in ("E:\\Geheime Pläne", "\\\\NAS\\share\\Projekt"):
            self.assertIn(must, found[1].detail)
        self.assertIn("drive letter does not say", found[1].detail)
        self.assertIn("shellbags", text)
        self.assertEqual(len(work["shellbags"]["folders"]), 10)

    def test_phone(self):
        found, _, _ = self.analyse(hive(node={(0, b.root()): {(0, b.phone()): {(0, b.phone_folder()): {}}}}))
        self.assertIn("Galaxy\\DCIM", found[1].detail)

    def test_ntuser_keeps_its_other_findings(self):
        found, _, _ = self.analyse(hive(NTUSER, extra=("Control Panel",)), "NTUSER.DAT")
        self.assertIn("shellbags", found[0].tags)
        self.assertFalse(any("none of the lists" in f.title for f in found))

    def test_usrclass_without_bags(self):
        found, _, _ = self.analyse(build_hive({"values": [], "keys": {"Local Settings": {"values": [], "keys": {}}}}))
        self.assertIn("no shellbags", found[0].title)

    def test_board(self):
        self.assertIn("shellbags", json.loads((ROOT / "addons/windows_activity/addon.json").read_text(encoding="utf-8"))["description"])
        self.assertEqual((ROOT / "docs/COVERAGE_BOARD.md").read_text(encoding="utf-8"), coverage.render_markdown(coverage.build_board(ROOT)))


if __name__ == "__main__":
    unittest.main()
