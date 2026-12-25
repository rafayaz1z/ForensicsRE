"""ShimCache, the AppCompatCache value of a SYSTEM hive (branch win-03). Values and hives are built here byte by byte."""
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
from hive_builder import build_hive, filetime, sz  # noqa: E402
from prefetch_builder import wide  # noqa: E402

from forensicsre.core import addons, coverage  # noqa: E402
from forensicsre.engines.windows import regf, shimcache  # noqa: E402
from forensicsre.engines.windows.regf import NotReadable, iso  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

T0 = 1_790_000_000
ROWS = [("C:\\Users\\lab\\Downloads\\tool.exe", T0), ("\\\\?\\C:\\Windows\\System32\\cmd.exe", T0 + 5), ("E:\\kopie.exe", T0 + 9),
        ("00000000\t0001000200030004\t\tMicrosoft.Example_8wekyb3d8bbwe\t", 0)]


def ten(rows=ROWS, header=52):
    out = struct.pack("<I", header).ljust(header, b"\0")
    for path, time in rows:
        body = struct.pack("<H", 2 * len(path)) + wide(path) + struct.pack("<QI", filetime(time) if time else 0, 4) + b"\1\0\0\0"
        out += b"10ts" + struct.pack("<II", 0, len(body)) + body
    return out


def eight(rows=ROWS[:3], mark=b"10ts", first=128):
    out = struct.pack("<I", first).ljust(128, b"\0")
    for path, time in rows:
        body = struct.pack("<H", 2 * len(path)) + wide(path)
        body += struct.pack("<H", 4) + wide("ab") if len(out) % 3 else b"\0\0"
        body += struct.pack("<IIQI", 2, 0, filetime(time), 0)
        out += mark + struct.pack("<II", 0, len(body)) + body
    return out


def hive(value, current=1, others=()):
    def key(values=(), **keys):
        return {"values": list(values), "keys": keys}
    sets = {f"ControlSet{n:03d}": key(Control=key(**{"Session Manager": key(AppCompatCache=key([("AppCompatCache", 3, v)]))}))
            for n, v in [(current, value), *others]}
    return build_hive(key(Select=key([("Current", 4, struct.pack("<I", current))]), **sets))


class ReaderTests(unittest.TestCase):
    def test_every_layout(self):
        want = [(p, iso(filetime(t)) if t else None) for p, t in ROWS]
        for data, name, rows in ((ten(), "Windows 10 or 11", want), (ten(header=48), "Windows 10 or 11", want), (eight(), "Windows 8.1", want[:3]),
                                 (eight(mark=b"00ts"), "Windows 8.0", want[:3]), (eight(mark=b"00ts", first=0), "Windows 8.0", want[:3])):
            with self.subTest(name=name, start=data[:4].hex()):
                s = shimcache.read(data)
                self.assertEqual((s["layout"], [(e["path"], e["file_modified"]) for e in s["entries"]], s["notes"]), (name, rows, []))
        self.assertEqual([e["place"] for e in shimcache.read(ten())["entries"]], [1, 2, 3, 4])

    def test_unused_space_at_the_end_and_the_system_prefix(self):
        for data in (ten([("\\??\\F:\\a.exe", T0)]) + bytes(90), eight([("\\??\\F:\\a.exe", T0)]) + bytes(90)):
            s = shimcache.read(data)
            self.assertEqual(([e["path"] for e in s["entries"]], s["notes"]), (["F:\\a.exe"], []))

    def test_empty(self):
        self.assertEqual(shimcache.read(ten([]))["entries"], [])

    def test_older_windows_is_refused_and_named(self):
        for mark, name in ((0xBADC0FEE, "Windows 7"), (0xBADC0FFE, "Vista"), (0xDEADBEEF, "XP")):
            with self.assertRaises(NotReadable) as e:
                shimcache.read(struct.pack("<I", mark) + bytes(200))
            self.assertIn(name, str(e.exception))
        for bad in (b"", b"\x34", bytes(300), struct.pack("<I", 52).ljust(52, b"\0") + b"99ts" + bytes(30)):
            with self.assertRaises(NotReadable):
                shimcache.read(bad)

    def test_damage(self):
        s = shimcache.read(ten()[:-50])
        self.assertEqual(len(s["entries"]), 3)
        self.assertTrue(any("cut short" in n for n in s["notes"]))
        r = random.Random(3)
        for good in (ten(), eight(), eight(mark=b"00ts")):
            for _ in range(700):
                b = bytearray(good)
                for _ in range(r.randint(1, 8)):
                    b[r.randrange(len(b))] = r.randrange(256)
                try:
                    shimcache.read(bytes(b[:r.randint(1, len(b))] if r.random() < .3 else b))
                except NotReadable:
                    pass

    def test_control_set_in_use(self):
        root = regf.Hive(hive(ten(ROWS[:1]), 2, [(1, ten(ROWS[1:2]))])).root
        s = shimcache.from_system(root)
        self.assertEqual((s["control_set"], s["entries"][0]["path"], s["other_sets"]), ("ControlSet002", ROWS[0][0], ["ControlSet001"]))
        self.assertIsNone(shimcache.from_system(regf.Hive(build_hive({"values": [], "keys": {}})).root))
        self.assertIn("Windows 7", shimcache.from_system(regf.Hive(hive(struct.pack("<I", 0xBADC0FEE) + bytes(200))).root)["problem"])


class AddonTests(unittest.TestCase):
    def analyse(self, data, **more):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        case = cases.new_case(Path(t.name) / "base")
        p = Path(t.name) / "SYSTEM"
        p.write_bytes(data)
        ev = case.evidence.add(p)["id"]
        module, manifest = addons.load_entry(cases.ROOT, "windows_activity")
        out = module.run(case, ev, manifest=manifest, **more)
        found = case.findings.all()
        for f in found:
            self.assertTrue(f.not_checked, f.title)
            self.assertEqual(verdict_words("\n".join([f.title, f.detail, *f.not_checked])), [], f.title)
        return found, out["summary_text"], json.loads(Path(out["report_path"]).read_text(encoding="utf-8"))

    def test_finding(self):
        found, _, work = self.analyse(hive(ten()), all_traces=True)
        f = next(x for x in found if "shimcache" in x.tags)
        self.assertEqual(f.title, "Program files Windows noted for compatibility (ShimCache): 4 entries; this does not show that they ran")
        self.assertEqual((f.severity, f.confidence, f.event_time), ("info", "medium", None))
        lines = f.detail.splitlines()
        self.assertIn("does NOT prove that the program ran", lines[0])
        self.assertIn("last changed", f.detail)
        at = lambda word: next(i for i, x in enumerate(lines) if word in x)
        self.assertLess(at("kopie.exe"), at("cmd.exe"))                    # files outside Windows and Program Files come first
        self.assertIn("Microsoft.Example", f.detail)
        self.assertTrue(any("ran" in n for n in f.not_checked))
        self.assertEqual(len(work["registry"]["shimcache"]["entries"]), 4)

    def test_without_the_option_the_old_findings_stay(self):
        found, text, work = self.analyse(hive(ten()))
        self.assertFalse(any("shimcache" in f.tags for f in found))
        self.assertIn("4 ShimCache entries", text)
        self.assertEqual(len(work["registry"]["shimcache"]["entries"]), 4)

    def test_unknown_layout_is_said(self):
        found, _, _ = self.analyse(hive(struct.pack("<I", 0xBADC0FEE) + bytes(200)), all_traces=True)
        self.assertTrue(any("ShimCache not read" in f.title and "Windows 7" in f.detail for f in found))

    def test_board(self):
        self.assertIn("ShimCache", json.loads((ROOT / "addons/windows_activity/addon.json").read_text(encoding="utf-8"))["description"])
        self.assertEqual((ROOT / "docs/COVERAGE_BOARD.md").read_text(encoding="utf-8"), coverage.render_markdown(coverage.build_board(ROOT)))


if __name__ == "__main__":
    unittest.main()
