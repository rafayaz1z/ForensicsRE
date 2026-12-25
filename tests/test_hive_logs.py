"""Registry log files (.LOG1, .LOG2, .LOG) and the lists of a user (branch win-06). Everything is built here."""
import codecs
import hashlib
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

from forensicsre.core import addons  # noqa: E402
from forensicsre.engines.windows import hivelog, regf, traces  # noqa: E402
from forensicsre.engines.windows.regf import iso  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

T0 = 1_790_000_000
EXPLORER = traces.EXPLORER


def key(values=(), time=0, **keys):
    return {"values": list(values), "keys": keys, "time": filetime(time) if time else 0}


def nest(path, leaf):
    for part in reversed(path.split("\\")):
        leaf = key(**{part: leaf})
    return leaf


def seal(head):
    check = 0
    for (word,) in struct.iter_unpack("<I", head[:508]):
        check ^= word
    struct.pack_into("<I", head, 508, check or 1)
    return bytes(head)


def numbered(hive, first, second):
    head = bytearray(hive[:4096])
    struct.pack_into("<II", head, 4, first, second)
    return seal(head) + hive[4096:]


def pages(old, new):
    old, new = old[4096:], new[4096:]
    return [(at, new[at:at + 4096]) for at in range(0, len(new), 4096) if old[at:at + 4096] != new[at:at + 4096]]


def entry(changes, number, size):
    body = b"".join(struct.pack("<II", at, len(p)) for at, p in changes) + b"".join(p for _, p in changes)
    whole = (40 + len(body) + 511) & ~511
    body = body.ljust(whole - 40, b"\0")
    head = struct.pack("<4sIIIII", b"HvLE", whole, 0, number, size, len(changes)) + struct.pack("<Q", hivelog.marvin(body))
    return head + struct.pack("<Q", hivelog.marvin(head)) + body


def log(hive, number, entries, kind=6):
    head = bytearray(hive[:512])
    struct.pack_into("<II", head, 4, number, number)
    struct.pack_into("<I", head, 28, kind)
    return seal(head) + b"".join(entries)


def old_log(before, after, number=7):
    before, after = before[4096:], after[4096:]
    bits, data = bytearray(len(after) // 4096), b""
    for i in range(0, len(after), 4096):
        if before[i:i + 4096] != after[i:i + 4096]:
            bits[i // 4096] = 0xFF
            data += after[i:i + 4096]
    return (b"DIRT" + bytes(bits)).ljust(512, b"\0") + data


def hives(*texts, extra=0):
    """The same small hive with another text in it each time."""
    out = [build_hive(key([("text", 1, sz(t)), ("fill", 3, bytes(9000 + (extra if i else 0)))], Select=key())) for i, t in enumerate(texts)]
    return out


def text_of(data):
    return regf.Hive(data).root.value("text").value()


class LogTests(unittest.TestCase):
    def test_marvin(self):
        head = bytes.fromhex("48764c45004e0000000000002400000000000f0004000000e1440b50aec4a77c")     # a change set written by Windows (public test file)
        self.assertEqual(hivelog.marvin(head), int.from_bytes(bytes.fromhex("f1de372abb31a3a8"), "little"))
        self.assertEqual(len({hivelog.marvin(bytes(n)) for n in range(9)}), 9)

    def test_new_layout_over_two_files(self):
        a, b, c, d = hives("a", "b", "c", "d")
        size = len(b) - 4096
        base = numbered(a, 6, 5)
        one = log(a, 9, [entry(pages(a, b), 9, size), entry(pages(b, c), 10, size)])
        two = log(a, 11, [entry(pages(c, d), 11, size)])
        for logs in ([("x.LOG1", one), ("x.LOG2", two)], [("x.LOG1", two), ("x.LOG2", one)]):
            data, r = hivelog.apply(base, logs)
            self.assertEqual((text_of(data), r["applied"], r["entries"]), ("d", True, 3))
            self.assertEqual(regf.Hive(data).notes, [])
        data, r = hivelog.apply(base, [("x.LOG1", one)])
        self.assertEqual((text_of(data), r["entries"], r["files"]), ("c", 2, ["x.LOG1"]))

    def test_gap_and_damage_stop(self):
        a, b, c = hives("a", "b", "c")
        size, base = len(b) - 4096, numbered(a, 6, 5)
        data, r = hivelog.apply(base, [("x.LOG1", log(a, 9, [entry(pages(a, b), 9, size), entry(pages(b, c), 11, size)]))])
        self.assertEqual((text_of(data), r["entries"]), ("b", 1))
        bad = bytearray(entry(pages(b, c), 10, size))
        bad[600] ^= 1
        data, r = hivelog.apply(base, [("x.LOG1", log(a, 9, [entry(pages(a, b), 9, size), bytes(bad)]))])
        self.assertEqual((text_of(data), r["entries"]), ("b", 1))
        self.assertTrue(any("damaged" in n for n in r["notes"]))

    def test_hive_that_grows(self):
        a, b = hives("a", "b", extra=30_000)
        self.assertGreater(len(b), len(a))
        head = numbered(a, 6, 5)
        root = struct.unpack_from("<I", b, 36)[0]
        head = seal(bytearray(head[:36] + struct.pack("<I", root) + head[40:4096])) + head[4096:]
        data, _ = hivelog.apply(head, [("x.LOG1", log(a, 9, [entry(pages(a, b), 9, len(b) - 4096)]))])
        self.assertEqual((text_of(data), len(data)), ("b", len(b)))

    def test_old_layout(self):
        a, b = hives("a", "b")
        head = log(a, 7, [], kind=1)
        data, r = hivelog.apply(numbered(a, 6, 5), [("x.LOG", head + old_log(a, b))])
        self.assertEqual((text_of(data), r["applied"], r["files"]), ("b", True, ["x.LOG"]))
        other = bytearray(head)
        struct.pack_into("<Q", other, 12, 5)                                 # another last-written time: not the log of this state
        self.assertFalse(hivelog.apply(numbered(a, 6, 5), [("x.LOG", seal(other) + old_log(a, b))])[1]["applied"])

    def test_nothing_to_do(self):
        a, b = hives("a", "b")
        clean = numbered(a, 5, 5)
        fits = log(a, 9, [entry(pages(a, b), 9, len(b) - 4096)])
        data, r = hivelog.apply(clean, [("x.LOG1", fits)])
        self.assertEqual((data, r["applied"]), (clean, False))
        dirty = numbered(a, 6, 5)
        for logs in ([], [("x.LOG1", b"")], [("x.LOG1", b"regf" + bytes(700))], [("x.LOG1", log(a, 3, [entry(pages(a, b), 3, len(b) - 4096)]))]):
            data, r = hivelog.apply(dirty, logs)
            self.assertEqual((data, r["applied"]), (dirty, False))

    def test_random_damage(self):
        a, b = hives("a", "b")
        r, base = random.Random(5), numbered(a, 6, 5)
        for good in (log(a, 9, [entry(pages(a, b), 9, len(b) - 4096)]), log(a, 7, [], kind=1) + old_log(a, b)):
            for _ in range(150):
                d = bytearray(good)
                for _ in range(4):
                    d[r.randrange(600)] = r.randrange(256)
                if r.random() < .7:
                    d[:512] = seal(bytearray(d[:512]))
                out, _ = hivelog.apply(base, [("x", bytes(d[:r.randrange(len(d))] if r.random() < .3 else d))])
                self.assertLess(len(out), 1 << 27)


def assist(runs, last, focus=0):
    d = bytearray(72)
    struct.pack_into("<III", d, 4, runs, 3, focus)
    struct.pack_into("<Q", d, 60, filetime(last))
    return bytes(d)


def rot(text):
    return codecs.encode(text, "rot13")


def recent(name):
    return name.encode("utf-16-le") + b"\0\0" + b"\x14\0" + bytes(18) + b"\0\0"


def user_tree():
    order = struct.pack("<3I", 1, 0, 0xFFFFFFFF)
    return nest(EXPLORER, key(
        UserAssist=key(**{"{A}": key(Count=key([(rot("{374DE290-123F-4565-9164-39C4925E467B}\\setup.exe"), 3, assist(3, T0, 65_000)),
                                                (rot("UEME_RUNPATH:C:\\old.exe"), 3, struct.pack("<IIQ", 1, 8, filetime(T0 - 9))),
                                                (rot("UEME_CTLSESSION"), 3, bytes(16))]))}),
        RecentDocs=key([("0", 3, recent("a.txt")), ("1", 3, recent("b.pdf")), ("MRUListEx", 3, order)], T0, **{
            ".txt": key([("0", 3, recent("a.txt")), ("MRUListEx", 3, struct.pack("<2I", 0, 0xFFFFFFFF))], T0 - 50),
            "Folder": key([("0", 3, recent("Plan")), ("MRUListEx", 3, struct.pack("<2I", 0, 0xFFFFFFFF))], T0 - 70)}),
        RunMRU=key([("a", 1, sz("cmd\\1")), ("b", 1, sz("\\\\10.0.0.5\\share\\1")), ("MRUList", 1, sz("ba"))], T0 - 5),
        TypedPaths=key([("url1", 1, sz("E:\\secret")), ("url2", 1, sz("C:\\"))], T0 - 6)))


class UserTests(unittest.TestCase):
    def test_lists(self):
        u = traces.user(regf.Hive(build_hive(user_tree())).root)
        self.assertEqual([(p["program"], p["runs"], p["last"], p.get("focus_seconds")) for p in u["programs"]],
                         [("Downloads\\setup.exe", 3, iso(filetime(T0)), 65), ("C:\\old.exe", 3, iso(filetime(T0 - 9)), None)])
        self.assertEqual(u["recent_files"], ["b.pdf", "a.txt"])
        self.assertEqual(u["recent_by_type"], [{"type": ".txt", "newest": "a.txt", "opened": iso(filetime(T0 - 50)), "names": 1},
                                               {"type": "Folder", "newest": "Plan", "opened": iso(filetime(T0 - 70)), "names": 1}])
        self.assertEqual((u["run_box"], u["run_box_changed"]), (["\\\\10.0.0.5\\share", "cmd"], iso(filetime(T0 - 5))))
        self.assertEqual((u["typed_paths"], u["typed_paths_changed"]), (["E:\\secret", "C:\\"], iso(filetime(T0 - 6))))


class AddonTests(unittest.TestCase):
    def analyse(self, data, logs=(), name="NTUSER.DAT", register=False):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        folder = Path(t.name)
        case = cases.new_case(folder / "base")
        (folder / name).write_bytes(data)
        for end, raw in logs:
            (folder / (name + end)).write_bytes(raw)
        ev = case.evidence.add(folder / name)["id"]
        if register:
            case.evidence.add(folder / (name + logs[0][0]))
            (folder / (name + logs[0][0])).write_bytes(logs[0][1] + b"x")
        module, manifest = addons.load_entry(cases.ROOT, "windows_activity")
        out = module.run(case, ev, manifest=manifest)
        self.assertEqual((folder / name).read_bytes(), data)
        for f in case.findings.all():
            self.assertEqual(verdict_words("\n".join([f.title, f.detail, *f.not_checked])), [], f.title)
        return case, out, json.loads(Path(out["report_path"]).read_text(encoding="utf-8"))

    def test_user_findings(self):
        case, _, _ = self.analyse(build_hive(user_tree()))
        found = {f.title: f for f in case.findings.all()}
        started = found["Programs started from the desktop by this user: 2"]
        self.assertIn("3 starts, last 2026-09-21 14:13:20 UTC, in front for 1 min 5 s", started.detail)
        recent_ = found["Files opened by this user, newest first: 2"]
        self.assertIn("Folder: Plan, opened", recent_.detail)
        self.assertEqual(found["Commands and paths typed by this user: 4"].event_time, iso(filetime(T0 - 5)))

    def test_logs_next_to_the_file(self):
        a, b = hives("a", "b")
        raw = log(a, 9, [entry(pages(a, b), 9, len(b) - 4096)])
        case, out, work = self.analyse(numbered(a, 6, 5), [(".LOG1", raw), (".LOG2", b"")], "SYSTEM")
        self.assertTrue(work["registry_logs"]["applied"])
        self.assertIn("SYSTEM.LOG1", out["summary_text"])
        note = " ".join(case.findings.all()[0].not_checked)
        self.assertIn("1 change set from SYSTEM.LOG1", note)
        self.assertNotIn("were not applied", note)
        used = [e for e in case.custody.entries() if e["action"] == "registry_logs_read"]
        self.assertEqual(used[0]["detail"]["files"]["SYSTEM.LOG1"], hashlib.sha256(raw).hexdigest())

    def test_no_logs(self):
        a, = hives("a")
        case, _, work = self.analyse(numbered(a, 6, 5), name="SYSTEM")
        self.assertFalse(work["registry_logs"])
        self.assertIn("were not applied", " ".join(case.findings.all()[0].not_checked))

    def test_registered_log_that_changed_is_not_used(self):
        a, b = hives("a", "b")
        case, _, work = self.analyse(numbered(a, 6, 5), [(".LOG1", log(a, 9, [entry(pages(a, b), 9, len(b) - 4096)]))], "SYSTEM", register=True)
        self.assertFalse(work["registry_logs"]["applied"])
        self.assertIn("changed since it was registered", " ".join(case.findings.all()[0].not_checked))


if __name__ == "__main__":
    unittest.main()
