"""Event log reader and "log cleared" (branch event-logs, demo build item 9): small logs built in tests/evtx_builder.py,
no data of a real computer. An account name in the log is reported as an account, never as a person."""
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
from evtx_builder import (Chunk, Sub, build_evtx, cleared_security, cleared_system, event, filetime, wide)  # noqa: E402
from hive_builder import build_hive  # noqa: E402

from forensicsre.core import addons, coverage  # noqa: E402
from forensicsre.core.case import Case  # noqa: E402
from forensicsre.engines.windows import evtx  # noqa: E402

T0 = 1_797_502_400                       # 2026-12-17 10:13:20 UTC
LOG = "Microsoft-Windows-Eventlog"
SID = bytes([1, 5, 0, 0, 0, 0, 0, 5]) + struct.pack("<5I", 21, 1, 2, 3, 1001)
OTHER = ("Info", {}, [("Text", {}, ["hello"])])


def security(**kw):
    c = Chunk()
    event(c, 1, T0, LOG, 1102, "Security", cleared_security(SID, "labuser", "LAB-PC"))
    event(c, 2, T0 + 5, "Microsoft-Windows-Security-Auditing", 4624, "Security", OTHER)
    return build_evtx([c], **kw)


def system(numbers=(1, 2, 3)):
    c, d = Chunk(), Chunk()
    event(c, numbers[0], T0 - 60, "Service Control Manager", 7036, "System", OTHER)
    event(c, numbers[1], T0, LOG, 104, "System", cleared_system("labuser", "LAB-PC", "Application"))
    event(d, numbers[2], T0 + 9, "Other-Provider", 104, "System", OTHER)     # 104 of another provider: something else
    return build_evtx([c, d])


class ReaderTests(unittest.TestCase):
    def test_events(self):
        log = evtx.read(security())
        self.assertEqual(log.notes, [])
        self.assertEqual([(e.record, e.provider, e.event_id, e.channel, e.computer, e.time) for e in log.events], [
            (1, LOG, 1102, "Security", "LAB-PC", "2026-12-17T10:13:20+00:00"),
            (2, "Microsoft-Windows-Security-Auditing", 4624, "Security", "LAB-PC", "2026-12-17T10:13:25+00:00")])
        self.assertEqual(log.events[0].data, {"SubjectUserSid": "S-1-5-21-1-2-3-1001", "SubjectUserName": "labuser",
                                              "SubjectDomainName": "LAB-PC", "SubjectLogonId": "0x3e7"})

    def test_chunks_names_and_templates_used_again(self):
        c = Chunk()
        for i in range(60):
            event(c, i + 1, T0 + i, f"P{i}", i, "System", OTHER)
        log = evtx.read(build_evtx([c]))
        self.assertEqual([(e.provider, e.event_id) for e in log.events], [(f"P{i}", i) for i in range(60)])
        self.assertEqual(len(evtx.read(system()).events), 3)

    def test_event_data_names(self):
        c = Chunk()
        body = (300, ("EventData", {}, [("Data", {"Name": "Target"}, [Sub(0, 1)]), ("Data", {}, ["x"]), ("Data", {}, ["y"])]), [(1, wide("abc"))])
        event(c, 1, T0, "P", 7, "System", body, extra="Wrap")
        self.assertEqual(evtx.read(build_evtx([c])).events[0].data, {"Target": "abc", "Data": "x", "Data 2": "y"})

    def test_value_types(self):
        cases = [(1, wide("t\u0627"), "t\u0627"), (2, b"ansi\0", "ansi"), (3, b"\xff", "-1"), (4, b"\xff", "255"),
                 (5, b"\xfe\xff", "-2"), (6, b"\xfe\xff", "65534"), (7, b"\xff" * 4, "-1"), (8, b"\1\0\0\0", "1"),
                 (9, b"\xff" * 8, "-1"), (10, b"\2" + bytes(7), "2"), (13, b"\1\0\0\0", "true"), (14, b"\xab\1", "AB01"),
                 (15, bytes(range(16)), "{03020100-0504-0706-0809-0a0b0c0d0e0f}"), (0x13, SID, "S-1-5-21-1-2-3-1001"),
                 (0x11, struct.pack("<Q", filetime(T0) + 1234567), "2026-12-17T10:13:20.1234567Z"),
                 (0x12, struct.pack("<8H", 2026, 12, 4, 17, 10, 13, 20, 5), "2026-12-17T10:13:20.005Z"),
                 (0x14, b"\x10\0\0\0", "0x10"), (0x15, b"\x10" + bytes(7), "0x10"), (0, b"", ""),
                 (0x81, wide("a\0b\0"), "a, b"), (0x86, b"\1\0\2\0", "1, 2"), (6, b"\1", "01"), (0x77, b"\1\2", "0102")]
        for kind, data, expected in cases:
            with self.subTest(kind=hex(kind)):
                self.assertEqual(evtx.value_text(kind, data), expected)

    def test_header_checks(self):
        good = security()
        for data in (b"", b"ElfFile\0", b"MZ" + bytes(9000)):
            with self.assertRaises(evtx.NotReadable):
                evtx.read(data)
        self.assertTrue(any("not closed" in n for n in evtx.read(security(flags=1)).notes))
        bad = bytearray(good)
        at = bad.find(wide("labuser"))
        bad[at] ^= 1
        log = evtx.read(bytes(bad))
        self.assertEqual(len(log.events), 2)
        self.assertTrue(any("checksum" in n for n in log.notes))
        self.assertTrue(any("shorter" in n for n in evtx.read(good[:-30000]).notes))

    def test_missing_record_numbers(self):
        self.assertEqual(evtx.read(system()).missing, [])
        self.assertEqual(evtx.read(system((5, 6, 20))).missing, [(7, 19)])

    def test_export_gives_new_numbers_but_the_original_is_used(self):
        c = Chunk()
        event(c, 1, T0, LOG, 1102, "Security", cleared_security(SID, "labuser", "LAB-PC"), original=1130)
        event(c, 2, T0 + 1, "P", 1, "Security", OTHER, original=1131)
        log = evtx.read(build_evtx([c]))
        self.assertEqual(([e.record for e in log.events], log.missing), ([1130, 1131], []))

    def test_list_value_gives_one_element_per_item(self):
        c = Chunk()
        body = (301, ("EventData", {}, [("Data", {}, [Sub(0, 0x81)]), ("Binary", {}, [Sub(1, 14)])]), [(0x81, wide("old\0\0new\0")), (14, b"\1")])
        event(c, 1, T0, "EventLog", 6011, "System", body)
        self.assertEqual(evtx.read(build_evtx([c])).events[0].data, {"Data": "old", "Data 2": "", "Data 3": "new", "Binary": "01"})

    def test_one_damaged_record_does_not_hide_the_next(self):
        bad = bytearray(security())
        at = 4096 + 512 + 24
        bad[at:at + 4] = b"\x99\x99\x99\x99"
        log = evtx.read(bytes(bad))
        self.assertEqual(log.unreadable, 1)
        self.assertEqual([e.record for e in log.events], [1, 2])       # number and time are still known
        self.assertEqual(log.events[0].event_id, None)

    def test_damaged_logs_never_crash_or_hang(self):
        logs, rng, start = [security(), system()], random.Random(6), time.monotonic()
        for i in range(1500):
            bad = bytearray(logs[i % 2])
            for _ in range(rng.randint(1, 8)):
                bad[4096 + rng.randrange(6000) if rng.random() < 0.9 else rng.randrange(len(bad))] = rng.randrange(256)
            try:
                evtx.read(bytes(bad))
            except evtx.NotReadable:
                pass
        self.assertLess(time.monotonic() - start, 120)

    def test_limits(self):
        log = evtx.read(system(), max_events=2)
        self.assertEqual(len(log.events), 2)
        self.assertTrue(any("first 2 events" in n for n in log.notes))


class ClearedTests(unittest.TestCase):
    def test_security_1102(self):
        (c,) = evtx.cleared(evtx.read(security()))
        self.assertEqual((c["log"], c["user"], c["domain"], c["sid"], c["event_id"], c["record"], c["time"]),
                         ("Security", "labuser", "LAB-PC", "S-1-5-21-1-2-3-1001", 1102, 1, "2026-12-17T10:13:20+00:00"))

    def test_system_104_names_the_cleared_log(self):
        (c,) = evtx.cleared(evtx.read(system()))                       # 104 of another provider is not counted
        self.assertEqual((c["log"], c["user"], c["event_id"], c["record"]), ("Application", "labuser", 104, 2))


    def test_sid_from_the_system_part(self):
        c = Chunk()
        event(c, 1, T0, LOG, 104, "System", cleared_system("labuser", "LAB-PC", "Application"), sid=SID)
        self.assertEqual(evtx.cleared(evtx.read(build_evtx([c])))[0]["sid"], "S-1-5-21-1-2-3-1001")


class AddonTests(unittest.TestCase):
    def analyze(self, data, name="Security.evtx"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / name
        path.write_bytes(data)
        case = Case.create(tmp.name, "EVT-1", examiner="t", title="t", authorized=True)
        case.evidence.add(path)
        module, manifest = addons.load_entry(ROOT, "windows_activity")
        result = module.run(case, "E001", root=ROOT, manifest=manifest)
        self.assertEqual(path.read_bytes(), data)
        return case, result, case.findings.all()

    def test_cleared_finding(self):
        case, result, found = self.analyze(security())
        f = next(f for f in found if "log-cleared" in f.tags)
        self.assertEqual(f.title, "Windows event log was cleared: Security, by account LAB-PC\\labuser, 2026-12-17 10:13:20 UTC")
        self.assertEqual((f.severity, f.confidence, f.event_time), ("medium", "high", "2026-12-17T10:13:20+00:00"))
        for must in ("Event 1102", "record 1", "S-1-5-21-1-2-3-1001", "normal maintenance"):
            self.assertIn(must, f.detail)
        text = " | ".join(f.not_checked)
        for must in ("who", "why", "clock", "before"):
            self.assertIn(must, text)
        self.assertIn("2 events", result["summary_text"])
        data = json.loads((case.dir / "work" / "E001-windows_activity-001.json").read_text(encoding="utf-8"))
        self.assertEqual((len(data["event_log"]["events"]), len(data["event_log"]["cleared"])), (2, 1))
        self.assertTrue(case.custody.verify()[0])

    def test_overview_finding(self):
        found = self.analyze(system((5, 6, 20)), "System.evtx")[2]
        f = next(f for f in found if "event-log" in f.tags and "log-cleared" not in f.tags)
        self.assertEqual(f.severity, "info")
        for must in ("3 events", "2026-12-17 10:12:20 UTC", "2026-12-17 10:13:29 UTC", "LAB-PC", "7 to 19"):
            self.assertIn(must, f.title + f.detail)

    def test_earlier_events_are_said(self):
        c = Chunk()
        event(c, 1, T0, LOG, 1102, "Security", cleared_security(SID, "labuser", "LAB-PC"), original=1130)
        f = next(f for f in self.analyze(build_evtx([c]))[2] if "log-cleared" not in f.tags)
        self.assertIn("The first event has number 1130, so 1129 earlier events are not in this file", f.detail)
        f = next(f for f in self.analyze(security())[2] if "log-cleared" not in f.tags)
        self.assertNotIn("earlier events are not", f.detail)

    def test_no_clear_event_is_not_called_never_cleared(self):
        c = Chunk()
        event(c, 1, T0, "P", 7036, "System", OTHER)
        found = self.analyze(build_evtx([c]))[2]
        self.assertEqual(len(found), 1)
        self.assertIn("does not mean that no log was cleared", found[0].detail)

    def test_empty_log(self):
        found = self.analyze(build_evtx([Chunk()]))[2]
        self.assertEqual(len(found), 1)
        self.assertIn("0 events", found[0].title)

    def test_damage_is_said(self):
        for f in self.analyze(security(flags=1))[2]:
            self.assertTrue(any("not closed" in n for n in f.not_checked))

    def test_damaged_file_and_registry_still_work(self):
        found = self.analyze(b"ElfFile\0")[2]
        self.assertIn("not analyzed", found[0].title.lower())
        found = self.analyze(build_hive({"keys": {"Software": {}}}), "x.hiv")[2]
        self.assertIn("SYSTEM", found[0].detail)

    def test_wording(self):
        for data in (security(), system()):
            for f in self.analyze(data)[2]:
                low = " ".join([f.title, f.detail, *f.not_checked]).lower()
                for word in ("safe", "clean", "malicious", "proof", "attacker", "cover-up"):
                    self.assertNotIn(word, low)

    def test_board(self):
        row = {r["name"]: r for r in coverage.build_board(ROOT)}["Windows Activity"]
        for must in ("event logs", "cleared", "USB storage", "Not yet", "G57"):
            self.assertIn(must, row["note"])


if __name__ == "__main__":
    unittest.main()
