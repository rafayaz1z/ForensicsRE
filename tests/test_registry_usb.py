"""Registry reader and USB storage history (branch registry-usb, demo build item 8): a small hive built in
tests/hive_builder.py, no data of a real computer. What the registry says is reported, never "was copied"."""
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
from hive_builder import build_hive, filetime, sz  # noqa: E402

from forensicsre.core import addons, coverage  # noqa: E402
from forensicsre.core.case import Case  # noqa: E402
from forensicsre.engines.windows import regf, usb  # noqa: E402

T0 = 1_797_502_400                       # 2026-12-17 10:13:20 UTC
DATES = "{83da6326-97a6-4088-9453-a1923f573b29}"
STICK = "Disk&Ven_LabStick&Prod_Falcon_USB&Rev_1.00"
SERIAL = "AA00112233445566&0"


def dword(n):
    return struct.pack("<I", n)


def ft(seconds):
    return struct.pack("<Q", filetime(seconds))


def device(friendly, times=None, written=T0):
    keys = {}
    if times:
        keys["Properties"] = {"keys": {DATES: {"keys": {f"{pid:04X}": {"values": [("", 0xFFFF0010, ft(t))]}
                                                        for pid, t in times.items()}}}}
    return {"time": filetime(written), "values": [("FriendlyName", 1, sz(friendly)), ("DeviceDesc", 1, sz("@disk.inf,%x%;Disk drive"))],
            "keys": keys}


def system(devices=None, usb_ids=None, mounted=(), current=1, **kw):
    enum = {"USBSTOR": {"keys": devices or {}}, "USB": {"keys": usb_ids or {}}}
    return build_hive({"keys": {
        "Select": {"values": [("Current", 4, dword(current)), ("LastKnownGood", 4, dword(1))]},
        "ControlSet001": {"keys": {"Enum": {"keys": enum}, "Control": {"keys": {
            "ComputerName": {"keys": {"ComputerName": {"values": [("ComputerName", 1, sz("LAB-PC"))]}}}}}}},
        "MountedDevices": {"values": list(mounted)}}}, **kw)


def sample(**kw):
    target = f"_??_USBSTOR#{STICK}#{SERIAL}#{{53f56307-b6bf-11d0-94f2-00a0c91efb8b}}".encode("utf-16-le")
    return system({STICK: {"keys": {SERIAL: device("LabStick Falcon USB Device", {0x64: T0, 0x65: T0 - 86400, 0x66: T0 + 60, 0x67: T0 + 600})}},
                   "Disk&Ven_&Prod_NoName&Rev_2": {"keys": {"7&1234abcd&0": device("NoName USB Device")}}},
                  {"VID_0781&PID_5567": {"keys": {"AA00112233445566": {}}}},
                  [("\\DosDevices\\E:", 3, target), ("\\DosDevices\\C:", 3, bytes(12))], **kw)


class HiveTests(unittest.TestCase):
    def test_keys_values_times(self):
        tree = {"keys": {"Soft": {"time": filetime(T0), "values": [
            ("Text", 1, sz("hello")), ("Number", 4, dword(7)), ("", 1, sz("default")), ("Raw", 3, b"123456789"),
            ("Urdu \u0627", 1, sz("\u0627\u0631\u062f\u0648"))]}}}
        hive = regf.Hive(build_hive(tree))
        key = hive.key("soft")                                       # names are not case-sensitive
        self.assertEqual((key.name, key.written), ("Soft", filetime(T0)))
        self.assertEqual({v.name: v.value() for v in key.values()},
                         {"Text": "hello", "Number": 7, "": "default", "Raw": b"123456789", "Urdu \u0627": "\u0627\u0631\u062f\u0648"})
        self.assertIsNone(hive.key("Soft\\nothing"))

    def test_every_kind_of_key_list(self):
        names = [f"k{i:03d}" for i in range(50)]
        for kind in ("lf", "lh", "li", "ri"):
            with self.subTest(kind):
                hive = regf.Hive(build_hive({"list": kind, "keys": {n: {} for n in names}}))
                self.assertEqual([k.name for k in hive.root.subkeys()], names)

    def test_big_value(self):
        data = random.Random(1).randbytes(50_000)
        self.assertEqual(regf.Hive(build_hive({"values": [("big", 3, data)]})).root.value("big").data, data)

    def test_header_checks(self):
        good = build_hive({})
        self.assertEqual(regf.Hive(good).notes, [])
        self.assertTrue(any("not completely written" in n for n in regf.Hive(build_hive({}, dirty=True)).notes))
        bad = bytearray(good)
        bad[60] ^= 1
        self.assertTrue(any("checksum" in n for n in regf.Hive(bytes(bad)).notes))
        for data in (b"", b"regf", b"MZ" + bytes(5000), good[:4096]):
            with self.assertRaises(regf.NotReadable):
                regf.Hive(data)

    def test_loops_end(self):
        data = bytearray(build_hive({"keys": {"a": {"keys": {"b": {}}}}}))
        hive = regf.Hive(bytes(data))
        a, b = hive.key("a"), hive.key("a\\b")
        at = data.find(struct.pack("<2sHI", b"lh", 1, b.offset))
        struct.pack_into("<I", data, at + 4, a.offset)                # the key now lists itself
        start = time.monotonic()
        total = sum(1 for _ in regf.Hive(bytes(data)).walk())
        self.assertLess(total, 10)
        self.assertLess(time.monotonic() - start, 5)

    def test_damaged_hives_never_crash_or_hang(self):
        good, rng, start = sample(), random.Random(5), time.monotonic()
        for _ in range(1500):
            bad = bytearray(good)
            for _ in range(rng.randint(1, 8)):
                bad[rng.randrange(len(bad))] = rng.randrange(256)
            try:
                hive = regf.Hive(bytes(bad))
                for key in hive.walk():
                    [v.value() for v in key.values()]
                usb.history(hive)
            except regf.NotReadable:
                pass
        self.assertLess(time.monotonic() - start, 120)


class UsbTests(unittest.TestCase):
    def test_devices(self):
        res = usb.history(regf.Hive(sample()))
        self.assertEqual((res["control_set"], res["computer_name"]), ("ControlSet001", "LAB-PC"))
        self.assertEqual(len(res["devices"]), 2)
        d = next(d for d in res["devices"] if d["vendor"] == "LabStick")
        self.assertEqual((d["product"], d["revision"], d["serial"], d["serial_from_device"]),
                         ("Falcon_USB", "1.00", "AA00112233445566", True))
        self.assertEqual((d["name"], d["usb_id"], d["drive_letters"]), ("LabStick Falcon USB Device", "VID_0781&PID_5567", ["E:"]))
        self.assertEqual((d["first_installed"], d["installed"], d["last_connected"], d["last_removed"]),
                         ("2026-12-16T10:13:20+00:00", "2026-12-17T10:13:20+00:00", "2026-12-17T10:14:20+00:00", "2026-12-17T10:23:20+00:00"))

    def test_serial_made_by_windows_and_missing_dates(self):
        d = next(d for d in usb.history(regf.Hive(sample()))["devices"] if d["product"] == "NoName")
        self.assertEqual((d["serial"], d["serial_from_device"]), ("7&1234abcd", False))
        self.assertIsNone(d["last_connected"])
        self.assertEqual(d["key_written"], "2026-12-17T10:13:20+00:00")
        self.assertEqual((d["usb_id"], d["drive_letters"]), (None, []))

    def test_current_control_set(self):
        with self.assertRaises(usb.NotSystemHive):
            usb.history(regf.Hive(system(current=2)))                 # names a control set that is not there

    def test_not_a_system_hive(self):
        with self.assertRaises(usb.NotSystemHive):
            usb.history(regf.Hive(build_hive({"keys": {"Software": {}}}, name="NTUSER.DAT")))


class AddonTests(unittest.TestCase):
    def analyze(self, data):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "SYSTEM.hiv"
        path.write_bytes(data)
        case = Case.create(tmp.name, "REG-1", examiner="t", title="t", authorized=True)
        case.evidence.add(path)
        module, manifest = addons.load_entry(ROOT, "windows_activity")
        result = module.run(case, "E001", root=ROOT, manifest=manifest)
        self.assertEqual(path.read_bytes(), data)
        return case, result, case.findings.all()

    def test_one_finding_per_device(self):
        case, result, found = self.analyze(sample())
        devices = [f for f in found if "usb-storage" in f.tags]
        self.assertEqual(len(devices), 2)
        f = next(f for f in devices if "Falcon" in f.title)
        self.assertEqual((f.severity, f.event_time), ("low", "2026-12-17T10:14:20+00:00"))
        self.assertEqual(f.title, "USB storage device was connected: LabStick Falcon USB Device, serial AA00112233445566, "
                                  "last connected 2026-12-17 10:14:20 UTC")
        for must in ("drive letter E:", "VID_0781&PID_5567", "ControlSet001\\Enum\\USBSTOR", "First installed"):
            self.assertIn(must, f.detail)
        self.assertIn("USB storage history: 2 devices", result["summary_text"])
        data = json.loads((case.dir / "work" / "E001-windows_activity-001.json").read_text(encoding="utf-8"))
        self.assertEqual(len(data["usb"]["devices"]), 2)
        self.assertTrue(case.custody.verify()[0])

    def test_limits_are_said(self):
        for f in (f for f in self.analyze(sample())[2] if "usb-storage" in f.tags):
            text = " | ".join(f.not_checked)
            for must in ("copied", "who", "clock", "deleted"):
                self.assertIn(must, text)

    def test_windows_made_serial_is_said(self):
        f = next(f for f in self.analyze(sample())[2] if "NoName" in f.title)
        self.assertIn("made by Windows", f.detail)
        self.assertIn("connection time not stored", f.title)

    def test_no_devices_is_not_called_none_connected(self):
        _, result, found = self.analyze(system())
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "info")
        self.assertIn("No USB storage devices are listed", found[0].title)
        self.assertIn("does not mean that none was connected", found[0].detail)

    def test_dirty_hive_is_said(self):
        found = self.analyze(sample(dirty=True))[2]
        self.assertTrue(all(any("not completely written" in n for n in f.not_checked) for f in found))

    def test_other_files(self):
        for data, word in ((build_hive({"keys": {"Software": {}}}), "SYSTEM"), (b"hello", "not a registry file")):
            found = self.analyze(data)[2]
            self.assertEqual(len(found), 1)
            self.assertIn("not analyzed", found[0].title.lower())
            self.assertIn(word, found[0].detail)

    def test_wording(self):
        for f in self.analyze(sample())[2]:
            low = " ".join([f.title, f.detail, *f.not_checked]).lower()
            for word in ("safe", "clean", "malicious", "proof", "stolen"):
                self.assertNotIn(word, low)

    def test_board(self):
        row = {r["name"]: r for r in coverage.build_board(ROOT)}["Windows Activity"]
        self.assertEqual(row["status"], "partial")
        for must in ("USB storage", "SYSTEM", "Not yet", "G56"):
            self.assertIn(must, row["note"])


if __name__ == "__main__":
    unittest.main()
