"""re-12 (gap G3): the time stamp of a signature and the comparison with Windows' list of root certificates.
Test files: tests/data/stamps, an invented "ForensicsRE Lab" chain (lab/make_stamp_samples.sh, lab/make_countersignature.py).
osslsigncode says "ok" for stamp-rfc3161 and stamp-counter and refuses the stamps of stamp-other and stamp-late."""
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hive_builder import build_hive  # noqa: E402

from forensicsre.engines.binary import certchain, pe, stamps  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "stamps"
NOW = "2026-12-19T12:00:00Z"
ROOT = (DATA / "stamp-root.der").read_bytes()
THUMB = next(line.split("=")[1].replace(":", "").strip() for line in (DATA / "stamp-thumbprints.txt").read_text().splitlines() if line.startswith("root"))


def stamp(name):
    data = (DATA / f"stamp-{name}.exe").read_bytes()
    return stamps.read(data, pe.parse(data))


def whole(name, store=None):
    data = (DATA / f"stamp-{name}.exe").read_bytes()
    p = pe.parse(data)
    res = stamps.attach(data, p, certchain.read(data, p, now=NOW), store)
    return res, certchain.finding(res)


def blob(der):
    return struct.pack("<III", 3, 1, 4) + b"abcd" + struct.pack("<III", 32, 1, len(der)) + der


def store(where="ROOT", der=ROOT, name=THUMB):
    tree = {"values": [("Blob", 3, blob(der))]}
    for key in (name, "Certificates", where, "SystemCertificates", "Microsoft"):
        tree = {"keys": {key: tree}}
    return stamps.from_hive(build_hive(tree, name="SOFTWARE"))


class StampTests(unittest.TestCase):
    def test_both_kinds(self):
        for name, kind in (("rfc3161", "RFC 3161"), ("counter", "countersignature"), ("counter-bare", "countersignature")):
            with self.subTest(name):
                r = stamp(name)
                self.assertEqual((r["kind"], r["ok"], r["problem"], r["time"], r["by"], r["for_stamping"]),
                                 (kind, True, None, "2020-01-01T12:00:00Z", "ForensicsRE Lab Stamper", True))
                self.assertEqual(r["chain"], ["ForensicsRE Lab Stamper", "ForensicsRE Lab Intermediate", "ForensicsRE Lab Root 2015"])

    def test_stamps_that_do_not_fit(self):
        self.assertEqual((stamp("other")["ok"], stamp("other")["wrong"], stamp("other")["problem"]), (False, True, "it belongs to another signature"))
        self.assertEqual((stamp("late")["ok"], stamp("late")["wrong"]), (False, True))
        self.assertEqual((stamp("none")["kind"], stamp("none")["wrong"]), (None, False))

    def test_every_changed_byte_of_the_time_is_seen(self):
        data = (DATA / "stamp-rfc3161.exe").read_bytes()
        at = data.find(b"20200101120000Z")
        self.assertGreater(at, 0)
        for i in range(14):
            changed = bytearray(data)
            changed[at + i] ^= 1
            r = stamps.read(bytes(changed), pe.parse(bytes(changed)))
            self.assertFalse(r["ok"], i)

    def test_damaged_files_never_crash(self):
        data = (DATA / "stamp-rfc3161.exe").read_bytes()
        start = pe.parse(data)["certificate"]["offset"]
        for at in range(start, len(data), 7):
            broken = bytearray(data)
            broken[at] ^= 0xFF
            parsed = pe.parse(bytes(broken))
            stamps.attach(bytes(broken), parsed, certchain.read(bytes(broken), parsed, now=NOW), None)

    def test_not_signed(self):
        from builders import build_pe
        data = build_pe()
        self.assertIsNone(stamps.read(data, pe.parse(data)))


class TrustListTests(unittest.TestCase):
    def test_root_is_found_in_a_hive(self):
        s = store()
        self.assertEqual((list(s["roots"]), s["unread"], s["source"]), ([THUMB.lower()], 0, "SOFTWARE hive"))
        res, f = whole("rfc3161", s)
        self.assertEqual(res["root"]["subject"], "ForensicsRE Lab Root 2015")
        self.assertEqual(res["timestamp"]["root"], "ForensicsRE Lab Root 2015")
        self.assertIn("its root is in the trust list of SOFTWARE hive", f["title"])
        self.assertEqual(f["severity"], "info")

    def test_root_is_not_in_the_list(self):
        res, f = whole("rfc3161", {**store(), "roots": {}})
        self.assertIsNone(res["root"])
        self.assertIn("NOT in the trust list", f["title"])
        self.assertIn("can also happen with ordinary files", f["detail"])
        self.assertEqual(f["severity"], "info")

    def test_blocked_certificate(self):
        res, f = whole("rfc3161", store("Disallowed"))
        self.assertEqual((res["blocked"], f["severity"]), (["ForensicsRE Lab Root 2015"], "medium"))

    def test_entry_with_a_wrong_name_or_content_is_left_out(self):
        self.assertEqual(store(name="00" * 20)["roots"], {})
        self.assertEqual(store(der=b"\x30\x03abc")["unread"], 1)
        self.assertIsNone(stamps.blob_cert(b"\x20\0\0\0\1\0\0\0\xff\xff\0\0abc"))

    def test_only_on_windows(self):
        with mock.patch.object(stamps.sys, "platform", "linux"):
            self.assertIsNone(stamps.from_this_computer())


class WordingTests(unittest.TestCase):
    def test_titles(self):
        self.assertIn("(1 expired by now, time stamp 2020-01-01); signer trust not checked", whole("rfc3161")[1]["title"])
        self.assertIn("(1 expired by now, no time stamp)", whole("none")[1]["title"])
        for name in ("other", "late"):
            self.assertIn("the time stamp does NOT fit", whole(name)[1]["title"])
            self.assertEqual(whole(name)[1]["severity"], "low")
        self.assertIn("outside the life of the signer's certificate", whole("early")[1]["title"])
        self.assertEqual(whole("early")[1]["severity"], "low")

    def test_no_verdict_and_the_limits_are_named(self):
        for name in ("rfc3161", "none", "other"):
            for s in (None, store()):
                f = whole(name, s)[1]
                for w in (" safe", " clean", "malicious", "proof"):
                    self.assertNotIn(w, (f["title"] + f["detail"]).lower())
                self.assertTrue(any("revoked" in n for n in f["not_checked"]))
                self.assertTrue(any("clock" in n for n in f["not_checked"]))
                self.assertNotIn("did not read one", f["detail"])


if __name__ == "__main__":
    unittest.main()
