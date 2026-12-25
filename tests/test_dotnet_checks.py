"""re-07 (gap G20): the entropy check and the packed rule leave out the embedded resources of a .NET program."""
import random
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from builders import build_pe  # noqa: E402
from forensicsre.engines.binary import capabilities, pe, strings  # noqa: E402

NOISE = random.Random(1).randbytes(60000)
CODE = (b"\x02\x28\x01\x00\x00\x0a\x2a\x00" * 800)


def program(code, resources, clr="valid", point_at=None):
    data = bytearray(build_pe(sections=[{"name": ".text", "data": code + resources, "chars": 0x60000020}], clr=clr,
                              imports=[("mscoree.dll", ["_CorExeMain"])]))
    at = data.find(struct.pack("<IHH", 0x48, 2, 5))
    if at > 0:
        struct.pack_into("<II", data, at + 24, 0x1000 + len(code) if point_at is None else point_at, len(resources))
    return bytes(data)


def look(data):
    p = pe.parse(data)
    notes = {a["id"]: a for a in p["anomalies"]}
    ids = {c["id"] for c in capabilities.analyze(data, p, strings.extract(data))["capabilities"]}
    return notes.get("high_entropy_section"), "win.evasion.packed" in ids, p


class ResourceTests(unittest.TestCase):
    def test_compressed_resources_are_a_low_note_and_do_not_make_the_program_packed(self):
        note, packed, p = look(program(CODE, NOISE))
        self.assertEqual((note["severity"], packed), ("low", False))
        self.assertIn("embedded .NET resources", note["text"])
        self.assertIn("another program can be hidden there", note["text"])
        self.assertLess(p["sections"][0]["entropy_without_resources"], 4)

    def test_random_bytes_outside_the_resources_still_count(self):
        note, packed, _ = look(program(CODE + NOISE, NOISE[:2000]))
        self.assertEqual((note["severity"], packed), ("medium", True))

    def test_without_a_valid_header_or_place_nothing_is_left_out(self):
        for kw in ({"clr": "fake"}, {"clr": None}, {"point_at": 0x900000}, {"point_at": 0xFFFFFFF0}):
            with self.subTest(kw):
                note, packed, p = look(program(CODE, NOISE, **kw))
                self.assertEqual((note["severity"], packed), ("medium", True))
                self.assertNotIn("entropy_without_resources", p["sections"][0])

    def test_date_check_q4_decided(self):
        # rx-26, Q4 decided by the owner: without a REPRO entry a future date is a low sign: changed, or the PC clock was wrong
        data = bytearray(program(CODE, b"x" * 600))
        struct.pack_into("<I", data, 0x88, 0xEF126F8F)
        notes = {a["id"]: a for a in pe.parse(bytes(data))["anomalies"]}
        self.assertEqual(notes["timestamp_future"]["severity"], "low")
        self.assertIn("may have been changed, or the PC clock was wrong", notes["timestamp_future"]["detail"] if "detail" in notes["timestamp_future"] else str(notes["timestamp_future"]))
        self.assertNotIn("likely faked", str(notes["timestamp_future"]))


class IconSectionTests(unittest.TestCase):
    """re-11: compressed icons in .rsrc do not make a .NET program look packed; in other programs they still count."""

    def test_rsrc_counts_only_outside_dotnet(self):
        from forensicsre.engines.binary.capabilities import build_features
        _, _, p = look(program(CODE, b"A" * 4000))
        icons = {**p["sections"][0], "name": ".rsrc", "executable": False, "entropy": 7.9}
        icons.pop("entropy_without_resources", None)
        p["sections"] = [*p["sections"], icons]
        self.assertLess(build_features(p, None)["max_section_entropy"], 7.2)
        p["sections"][-1] = {**icons, "name": ".data"}
        self.assertEqual(build_features(p, None)["max_section_entropy"], 7.9)
        p["sections"][-1], p["clr"] = icons, {**p["clr"], "valid": False}
        self.assertEqual(build_features(p, None)["max_section_entropy"], 7.9)


if __name__ == "__main__":
    unittest.main()
