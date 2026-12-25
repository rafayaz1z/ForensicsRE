"""re-08 (gap G14): files inside resources and archives get their own analysis, in memory."""
import io
import random
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from builders import build_elf, build_pe  # noqa: E402
from forensicsre.engines.binary import capabilities, nested, pe, resources  # noqa: E402

PNG = (b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0) + b"\x90wS\xde"
       + bytes.fromhex("0000000c4944415408d763f8cfc000000301010018dd8db00000000049454e44ae426082"))
RULES = capabilities.load_rule_packs(capabilities.project_root())
INNER = build_pe(bits=64, imports=[("KERNEL32.dll", ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"])])


def zipped(**members):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, blob in members.items():
            z.writestr(name.replace("_", "."), blob)
    return out.getvalue()


def carrier(*items):
    return build_pe(resources=[(10, 100 + i, 1033, blob) for i, blob in enumerate(items)])


def look(data):
    p = pe.parse(data)
    return nested.examine(data, p, resources.examine(data, p), RULES)


class NestedTests(unittest.TestCase):
    def test_a_program_in_a_resource_is_analyzed(self):
        r = look(carrier(INNER))
        self.assertEqual([(n["kind"], n["where"]) for n in r["nodes"]], [("pe", "resource RCDATA 100")])
        n = r["nodes"][0]
        self.assertIn("64-bit Windows program", n["headline"])
        self.assertTrue(any("inject" in c["id"] for c in n["abilities"]), n["abilities"])

    def test_zip_in_resource_and_program_in_zip_in_program(self):
        r = look(carrier(zipped(a_exe=carrier(build_elf()), note_txt=b"hello"), PNG))
        flat = list(nested.walk(r["nodes"]))
        self.assertEqual([(d, n["kind"]) for d, n in flat], [(0, "zip"), (1, "pe"), (2, "elf"), (0, "png")])
        self.assertEqual(flat[1][1]["where"], "a.exe")

    def test_same_content_is_analyzed_once(self):
        r = look(carrier(INNER, INNER, INNER))
        self.assertEqual([n.get("same_as") is not None for n in r["nodes"]], [False, True, True])

    def test_limits(self):
        blob = INNER
        for _ in range(8):
            blob = carrier(blob)
        r = look(blob)
        self.assertLessEqual(max(d for d, _ in nested.walk(r["nodes"])), nested.MAX_DEPTH)
        self.assertTrue(any("deep" in n for n in r["notes"]))
        with mock.patch.object(nested, "MAX_FILES", 2):
            r = look(carrier(*[build_pe(timestamp=i + 5) for i in range(6)]))
        self.assertTrue(any("first 2" in n for n in r["notes"]))
        with mock.patch.object(nested, "MAX_MEMBER", 1000):                # a member that unpacks to far more
            r = look(carrier(zipped(big_exe=b"MZ" + bytes(5_000_000))))
        self.assertEqual(r["nodes"][0]["children"], [])
        self.assertTrue(any("larger than" in n for n in r["notes"]))

    def test_pictures_do_not_use_up_the_limit_before_a_program(self):
        pictures = [PNG + bytes([i]) for i in range(1, 8)]
        with mock.patch.object(nested, "MAX_FILES", 3):
            r = look(carrier(*pictures, INNER))
        self.assertIn("pe", [n["kind"] for n in r["nodes"]])

    def test_dotnet_resources_are_listed_without_reading_all_names(self):
        csc = Path("C:/Windows/Microsoft.NET/Framework64/v4.0.30319/System.Windows.Forms.dll")
        if not csc.is_file():
            self.skipTest("needs a Windows .NET program")
        data = csc.read_bytes()
        with mock.patch("forensicsre.engines.binary.dotnet.Program._read_names", side_effect=AssertionError("not needed")):
            found = nested.dotnet_members(data, pe.parse(data))
        self.assertIn("System.Windows.Forms.resources", [name for name, _ in found])

    def test_damaged_members(self):
        good = carrier(zipped(a_exe=INNER), PNG, INNER)
        r = random.Random(5)
        for _ in range(60):
            b = bytearray(good)
            for _ in range(6):
                b[r.randrange(0x400, len(b))] = r.randrange(256)
            look(bytes(b))


class AddonTests(unittest.TestCase):
    def run_one(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            ev = cases.add_evidence(case, "p.exe", data)
            cases.analyze(case, ev["id"])
            return case.findings.all()

    def test_finding(self):
        f = next(f for f in self.run_one(carrier(INNER)) if "nested-file" in f.tags)
        self.assertEqual(f.title, "Files inside this program analyzed: 1 program")
        self.assertIn("resource RCDATA 100", f.detail)
        self.assertNotEqual(f.severity, "info")
        self.assertTrue(any("not run" in n for n in f.not_checked))

    def test_a_picture_with_a_program_behind_it_is_named(self):
        f = next(f for f in self.run_one(carrier(PNG + INNER)) if "nested-file" in f.tags)
        self.assertIn("warning sign", f.detail)

    def test_pictures_alone_make_no_finding(self):
        self.assertFalse([f for f in self.run_one(carrier(PNG)) if "nested-file" in f.tags])


if __name__ == "__main__":
    unittest.main()
