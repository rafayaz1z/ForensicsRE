"""re-04: functions looked up while running. Hand-built programs; compiled ones: lab/lookup_samples.sh, lab/oracle_lookups.py."""
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forensicsre.engines.binary import callmap, lookups, pe, strings
from tests import cases
from tests.builders import build_pe

NAMES = [b"VirtualAllocEx", b"WriteProcessMemory", b"MyOwnExport"]
BASE = {32: 0x400000, 64: 0x140000000}


def program(bits, way="slot", hashed=b"", extra=b""):
    """Code that asks GetProcAddress for each of NAMES. Sections: .text 0x1000, .data 0x2000, .idata 0x3000."""
    data, places = bytearray(b"\0" * 16), []
    for n in NAMES:
        places.append(0x2000 + len(data))
        data += n + b"\0"
    data += b"\0" * 8 + extra + b"\0"
    slot_rva = None
    for _ in range(2):                                                    # the slot's place is read back from our parser
        code = bytearray(b"\xff\x25" + (struct.pack("<I", BASE[32] + (slot_rva or 0)) if bits == 32 else
                                        struct.pack("<i", (slot_rva or 0) - 0x1006)) + b"\xcc\xcc")
        if way == "register":
            if bits == 32:
                code += b"\x8b\x35" + struct.pack("<I", BASE[32] + (slot_rva or 0))
            else:
                code += b"\x48\x8b\x35" + struct.pack("<i", (slot_rva or 0) - 0x1000 - len(code) - 7)
        for p in places:
            if bits == 32:
                code += b"\x68" + struct.pack("<I", BASE[32] + p) + b"\x53"
            else:
                code += b"\x48\x8d\x15" + struct.pack("<i", p - 0x1000 - len(code) - 7) + b"\x48\x89\xd9"
            here = 0x1000 + len(code)
            if way == "register":
                code += b"\xff\xd6"
            elif way == "stub":
                code += b"\xe8" + struct.pack("<i", 0x1000 - here - 5)
            else:
                code += b"\xff\x15" + (struct.pack("<I", BASE[32] + (slot_rva or 0)) if bits == 32 else
                                       struct.pack("<i", (slot_rva or 0) - here - 6))
        code += hashed
        out = build_pe(bits=bits, sections=[{"name": ".text", "data": bytes(code), "chars": 0x60000020},
                                            {"name": ".data", "data": bytes(data), "chars": 0xC0000040}],
                       imports=[("KERNEL32.dll", ["LoadLibraryA", "GetProcAddress"])])
        slot_rva = pe.parse(out)["imports"][0]["slots_rva"] + bits // 8
    return out


def run(data):
    return lookups.scan(data, pe.parse(data), strings.extract(data))


class CallTests(unittest.TestCase):
    def test_slots(self):
        for bits in (32, 64):
            data = program(bits)
            image = callmap.Image(data, pe.parse(data))
            names = callmap.slots(image)
            self.assertEqual(sorted(names.values()), ["GetProcAddress", "LoadLibraryA"])
            self.assertIn("GetProcAddress", callmap.stubs(image, names).values())

    def test_names_before_the_call(self):
        for bits in (32, 64):
            for way in ("slot", "stub", "register"):
                with self.subTest(bits=bits, way=way):
                    r = run(program(bits, way))
                    self.assertEqual([c["name"] for c in r["called"]], ["MyOwnExport", "VirtualAllocEx", "WriteProcessMemory"])
                    self.assertEqual(r["in_text"], [])

    def test_names_only_in_the_text(self):
        r = run(program(32, extra=b"\0CreateRemoteThread\0connect\0LoadLibraryA\0Just a sentence\0"))
        self.assertEqual([c["name"] for c in r["in_text"]], ["CreateRemoteThread"])

    def test_without_a_lookup_function_nothing_is_said(self):
        data = build_pe(sections=[{"name": ".text", "data": b"\xc3" * 50, "chars": 0x60000020},
                                  {"name": ".data", "data": b"\0CreateRemoteThread\0", "chars": 0xC0000040}],
                        imports=[("KERNEL32.dll", ["ExitProcess"])])
        r = run(data)
        self.assertEqual((r["called"], r["in_text"], lookups.findings(r)), ([], [], []))


class HashTests(unittest.TestCase):
    def test_known_values(self):
        # published test values: CRC-32 and FNV-1a of common words; ROR-13 of LoadLibraryA and "kernel32.dll!LoadLibraryA"
        self.assertEqual(lookups.HASHES["CRC-32"](b"123456789"), 0xCBF43926)
        self.assertEqual(lookups.HASHES["FNV-1a"](b"a"), 0xE40C292C)
        self.assertEqual(lookups.HASHES["djb2"](b"a"), 177670)
        self.assertEqual(lookups.HASHES["ROR-13"](b"LoadLibraryA"), 0xEC0E4E8E)
        self.assertIn((lookups.WITH_LIBRARY, "LoadLibraryA"), lookups.hash_table()[0x0726774C])

    def test_groups(self):
        want = ["VirtualAlloc", "CreateThread", "WinExec", "ExitProcess"]
        for way in lookups.HASHES:
            code = b"".join(b"\x68" + struct.pack("<I", lookups.HASHES[way](n.encode())) + b"\xff\xd5" for n in want)
            with self.subTest(way=way):
                r = run(program(32, hashed=b"\x90" * 20 + code))
                g = next(g for g in r["hashed"] if g["way"] == way)
                self.assertEqual([x["name"] for x in g["names"]], want)
        two = b"".join(b"\x68" + struct.pack("<I", lookups.HASHES["ROR-13"](n.encode())) for n in want[:2])
        self.assertEqual(run(program(32, hashed=two))["hashed"], [])

    def test_damaged_and_large(self):
        import random
        good = program(64)
        r = random.Random(1)
        for _ in range(60):
            b = bytearray(good)
            for _ in range(6):
                b[r.randrange(0x80, len(b))] = r.randrange(256)
            data = bytes(b)
            p = pe.parse(data)
            lookups.scan(data, p, strings.extract(data))
        self.assertEqual(lookups._hashes(program(32) + r.randbytes(2 << 20), None), [])
        notes = []
        with mock.patch.object(lookups, "TIME_LIMIT", -1):
            lookups._hashes(good, None, notes)
        self.assertIn("time limit", notes[0])


class AddonTests(unittest.TestCase):
    def test_findings(self):
        code = b"".join(b"\x68" + struct.pack("<I", lookups.HASHES["ROR-13"](n)) + b"\xff\xd5" for n in
                        (b"VirtualAlloc", b"CreateThread", b"WinExec", b"ExitProcess", b"LoadLibraryA"))
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            ev = cases.add_evidence(case, "p.exe", program(32, hashed=code))
            cases.analyze(case, ev["id"])
            every = case.findings.all()
            found = [f for f in every if "runtime-imports" in f.tags]
            plain = cases.add_evidence(case, "q.exe", program(64).replace(b"VirtualAllocEx", b"VirtualAlloc_x").replace(b"WriteProcessMemory", b"WriteProcessMemorx"))
            cases.analyze(case, plain["id"])
            later = case.findings.all()[len(every):]
        # ordinary names: no finding of their own, only a line in the summary
        self.assertFalse([f for f in later if "runtime-imports" in f.tags])
        self.assertIn("Looked up while running (possible, not in the import list): 3: MyOwnExport", later[0].detail)
        self.assertEqual([f.title for f in found], ["Functions looked up while running (possible): 3",
                                                    "Function names hidden as numbers (possible): 5, ROR-13"])
        self.assertIn("VirtualAllocEx", found[0].detail)
        self.assertEqual((found[0].severity, found[1].confidence), ("low", "medium"))
        self.assertTrue(any("not run" in n for n in found[0].not_checked))


if __name__ == "__main__":
    unittest.main()
