"""Stage 1b tests: PE parser. Hand-built PE bytes only; nothing is ever run."""
import hashlib
import random
import shutil
import struct
import tempfile
import time
import unittest
from pathlib import Path

from builders import build_pe, signature_blob
from forensicsre.engines.binary import pe

CLEAN_IMPORTS = [
    ("KERNEL32.dll", ["CreateFileW", "ReadFile", "WriteFile", "CloseHandle", "GetLastError"]),
    ("USER32.dll", ["MessageBoxW", 5]),
]


def ids(res):
    return {a["id"] for a in res["anomalies"]}


class HeaderTests(unittest.TestCase):
    def test_pe32_exe(self):
        res = pe.parse(build_pe(bits=32, imports=CLEAN_IMPORTS))
        self.assertTrue(res["ok"], res["error"])
        self.assertEqual(res["warnings"], [])
        self.assertEqual(res["coff"]["machine_name"], "I386")
        self.assertEqual(res["optional"]["type"], "PE32")
        self.assertEqual(res["bits"], 32)
        self.assertEqual(res["optional"]["entry_point"], 0x1000)
        self.assertEqual(res["optional"]["image_base"], 0x400000)
        self.assertEqual(res["optional"]["subsystem_name"], "WINDOWS_CUI")
        self.assertFalse(res["is_dll"])
        self.assertFalse(res["is_dotnet"])
        self.assertEqual(res["coff"]["timestamp_utc"], "2020-09-13T12:26:40Z")

    def test_pe32plus_dll(self):
        res = pe.parse(build_pe(bits=64, dll=True, entry=0,
                                exports=("demo.dll", [("Alpha", 0x1000), ("Beta", "NTDLL.RtlAllocateHeap")])))
        self.assertTrue(res["ok"], res["error"])
        self.assertEqual(res["optional"]["type"], "PE32+")
        self.assertEqual(res["coff"]["machine_name"], "AMD64")
        self.assertEqual(res["optional"]["image_base"], 0x140000000)
        self.assertTrue(res["is_dll"])
        self.assertNotIn("entry_point_zero", ids(res))  # a DLL without DllMain is normal

    def test_security_flags(self):
        on = pe.parse(build_pe(dll_chars=0x0040 | 0x0100 | 0x4000 | 0x0020))["security"]
        self.assertTrue(on["aslr"] and on["dep"] and on["cfg"] and on["high_entropy_va"])
        off = pe.parse(build_pe(dll_chars=0))["security"]
        self.assertFalse(off["aslr"] or off["dep"] or off["cfg"])

    def test_sections_and_entropy(self):
        res = pe.parse(build_pe(imports=CLEAN_IMPORTS))
        names = [s["name"] for s in res["sections"]]
        self.assertEqual(names, [".text", ".idata"])
        text = res["sections"][0]
        self.assertTrue(text["executable"] and text["readable"] and not text["writable"])
        self.assertEqual(text["virtual_address"], 0x1000)
        self.assertEqual(text["raw_offset"], 0x400)
        self.assertEqual(text["raw_size"], 0x200)
        # 0x100 bytes of 0xC3 then 0x100 zero bytes: exactly two values, half each = 1 bit.
        self.assertEqual(text["entropy"], 1.0)


class ImportExportTests(unittest.TestCase):
    def test_imports_and_imphash(self):
        for bits in (32, 64):
            res = pe.parse(build_pe(bits=bits, imports=CLEAN_IMPORTS))
            self.assertEqual([d["dll"] for d in res["imports"]], ["KERNEL32.dll", "USER32.dll"])
            k32 = [f["name"] for f in res["imports"][0]["functions"]]
            self.assertEqual(k32, ["CreateFileW", "ReadFile", "WriteFile", "CloseHandle", "GetLastError"])
            user32 = res["imports"][1]["functions"]
            self.assertEqual(user32[1], {"name": None, "ordinal": 5, "hint": None})
            expected = ("kernel32.createfilew,kernel32.readfile,kernel32.writefile,"
                        "kernel32.closehandle,kernel32.getlasterror,user32.messageboxw,user32.ord5")
            self.assertEqual(res["imphash"], hashlib.md5(expected.encode()).hexdigest())
            self.assertEqual(res["imphash_note"], "computed like pefile get_imphash")

    def test_imphash_warns_for_table_ordinals(self):
        # G2 (branch pe-elf-gaps): 23 and 115 are named from the ordinal table now; 300 is not in it.
        res = pe.parse(build_pe(imports=[("WS2_32.dll", [23, 300]), CLEAN_IMPORTS[0]]))
        self.assertIn("may differ from pefile", res["imphash_note"])

    def test_no_imports(self):
        res = pe.parse(build_pe())
        self.assertEqual(res["imports"], [])
        self.assertIsNone(res["imphash"])
        self.assertIn("tiny_import_table", ids(res))

    def test_exports_with_forwarder(self):
        res = pe.parse(build_pe(bits=64, dll=True,
                                exports=("demo.dll", [("Alpha", 0x1000), ("Beta", "NTDLL.RtlAllocateHeap")])))
        exp = res["exports"]
        self.assertEqual(exp["dll_name"], "demo.dll")
        funcs = {f["name"]: f for f in exp["functions"]}
        self.assertEqual(funcs["Alpha"]["rva"], 0x1000)
        self.assertIsNone(funcs["Alpha"]["forwarder"])
        self.assertEqual(funcs["Alpha"]["ordinal"], 1)
        self.assertEqual(funcs["Beta"]["forwarder"], "NTDLL.RtlAllocateHeap")


class ResourceCertDebugOverlayTests(unittest.TestCase):
    def test_manifest_resource(self):
        res = pe.parse(build_pe(manifest=b"<assembly/>"))
        self.assertEqual(len(res["resources"]), 1)
        r = res["resources"][0]
        self.assertEqual((r["type"], r["name"], r["lang"], r["size"]), ("MANIFEST", 1, 1033, 11))

    def test_certificate_and_overlay(self):
        # 6d-2 (Q5): a valid-shaped signature; the made-up "30 82 00..." table used before is now (correctly)
        # counted as extra data, see tests/test_g6d2_structure.py test_other_broken_tables.
        res = pe.parse(build_pe(imports=CLEAN_IMPORTS, cert=signature_blob(body_size=30), overlay=b"EXTRA" * 20))
        cert = res["certificate"]
        self.assertTrue(cert["present"] and cert["in_file"])
        self.assertFalse(cert["verified"])
        self.assertIn("Authenticode", cert["type"])
        ov = res["overlay"]
        self.assertTrue(ov["contains_certificate"])
        self.assertEqual(ov["size_without_certificate"], 100)
        self.assertIn("overlay", ids(res))

    def test_signed_file_without_extra_data_has_no_overlay_anomaly(self):
        res = pe.parse(build_pe(imports=CLEAN_IMPORTS, cert=signature_blob(body_size=24)))   # 6d-2: valid shape
        self.assertTrue(res["overlay"]["contains_certificate"])
        self.assertNotIn("overlay", ids(res))
        res = pe.parse(build_pe(imports=CLEAN_IMPORTS, cert=b"\x00" * 24))   # zeros are not a signature (6d-2)
        self.assertIn("overlay", ids(res))

    def test_no_certificate_note_is_honest(self):
        res = pe.parse(build_pe())
        self.assertFalse(res["certificate"]["present"])
        self.assertIn("does not mean unsigned", res["certificate"]["note"])

    def test_debug_pdb_and_reproducible_timestamp(self):
        res = pe.parse(build_pe(imports=CLEAN_IMPORTS, debug_types=[2, 16],
                                pdb_path="notepad.pdb", timestamp=0xFFFFFFF0))
        self.assertEqual(res["debug"]["pdb_path"], "notepad.pdb")
        self.assertTrue(res["debug"]["reproducible"])
        self.assertNotIn("timestamp_future", ids(res))  # a hash, not a date
        self.assertIn("reproducible", res["timestamp_note"])


class AnomalyTests(unittest.TestCase):
    def test_clean_file_has_no_medium_or_high_anomalies(self):
        res = pe.parse(build_pe(imports=CLEAN_IMPORTS))
        self.assertEqual([a for a in res["anomalies"] if a["severity"] != "low"], [])

    def test_timestamps(self):
        self.assertIn("timestamp_zero", ids(pe.parse(build_pe(timestamp=0))))
        self.assertIn("timestamp_future", ids(pe.parse(build_pe(timestamp=0xFFFFFFF0))))

    def test_packed_looking_file(self):
        rng = random.Random(7)
        noise = bytes(rng.getrandbits(8) for _ in range(4096))
        res = pe.parse(build_pe(sections=[
            {"name": "UPX0", "data": b"", "vsize": 0x8000, "rawsize": 0, "chars": 0xE0000080},
            {"name": "UPX1", "data": noise, "chars": 0xE0000040},
        ], entry=0x9000, imports=[("KERNEL32.DLL", ["LoadLibraryA", "GetProcAddress"])]))
        found = ids(res)
        for expected in ("packer_section_name", "writable_executable_section", "raw_size_zero",
                         "high_entropy_section", "tiny_import_table"):
            self.assertIn(expected, found)

    def test_entry_point_outside_code(self):
        res = pe.parse(build_pe(sections=[
            {"name": ".text", "data": b"\xc3" * 16, "chars": 0x60000020},
            {"name": ".data", "data": b"\x00" * 16, "chars": 0xC0000040},
        ], entry=0x2000, imports=CLEAN_IMPORTS))
        self.assertIn("entry_outside_code", ids(res))
        res = pe.parse(build_pe(entry=0x50000, imports=CLEAN_IMPORTS))
        self.assertIn("entry_outside_sections", ids(res))

    def test_odd_section_name(self):
        res = pe.parse(build_pe(sections=[{"name": ".zzz", "data": b"\xc3", "chars": 0x60000020}]))
        self.assertIn("odd_section_name", ids(res))


class RobustnessTests(unittest.TestCase):
    """Damaged, empty and random input must give 'could not parse', never a crash or hang."""

    @classmethod
    def setUpClass(cls):
        cls.good = build_pe(bits=64, imports=CLEAN_IMPORTS, manifest=b"<assembly/>",
                            exports=("x.dll", [("A", 0x1000)]), cert=b"\x00" * 16,
                            debug_types=[2, 16], overlay=b"tail")

    def assert_safe(self, data, **kw):
        res = pe.parse(data, **kw)
        self.assertIsInstance(res, dict)
        self.assertIsInstance(res["ok"], bool)
        text = " ".join(res["warnings"]) + " " + (res["error"] or "")
        self.assertNotIn("internal error", text, text)  # a bug, not damaged data
        if not res["ok"]:
            self.assertTrue(res["error"].startswith("could not parse"))
        return res

    def test_empty_and_tiny(self):
        for data in (b"", b"M", b"MZ", b"MZ" + b"\x00" * 61, b"hello world" * 10):
            self.assertFalse(self.assert_safe(data)["ok"])

    def test_every_truncation(self):
        start = time.monotonic()
        for n in range(0, len(self.good), 3):
            self.assert_safe(self.good[:n])
        self.assertLess(time.monotonic() - start, 30)

    def test_random_mutations(self):
        rng = random.Random(2026)
        start = time.monotonic()
        for _ in range(400):
            data = bytearray(self.good)
            for _ in range(rng.randint(1, 24)):
                data[rng.randrange(len(data))] = rng.getrandbits(8)
            self.assert_safe(bytes(data))
        self.assertLess(time.monotonic() - start, 30)

    def test_header_field_mutations(self):
        # Overwrite every 4-byte field of the headers with extreme values.
        rng = random.Random(99)
        for off in range(0, 0x400 - 4, 2):  # the whole 1 KiB header area
            for val in (0, 0xFFFFFFFF, 0x7FFFFFFF, rng.getrandbits(32)):
                data = bytearray(self.good)
                struct.pack_into("<I", data, off, val)
                self.assert_safe(bytes(data))

    def test_random_bytes(self):
        rng = random.Random(5)
        for _ in range(100):
            size = rng.randint(0, 8192)
            blob = bytearray(rng.getrandbits(8) for _ in range(size))
            if size >= 64 and rng.random() < 0.5:
                blob[0:2] = b"MZ"
                struct.pack_into("<I", blob, 0x3C, rng.randrange(0, size))
                pos = struct.unpack_from("<I", blob, 0x3C)[0]
                blob[pos:pos + 4] = b"PE\x00\x00"
                blob = blob[:size]
            self.assert_safe(bytes(blob))

    def test_hostile_counts(self):
        res = self.assert_safe(build_pe(number_of_sections=0xFFFF, imports=CLEAN_IMPORTS))
        self.assertTrue(any("section" in w for w in res["warnings"]))
        res = self.assert_safe(build_pe(number_of_sections=0))
        self.assertIn("no_sections", ids(res))

    def test_resource_loop_terminates(self):
        res = self.assert_safe(build_pe(manifest=b"x", resource_loop=True))
        self.assertTrue(any("loop" in w for w in res["warnings"]))

    def test_time_limit(self):
        res = self.assert_safe(self.good, time_limit=0.0)
        self.assertTrue(res["ok"])  # headers need no time check
        self.assertTrue(any("time limit" in w for w in res["warnings"]))

    def test_not_a_pe(self):
        res = self.assert_safe(b"\x7fELF" + b"\x00" * 100)
        self.assertIn("no MZ signature", res["error"])
        res = self.assert_safe(b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x40) + b"NOPE" + b"\x00" * 100)
        self.assertIn("no PE signature", res["error"])


class FileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_parse_file_is_read_only(self):
        f = self.tmp / "sample.exe"
        f.write_bytes(build_pe(imports=CLEAN_IMPORTS))
        before = (f.stat().st_mtime_ns, f.read_bytes())
        self.assertTrue(pe.parse_file(f)["ok"])
        self.assertEqual(before, (f.stat().st_mtime_ns, f.read_bytes()))

    def test_size_guard(self):
        f = self.tmp / "big.bin"
        f.write_bytes(build_pe())
        res = pe.parse_file(f, max_bytes=100)
        self.assertFalse(res["ok"])
        self.assertIn("larger than", res["error"])

    def test_is_pe(self):
        self.assertTrue(pe.is_pe(build_pe()))
        self.assertFalse(pe.is_pe(b"MZ" + b"\xff" * 100))
        self.assertFalse(pe.is_pe(b""))


if __name__ == "__main__":
    unittest.main()
