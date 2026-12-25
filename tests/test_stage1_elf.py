"""Stage 1c tests: ELF parser. Hand-built ELF bytes only; nothing is ever run."""
import random
import shutil
import struct
import tempfile
import time
import unittest
from pathlib import Path

from builders import build_elf
from forensicsre.engines.binary import elf


def ids(res):
    return {a["id"] for a in res["anomalies"]}


class HeaderTests(unittest.TestCase):
    def test_elf64_pie_defaults(self):
        res = elf.parse(build_elf())
        self.assertTrue(res["ok"], res["error"])
        self.assertEqual(res["warnings"], [])
        h = res["header"]
        self.assertEqual((h["class"], h["endian"], h["machine_name"]), ("ELF64", "little", "x86-64"))
        self.assertEqual(h["type"], 3)
        self.assertEqual(res["interpreter"], "/lib64/ld-linux-x86-64.so.2")
        self.assertEqual(res["libraries"], ["libc.so.6"])
        self.assertEqual(res["linking"], "dynamic")
        self.assertEqual(res["build_id"], bytes(range(20)).hex())

    def test_elf32_big_endian_exec(self):
        res = elf.parse(build_elf(bits=32, endian="big", etype=2, machine=8, relro=True, bind_now=False,
                                  pie_flag=False, exports=[("visible_fn", 4)]))
        self.assertTrue(res["ok"], res["error"])
        self.assertEqual(res["warnings"], [])
        h = res["header"]
        self.assertEqual((h["class"], h["endian"], h["machine_name"]), ("ELF32", "big", "MIPS"))
        self.assertEqual(h["entry_point"] & 0xFFF00000, 0x400000)
        self.assertEqual(res["hardening"]["pie"], "no")
        self.assertEqual(res["hardening"]["relro"], "partial")
        self.assertEqual([x["name"] for x in res["exports"]], ["visible_fn"])

    def test_segments_and_sections(self):
        res = elf.parse(build_elf())
        types = [s["type_name"] for s in res["segments"]]
        self.assertEqual(types, ["INTERP", "LOAD", "LOAD", "DYNAMIC", "NOTE", "GNU_STACK", "GNU_RELRO"])
        self.assertEqual(res["segments"][1]["flags"], "R-X")
        self.assertEqual(res["segments"][2]["flags"], "RW-")
        names = [s["name"] for s in res["sections"]]
        self.assertEqual(names, ["", ".interp", ".note.gnu.build-id", ".dynsym", ".dynstr", ".text",
                                 ".dynamic", ".shstrtab"])
        text = next(s for s in res["sections"] if s["name"] == ".text")
        self.assertEqual(text["flags"], "AX")
        self.assertIsNotNone(text["entropy"])


class SymbolTests(unittest.TestCase):
    def test_imports_and_stripped(self):
        res = elf.parse(build_elf())
        self.assertEqual([i["name"] for i in res["imports"]], ["puts", "__stack_chk_fail", "__printf_chk"])
        self.assertTrue(res["symbols"]["stripped"])
        self.assertEqual(res["symbols"]["dynamic_count"], 4)  # null symbol + 3 imports

    def test_static_symbols(self):
        res = elf.parse(build_elf(static_symbols=[("main", "FUNC"), ("helper", "FUNC"), ("table", "OBJECT")]))
        self.assertFalse(res["symbols"]["stripped"])
        self.assertEqual(res["functions"], ["helper", "main"])

    def test_sectionless_file_still_finds_libraries_and_imports(self):
        res = elf.parse(build_elf(with_sections=False))
        self.assertTrue(res["ok"], res["error"])
        self.assertEqual(res["sections"], [])
        self.assertIn("no_section_table", ids(res))
        self.assertEqual(res["libraries"], ["libc.so.6"])
        self.assertEqual([i["name"] for i in res["imports"]], ["puts", "__stack_chk_fail", "__printf_chk"])
        self.assertTrue(res["symbols"]["estimated"])
        self.assertEqual(res["build_id"], bytes(range(20)).hex())  # found through PT_NOTE


class HardeningTests(unittest.TestCase):
    def test_fully_hardened(self):
        hard = elf.parse(build_elf())["hardening"]
        self.assertEqual((hard["nx"], hard["pie"], hard["relro"], hard["canary"], hard["fortify"]),
                         ("yes", "yes", "full", "yes", "yes"))
        self.assertEqual(hard["fortified_functions"], ["__printf_chk"])

    def test_weak_settings(self):
        res = elf.parse(build_elf(etype=2, gnu_stack="RWX", relro=False, bind_now=False, pie_flag=False,
                                  imports=("puts", "strcpy")))
        hard = res["hardening"]
        self.assertEqual((hard["nx"], hard["pie"], hard["relro"], hard["canary"], hard["fortify"]),
                         ("no", "no", "none", "no", "no"))
        self.assertIn("executable_stack", ids(res))

    def test_missing_gnu_stack(self):
        hard = elf.parse(build_elf(gnu_stack=None))["hardening"]
        self.assertEqual(hard["nx"], "no")
        self.assertTrue(any("GNU_STACK" in n for n in hard["notes"]))

    def test_shared_library_is_dso(self):
        res = elf.parse(build_elf(interp=None, pie_flag=False, exports=[("lib_api", 0)]))
        self.assertEqual(res["hardening"]["pie"], "dso")
        self.assertEqual(res["exports"][0]["name"], "lib_api")

    def test_object_file_not_applicable(self):
        hard = elf.parse(build_elf(etype=1, interp=None))["hardening"]
        self.assertFalse(hard["applicable"])

    def test_no_symbols_means_unknown(self):
        hard = elf.parse(build_elf(dynamic=False, interp=None, etype=2))["hardening"]
        self.assertEqual((hard["canary"], hard["fortify"]), ("unknown", "unknown"))


class AnomalyTests(unittest.TestCase):
    def test_clean_file_has_no_medium_or_high_anomalies(self):
        res = elf.parse(build_elf())
        self.assertEqual([a for a in res["anomalies"] if a["severity"] != "low"], [])

    def test_wx_segment(self):
        self.assertIn("writable_executable_segment", ids(elf.parse(build_elf(wx_load=True))))

    def test_upx_marker(self):
        self.assertIn("packer_upx", ids(elf.parse(build_elf(text=b"\x90" * 32 + b"UPX!" + b"\x90" * 32))))

    def test_risky_runpath(self):
        self.assertIn("risky_runpath", ids(elf.parse(build_elf(runpath="/tmp/lib:$ORIGIN"))))
        self.assertNotIn("risky_rpath", ids(elf.parse(build_elf(rpath="$ORIGIN/../lib"))))
        self.assertEqual(elf.parse(build_elf(rpath="$ORIGIN/../lib"))["dynamic"]["rpath"], "$ORIGIN/../lib")

    def test_overlay(self):
        res = elf.parse(build_elf(overlay=b"PAYLOAD" * 10))
        self.assertEqual(res["overlay"]["size"], 70)
        self.assertIn("overlay", ids(res))

    def test_high_entropy_section(self):
        rng = random.Random(3)
        res = elf.parse(build_elf(text=bytes(rng.getrandbits(8) for _ in range(8192))))
        self.assertIn("high_entropy_section", ids(res))

    def test_entry_outside_segments(self):
        self.assertIn("entry_outside_segments", ids(elf.parse(build_elf(entry=0x7FFF0000))))


class RobustnessTests(unittest.TestCase):
    """Damaged, empty and random input must give 'could not parse', never a crash or hang."""

    @classmethod
    def setUpClass(cls):
        cls.samples = [
            build_elf(static_symbols=[("main", "FUNC")], runpath="$ORIGIN", overlay=b"x" * 40),
            build_elf(bits=32, endian="big", etype=2, machine=8, exports=[("f", 0)]),
            build_elf(with_sections=False),
        ]

    def assert_safe(self, data, **kw):
        res = elf.parse(data, **kw)
        self.assertIsInstance(res, dict)
        self.assertIsInstance(res["ok"], bool)
        text = " ".join(res["warnings"]) + " " + (res["error"] or "")
        self.assertNotIn("internal error", text, text)
        if not res["ok"]:
            self.assertTrue(res["error"].startswith("could not parse"))
        return res

    def test_empty_and_tiny(self):
        for data in (b"", b"\x7f", b"\x7fELF", b"\x7fELF\x02\x01" + b"\x00" * 10, b"\x7fELF\x03\x01" + b"\x00" * 60,
                     b"\x7fELF\x02\x07" + b"\x00" * 60):
            self.assertFalse(self.assert_safe(data)["ok"])

    def test_every_truncation(self):
        start = time.monotonic()
        for sample in self.samples:
            for n in range(0, len(sample), 2):
                self.assert_safe(sample[:n])
        self.assertLess(time.monotonic() - start, 30)

    def test_random_mutations(self):
        rng = random.Random(2026)
        start = time.monotonic()
        for sample in self.samples:
            for _ in range(300):
                data = bytearray(sample)
                for _ in range(rng.randint(1, 24)):
                    data[rng.randrange(len(data))] = rng.getrandbits(8)
                self.assert_safe(bytes(data))
        self.assertLess(time.monotonic() - start, 30)

    def test_header_field_mutations(self):
        rng = random.Random(11)
        for sample in self.samples:
            for off in range(16, min(len(sample), 0x200) - 4, 2):
                for val in (0, 0xFFFFFFFF, 0x7FFFFFFF, rng.getrandbits(32)):
                    data = bytearray(sample)
                    struct.pack_into("<I", data, off, val)
                    self.assert_safe(bytes(data))

    def test_random_bytes_with_elf_magic(self):
        rng = random.Random(5)
        for _ in range(150):
            blob = bytearray(rng.getrandbits(8) for _ in range(rng.randint(0, 4096)))
            if len(blob) >= 6 and rng.random() < 0.7:
                blob[0:6] = b"\x7fELF" + bytes([rng.choice((1, 2)), rng.choice((1, 2))])
            self.assert_safe(bytes(blob))

    def test_hostile_counts(self):
        data = bytearray(self.samples[0])
        struct.pack_into("<H", data, 0x3C, 0xFFFF)   # e_shnum (64-bit header)
        struct.pack_into("<H", data, 0x38, 0xFFFF)   # e_phnum
        res = self.assert_safe(bytes(data))
        self.assertTrue(res["ok"])
        self.assertTrue(res["warnings"])

    def test_time_limit(self):
        res = self.assert_safe(self.samples[0], time_limit=0.0)
        self.assertTrue(res["ok"])
        self.assertTrue(any("time limit" in w for w in res["warnings"]))

    def test_not_an_elf(self):
        res = self.assert_safe(b"MZ" + b"\x00" * 200)
        self.assertIn("no ELF signature", res["error"])


class FileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_parse_file_is_read_only(self):
        f = self.tmp / "sample"
        f.write_bytes(build_elf())
        before = (f.stat().st_mtime_ns, f.read_bytes())
        self.assertTrue(elf.parse_file(f)["ok"])
        self.assertEqual(before, (f.stat().st_mtime_ns, f.read_bytes()))

    def test_size_guard(self):
        f = self.tmp / "big"
        f.write_bytes(build_elf())
        res = elf.parse_file(f, max_bytes=100)
        self.assertFalse(res["ok"])
        self.assertIn("larger than", res["error"])

    def test_is_elf(self):
        self.assertTrue(elf.is_elf(build_elf()))
        self.assertFalse(elf.is_elf(b"\x7fELF\x09\x01" + bytes(20)))
        self.assertFalse(elf.is_elf(b""))


class ProcessorTypeNames(unittest.TestCase):
    """re-06 (G1): type numbers from 0x70000000 on depend on the processor; names checked with readelf on Debian programs."""

    def test_names(self):
        for machine, sht, pt in ((40, {0x70000001: "ARM_EXIDX", 0x70000003: "ARM_ATTRIBUTES"}, {0x70000001: "ARM_EXIDX"}),
                                 (183, {0x70000003: "AARCH64_ATTRIBUTES"}, {}),
                                 (243, {0x70000003: "RISCV_ATTRIBUTES"}, {0x70000003: "RISCV_ATTRIBUT"}),
                                 (8, {0x7000000D: "MIPS_OPTIONS", 0x7000002A: "MIPS_ABIFLAGS"}, {0x70000003: "ABIFLAGS"})):
            for number, name in sht.items():
                self.assertEqual(elf._type_name(elf.SHT, elf.SHT_BY_MACHINE, machine, number), name)
            for number, name in pt.items():
                self.assertEqual(elf._type_name(elf.PT, elf.PT_BY_MACHINE, machine, number), name)
        self.assertEqual(elf._type_name(elf.SHT, elf.SHT_BY_MACHINE, 62, 0x70000003), "0x70000003")


if __name__ == "__main__":
    unittest.main()
