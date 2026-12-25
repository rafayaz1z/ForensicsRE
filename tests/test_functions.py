"""re-05 (gap G23): function starts and known C library functions in stripped static programs.
Real twins: lab/functions_samples.sh, lab/oracle_functions.py."""
import random
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forensicsre.engines.binary import capabilities, elf, functions as fn, pe
from tests import cases
from tests.builders import build_elf, build_pe

# the bytes of three functions as they stand in a program linked with glibc 2.43 (Ubuntu 26.04), printed by objdump
DUP2 = bytes.fromhex("f30f1efab8210000000f05483d00f0ffff7705c30f1f400048c7c2f0fffffff7d8648902b8ffffffffc3")
BODY = b"\xf3\x0f\x1e\xfa" + b"\x48\x83\xec\x08" + b"\x31\xc0" * 10 + b"\x48\x83\xc4\x08\xc3"


def frame(address, items, pcrel=True):
    """An .eh_frame section that stands at `address` and describes (start, length) pairs."""
    cie = struct.pack("<IB", 0, 1) + b"zR\0" + b"\x01\x78\x10\x01" + (b"\x1b" if pcrel else b"\x03") + b"\x0c\x07\x08\x90\x01\0\0"
    out = struct.pack("<I", len(cie)) + cie
    for start, length in items:
        here = address + len(out) + 8
        body = struct.pack("<Ii" if pcrel else "<II", len(out) + 4, start - here if pcrel else start) + struct.pack("<I", length) + b"\0" * 4
        out += struct.pack("<I", len(body)) + body
    return out + bytes(4)


def program(extra_code=b"", table=True, **kw):
    text = BODY + b"\x90" * (64 - len(BODY)) + DUP2 + b"\x90" * (64 - len(DUP2)) + extra_code + b"\xc3" * 16
    args = dict(dynamic=False, interp=None, etype=2, text=text, static_symbols=None, pie_flag=False)
    first = build_elf(**args, extra_sections=[(".eh_frame", bytes(200), 2)] if table else [])
    p = elf.parse(first)
    place = {s["name"]: s["addr"] for s in p["sections"]}
    if not table:
        return first, place[".text"]
    t = place[".text"]
    blob = frame(place[".eh_frame"], [(t, len(BODY)), (t + 64, len(DUP2))], **kw).ljust(200, b"\0")
    return build_elf(**args, extra_sections=[(".eh_frame", blob, 2)]), t


class StartTests(unittest.TestCase):
    def test_the_table_gives_start_and_length(self):
        for kw in ({}, {"pcrel": False}):
            data, t = program(**kw)
            got = fn.find(data, elf.parse(data))
            self.assertEqual((got["starts"][t], got["starts"][t + 64], got["from_table"]), (len(BODY), len(DUP2), 2))

    def test_calls_without_a_table(self):
        call = b"\xe8" + struct.pack("<i", 64 - 128 - 5)
        data, t = program(extra_code=call, table=False)
        got = fn.find(data, elf.parse(data))
        self.assertEqual((got["from_table"], got["from_calls"]), (0, 1))
        self.assertIn(t + 64, got["starts"])

    def test_windows_table(self):
        rows = struct.pack("<III", 0x1000, 0x1010, 0x2000) + struct.pack("<III", 0x1020, 0x1030, 0x2010)
        data = bytearray(build_pe(bits=64, sections=[{"name": ".text", "data": b"\xc3" * 64, "chars": 0x60000020},
                                                     {"name": ".pdata", "data": rows.ljust(0x1000, b"\0") , "chars": 0x40000040},
                                                     {"name": ".xdata", "data": b"\x01" + bytes(15) + b"\x21" + bytes(15), "chars": 0x40000040}]))
        rows = struct.pack("<III", 0x1000, 0x1010, 0x3000) + struct.pack("<III", 0x1020, 0x1030, 0x3010)
        p = pe.parse(bytes(data))
        at = next(s for s in p["sections"] if s["name"] == ".pdata")["raw_offset"]
        data[at:at + 24] = rows
        struct.pack_into("<II", data, 0x98 + 112 + 24, 0x2000, 24)
        got = fn.find(bytes(data), pe.parse(bytes(data)))
        self.assertEqual(got["starts"], {0x140001000: 16})                # the second entry is a later piece of a function


class NameTests(unittest.TestCase):
    def test_dup2_is_recognised_and_one_changed_byte_is_not(self):
        data, t = program()
        r = fn.scan(data, elf.parse(data))
        self.assertEqual([(x["address"], x["names"][0]) for x in r["recognised"]], [(t + 64, "dup2")])
        at = data.index(DUP2)
        for i in (5, 20, len(DUP2) - 2):
            changed = bytearray(data)
            changed[at + i] ^= 1
            self.assertEqual(fn.scan(bytes(changed), elf.parse(bytes(changed)))["recognised"], [])

    def test_bytes_the_linker_changes_do_not_matter(self):
        code = b"\x55\x48\x89\xe5" + b"\xe8\0\0\0\0" + bytes(range(40, 70)) + b"\xc3"
        import hashlib
        table = {"libraries": ["lab"], "64": {code[:5]: [(len(code), [(5, 4)], hashlib.sha256(code).hexdigest()[:16], ["labfn"], [0])]}}
        with mock.patch.object(fn, "patterns", lambda kind="64": table):
            fn._grouped.cache_clear()
            self.addCleanup(fn._grouped.cache_clear)
            real = bytearray(code)
            real[5:9] = b"\x12\x34\x56\x78"
            data = build_elf(dynamic=False, interp=None, etype=2, text=bytes(real) + b"\x90" * 20)
            image = fn.callmap.Image(data, elf.parse(data))
            self.assertEqual(list(fn.recognise(image, [image.code[0][0]]).values()), [(["labfn"], len(code), [0])])

    def test_dynamic_programs_and_other_processors_are_not_looked_at(self):
        for data in (build_elf(), build_elf(machine=43, dynamic=False, interp=None, etype=2), build_pe()):
            self.assertIsNone(fn.scan(data, (elf if data[:4] == b"\x7fELF" else pe).parse(data)))

    def test_damaged_files(self):
        data, _ = program()
        r = random.Random(3)
        for _ in range(150):
            b = bytearray(data)
            for _ in range(5):
                b[r.randrange(16, len(b))] = r.randrange(256)
            fn.scan(bytes(b), elf.parse(bytes(b)))


class AddonTests(unittest.TestCase):
    def test_finding_and_rules(self):
        data, _ = program()
        p = elf.parse(data)
        p["recognised_functions"] = sorted(fn.names(fn.scan(data, p)))
        self.assertIn("dup2", capabilities.build_features(p)["linked"])
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            ev = cases.add_evidence(case, "p", data)
            cases.analyze(case, ev["id"])
            f = next(f for f in case.findings.all() if "static-program" in f.tags)
        self.assertEqual(f.title, "Functions in a stripped static program: 2 found, 1 recognised")
        self.assertIn("dup2", f.detail)
        self.assertTrue(any("ever called" in n for n in f.not_checked))


# listen (64 bit) and dup2 (32 bit, Thumb) as they stand in programs linked with glibc 2.43 for ARM, printed by objdump
LISTEN64 = bytes.fromhex("3f2303d5fd7bbfa9007c4093217c4093fd030091281980d2010000d41f0440b188000054fd7bc1a8bf2303d5c0035fd60100a0d2010980f242d03bd5e003004bfd7bc1a8bf2303d5406821b800008012c0035fd6")
DUP2_ARM = bytes.fromhex("4ff03f0c00b5f9f7edf910f5805f00d800bd054b1dee702f41424ff0ff307b441b68d15000bd00bf8a8c0600")


class ArmTests(unittest.TestCase):
    def program(self, machine, text, bits):
        data = build_elf(bits=bits, machine=machine, dynamic=False, interp=None, etype=2, text=text, static_symbols=None, pie_flag=False)
        return data, elf.parse(data), next(s["addr"] for s in elf.parse(data)["sections"] if s["name"] == ".text")

    def test_64_bit(self):
        call = struct.pack("<I", 0x94000000 | (-(len(LISTEN64) // 4) & 0x3FFFFFF))        # bl: back to the beginning
        data, p, t = self.program(183, LISTEN64 + call + bytes.fromhex("c0035fd6") * 4, 64)
        r = fn.scan(data, p)
        self.assertEqual([(x["address"], x["names"][0], x["size"]) for x in r["recognised"]], [(t, "listen", len(LISTEN64))])
        self.assertIn("ARM", r["libraries"][0]["name"])
        self.assertIn("64-bit ARM", fn.finding(r, True)["not_checked"][0])
        self.assertIn("musl", fn.finding(r, True)["not_checked"][0])

    def test_32_bit_thumb(self):
        far = -(len(DUP2_ARM) + 4) >> 1                                     # bl, written as two halves of 2 bytes
        s = far >> 23 & 1
        call = struct.pack("<HH", 0xF000 | s << 10 | far >> 11 & 0x3FF, 0xD000 | (1 ^ (far >> 22 & 1) ^ s) << 13 | (1 ^ (far >> 21 & 1) ^ s) << 11 | far & 0x7FF)
        data, p, t = self.program(40, DUP2_ARM + call + call.replace(call[2:], struct.pack("<H", struct.unpack("<H", call[2:])[0] - 2)) + bytes.fromhex("7047") * 4, 32)
        r = fn.scan(data, p)
        self.assertEqual([(x["address"], x["names"][0]) for x in r["recognised"]], [(t, "dup2")])

    def test_table_of_32_bit_programs(self):
        data, p, t = self.program(40, bytes(64), 32)
        at = len(data)
        data += struct.pack("<IIII", t - 0x9000 & 0x7FFFFFFF, 1, t + 32 - 0x9008 & 0x7FFFFFFF, 1)
        p["segments"].append({"type": 0x70000001, "type_name": "EXIDX", "offset": at, "filesz": 16, "vaddr": 0x9000})
        self.assertEqual(set(fn.arm_table(fn.callmap.Image(data, p))), {t, t + 32})

    def test_chance_bytes(self):
        r = random.Random(40)
        for machine, bits in ((40, 32), (183, 64)):
            for _ in range(20):
                data, p, _t = self.program(machine, r.randbytes(400), bits)
                self.assertEqual(fn.scan(data, p)["recognised"], [])


class OldLibraryTests(unittest.TestCase):
    def test_a_beginning_is_no_name(self):
        """re-31: err and fprintf of glibc 2.27 begin with the same 148 bytes; fprintf itself has too many names to be given."""
        prints = {digest for index in fn.patterns()["64"].values() for size, _h, digest, _n, _l in index if size == 148}
        self.assertTrue(prints)
        self.assertNotIn("59a3a95d58e553b8", prints)

    def test_old_libraries_are_listed(self):
        self.assertTrue(any("2.27" in x for x in fn.patterns()["libraries"]))
        self.assertTrue(any("__pthread_enable_asynccancel" in n for index in fn.patterns()["64"].values() for _s, _h, _d, n, _l in index))


if __name__ == "__main__":
    unittest.main()
