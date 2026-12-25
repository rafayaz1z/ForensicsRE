"""re-01 (gap G4): own UPX decompressor. Step 1: NRV2B, NRV2D, NRV2E, LZMA and the call filters. The packed data come
from tests/nrv_pack.py (own packer); real files packed by upx are compared with "upx -d" by lab/oracle_upx_unpack.py."""
import hashlib
import lzma
import random
import struct
import time
import unittest

from forensicsre.engines.binary import elf, pe, upx
from forensicsre.engines.binary import upx_unpack as u
from tests import upx_fixture as fx
from tests.nrv_pack import pack
from tests.upx_more_fixture import MORE


def samples():
    rnd = random.Random(3)
    words = [bytes(rnd.randrange(256) for _ in range(rnd.randrange(2, 30))) for _ in range(60)]
    return [b"a", b"hello hello hello hello", b"x" * 9000, bytes(range(256)) * 3,
            b"".join(rnd.choice(words) for _ in range(900)),
            b"START-OF-TEXT" + bytes(rnd.randrange(256) for _ in range(7000)) + b"START-OF-TEXT" * 3]


class NrvTests(unittest.TestCase):
    METHODS = [("2B", 32, 2), ("2B", 8, 3), ("2B", 16, 4), ("2D", 32, 5), ("2D", 8, 6), ("2D", 16, 7),
               ("2E", 32, 8), ("2E", 8, 9), ("2E", 16, 10)]

    def test_every_variant_gives_the_planted_bytes(self):
        for kind, width, method in self.METHODS:
            for i, data in enumerate(samples()):
                with self.subTest(kind=kind, width=width, sample=i):
                    self.assertEqual(u.decompress(method, pack(data, kind, width), len(data)), data)

    def test_big_endian_words(self):
        data = samples()[4]
        self.assertEqual(u.decompress(8, pack(data, "2E", 32, big=True), len(data), big=True), data)

    def test_damaged_data_is_an_error_never_wrong_bytes_or_a_hang(self):
        data = samples()[4]
        packed = pack(data, "2E")
        for bad in (b"", packed[:50], packed[:-6], b"\0" * 400, b"\xff" * 40):
            with self.assertRaises(u.NotUnpacked):
                u.decompress(8, bad, len(data))
        with self.assertRaises(u.NotUnpacked):                  # one byte more or fewer than the header says
            u.decompress(8, packed, len(data) + 1)
        with self.assertRaises(u.NotUnpacked):
            u.decompress(8, packed, len(data) - 1)

    def test_unknown_method(self):
        with self.assertRaisesRegex(u.NotUnpacked, "method 99"):
            u.decompress(99, b"abc", 3)

    def test_time_limit(self):
        with self.assertRaisesRegex(u.NotUnpacked, "time limit"):
            u.decompress(2, pack(random.Random(1).randbytes(60000), "2B"), 60000, deadline=time.monotonic() - 1)


class LzmaTests(unittest.TestCase):
    def test_lzma_with_upx_header(self):
        data = samples()[4]
        for lc, lp, pb in ((3, 0, 2), (2, 1, 0)):
            raw = lzma.compress(data, format=lzma.FORMAT_RAW,
                                filters=[{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": 1 << 20}])
            self.assertEqual(u.decompress(14, bytes([(lc + lp) << 3 | pb, lp << 4 | lc]) + raw, len(data)), data)

    def test_bad_properties_and_damaged_data(self):
        for bad in (b"", b"\xff\xff" + bytes(20), b"\x18\x00" + bytes(20), b"\x1a\x03" + b"\xff" * 60):
            with self.assertRaises(u.NotUnpacked):
                u.decompress(14, bad, 1000)


class FilterTests(unittest.TestCase):
    def filtered(self, code, cto, add, jcc):
        """What the packer does: each call target becomes a distance from the start, high byte first, marked with cto."""
        b, i, last = bytearray(code), 0, 0
        while i < len(b) - 5:
            hit = b[i] in (0xE8, 0xE9) or (jcc and i and last != i and b[i - 1] == 0x0F and 0x80 <= b[i] <= 0x8F)
            if hit:
                target = struct.unpack_from("<I", b, i + 1)[0] + i + 1 + add & 0xFFFFFFFF
                if target < 1 << 24:
                    struct.pack_into(">I", b, i + 1, target + (cto << 24))
                    i += 4
                    last = i + 1
            i += 1
        return bytes(b)

    def test_calls_and_jumps_come_back(self):
        code = bytearray(b"\x90" * 400)
        for at, op in ((10, b"\xe8"), (60, b"\xe9"), (100, b"\x0f\x84"), (200, b"\x0f\x8f"), (205, b"\xe8")):
            code[at:at + len(op) + 4] = op + struct.pack("<i", 300 - at)
        for fid, jcc in ((0x26, False), (0x46, False), (0x49, True)):
            with self.subTest(filter=fid):
                packed = self.filtered(bytes(code), 5, 0x1000, jcc)
                self.assertNotEqual(packed, bytes(code))
                self.assertEqual(u.unfilter(fid, packed, 5, 0x1000), bytes(code))

    def test_no_filter_and_unknown_filter(self):
        self.assertEqual(u.unfilter(0, b"abc", 0, 0), b"abc")
        # ARM and AArch64: the branch-and-link instruction counts in words; everything else stays
        arm = struct.pack("<4I", 0xE1A00000, 0xEB000010, 0xEA000010, 0x1BFFFFFE)
        stored = struct.pack("<4I", 0xE1A00000, 0xEB000011, 0xEA000010, 0x1B000001)
        self.assertEqual(u.unfilter(0x50, stored, 0, 0), arm)
        a64 = struct.pack("<3I", 0x94000010, 0x1400000F, 0x97FFFFFF)
        self.assertEqual(u.unfilter(0x52, struct.pack("<3I", 0x94000010, 0x14000010, 0x94000001), 0, 0), a64)
        with self.assertRaisesRegex(u.NotUnpacked, "filter 0x99"):
            u.unfilter(0x99, b"abc", 0, 0)


def run(data):
    return u.unpack(data, upx.find(data))


class WholeProgramTests(unittest.TestCase):
    """Step 2 and 3: real files packed by upx; the answer is what "upx -d" made of them."""
    def test_the_same_bytes_as_upx_itself(self):
        for name in ("DLL32", "EXE64", "ELF64"):
            data, size, sha = getattr(fx, name)
            with self.subTest(name):
                r = run(data)
                self.assertEqual((r["status"], r["size"], r["sha256"]), ("unpacked", size, sha), r["reason"])
                self.assertEqual(hashlib.sha256(r["data"]).hexdigest(), sha)
                self.assertEqual(len(r["checks"]), 2)

    def test_imports_exports_and_resources_are_back(self):
        outer, inner = pe.parse(fx.DLL32[0]), pe.parse(run(fx.DLL32[0])["data"])
        names = str(inner["imports"])
        for name in ("GetTickCount", "MessageBoxA"):
            self.assertIn(name, names)
        self.assertNotEqual(str(outer["imports"]), names)
        self.assertIn("add_numbers", str(inner["exports"]))
        self.assertIn("passed_on", str(inner["exports"]))
        self.assertTrue(elf.parse(run(fx.ELF64[0])["data"])["ok"])

    def test_bytes_after_the_program_are_kept(self):
        r = run(fx.EXE64[0] + b"OVERLAY" * 9)
        self.assertEqual(r["status"], "unpacked")
        self.assertTrue(r["data"].endswith(b"OVERLAY" * 9))
        self.assertEqual(len(r["notes"]), 1)


def wiped(data, with_sizes=False):
    """The same file after somebody removed UPX's labels."""
    out, label = bytearray(data), upx.find(data)["offset"]
    first = data.find(b"UPX!")
    if with_sizes and data[:4] == b"\x7fELF":
        out[first - 4:first + 20] = bytes(24)
    at = -1
    while (at := data.find(b"UPX!", at + 1)) >= 0:
        n = 32 if at == label else 4
        out[at:at + n] = bytes(n)
    return bytes(out)


class VersionTests(unittest.TestCase):
    """rx-04: UPX 3 and 5, Linux libraries, and labels that were wiped."""
    def test_other_versions_and_libraries(self):
        for name, (data, size, sha) in MORE.items():
            with self.subTest(name):
                r = run(data)
                self.assertEqual((r["status"], r.get("size"), r.get("sha256")), ("unpacked", size, sha), r["reason"])
                self.assertEqual(len(r["checks"]), 2)
                self.assertEqual(any("library" in n for n in r["notes"]), "library" in name)

    def test_without_a_label(self):
        old = {n: getattr(fx, n) for n in ("DLL32", "EXE64", "ELF64")}
        for name, (data, size, sha) in (MORE | old).items():
            for with_sizes in (False, True):
                with self.subTest(name, with_sizes=with_sizes):
                    bare = wiped(data, with_sizes)
                    self.assertIsNone(upx.find(bare))
                    self.assertTrue(u.looks_packed(bare))
                    r = u.unpack(bare, None)
                    self.assertEqual((r["status"], r.get("sha256")), ("unpacked", sha), r["reason"])
                    self.assertIn("no checksum was left", r["checks"][0])

    def test_only_the_word_changed(self):
        data, _, sha = fx.EXE64
        r = u.unpack(data.replace(b"UPX!", b"LAB!"), None)
        self.assertEqual((r["status"], r["sha256"]), ("unpacked", sha))
        self.assertIn("checksum of the unpacked data fits", r["checks"])

    def test_ordinary_and_damaged_files(self):
        from tests.builders import build_pe
        for data in (build_pe(), build_pe(bits=64), b"MZ", b"\x7fELF", b"\x7fELF\2\1" + bytes(300), b"", b"MZ" + bytes(58) + b"\xff\xff\xff\x7f" + bytes(400)):
            self.assertFalse(u.looks_packed(data))
        rnd = random.Random(8)
        for data, _, _ in (MORE["5.1 program"], fx.EXE64):
            for _ in range(15):
                bad = bytearray(wiped(data))
                for _ in range(20):
                    bad[rnd.randrange(64, len(bad))] = rnd.randrange(256)
                u.looks_packed(bytes(bad))
                self.assertIn(u.unpack(bytes(bad), None, seconds=3)["status"], ("unpacked", "not_unpacked"))


class FakeAndDamagedTests(unittest.TestCase):
    def refused(self, data, header=None):
        r = u.unpack(data, header or upx.find(data))
        self.assertEqual(r["status"], "not_unpacked")
        self.assertTrue(r["reason"])
        self.assertNotIn("data", r)
        self.assertEqual(r["checks"], [])
        return r["reason"]

    def test_header_copied_into_another_program(self):
        from tests.builders import build_elf, build_pe
        from tests.test_upx_header import header
        self.refused(build_pe() + header())
        self.refused(build_pe(bits=64) + header() + random.Random(2).randbytes(93084))
        self.refused(build_elf() + header(fmt=22))
        at = upx.find(fx.EXE64[0])["offset"]
        self.assertIn("fake", self.refused(build_pe(bits=64) + fx.EXE64[0][at:at + 32] + bytes(9000)))

    def test_format_that_does_not_fit_the_file(self):
        from tests.test_upx_header import header
        self.assertIn("does not fit", self.refused(fx.ELF64[0] + header(fmt=36)))
        self.assertIn("format 40", self.refused(fx.EXE64[0] + header(fmt=40)))

    def test_no_header(self):
        self.assertIn("no UPX header", self.refused(b"MZ" + bytes(500), None))

    def test_one_changed_byte_in_the_packed_data(self):
        data = bytearray(fx.EXE64[0])
        data[upx.find(fx.EXE64[0])["offset"] + 90] ^= 1
        self.assertIn("checksum of the packed data", self.refused(bytes(data)))

    def test_claimed_size_over_the_limit(self):
        h = dict(upx.find(fx.EXE64[0]), unpacked_size=1 << 31)
        self.assertIn("limit", self.refused(fx.EXE64[0], h))
        h = dict(upx.find(fx.ELF64[0]), original_size=1 << 31)
        self.assertIn("limit", self.refused(fx.ELF64[0], h))

    def test_random_damage_never_crashes_or_hangs(self):
        rnd, begin = random.Random(11), time.monotonic()
        for name in ("DLL32", "EXE64", "ELF64"):
            good = getattr(fx, name)[0]
            for _ in range(250):
                data = bytearray(good)
                for _ in range(rnd.randrange(1, 4)):
                    data[rnd.randrange(64, len(data))] = rnd.randrange(256)
                if rnd.random() < .2:
                    del data[rnd.randrange(200, len(data)):]
                r = u.unpack(bytes(data), upx.find(bytes(data)) or upx.find(good))
                self.assertIn(r["status"], ("unpacked", "not_unpacked"))
                self.assertEqual("data" in r, r["status"] == "unpacked")
        self.assertLess(time.monotonic() - begin, 60)


class AddonTests(unittest.TestCase):
    """Step 4: the add-on shows what is inside, and saves the unpacked copy only when asked."""
    def run_on(self, data, *options):
        import json
        import tempfile
        from pathlib import Path
        from forensicsre import cli
        from tests import cases
        import contextlib, io
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            ev = cases.add_evidence(case, "p.exe", data)
            before = Path(ev["path"]).read_bytes()
            if options:
                from forensicsre.core import addons
                module, manifest = addons.load_entry(cases.ROOT, "programs_malware")
                result = module.run(case, ev["id"], root=cases.ROOT, manifest=manifest, extract_unpacked=True)
            else:
                result = cases.analyze(case, ev["id"])
            self.assertEqual(Path(ev["path"]).read_bytes(), before)
            work = case.dir / "work"
            report = json.loads(Path(result["report_path"]).read_text(encoding="utf-8"))
            saved = {f.name: f.read_bytes() for f in work.iterdir() if "unpacked" in f.name}
            return case.findings.all(), result, report, saved, case.custody.entries()

    def test_finding_shows_what_is_inside(self):
        found, result, report, saved, _ = self.run_on(fx.DLL32[0])
        f = next(f for f in found if "upx-unpacked" in f.tags)
        self.assertTrue(f.title.startswith("UPX-packed program unpacked in memory: 10752 bytes"))
        for part in (fx.DLL32[2], "GetTickCount", "MessageBoxA", "--extract-unpacked"):
            self.assertIn(part, f.detail)
        text = " ".join(f.not_checked)
        for part in ("did not run", "without a checksum", "other packers"):
            self.assertIn(part, text)
        self.assertEqual(saved, {})
        self.assertEqual(report["upx_unpacked"]["sha256"], fx.DLL32[2])
        self.assertNotIn("data", report["upx_unpacked"])
        label = next(f for f in found if f.title.startswith("UPX packing header read"))
        self.assertFalse(any("the program was not unpacked" in n for n in label.not_checked))
        self.assertIn("UPX: unpacked in memory", result["summary_text"])

    def test_a_program_without_its_label(self):
        found, result, _, _, _ = self.run_on(wiped(fx.DLL32[0]))
        self.assertIn("without a readable UPX label", " ".join(f.title for f in found))
        f = next(f for f in found if "upx-unpacked" in f.tags)
        self.assertIn("GetTickCount", f.detail)
        self.assertIn("no checksum was left", " ".join(f.not_checked))
        self.assertIn("no checksum was left", result["summary_text"])

    def test_saved_only_when_asked(self):
        _, result, report, saved, log = self.run_on(fx.EXE64[0], "save")
        self.assertEqual([hashlib.sha256(b).hexdigest() for b in saved.values()], [fx.EXE64[2]])
        name, = saved
        self.assertTrue(name.endswith("-unpacked.bin"))
        self.assertIn(name, str(log))
        self.assertIn(fx.EXE64[2], str(log))

    def test_indicators_inside_are_kept(self):
        _, _, report, _, _ = self.run_on(fx.ELF64[0])
        self.assertEqual(report["upx_unpacked"]["status"], "unpacked")

    def test_fake_header_says_why_and_gives_no_file(self):
        from tests.builders import build_pe
        from tests.test_upx_header import header
        found, result, report, saved, _ = self.run_on(build_pe() + header(), "save")
        self.assertEqual(saved, {})
        self.assertEqual([f for f in found if "upx-unpacked" in f.tags], [])
        label = next(f for f in found if f.title.startswith("UPX packing header read"))
        self.assertTrue(any(n.startswith("the program was not unpacked") for n in label.not_checked))
        self.assertIn("Not unpacked: ", label.detail)
        self.assertEqual(report["upx_unpacked"]["status"], "not_unpacked")
        self.assertIn("UPX: not unpacked", result["summary_text"])

    def test_ordinary_program_has_no_word_about_it(self):
        from tests.builders import build_pe
        found, result, report, _, _ = self.run_on(build_pe())
        self.assertIsNone(report["upx_unpacked"])
        self.assertNotIn("UPX", result["summary_text"])


class OtherProcessorTests(unittest.TestCase):
    """re-06. 96 real pairs: lab/upx_foreign.sh, docs/oracle/elf-foreign-2026-12-19.txt."""

    def test_big_endian_header_has_the_sizes_first(self):
        from forensicsre.engines.binary import upx
        head = b"UPX!" + bytes([13, 137, 2, 8]) + struct.pack(">5I", 5000, 3000, 0x11, 0x22, 5000) + bytes(3)
        h = upx.find(b"\0" * 64 + head + bytes([sum(head[4:]) % 251]))
        self.assertEqual((h["format"], h["unpacked_size"], h["packed_size"], h["unpacked_adler32"]), ("linux/mips", 5000, 3000, "00000011"))

    def test_byte_order_must_fit_the_header(self):
        data = b"\x7fELF\x01\x01\x01" + bytes(200)
        header = {"format_number": 137, "format": "linux/mips", "original_size": 100, "offset": 150}
        r = u.unpack(data, header)
        self.assertEqual(r["status"], "not_unpacked")
        self.assertIn("byte order", r["reason"])


if __name__ == "__main__":
    unittest.main()
