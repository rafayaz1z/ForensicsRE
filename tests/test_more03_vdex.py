"""Android .vdex and .odex (reva-more-03, G67). The files are built here from our own round.dex, in the layout of each version; real files: lab/oracle_vdex.py."""
import json
import random
import struct
import sys
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_java import DATA, analyze  # noqa: E402

from forensicsre.engines.binary import dex, oatdex  # noqa: E402

ROUND = (DATA / "round.dex").read_bytes()
SUM = struct.unpack_from("<I", ROUND, 8)[0]


def leb(n):
    out = bytearray()
    while n > 127:
        out.append(n & 127 | 128)
        n >>= 7
    return bytes(out) + bytes([n])


def exchanged():
    """round.dex as the system would write it: (bytes, [(method, place of the code, [(place, number)])])."""
    d, new, lists = dex.Dex(ROUND), bytearray(ROUND), []
    fast = {v: k for k, v in oatdex.BACK.items()}
    for method, code in oatdex.bodies(d):
        first, count = oatdex._body(d, code)
        units, out = list(struct.unpack_from(f"<{count}H", ROUND, first)), []
        for at, op in oatdex._places(tuple(units), dex.OPS):
            if op in fast:
                out.append((at, units[at + 1]))
                units[at], units[at + 1] = units[at] & 0xFF00 | fast[op], 8 + 4 * len(out)
            elif op == 0x1F:                                                # a type check that is not needed: two empty instructions
                out += [(at, units[at] >> 8), (at, units[at + 1])]
                units[at] = units[at + 1] = 0
            elif op == 0x0E:
                units[at] = 0x73
            elif op == 0:
                out.append((at, 0xFFFF))
        struct.pack_into(f"<{count}H", new, first, *units)
        lists.append((method, code, out))
    return bytes(new), lists


def numbers(out):
    return struct.pack(f"<{len(out)}H", *(v for _, v in out))


def table(lists, methods):
    """The list of Android 9 to 11: 16 methods share one block."""
    q, places = bytearray(b"\0" * 4), {}
    for method, _, out in reversed(lists):                                  # backwards, so that some steps are negative
        places[method] = len(q) + 1
        q += leb(len(out)) + numbers(out)
    least, blocks, rows = min(places.values()), bytearray(), []
    for start in range(0, methods, 16):
        rows.append(len(blocks))
        have = [m for m in range(start, start + 16) if m in places]
        blocks += struct.pack(">H", sum(1 << m - start for m in have))
        last = least
        for m in have:
            blocks += leb(places[m] - last & 0xFFFFFFFF)
            last = places[m]
    blocks += bytes(-len(blocks) % 4)
    q += bytes(-len(q) % 4)
    return bytes(q) + struct.pack("<2I", least, len(blocks)) + blocks + struct.pack(f"<{len(rows)}I", *rows), len(q)


class Files:
    fast, lists = exchanged()

    @classmethod
    def vdex(cls, version):
        rest, methods = b"\1\2\3\4" * 3, dex.Dex(ROUND).tables["method"][0]
        if version == "006":
            q = b"".join(struct.pack("<I", len(b)) + b for _, _, out in cls.lists for b in (b"".join(leb(a) + leb(v) for a, v in out if v != 0xFFFF),))
            return b"vdex006\0" + struct.pack("<5I", 1, len(cls.fast), len(rest), len(q), SUM) + cls.fast + rest + q
        if version == "010":
            q, rows = b"", []
            for _, code, out in cls.lists:
                rows.append((code, len(q)))
                q += struct.pack("<I", 2 * len(out)) + numbers(out)
            q += b"".join(struct.pack("<2I", *r) for r in rows) + struct.pack("<I", len(q))
            return b"vdex010\0" + struct.pack("<5I", 1, len(cls.fast), len(rest), len(q), SUM) + cls.fast + rest + q
        if version in ("019", "021"):
            q, at = table(cls.lists, methods)
            texts = (b"the system files", b"PCL[]") if version == "021" else ()
            body = struct.pack("<I", at) + cls.fast + bytes(-len(cls.fast) % 4)
            head = f"vdex{version}\0".encode() + b"002\0" + struct.pack("<2I", 1, len(rest)) + b"".join(struct.pack("<I", len(t)) for t in texts) + struct.pack("<I", SUM)
            return head + struct.pack("<3I", len(body), 0, len(q)) + body + rest + q + b"".join(texts)
        begin = 12 + 48 + 4
        return b"vdex027\0" + struct.pack("<I", 4) + struct.pack("<12I", 0, 60, 4, 1, begin, len(ROUND), 2, begin + len(ROUND), 12, 3, 0, 0) + struct.pack("<I", SUM) + ROUND + rest

    @staticmethod
    def oat(inside, name=b"/system/app/Round.apk"):
        words = b"compiler-filter\0speed-profile\0dex2oat-cmdline\0--dex-file=Round.apk\0"
        head = b"oat\n088\0" + struct.pack("<16I", 1, 4, 0, 1, *[0] * 11, len(words)) + words
        entry = struct.pack("<I", len(name)) + name + struct.pack("<I", SUM)
        body = head + entry + struct.pack("<I", 4096 if inside else 0)
        return b"\x7fELF\1\1\1" + bytes(4096 - 7) + body + (bytes(4096 - len(body)) + Files.fast if inside else bytes(64))


class VdexTests(unittest.TestCase):
    def test_every_byte_is_put_back(self):
        self.assertNotEqual(Files.fast, ROUND)
        for version in ("006", "010", "019", "021", "027"):
            with self.subTest(version):
                got = oatdex.read(Files.vdex(version))
                (name, d), = got["files"]
                self.assertEqual((name, d.data[:len(ROUND)] == ROUND, d.checks, got["left"], got["problems"], got["sums"]),
                                 ("classes.dex", True, {"adler32": True, "sha1": True}, 0, [], [SUM]))
                self.assertEqual(got["restored"] > 100, version != "027")

    def test_what_cannot_be_put_back_is_said_and_still_listed(self):
        got = oatdex.read(Files.oat(True))
        (name, d), = got["files"]
        self.assertEqual((name, got["apps"], got["version"]), ("/system/app/Round.apk", [("/system/app/Round.apk", SUM)], "088"))
        self.assertGreater(got["left"], 5)
        counts = {}
        text = "\n".join(dex.listing(d, counts))
        self.assertEqual(counts["not_decoded"], 0)
        self.assertIn("-quick v", text)
        self.assertNotIn("no-barrier", text)
        self.assertIn("compiler-filter: speed-profile", got["facts"])

    def test_odex_without_dex_and_vdex_without_dex(self):
        got = oatdex.read(Files.oat(False))
        self.assertEqual((got["files"], len(got["apps"])), ([], 1))
        empty = b"vdex021\x00000\0" + struct.pack("<4I", 1, 0, 0, 0) + struct.pack("<I", SUM)
        self.assertEqual((oatdex.read(empty)["files"], oatdex.read(empty)["sums"]), ([], [SUM]))

    def test_old_odex(self):
        base = bytearray(ROUND)                                             # calls of Android 8 (invoke-custom) did not exist then: here ordinary calls
        d, changed = dex.Dex(ROUND), 0
        for _, code in oatdex.bodies(d):
            first, count = oatdex._body(d, code)
            for at, op in oatdex._places(struct.unpack_from(f"<{count}H", ROUND, first), dex.OPS):
                if op == 0xFC:
                    base[first + 2 * at] = 0x71
        base = bytes(base)
        new = bytearray(base)
        for _, code in oatdex.bodies(d):
            first, count = oatdex._body(d, code)
            units = struct.unpack_from(f"<{count}H", base, first)
            for at, op in oatdex._places(units, dex.OPS):
                if op == 0x70 and units[at] >> 8 == 0x10:                   # new Object(): the old machine wrote a shorter form
                    new[first + 2 * at] = 0xF0
                    changed += 1
                elif op == 0x54:
                    new[first + 2 * at] = 0xE7
                    changed += 1
        name = b"/system/framework/core.jar\0"
        deps = struct.pack("<4I", 0, 0, 19, 1) + struct.pack("<I", len(name)) + name + bytes(20)
        opt = b"CLKP" + bytes(12)
        place = 40 + len(new)
        whole = b"dey\n036\0" + struct.pack("<8I", 40, len(new), place, len(deps), place + len(deps), len(opt), 0, zlib.adler32(deps + opt)) + new + deps + opt
        got = oatdex.read(whole)
        self.assertEqual((got["files"][0][1].data == base, got["restored"], got["left"], got["problems"]), (True, changed, 0, []))
        self.assertIn("/system/framework/core.jar", " ".join(got["facts"]))

    def test_compact_code_heads(self):
        """The head of a method in a compact file: small numbers together, larger ones in front."""
        d = oatdex.CompactDex.__new__(oatdex.CompactDex)
        # 300 instructions, 20 registers more than the 3 arguments, 17 outgoing, 1 try; then 70,000 instructions
        front = struct.pack("<2H", 16, 16)                                  # read backwards: registers, then outgoing
        d.data = front + struct.pack("<HH", 4 << 12 | 3 << 8 | 1 << 4 | 1, 300 << 5 | 1 | 4)
        self.assertEqual(d.body(4), (23, 3, 17, 1, 8, 300))
        d.data = struct.pack("<2H", 1, 0x1000) + struct.pack("<HH", 0x1000, (70000 & 2047) << 5 | 16)
        self.assertEqual(d.body(4), (1, 0, 0, 0, 8, 0x11000 + (70000 & 2047)))

    def test_damaged_files_never_crash(self):
        rng = random.Random(3)
        for version in ("006", "010", "019", "021", "027", "oat"):
            good = Files.oat(True) if version == "oat" else Files.vdex(version)
            for _ in range(60):
                broken = bytearray(good)
                for _ in range(rng.randrange(1, 6)):
                    broken[rng.randrange(4, len(broken))] = rng.randrange(256)
                try:
                    got = oatdex.read(bytes(broken[:rng.choice((len(broken), rng.randrange(30, len(broken))))]))
                    for _, d in got["files"]:
                        list(dex.listing(d, {}))
                except dex.NotReadable:
                    pass

    def test_a_wrong_list_is_counted_not_guessed(self):
        whole = bytearray(Files.vdex("010"))
        struct.pack_into("<I", whole, 24 + 4 + len(ROUND) + 12, 2)          # the first list says it is shorter
        got = oatdex.read(bytes(whole))
        self.assertGreaterEqual(got["left"], 1)
        self.assertFalse(all(got["files"][0][1].checks.values()))


class AddOnTests(unittest.TestCase):
    analyze = analyze

    def test_vdex(self):
        case, _, (finding,) = self.analyze(Files.vdex("019"))
        self.assertIn("Android code listing: 2 classes, 41 methods, 1099 instructions", finding.title)
        self.assertIn("vdex 019 (Android 9)", finding.detail)
        self.assertIn("put back", finding.detail)
        self.assertNotIn("does not fit", finding.detail)
        report = json.loads((case.dir / "work" / "E001-code_viewer-001.json").read_text(encoding="utf-8"))
        self.assertEqual(report["android"]["container"]["version"], "019")

    def test_odex_without_code_text(self):
        _, _, found = self.analyze(Files.oat(False))
        finding = next(f for f in found if ".odex" in f.title)
        self.assertEqual(finding.severity, "info")
        self.assertIn("/system/app/Round.apk", finding.detail)
        self.assertTrue(any(".vdex" in x for x in finding.not_checked))

    def test_vdex_without_dex(self):
        _, _, (finding,) = self.analyze(b"vdex021\x00000\0" + struct.pack("<4I", 1, 0, 0, 0) + struct.pack("<I", SUM))
        self.assertEqual(finding.title, "Android .vdex file without the code text of the app")
        self.assertIn(f"{SUM:08x}", finding.detail)

    def test_unknown_version(self):
        _, _, (finding,) = self.analyze(b"vdexABC\0" + bytes(100))
        self.assertEqual(finding.title, "No Android code listing was made")


if __name__ == "__main__":
    unittest.main()
