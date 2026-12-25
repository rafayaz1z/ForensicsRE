"""re-26 (gap G8): split archives, packing methods of old RAR versions, RAR 3 filters. Harmless content, built here; two samples of 210 bytes
come from the tests of `rarfile` (ISC licence, github.com/markokr/rarfile, files rar15-comment.rar and rar202-comment-nopsw.rar)."""
import base64
import bz2
import copy
import gzip
import io
import lzma
import math
import random
import struct
import sys
import tarfile
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import archive_builders as build  # noqa: E402
import cases  # noqa: E402
from builders import build_pe  # noqa: E402
from forensicsre.engines.binary import archives, rar, unrar, unrar_old, volumes  # noqa: E402

OLD15 = ("Qeko-8V3M6B69)&EC2ui00000uwr!p03QGl01q_s&<~R32cz}=w2w*;UF{X&G(Z5B26PC3NB{=_000L70001~2Y=!)o?|@^GYJ470000+NlZmCE>u`lwA^(703QGn01q&$v1Vy(WiexKZEa<4"
         "bRaD)EiEk*(|YiL2%Hq(bO?Y*00;m800;m8008#}Lp(E{V?7Tr2>>7f002fwOhqy-R9I9e6m<Xq9{>^n4=`|)W@&6?GGlLTZDnqBAT2E|EiGbUVPRo%4GI")
DATA = bytes(range(256)) * 20 + b"end"


def bits(*parts):
    text = "".join(parts)
    text += "0" * (-len(text) % 8)
    return bytes(int(text[i:i + 8], 2) for i in range(0, len(text), 8))


def byte_codes(data):
    return "".join(f"{b:08b}" for b in data)


SMALL = "".join(f"{1 if i in (8, 18) else 0:04b}" for i in range(19))           # two codes: 0 is "length 8", 1 is "many zeros"


def rar4(files, first=1, last=1):
    """One volume; files: (name, piece, whole, flags)"""
    def block(kind, flags, body, data=b""):
        head = struct.pack("<BHH", kind, flags, 7 + len(body)) + body
        return struct.pack("<H", zlib.crc32(head) & 0xFFFF) + head + data
    out = b"Rar!\x1a\x07\x00" + block(0x73, 1, bytes(6))
    for name, piece, whole, flags in files:
        out += block(0x74, 0x8000 | flags, struct.pack("<IIBIIBBHI", len(piece), len(whole), 2, zlib.crc32(piece if flags & 2 else whole), 0x21, 20, 0x30,
                                                       len(name), 0x20) + name.encode(), piece)
    return out + block(0x7B, 0x4000, b"")


def rar4_parts():
    return [rar4([("a.txt", b"abc", b"abc", 0), ("b.bin", DATA[:2000], DATA, 2)]), rar4([("b.bin", DATA[2000:4000], DATA, 3)]),
            rar4([("b.bin", DATA[4000:], DATA, 1), ("c.txt", b"xyz", b"xyz", 0)])]


def joined(parts):
    starts = [sum(map(len, parts[:i])) for i in range(len(parts))]
    return b"".join(parts), starts


def contents(data, kind, starts=None):
    res = archives.read(data, kind, starts)
    return res, {e["name"]: blob if blob is not None else why for e, blob, why in archives.members(data, res, 1 << 24)}


def split_zip():
    """A split ZIP by hand: member 1 in part 1, member 2 begins in part 2, the table stands in part 3."""
    def local(name, data):
        return struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 20, 0, 0, 0, 0x21, zlib.crc32(data), len(data), len(data), len(name), 0) + name + data

    def row(name, data, disk, at):
        return struct.pack("<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, 20, 0, 0, 0, 0x21, zlib.crc32(data), len(data), len(data), len(name), 0, 0, disk, 0, 0, at) + name
    one = b"PK\x07\x08" + local(b"a.txt", b"abc")
    two = local(b"b.bin", DATA)
    table = row(b"a.txt", b"abc", 0, 4) + row(b"b.bin", DATA, 1, 0)
    return [one, two[:3000], two[3000:] + table + struct.pack("<4sHHHHIIH", b"PK\x05\x06", 2, 2, 2, 2, len(table), len(two) - 3000, 0)]


class OldMethodTests(unittest.TestCase):
    def test_rar_15(self):
        data = base64.b85decode(OLD15)
        res, got = contents(data, "rar")
        self.assertEqual(res["entries"][0]["method"], "RAR method 3")
        self.assertEqual(got, {"FILE1.TXT": b"foooo\r\n", "FILE2.TXT": b"baaaar\r\n"})

    def test_rar_20(self):
        packed = bits("00", SMALL, "0" * 256, "1", f"{118 - 11:07b}", byte_codes(DATA))
        self.assertEqual(unrar.Unpacker().file_old(packed, len(DATA), 1 << 16, False, 20), DATA)

    def test_rar_20_sound(self):
        wave = bytes(int(128 + 90 * math.sin(i / 9)) & 255 for i in range(3000))
        coder, errors = unrar_old._Channel(5), bytearray()
        delta = 0
        for value in wave:
            errors.append(copy.deepcopy(coder).next(0, delta) - value & 255)
            self.assertEqual(coder.next(errors[-1], delta), value)
            delta = coder.delta
        packed = bits("1000", SMALL, "0" * 256, "1", "0000000", byte_codes(errors))
        self.assertEqual(unrar.Unpacker().file_old(packed, len(wave), 1 << 16, False, 20), wave)
        self.assertLess(sum(min(e, 256 - e) for e in errors[500:]) / 2500, 5)                        # it does learn

    def test_damaged_data_end_with_a_reason(self):
        rng = random.Random(26)
        for version in (13, 15, 20, 26):
            for _ in range(60):
                try:
                    unrar.Unpacker().file_old(rng.randbytes(200), 5000, 1 << 16, False, version)
                except unrar.NotRead:
                    pass

    def test_rar_14_listing(self):
        body = b"hello"
        head = struct.pack("<IIHHIBBBBB", 5, 5, rar._sum14(body), 21 + 5, 0x21, 0x20, 0, 2, 5, 0) + b"A.TXT"
        res, got = contents(b"RE~^\x07\x00\x80" + head + body, "rar")
        self.assertEqual((res["ok"], got), (True, {"A.TXT": b"hello"}))
        self.assertIn("checksum", contents(b"RE~^\x07\x00\x80" + head + b"hellO", "rar")[1]["A.TXT"])


class FilterTests(unittest.TestCase):
    def test_picture(self):
        width, rng = 30, random.Random(1)
        original = bytearray(rng.randbytes(width * 8))
        data = bytearray(original)
        for i in range(0, len(data) - 2, 3):
            data[i], data[i + 2] = data[i] - data[i + 1] & 255, data[i + 2] - data[i + 1] & 255
        packed = bytearray()
        for c in range(3):
            for i in range(c, len(data), 3):
                left = data[i - 3] if i >= 3 else 0
                guess = left
                if i - width >= 3:
                    up, corner = data[i - width], data[i - width - 3]
                    whole = left + up - corner
                    guess = min((left, up, corner), key=lambda v: abs(whole - v))
                packed.append(guess - data[i] & 255)
        self.assertEqual(unrar_old.picture(bytes(packed), width + 3, 0), original)

    def test_sound(self):
        wave, packed = bytes(int(128 + 60 * math.sin(i / 7)) & 255 for i in range(1000)), bytearray()
        for c in range(2):
            coder = unrar_old._Channel(3)
            for value in wave[c::2]:
                packed.append(copy.deepcopy(coder).next(0) - value & 255)
                coder.next(packed[-1])
        self.assertEqual(unrar_old.sound(bytes(packed), 2), wave)

    def test_itanium(self):
        word = 0x10 | (5 << 41 * 2 + 5 + 37) | (0x12345 << 41 * 2 + 5 + 13)
        data = bytes(16) + word.to_bytes(16, "little") + bytes(32)
        out = unrar_old.itanium(data, 0x40)
        self.assertEqual(int.from_bytes(out[16:32], "little") >> 41 * 2 + 18 & 0xFFFFF, 0x12345 - 4 - 1)
        self.assertEqual((out[:16], out[32:]), (data[:16], data[32:]))


class NameTests(unittest.TestCase):
    def test_groups(self):
        g = volumes.group("x.part2.rar", ["x.part1.rar", "x.part03.rar", "y.part1.rar"])
        self.assertEqual((g["parts"], g["missing"], g["main"]), (["x.part1.rar", "x.part2.rar", "x.part03.rar"], [], "x.part1.rar"))
        g = volumes.group("x.rar", ["x.r01", "x.r00", "x.txt"])
        self.assertEqual(g["parts"], ["x.rar", "x.r00", "x.r01"])
        g = volumes.group("x.zip", ["x.z02", "X.z01"])
        self.assertEqual((g["parts"], g["main"]), (["X.z01", "x.z02", "x.zip"], "x.zip"))
        self.assertEqual(volumes.group("x.7z.003", ["x.7z.001"])["missing"], [2])
        self.assertEqual(volumes.group("x.z01", [])["missing"], [2])
        for alone in ("x.rar", "x.zip", "x.exe", "notes.txt"):
            self.assertIsNone(volumes.group(alone, ["y.rar", "z.zip"]))


class PartsTests(unittest.TestCase):
    def test_rar(self):
        data, starts = joined(rar4_parts())
        res, got = contents(data, "rar", starts)
        self.assertEqual(got, {"a.txt": b"abc", "b.bin": DATA, "c.txt": b"xyz"})
        self.assertEqual([(e["name"], e["size"], e["split"]) for e in res["entries"]], [("a.txt", 3, False), ("b.bin", len(DATA), False), ("c.txt", 3, False)])
        data, starts = joined(rar4_parts()[:2])
        self.assertIn("missing", contents(data, "rar", starts)[1]["b.bin"])

    def test_zip(self):
        data, starts = joined(split_zip())
        res, got = contents(data, "zip", starts)
        self.assertEqual((res["error"], got), (None, {"a.txt": b"abc", "b.bin": DATA}))
        self.assertIn("other parts needed", archives.read(split_zip()[2], "zip")["error"])

    def test_zip_members_packed_with_bzip2_and_lzma(self):
        for method, word in ((zipfile.ZIP_BZIP2, "bzip2"), (zipfile.ZIP_LZMA, "lzma")):
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w", method) as z:
                z.writestr("b.bin", DATA)
                z.writestr("empty", b"")
            self.assertEqual(contents(out.getvalue(), "zip")[1], {"b.bin": DATA, "empty": b""}, word)

    def _case(self, files):
        box = tempfile.TemporaryDirectory()
        self.addCleanup(box.cleanup)
        case = cases.new_case(Path(box.name))
        return case, [cases.add_evidence(case, name, data)["id"] for name, data in files.items()]

    def _titles(self, case, which):
        before = len(case.findings.all())
        cases.analyze(case, which)
        return {f.title: vars(f) for f in case.findings.all()[before:]}

    def test_case_with_all_parts_in_any_order(self):
        whole = build.seven({"run.exe": build_pe(), "a.txt": b"hello " * 50})
        case, ids = self._case({"x.7z.002": whole[200:400], "x.7z.001": whole[:200], "x.7z.003": whole[400:]})
        titles = self._titles(case, ids[1])
        self.assertIn("Part of a split archive: 3 parts in this case", titles)
        self.assertTrue(any(t.startswith("7z archive: 2 entries") for t in titles), list(titles))
        titles = self._titles(case, ids[0])
        self.assertIn(f"when {ids[1]} is analyzed", titles["Part of a split archive: 3 parts in this case"]["detail"])
        self.assertFalse(any(t.startswith("7z archive") for t in titles))

    def test_case_with_a_missing_part(self):
        parts = rar4_parts()
        case, ids = self._case({"x.part1.rar": parts[0], "x.part3.rar": parts[2]})
        f = self._titles(case, ids[0])["Part of a split archive: 2 parts in this case, 1 missing"]
        self.assertIn("Missing part numbers: 2", f["detail"])
        self.assertIn("parts that are not registered as evidence", f["not_checked"])

    def test_changed_part_is_not_used(self):
        parts = rar4_parts()
        case, ids = self._case({"x.rar": parts[0], "x.r00": parts[1], "x.r01": parts[2]})
        path = Path(next(e for e in case.evidence.all() if e["id"] == ids[1])["path"])
        path.chmod(0o644)
        path.write_bytes(parts[1] + b"!")
        f = next(v for k, v in self._titles(case, ids[0]).items() if k.startswith("Part of a split"))
        self.assertIn(f"{ids[1]} has changed since it was registered", f["detail"])

    def test_joined_parts_are_like_bytes(self):
        """rx-11: parts that stay where they are give the same as one copy of all of them."""
        rng = random.Random(27)
        for _ in range(300):
            data = bytes(rng.choice(b"ab") for _ in range(rng.randrange(1, 90)))
            cuts = [0, *sorted(rng.randrange(len(data) + 1) for _ in range(rng.randrange(4))), len(data)]
            one = volumes.Joined([data[a:b] for a, b in zip(cuts, cuts[1:])])
            word = bytes(rng.choice(b"ab") for _ in range(rng.randrange(1, 12)))
            a, b = rng.randrange(-5, 99), rng.choice((None, rng.randrange(-5, 99)))
            self.assertEqual((len(one), one[a:b], one.find(word, a, b), one.rfind(word, a, b)), (len(data), data[a:b], data.find(word, a, b), data.rfind(word, a, b)))
            self.assertEqual((one[-1], one[0]), (data[-1], data[0]))

    def test_archives_in_joined_parts(self):
        box, rng, seen = Path(__file__).parent / "data" / "packed", random.Random(28), 0
        files = [(p.read_bytes(), p.suffix[1:]) for p in sorted(box.glob("*.*")) if p.suffix in (".7z", ".zip", ".rar", ".cab")]
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as t:
            info = tarfile.TarInfo("d.bin")
            info.size = len(DATA)
            t.addfile(info, io.BytesIO(DATA))
        files += [(tar.getvalue(), "tar"), (gzip.compress(DATA) + gzip.compress(b"more") + bytes(9), "gzip"), (bz2.compress(DATA), "bzip2"), (lzma.compress(DATA), "xz")]
        for data, kind in files:
            cuts = [0, *sorted(rng.randrange(len(data)) for _ in range(3)), len(data)]
            res, got = contents(volumes.Joined([data[a:b] for a, b in zip(cuts, cuts[1:])]), kind)
            want, plain = contents(data, kind)
            self.assertEqual((res["ok"], [e["name"] for e in res["entries"]], got), (want["ok"], [e["name"] for e in want["entries"]], plain), kind)
            seen += len(got)
        self.assertGreater(seen, 25)
        self.assertEqual(plain, {"(one packed file)": DATA})
        for parts, kind in ((rar4_parts(), "rar"), (split_zip(), "zip")):
            data, starts = joined(parts)
            self.assertEqual(contents(volumes.Joined(parts), kind, starts)[1], contents(data, kind, starts)[1])

    def test_large_parts_stay_where_they_are(self):
        import importlib.util
        root = Path(__file__).resolve().parent.parent
        spec = importlib.util.spec_from_file_location("pm_split", root / "addons" / "programs_malware" / "analyze.py")
        addon = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(addon)
        whole = build.seven({"run.exe": build_pe(), "a.txt": b"hello " * 50})
        for files in ({"x.7z.001": whole[:200], "x.7z.002": whole[200:400], "x.7z.003": whole[400:]}, dict(zip(("x.rar", "x.r00", "x.r01"), rar4_parts())), dict(zip(("x.z01", "x.z02", "x.zip"), split_zip()))):
            shown = []
            for limit, small in ((1 << 29, 1 << 24), (500, 50), (100, 0)):
                case, ids = self._case(files)
                before = len(case.findings.all())
                with mock.patch.object(addon, "MAX_FILE", limit), mock.patch.object(addon, "SMALL_PART", small):
                    for one in ids:
                        addon.run(case, one, root=root)
                shown.append([(f.title, f.detail) for f in case.findings.all()[before:] if "archive" in f.title])
                for e in case.evidence.all():                                     # nothing holds the files open any more
                    Path(e["path"]).rename(e["path"] + ".moved")
            self.assertEqual(shown[0], shown[1])
            self.assertEqual(shown[0], shown[2])

    def test_numbered_logs_are_no_archive(self):
        case, ids = self._case({"app.log.001": b"one line\n" * 9, "app.log.002": b"two\n" * 9})
        self.assertFalse(any("split archive" in t for t in self._titles(case, ids[0])))


if __name__ == "__main__":
    unittest.main()
