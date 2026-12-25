"""re-27 (gap G4): NSIS, Inno Setup, WiX bundles, MSI and cabinet files, built here byte by byte. Harmless content; nothing is run."""
import bz2
import lzma
import random
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import document_builders as make  # noqa: E402
from builders import build_pe  # noqa: E402
from forensicsre.engines.binary import archives, cabinet, installers, packages, pe  # noqa: E402
from forensicsre.engines.document import examine  # noqa: E402

TEXT = b"".join(b"line %d of the licence\n" % i for i in range(900)) + b"a" * 700 + b"\0" * 5 + b"bbbb" + b"cccc\1"


def deflate(data):
    job = zlib.compressobj(9, zlib.DEFLATED, -15)
    return job.compress(data) + job.flush()


def raw_lzma(data):
    f = [{"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": 1 << 23}]
    return b"\x5d" + struct.pack("<I", 1 << 23) + lzma.compress(data, lzma.FORMAT_RAW, filters=f)


def nsis_bzip(data):
    """An ordinary bzip2 stream without its marks and checksums."""
    bits = "".join(f"{b:08b}" for b in bz2.compress(data))
    bits = f"{0x31:08b}" + bits[32 + 48 + 32 + 1:]
    bits += "0" * (-len(bits) % 8)
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def nsis(pack, solid=False, wide=True, files=(("a.txt", b"hello\n"), ("b.txt", TEXT))):
    strings, places = bytearray(b"\0\0" if wide else b"\0"), {}

    def text(parts):
        at = len(strings) // (2 if wide else 1)
        for part in parts:
            if isinstance(part, int):
                strings.extend(struct.pack("<HBB", 3, part, 0) if wide else bytes([3, part, 0x80]))
            else:
                strings.extend(part.encode("utf-16-le" if wide else "cp1252"))
        strings.extend(b"\0\0" if wide else b"\0")
        return at
    body, rows = b"", [(11, text([21, "\\sub"]), 1, 0, 0, 0, 0)]
    for name, data in files:
        packed = data if solid or len(data) < 50 else pack(data)
        rows.append((20, 0, text([name]), len(body), 0, 0, 0))
        body += struct.pack("<I", len(packed) | (0x80000000 if packed is not data else 0)) + packed
    table = b"".join(struct.pack("<7I", *r) for r in rows)
    blocks = [(68, 0), (68, 0), (68, len(rows)), (68 + len(table), 0)] + [(68 + len(table) + len(strings), 0)] * 4
    head = struct.pack("<I", 0) + b"".join(struct.pack("<II", *b) for b in blocks) + table + strings
    if solid:
        rest = pack(struct.pack("<I", len(head)) + head + body)
    else:
        packed = pack(head)
        rest = struct.pack("<I", len(packed) | 0x80000000) + packed + body
    stub = build_pe()
    stub += bytes(-len(stub) % 512)
    return stub + struct.pack("<I", 0) + b"\xef\xbe\xad\xdeNullsoftInst" + struct.pack("<II", len(head), 28 + len(rest) + 4) + rest + bytes(4)


def cab(files, packed=True):
    whole, rows = b"".join(files.values()), b""
    at = 0
    for name, data in files.items():
        rows += struct.pack("<IIHHHH", len(data), at, 0, 0x21, 0, 0x20) + name.encode() + b"\0"
        at += len(data)
    blocks, window = b"", b""
    parts = [whole[i:i + 32768] for i in range(0, len(whole), 32768)]
    for part in parts:
        body = part
        if packed:
            job = zlib.compressobj(9, zlib.DEFLATED, -15, zdict=window) if window else zlib.compressobj(9, zlib.DEFLATED, -15)
            body, window = b"CK" + job.compress(part) + job.flush(), (window + part)[-32768:]
        tail = struct.pack("<HH", len(body), len(part))
        blocks += struct.pack("<I", cabinet._sum(tail, cabinet._sum(body, 0))) + tail + body
    start = 36 + 8 + len(rows)
    return (b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, start + len(blocks), 0, 44, 0, 3, 1, 1, len(files), 0, 1, 0)
            + struct.pack("<IHH", start, len(parts), int(packed)) + rows + blocks)


FILES = {"a.txt": b"hello\n", "dir\\b.txt": TEXT * 4}


class Book:
    """A small MSI: string pool and tables, with the names written as Windows Installer does."""

    def __init__(self):
        self.texts, self.tables, self.columns = [""], {}, []

    def ref(self, text):
        if text not in self.texts:
            self.texts.append(text)
        return self.texts.index(text)

    def add(self, name, columns, rows):
        self.columns += [(name, i + 1, c, k) for i, (c, k) in enumerate(columns)]
        self.tables[name] = self.pack(columns, rows)

    def pack(self, columns, rows):
        out = b""
        for i, (_, kind) in enumerate(columns):
            for row in rows:
                out += struct.pack("<H", self.ref(row[i])) if kind & 0x800 else struct.pack("<I" if kind & 255 == 4 else "<H", row[i] + (1 << 31 if kind & 255 == 4 else 1 << 15))
        return out

    @staticmethod
    def name(name):
        index, out = [installers.LETTERS.index(c) for c in name], "\u4840"
        for i in range(0, len(index) - 1, 2):
            out += chr(0x3800 + index[i] + (index[i + 1] << 6))
        return out + (chr(0x4800 + index[-1]) if len(index) % 2 else "")

    def file(self, **streams):
        self.tables["_Columns"] = self.pack([("Table", 0x800), ("Number", 2), ("Name", 0x800), ("Type", 2)], self.columns)
        raw = [t.encode() for t in self.texts[1:]]
        pool = struct.pack("<HH", 1252, 0) + b"".join(struct.pack("<HH", len(t), 1) for t in raw)
        out = {self.name(n): d for n, d in self.tables.items()} | {self.name("_StringPool"): pool, self.name("_StringData"): b"".join(raw)} | streams
        return make.ole(out)


def msi():
    b = Book()
    s = 0x800 | 72
    b.add("Directory", [("Directory", s), ("Directory_Parent", s), ("DefaultDir", s)],
          [("TARGETDIR", "", "SourceDir"), ("ProgramFilesFolder", "TARGETDIR", "."), ("INSTALLDIR", "ProgramFilesFolder", "DEMO~1|Demo Program")])
    b.add("Component", [("Component", s), ("Directory_", s)], [("c1", "INSTALLDIR")])
    b.add("File", [("File", s), ("Component_", s), ("FileName", s), ("FileSize", 4)], [("f1", "c1", "A.TXT|a.txt", 6)])
    b.add("Property", [("Property", s), ("Value", s)], [("ProductName", "Demo")])
    b.add("CustomAction", [("Action", s), ("Type", 2), ("Source", s), ("Target", s)], [("Start", 34, "INSTALLDIR", "cmd.exe /c echo hi"), ("Set", 51, "X", "1")])
    return b.file(**{"d.cab": cab(FILES)})


def inno(revision=1):
    texts = ["{app}\\tool.exe", "{app}\\docs\\read me.txt", "{tmp}\\x.dll", "just text"]
    head = b"\1\2\3" + b"".join(struct.pack("<I", 2 * len(t)) + t.encode("utf-16-le") for t in texts)
    raw = raw_lzma(head * 40)
    body = b"".join(struct.pack("<I", zlib.crc32(raw[i:i + 4096])) + raw[i:i + 4096] for i in range(0, len(raw), 4096))
    front = struct.pack("<IB" if revision == 1 else "<QB", len(body), 1)
    setup = b"Inno Setup Setup Data (6.1.0) (u)".ljust(64, b"\0") + (b"" if revision == 1 else bytes(49)) + struct.pack("<I", zlib.crc32(front)) + front + body
    magic, exe = b"rDlPtS\x53\xcd\xe6\xd7\x7b\x0b\x2a"[:12], build_pe()
    if revision == 1:
        table = magic + struct.pack("<I", 1) + struct.pack("<6I", 0, 0, 0, 0, len(exe) + 44, 0)
    else:
        table = magic + struct.pack("<I", 2) + struct.pack("<QQIIQQI", 0, 0, 0, 0, len(exe) + 68, 0, 0)[:44]
    table += struct.pack("<I", zlib.crc32(table))
    return exe + table.ljust(44 if revision == 1 else 68, b"\0") + setup


class NsisTests(unittest.TestCase):
    def read(self, data):
        return packages.read(data, pe.parse(data))

    def test_every_way_of_packing(self):
        for pack in (deflate, raw_lzma, nsis_bzip):
            for solid in (False, True):
                for wide in (True, False):
                    res = self.read(nsis(pack, solid, wide))
                    self.assertEqual((res["kind"], res["opened"], res["notes"]), ("NSIS", True, []), (pack.__name__, solid, wide))
                    self.assertEqual(res["members"], [("$INSTDIR/sub/a.txt", b"hello\n"), ("$INSTDIR/sub/b.txt", TEXT)])

    def test_damaged(self):
        data, rng = nsis(deflate), random.Random(27)
        for _ in range(150):
            bad = bytearray(data)
            for _ in range(3):
                bad[rng.randrange(len(build_pe()), len(bad))] = rng.randrange(256)
            self.read(bytes(bad))
        self.assertFalse(self.read(data[:-900])["opened"] and not self.read(data[:-900])["notes"])


class CabinetTests(unittest.TestCase):
    def test_content(self):
        for packed in (True, False):
            data = cab(FILES, packed)
            res = archives.read(data, "cab")
            self.assertEqual([(e["name"], b, w) for e, b, w in archives.members(data, res, 1 << 24)], [("a.txt", b"hello\n", None), ("dir/b.txt", TEXT * 4, None)])

    def test_reasons(self):
        data = cab(FILES)
        bad = data[:-10] + bytes([data[-10] ^ 1]) + data[-9:]
        self.assertIn("checksum", list(archives.members(bad, archives.read(bad, "cab"), 1 << 24))[0][2])
        other = data[:42] + b"\4\x15" + data[44:]
        self.assertIn("packing method 4", list(archives.members(other, archives.read(other, "cab"), 1 << 24))[0][2])
        for cut in range(0, len(data), 7):
            res = archives.read(data[:cut], "cab")
            list(archives.members(data[:cut], res, 1 << 24))


class BundleTests(unittest.TestCase):
    def test_wix(self):
        first, second = cab({"u0": b"<x/>"}), cab(FILES)
        burn = struct.pack("<II16sIIIIII", 0x00F14300, 2, bytes(range(16)), 0, 0, 0, 0, 1, 2) + struct.pack("<II", len(first), len(second))
        data = build_pe(sections=[{"name": ".text", "data": b"\xc3" * 256, "chars": 0x60000020}, {"name": ".wixburn", "data": burn, "chars": 0x40000040}])
        at = data.index(burn)
        data = data[:at + 24] + struct.pack("<I", len(data)) + data[at + 28:] + first + second
        res = packages.read(data, pe.parse(data))
        self.assertEqual((res["kind"], res["opened"], [len(b) for _, b in res["members"]]), ("WiX bundle", True, [len(first), len(second)]))


class InnoTests(unittest.TestCase):
    def test_header(self):
        for revision in (1, 2):
            data = inno(revision)
            res = packages.read(data, pe.parse(data))
            self.assertEqual((res["kind"], res["opened"]), ("Inno Setup", True), res)
            self.assertEqual([e["name"] for e in res["entries"]], ["{app}\\tool.exe", "{app}\\docs\\read me.txt", "{tmp}\\x.dll"])
            self.assertNotIn("does not fit", res["about"])
            self.assertIn("only the header was opened", " ".join(packages.finding(res)["not_checked"]))
        damaged = bytearray(inno())
        damaged[-30] ^= 1
        self.assertFalse(packages.read(bytes(damaged), pe.parse(bytes(damaged)))["opened"])


class MsiTests(unittest.TestCase):
    def test_tables(self):
        res = examine.examine(msi(), "ole")
        self.assertEqual(res["what"], "Windows Installer file (MSI) of 'Demo'")
        self.assertEqual(res["installer"]["files"], [{"name": "ProgramFilesFolder/Demo Program/a.txt", "size": 6, "key": "f1"}])
        sign = next(s for s in res["signs"] if s["id"] == "custom_actions")
        self.assertEqual((sign["severity"], sign["where"]), ("low", ["Start: a command line, cmd.exe /c echo hi"]))
        self.assertEqual([n for n, _ in res["members"]], ["d.cab"])

    def test_in_a_case(self):
        with tempfile.TemporaryDirectory() as box:
            case = cases.new_case(Path(box))
            cases.analyze(case, cases.add_evidence(case, "setup.msi", msi())["id"])
            found = {f.title: f for f in case.findings.all()}
        title = next(t for t in found if t.startswith("Windows Installer"))
        self.assertIn("a.txt", found[title].detail)
        self.assertTrue(any("b.txt" in f.detail for t, f in found.items() if t.startswith("Files inside")), list(found))


if __name__ == "__main__":
    unittest.main()
