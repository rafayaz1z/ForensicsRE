"""re-09 (gap G8): 7z, RAR, TAR and single packed files."""
import bz2
import gzip
import io
import lzma
import random
import struct
import sys
import tarfile
import tempfile
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lab"))
import archive_builders as make  # noqa: E402
import cases  # noqa: E402
import make_rar4  # noqa: E402
from builders import build_pe  # noqa: E402
from forensicsre.engines.binary import archives, resources, sevenzip  # noqa: E402

FILES = {"in/a.txt": b"hello 7z\n" * 40, "in/t.exe": build_pe(), "in/b.ps1": b"Write-Host 1\n", "in/empty": b"", "in/\u0442.bin": bytes(range(256)) * 5}


def tarred():
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for name, blob in {**FILES, "in/" + "long" * 40 + ".txt": b"L"}.items():
            info = tarfile.TarInfo(name)
            info.size = len(blob)
            t.addfile(info, io.BytesIO(blob))
    return out.getvalue()


def opened(data, limit=1 << 24):
    res = archives.read(data, resources.content_kind(data))
    got, why = {}, set()
    for e, blob, reason in archives.members(data, res, limit) if res["ok"] else ():
        if blob is None:
            why.add(reason)
        else:
            got[e["name"]] = blob
    return res, got, why


SAMPLES = {**{f"{m}.7z": make.seven(FILES, m) for m in make.METHODS}, "packedhead.7z": make.seven(FILES, "lzma", "lzma"),
           "aeshead.7z": make.seven(FILES, "lzma", "aes"), "store.rar": make.rar5(FILES), "normal.rar": make.rar5(FILES, method=3),
           "pass.rar": make.rar5(FILES, encrypted=True), "hpass.rar": make.rar5(FILES, head_encrypted=True), **make_rar4.SAMPLES,
           "t.tar": tarred(), "t.tar.gz": gzip.compress(tarred()), "t.tar.xz": lzma.compress(tarred()), "t.tar.bz2": bz2.compress(tarred())}


class ContentTests(unittest.TestCase):
    def test_7z_methods(self):
        for name in ("copy", "lzma", "lzma2", "deflate", "bzip2", "bcj", "delta", "packedhead"):
            with self.subTest(name):
                res, got, why = opened(SAMPLES[name + ".7z"])
                self.assertTrue(res["ok"], res["error"])
                self.assertEqual((got, why), (FILES, set()))

    def test_bcj2_without_branches(self):
        # real BCJ2 archives: docs/oracle/archives-2026-12-19.txt
        self.assertEqual(sevenzip._bcj2(b"plain bytes", b"", b"", bytes(5), 11), b"plain bytes")
        with self.assertRaises(sevenzip.NotRead):
            sevenzip._bcj2(b"\xe8", b"", b"", b"", 5)

    def test_rar_stored_files_and_the_rest_is_named(self):
        self.assertEqual(opened(SAMPLES["store.rar"])[1], FILES)
        res, got, why = opened(SAMPLES["normal.rar"])                                 # says it is packed, but holds plain bytes
        self.assertEqual(len(res["entries"]), 5)
        self.assertTrue(why and not any(got.values()))

    def test_rar4(self):
        res, got, _ = opened(SAMPLES["a-rar4-plain.rar"])
        self.assertEqual((res["version"], [e["name"] for e in res["entries"]]), (4, ["dir", "dir/a.txt", "b.bin"]))
        self.assertEqual(got["dir/a.txt"], b"hello\n")
        self.assertEqual([e["name"] for e in opened(SAMPLES["a-rar4-wide.rar"])[0]["entries"]], ["\u0442\u0435\u043a\u0441\u0442 \u4e2d.txt", "x\u00e9.txt"])

    def test_tar_and_packed_tar(self):
        res, got, _ = opened(SAMPLES["t.tar"])
        self.assertEqual(res["warnings"], [])
        self.assertEqual({k: got[k] for k in FILES}, FILES)
        self.assertIn("in/" + "long" * 40 + ".txt", got)
        for name in ("t.tar.gz", "t.tar.xz", "t.tar.bz2"):
            (blob,), why = opened(SAMPLES[name])[1].values(), opened(SAMPLES[name])[2]
            self.assertEqual((blob, why), (SAMPLES["t.tar"], set()))
            self.assertIn("larger than", opened(SAMPLES[name], 100)[2].pop())           # a limit stops a packed giant
            self.assertEqual(opened(SAMPLES[name][:-30])[1], {})


class RefusalTests(unittest.TestCase):
    def test_encrypted(self):
        for name in ("aes.7z", "pass.rar"):
            res, _got, why = opened(SAMPLES[name])
            self.assertTrue(res["ok"] and res["encrypted"], name)
            self.assertEqual(why, {"encrypted"}, name)
        self.assertTrue(all(e["crc32"] is None for e in opened(SAMPLES["pass.rar"])[0]["entries"]))
        for name in ("aeshead.7z", "hpass.rar"):
            res = opened(SAMPLES[name])[0]
            self.assertFalse(res["ok"])
            self.assertIn("encrypted", archives.finding(res)["detail"])
            self.assertEqual(archives.finding(res)["severity"], "low")

    def test_unknown_method_is_named(self):
        self.assertEqual(opened(SAMPLES["ppmd.7z"])[2], {"the settings of packing method PPMD are not understood"})

    def test_damaged_archives_end_with_a_reason(self):
        r = random.Random(3)
        for name, data in SAMPLES.items():
            kind = resources.content_kind(data)
            for _ in range(25):
                b = bytearray(data[:r.randrange(20, len(data) + 1)])
                for _ in range(r.randrange(4)):
                    b[r.randrange(8, len(b))] = r.randrange(256)
                res = archives.read(bytes(b), kind)
                if not res["ok"]:
                    self.assertTrue(res["error"])
                for _e, blob, why in archives.members(bytes(b), res, 1 << 22) if res["ok"] else ():
                    self.assertTrue(blob is not None or why)

    def test_damaged_header_behind_a_fitting_checksum(self):
        r, data = random.Random(4), SAMPLES["copy.7z"]
        offset, size = struct.unpack_from("<QQ", data, 12)
        for _ in range(400):
            head = bytearray(data[32 + offset:32 + offset + size])
            for _ in range(3):
                head[r.randrange(len(head))] = r.randrange(256)
            bad = make.signed(data[32:32 + offset], bytes(head))
            res = sevenzip.read(bad)
            if res["ok"]:
                list(sevenzip.members(bad, res, 1 << 22))
            else:
                self.assertTrue(res["error"])


class AddonTests(unittest.TestCase):
    def run_one(self, name):
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            ev = cases.add_evidence(case, name, SAMPLES[name])
            cases.analyze(case, ev["id"])
            return case.findings.all()

    def test_program_in_7z(self):
        found = self.run_one("bcj.7z")
        self.assertTrue(any(f.title == "7z archive: 5 entries, 2 programs or scripts" for f in found), [f.title for f in found])
        inside = next(f for f in found if "nested-file" in f.tags)
        self.assertEqual(inside.title, "Files inside this archive analyzed: 1 program, 1 script")
        self.assertIn("t.exe", inside.detail)

    def test_layers_through_a_packed_tar(self):
        inside = next(f for f in self.run_one("t.tar.gz") if "nested-file" in f.tags)
        self.assertIn("in/t.exe", inside.detail)

    def test_encrypted_list(self):
        self.assertTrue(any("could not be listed" in f.title for f in self.run_one("hpass.rar")))


if __name__ == "__main__":
    unittest.main()
