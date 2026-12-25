"""File carving (overnight session 2026-12-14b, Part B: C1 to C3).

Synthetic images with known files at known offsets; hostile sets (truncated, nested, fake headers, fragmented,
random and mutated bytes, budgets); our own picture readers must open the carved pictures; the disk add-on carves
unpartitioned space, a raw image without a known filesystem, and the free clusters of a FAT volume.
"""
import hashlib
import io
import json
import random
import re
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import disk_builders as D  # noqa: E402
import fat_builders as F  # noqa: E402
import image_builders as I  # noqa: E402
from forensicsre.core import addons  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
EXTRA_WORDS = ("recovered", "recover", "restored", "fake", "real", "safe", "clean", "malicious", "proof", "genuine")


def carve(img, regions=None, store=False, **kw):
    from forensicsre.engines.carve import carve as c
    from forensicsre.engines.disk import ImageReader
    saved = {}

    def keep(data, n, ext):
        saved[f"C{n:04d}.{ext}"] = data
        return f"C{n:04d}.{ext}"
    with ImageReader(data=img, read_budget=kw.pop("read_budget", 1 << 30), **kw) as r:
        res = c(r, regions or [("the whole image", 0, len(img))], store=keep if store else None)
    res["_saved"] = saved
    return res


def sha(b):
    return hashlib.sha256(b).hexdigest()


def a_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("readme.txt", "hello carving\n" * 20, compress_type=zipfile.ZIP_DEFLATED)
        z.writestr("raw.bin", bytes(range(256)), compress_type=zipfile.ZIP_STORED)
    return buf.getvalue()


def a_pdf():
    objs = [b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
            b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"]
    out = b"%PDF-1.4\n"
    offs = []
    for o in objs:
        offs.append(len(out))
        out += o
    xref = len(out)
    out += b"xref\n0 3\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % x for x in offs)
    out += b"trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % xref
    return out


def place(files, size=256 * 1024, fill=b"\0"):
    img = bytearray(fill * (size // len(fill)))
    for off, data in files:
        img[off:off + len(data)] = data
    return bytes(img)


class CarveTests(unittest.TestCase):
    def test_each_format_found_with_length_hash_and_confidence(self):
        files = {"png": I.png(), "jpeg": I.jpeg(), "gif": I.gif(), "zip": a_zip(), "pdf": a_pdf()}
        layout = [(4096, files["png"]), (20480, files["jpeg"]), (65536, files["gif"]), (90000, files["zip"]),
                  (150001, files["pdf"])]
        res = carve(place(layout), store=True)
        got = {f["type"]: f for f in res["files"]}
        self.assertEqual(set(got), set(files))
        for (off, data), kind in zip(layout, ("png", "jpeg", "gif", "zip", "pdf")):
            with self.subTest(kind):
                self.assertEqual(got[kind]["offset"], off)
                self.assertEqual(got[kind]["length"], len(data))
                self.assertEqual(got[kind]["sha256"], sha(data))
        self.assertEqual(got["png"]["confidence"], "high")
        self.assertEqual(got["zip"]["confidence"], "high")
        self.assertEqual(got["jpeg"]["confidence"], "medium")
        self.assertEqual(got["gif"]["confidence"], "medium")
        self.assertEqual(got["pdf"]["confidence"], "medium")
        self.assertEqual(sorted(res["_saved"]), ["C0001.png", "C0002.jpg", "C0003.gif", "C0004.zip", "C0005.pdf"])

    def test_our_picture_readers_open_the_carved_pictures(self):
        from forensicsre.engines import image
        res = carve(place([(512, I.png(width=7, height=5)), (8192, I.jpeg(width=33, height=21)),
                           (30000, I.gif())]), store=True)
        for name, data in res["_saved"].items():
            with self.subTest(name):
                r = image.parse(data, name)
                self.assertTrue(r["ok"], r.get("error"))
                self.assertIsNone(r["name_check"])

    def test_no_double_counting_of_nested_headers(self):
        inner = I.png()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("pic.png", inner, compress_type=zipfile.ZIP_STORED)
        outer = I.jpeg(exif=None, comment=b"x" * 10 + I.jpeg())       # a JPEG inside a comment segment
        res = carve(place([(1024, buf.getvalue()), (40000, outer)]))
        kinds = [(f["type"], f["offset"]) for f in res["files"]]
        self.assertEqual(kinds, [("zip", 1024), ("jpeg", 40000)])
        self.assertGreaterEqual(res["nested"], 2)

    def test_truncated_and_fake_headers_are_not_carved(self):
        png = I.png()
        jpg = I.jpeg()
        img = place([(1000, png[:len(png) - 20]), (5000, jpg[:len(jpg) // 2]), (9000, b"PK\x03\x04" + bytes(40)),
                     (12000, b"\x89PNG\r\n\x1a\n" + bytes(30)), (15000, b"GIF89a" + b"\xff" * 20),
                     (20000, b"%PDF-1.7 no end"), (30000, b"\xff\xd8\xff\xe0\x00")], size=64 * 1024)
        res = carve(img)
        self.assertEqual(res["files"], [])
        reasons = " | ".join(s["reason"] for s in res["skipped"])
        for must in ("CRC32", "end-of-central-directory", "%%EOF", "marker"):
            self.assertIn(must, reasons)

    def test_fragmented_png_is_not_carved(self):
        png = I.png(width=40, height=40)
        half = len(png) // 2
        img = place([(2048, png[:half]), (2048 + half + 777, png[half:])])
        res = carve(img)
        self.assertEqual([f for f in res["files"] if f["type"] == "png"], [])
        self.assertTrue(any("CRC32" in s["reason"] or "fragmented" in s["reason"] or "chunk" in s["reason"]
                            for s in res["skipped"]))

    def test_regions_only(self):
        img = place([(1000, I.png()), (100_000, I.gif())])
        res = carve(img, regions=[("gap", 90_000, 120_000)])
        self.assertEqual([f["type"] for f in res["files"]], ["gif"])
        res = carve(img, regions=[("cut", 1000, 1050)])            # the region ends inside the 78-byte PNG
        self.assertEqual(res["files"], [])

    def test_header_across_a_chunk_boundary(self):
        from forensicsre.engines.carve import carver
        png = I.png()
        off = carver.CHUNK - 3
        res = carve(place([(off, png)], size=carver.CHUNK + 4096))
        self.assertEqual([(f["type"], f["offset"]) for f in res["files"]], [("png", off)])

    def test_hostile_random_mutated_and_budgets(self):
        rnd = random.Random(5)
        base = place([(100, I.png()), (3000, I.jpeg()), (9000, a_zip()), (20000, I.gif()), (30000, a_pdf())],
                     size=48 * 1024)
        for _ in range(150):
            m = bytearray(base)
            for _ in range(rnd.randrange(1, 30)):
                m[rnd.randrange(len(m))] = rnd.randrange(256)
            carve(bytes(m))
        for _ in range(20):
            carve(bytes(rnd.randrange(256) for _ in range(16384)))
        carve(b"\xff\xd8\xff" * 5000)
        carve(b"PK\x03\x04" * 3000 + b"PK\x05\x06" + bytes(18))
        res = carve(base, read_budget=1000)
        self.assertTrue(res["incomplete_steps"])
        res = carve(base, seconds=0)
        self.assertTrue(res["incomplete_steps"])

    def test_zip_bomb_member_is_capped(self):
        from forensicsre.engines.carve import carver
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("zeros", bytes(carver.MAX_UNZIP + 1024), compress_type=zipfile.ZIP_DEFLATED)
        res = carve(place([(0, buf.getvalue())], size=len(buf.getvalue()) + 1024))
        self.assertEqual(res["files"][0]["confidence"], "medium")


class AddonCarveTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base)

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def run_disk(self, data, name="d.img"):          # carving is opt-in since 2026-12-14 (--carve)
        cases.add_evidence(self.case, name, data)
        module, manifest = addons.load_entry(ROOT, "disk")
        with cases.frozen_time():
            return module.run(self.case, "E001", root=self.base, manifest=manifest, carve=True)

    def carve_finding(self):
        return next(f for f in self.case.findings.read()[0] if "carving" in f.tags)

    def check_words(self, f):
        text = f.title + "\n" + f.detail + "\n" + "\n".join(f.not_checked)
        cleaned = re.sub(r"not proof", " ", text, flags=re.IGNORECASE)
        bad = set(verdict_words(cleaned)) | {w for w in EXTRA_WORDS if re.search(rf"\b{w}\b", cleaned, re.I)}
        self.assertEqual(sorted(bad), [])

    def test_unpartitioned_space_is_carved(self):
        img = bytearray(D.mbr_image([(0x83, 2048, 2048)], size_sectors=8192))
        png = I.png()
        img[6000 * 512:6000 * 512 + len(png)] = png
        r = self.run_disk(bytes(img))
        f = self.carve_finding()
        self.assertIn("Possible files found by carving: 1", f.title)
        self.assertIn("possible file", f.detail)
        self.assertIn("png", f.detail)
        self.assertIn("fragmented files are not handled", "\n".join(f.not_checked))
        self.check_words(f)
        work = self.case.dir / "work"
        carved = list((work / "E001-disk-001-carved").iterdir())
        self.assertEqual([p.name for p in carved], ["C0001.png"])
        self.assertEqual(sha(carved[0].read_bytes()), sha(png))
        report = json.loads((work / "E001-disk-001.json").read_text(encoding="utf-8"))
        self.assertEqual(report["carving"]["files"][0]["offset"], 6000 * 512)
        self.assertTrue(self.case.custody.verify()[0])
        self.assertIn("carved_files", self.case.custody.entries()[-1]["detail"])
        self.assertIn("carving", r["summary_text"].lower())

    def test_raw_image_without_filesystem_is_carved_whole(self):
        img = place([(777, I.gif()), (40000, a_zip())], size=128 * 1024, fill=b"\x00\x11")
        self.run_disk(img)
        f = self.carve_finding()
        self.assertIn("Possible files found by carving: 2", f.title)
        self.assertIn("the whole image", f.detail)

    def test_fat_free_clusters_are_carved(self):
        b = F.FatImage("16")
        png = I.png(width=20, height=20)
        b.add_file("/KEEP.TXT", b"keep")
        b.add_file("/PIC.PNG", png)
        b.delete("/PIC.PNG")
        self.run_disk(b.build())
        f = self.carve_finding()
        self.assertIn("free clusters", f.detail)
        self.assertIn("png", f.detail)
        self.check_words(f)

    def test_nothing_found_says_so_honestly(self):
        img = D.mbr_image([(0x83, 2048, 2048)], size_sectors=8192)
        self.run_disk(img)
        f = self.carve_finding()
        self.assertIn("Possible files found by carving: 0", f.title)
        self.assertIn("does not mean", f.detail)


if __name__ == "__main__":
    unittest.main()
