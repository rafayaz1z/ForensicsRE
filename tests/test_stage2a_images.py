"""Stage 2a: picture containers (forensicsre/engines/image). Our own readers, standard library only.

Every reader: reads only inside the file, has a time budget and size limits, lists unfinished steps with the reason
(never guesses after a time-out, like G17), and never raises on damaged data. Hand-built files from
tests/image_builders.py, including hostile ones (IFD loop, a 2 GB claimed length, truncation at every position,
random bytes after a valid header).
"""
import ast
import random
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import image_builders as B  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "forensicsre" / "engines" / "image"


def img():
    import forensicsre.engines.image as m
    return m


class DetectTests(unittest.TestCase):
    def test_types_by_content(self):
        d = img().detect.detect
        cases = {"jpeg": B.jpeg(), "png": B.png(), "gif": B.gif(), "bmp": B.bmp(), "webp": B.webp(),
                 "tiff": B.tiff(), "pe": b"MZ\x90\x00" + bytes(60), "elf": b"\x7fELF\x02\x01\x01" + bytes(9),
                 "zip": b"PK\x03\x04" + bytes(26), "pdf": b"%PDF-1.7\n", "script": b"#!/bin/sh\necho x\n",
                 "heif": bytes(4) + b"ftypheic" + bytes(8), "avif": bytes(4) + b"ftypavif" + bytes(8),
                 "unknown": bytes(range(200, 256))}
        for kind, data in cases.items():
            with self.subTest(kind=kind):
                self.assertEqual(d(data), kind)

    def test_name_says_jpg_content_says_pe_or_zip(self):
        m = img()
        for data, kind in ((b"MZ\x90\x00" + bytes(200), "pe"), (b"PK\x03\x04" + bytes(200), "zip")):
            with self.subTest(kind=kind):
                r = m.parse(data, name="holiday.JPG")
                self.assertEqual(r["detected"], kind)
                self.assertEqual(r["name_check"], {"name_says": "jpeg", "content_says": kind})
                self.assertFalse(r["ok"])
        self.assertIsNone(m.parse(B.jpeg(), name="a.jpeg")["name_check"])
        self.assertIsNone(m.parse(B.jpeg(), name="noextension")["name_check"])


class TiffTests(unittest.TestCase):
    def test_both_byte_orders_and_all_ifds(self):
        thumb = B.jpeg(width=16, height=12, comment=None)
        for order in ("II", "MM"):
            with self.subTest(order=order):
                block = B.tiff(order=order, **B.EXIF_FULL, thumbnail=thumb)
                r = img().tiff.parse(block)
                self.assertTrue(r["ok"], r["warnings"])
                self.assertEqual(set(r["ifds"]), {"IFD0", "EXIF", "GPS", "IFD1"})
                t = r["tags"]
                self.assertEqual(t["IFD0.Make"], "TestMake")
                self.assertEqual(t["IFD0.Model"], "TestModel 1")
                self.assertEqual(t["EXIF.DateTimeOriginal"], "2026:12:01 09:59:58")
                self.assertEqual(t["EXIF.OffsetTimeOriginal"], "+05:00")
                self.assertEqual(t["EXIF.PixelXDimension"], [64])
                self.assertEqual(t["GPS.GPSLatitude"], [[31, 1], [30, 1], [0, 1]])
                self.assertEqual(img().tiff.gps_degrees(t["GPS.GPSLatitude"], t["GPS.GPSLatitudeRef"]), 31.5)
                self.assertTrue(r["thumbnail"]["inside"])
                self.assertEqual(r["incomplete_steps"], [])

    def test_ifd_loops_are_reported_not_followed(self):
        for loop in ("ifd1_next", "interop_to_ifd0"):
            with self.subTest(loop=loop):
                block = B.tiff(**dict(B.EXIF_FULL, ifd1=[(0x0100, 3, [1])]), loop=loop)
                start = time.monotonic()
                r = img().tiff.parse(block)
                self.assertLess(time.monotonic() - start, 2)
                self.assertTrue(any("loop" in w for w in r["warnings"]), r["warnings"])
                self.assertEqual(r["tags"]["IFD0.Make"], "TestMake")

    def test_huge_entry_count_and_value_outside(self):
        r = img().tiff.parse(B.tiff(huge_count=True))
        self.assertTrue(any("declares 65535 entries" in w for w in r["warnings"]), r["warnings"])
        self.assertFalse(r["ifds"]["IFD0"]["complete"])
        r = img().tiff.parse(B.tiff(outside_value=True))
        self.assertTrue(any("outside the block" in w for w in r["warnings"]), r["warnings"])
        ent = [e for e in r["ifds"]["IFD0"]["entries"] if e["tag"] == "ImageDescription"][0]
        self.assertIsNone(ent["value"])

    def test_limits_exist(self):
        t = img().tiff
        self.assertLessEqual(t.MAX_ENTRIES, 1000)
        self.assertLessEqual(t.MAX_DEPTH, 8)
        self.assertLessEqual(t.MAX_IFDS, 64)

    def test_bad_headers(self):
        for data in (b"", b"II", b"XX*\x00\x08\x00\x00\x00", b"II+\x00\x08\x00\x00\x00", b"II*\x00\xff\xff\xff\x7f"):
            with self.subTest(data=data):
                r = img().tiff.parse(data)
                self.assertFalse(r["ok"])


class JpegTests(unittest.TestCase):
    def test_full_walk(self):
        x = '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF><rdf:Description xmp:CreatorTool="TestTool 2"/>' \
            '</rdf:RDF></x:xmpmeta>'
        data = B.jpeg(exif=B.tiff(**B.EXIF_FULL, thumbnail=B.jpeg(width=16, height=12, comment=None)), xmp=x,
                      jumbf=b"JP\x00\x00jumbc2pa.manifest", appended=b"MZ\x90\x00" + bytes(100))
        r = img().parse(data, name="x.jpg")
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["width"], r["height"]), (64, 48))
        self.assertEqual(r["frame"], "baseline")
        self.assertFalse(r["progressive"])
        self.assertEqual(r["jfif"]["version"], "1.01")
        self.assertEqual(len(r["exif"]), 1)
        self.assertEqual(r["exif"][0]["tags"]["IFD0.Make"], "TestMake")
        self.assertIn("CreatorTool", r["xmp"][0]["text"])
        self.assertEqual(r["comments"][0]["text"], "hand-built test picture")
        self.assertEqual(r["dqt"][0]["values"], B.IJG_LUMA)
        self.assertEqual(r["restart_interval"], 4)
        self.assertGreaterEqual(r["restart_markers"], 8)
        self.assertEqual(r["thumbnail"]["width"], 16)
        self.assertEqual(r["c2pa"][0]["labels"], ["c2pa.manifest"])
        self.assertEqual(r["appended"]["type"], "pe")
        self.assertEqual(r["appended"]["category"], "executable")
        self.assertEqual(r["appended"]["size"], 104)

    def test_progressive_and_second_soi(self):
        r = img().parse(B.jpeg(progressive=True))
        self.assertTrue(r["progressive"])
        self.assertEqual(r["frame"], "progressive")
        data = B.jpeg()
        r = img().parse(data[:-2] + b"\xff\xd8" + data[2:])
        self.assertGreaterEqual(r["soi_count"], 2)

    def test_two_gb_claimed_segment_length_is_impossible(self):
        data = B.jpeg()
        bad = data[:2] + b"\xff\xe1\xff\xff" + b"Exif\x00\x00II*\x00"
        r = img().parse(bad)
        self.assertFalse(r["ok"])
        self.assertTrue(r["incomplete_steps"])


class PngTests(unittest.TestCase):
    def test_full_walk(self):
        data = B.png(texts=[("Software", "TestPaint 3")], ztexts=[("Comment", "zipped words")],
                     itexts=[("parameters", "a cat, steps: 20")], exif=B.tiff(**B.EXIF_FULL),
                     time=(2026, 12, 1, 10, 0, 0), appended=b"PK\x03\x04" + bytes(40))
        r = img().parse(data, name="x.png")
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["width"], r["height"]), (32, 16))
        self.assertEqual(r["crc_errors"], [])
        self.assertEqual(r["order_problems"], [])
        self.assertEqual({t["keyword"]: t["text"] for t in r["texts"]},
                         {"Software": "TestPaint 3", "Comment": "zipped words", "parameters": "a cat, steps: 20"})
        self.assertEqual(r["time"], "2026-12-01T10:00:00")
        self.assertEqual(r["exif"][0]["tags"]["IFD0.Make"], "TestMake")
        self.assertEqual(r["appended"]["type"], "zip")

    def test_bad_crc_and_order(self):
        r = img().parse(B.png(bad_crc=True, plte_after_idat=True, extra=[(b"zzZz", b"x")]))
        self.assertEqual([c["chunk"] for c in r["crc_errors"]], ["IDAT"])
        self.assertTrue(any("PLTE after IDAT" in p for p in r["order_problems"]))
        self.assertEqual(r["unknown_chunks"][0]["chunk"], "zzZz")

    def test_two_gb_claimed_chunk(self):
        data = B.png()
        bad = data[:33] + B.chunk(b"tEXt", b"k\x00v", length=0x7FFFFFF0) + data[33:]
        start = time.monotonic()
        r = img().parse(bad)
        self.assertLess(time.monotonic() - start, 2)
        self.assertFalse(r["ok"])
        self.assertTrue(any("claims" in w for w in r["warnings"]), r["warnings"])

    def test_zip_bomb_text_is_capped(self):
        import zlib
        bomb = zlib.compress(b"A" * (20 * 1024 * 1024))
        data = B.png(extra=[(b"zTXt", b"k\x00\x00" + bomb)])
        r = img().parse(data)
        self.assertTrue(r["texts"][0]["truncated"])
        self.assertLessEqual(len(r["texts"][0]["text"]), img().common.MAX_TEXT)


class OtherFormatTests(unittest.TestCase):
    def test_gif_bmp_webp(self):
        m = img()
        r = m.parse(B.gif(comment=b"gif words", appended=b"#!/bin/sh\n"))
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["width"], r["height"]), (10, 8))
        self.assertEqual(r["comments"][0]["text"], "gif words")
        self.assertEqual(r["appended"]["category"], "script")
        r = m.parse(B.bmp(appended=b"MZ" + bytes(80)))
        self.assertEqual((r["width"], r["height"]), (4, 2))
        self.assertEqual(r["appended"]["type"], "pe")
        r = m.parse(B.webp(exif=B.tiff(), xmp="<x:xmpmeta>w</x:xmpmeta>", appended=b"junkjunk"))
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["width"], r["height"]), (20, 10))
        self.assertEqual(r["exif"][0]["tags"]["IFD0.Make"], "TestMake")
        self.assertEqual(r["appended"]["size"], 8)
        r = m.parse(B.tiff(ifd0=[(0x0100, 3, [300]), (0x0101, 3, [200]), (0x010F, 2, "T")]))
        self.assertEqual((r["width"], r["height"]), (300, 200))
        r = m.parse(bytes(4) + b"ftypheic" + bytes(40))
        self.assertIn("G38", r["error"])


class RobustnessTests(unittest.TestCase):
    SAMPLES = {"jpeg": lambda: B.jpeg(exif=B.tiff(**B.EXIF_FULL, thumbnail=B.jpeg(16, 12, comment=None))),
               "png": lambda: B.png(texts=[("a", "b")], exif=B.tiff()), "gif": lambda: B.gif(comment=b"c"),
               "bmp": B.bmp, "webp": lambda: B.webp(exif=B.tiff()), "tiff": lambda: B.tiff(**B.EXIF_FULL)}

    def test_truncated_at_every_position(self):
        m = img()
        for kind, make in self.SAMPLES.items():
            data = make()
            with self.subTest(kind=kind):
                for cut in range(len(data)):
                    r = m.parse(data[:cut])
                    self.assertIn("ok", r)

    def test_random_bytes_after_a_valid_header(self):
        m = img()
        rng = random.Random(20261212)
        heads = {"jpeg": b"\xff\xd8\xff\xe0", "png": b"\x89PNG\r\n\x1a\n", "gif": b"GIF89a", "tiff": b"II*\x00",
                 "webp": b"RIFF\x00\x01\x00\x00WEBP", "bmp": b"BM" + bytes(12) + b"\x28\x00\x00\x00"}
        for kind, head in heads.items():
            with self.subTest(kind=kind):
                for _ in range(150):
                    data = head + bytes(rng.randrange(256) for _ in range(rng.randrange(1, 400)))
                    r = m.parse(data)
                    self.assertIn("ok", r)

    def test_mutated_files(self):
        m = img()
        rng = random.Random(7)
        for kind, make in self.SAMPLES.items():
            base = bytearray(make())
            with self.subTest(kind=kind):
                for _ in range(200):
                    d = bytearray(base)
                    for _ in range(rng.randrange(1, 8)):
                        d[rng.randrange(len(d))] = rng.randrange(256)
                    m.parse(bytes(d))

    def test_time_limit_is_honest(self):
        m = img()
        data = B.jpeg(exif=B.tiff(**B.EXIF_FULL))
        r = m.parse(data, time_limit=0)
        self.assertFalse(r["ok"])
        self.assertTrue(all(s["reason"] == "time limit" for s in r["incomplete_steps"]), r["incomplete_steps"])
        self.assertEqual(r["exif"], [])

    def test_too_large_is_refused(self):
        m = img()
        with mock.patch.object(m, "MAX_FILE", 10):
            r = m.parse(B.png())
        self.assertIn("larger than", r["error"])


class OwnCodeTests(unittest.TestCase):
    def test_standard_library_only(self):
        allowed = {"__future__", "datetime", "re", "struct", "time", "zlib"}
        for path in PKG.glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    if node.level:
                        continue
                    names = [node.module]
                else:
                    continue
                for n in names:
                    with self.subTest(file=path.name, module=n):
                        self.assertIn(n.split(".")[0], allowed)

    def test_every_parser_has_a_budget(self):
        for name in ("jpeg.py", "png.py", "other.py", "tiff.py"):
            src = (PKG / name).read_text(encoding="utf-8")
            with self.subTest(file=name):
                self.assertIn("budget.check()", src)


class ReasonTests(unittest.TestCase):
    """Task 3a (real-file scan): a picture that is not ok always says why (nmap's pixel.gif had no reason)."""

    def test_damaged_gif_comment_has_a_reason(self):
        from forensicsre.engines import image
        data = bytes.fromhex("474946383961010001008000 00ffffffffffff21fe1e2121636f6d6d656e742121002c0000000001000100"
                             "0002024401003b0a".replace(" ", ""))
        r = image.parse(data, name="pixel.gif")
        self.assertFalse(r["ok"])
        self.assertTrue(r["error"], r)
        self.assertIn("GIF blocks", r["error"])


if __name__ == "__main__":
    unittest.main()
