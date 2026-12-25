"""Search inside a case, branch find-01: text, patterns that cannot freeze, hash lists, free space, places. All images are
built here byte by byte."""
import contextlib
import hashlib
import io
import json
import random
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import disk_builders  # noqa: E402
import ewf_builder  # noqa: E402
import ext4_builders  # noqa: E402
import fat_builders  # noqa: E402
import ntfs_builders  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import patterns, search  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

GONE = b"needle in the deleted file " * 20


class PatternTests(unittest.TestCase):
    def spans(self, pattern, data, **kw):
        p, out, at = patterns.Pattern(pattern, **kw), [], 0
        while (hit := p.find(data, at)) is not None:
            out.append(hit[:2])
            at = hit[1]
        return out

    def test_same_as_re_where_both_mean_the_same(self):
        r, alphabet = random.Random(3), b"ab01 .-@\n\x00\xff"
        for pattern in (r"ab", r"a+b", r"[ab]+0", r"(ab|ba)+", r"\d{2,3}", r"a.b", r"[^a]b", r"(a|b)*1", r"\w+@\w+", r"\x00\xff",
                        r"0?1", r"(?:a|0){3}", r"a\.b", r"[\d.-]+", r"\s+a"):
            # the same meaning in re: no newline or zero byte in "." and "[^...]"
            same = pattern.replace("a.b", r"a[^\n\0]b") if pattern == "a.b" else pattern.replace("[^a]", r"[^a\n\0]")
            for _ in range(60):
                data = bytes(r.choice(alphabet) for _ in range(60))
                want = [m.span() for m in re.finditer(same.encode(), data)]
                self.assertEqual(self.spans(pattern, data), want, (pattern, data))

    def test_longest_match_like_grep(self):
        self.assertEqual(self.spans("a|ab|abc", b"xabcx"), [(1, 4)])

    def test_case_and_utf16(self):
        self.assertEqual(self.spans("ab[c-d]", b"ABC abD", ignore_case=True), [(0, 3), (4, 7)])
        self.assertEqual(self.spans(r"x\d+", "zx12 é".encode("utf-16-le"), encoding="utf-16-le"), [(2, 8)])
        self.assertEqual(self.spans("é+", "aéé".encode()), [(1, 5)])

    def test_refused(self):
        for bad in ("", "a*", "(a|)", "(", "a)", "[", "[z-a]", "a{3,2}", r"\1", r"(?=a)a", "^a", "a$", r"\ba", "a**", "a+?", "a{", "*a",
                    "(a{1000}){1000}", "a{70000}", "(" * 200 + "a" + ")" * 200, "a" * 5000, "a\\", "[é]", r"\xg1"):
            with self.subTest(bad=bad[:20]), self.assertRaises(patterns.PatternRefused):
                patterns.Pattern(bad)

    def test_patterns_that_freeze_re_do_not_freeze_here(self):
        data = b"a" * 3000 + b"!"
        for evil in ("(a+)+b", "(a|a)*b", "(a|aa)+b", "(a*)*b", "([a-z]+)*b", "a?" * 40 + "a" * 40 + "b", "(.*)(.*)(.*)(.*)b"):
            with self.subTest(evil=evil):
                t = time.monotonic()
                self.assertIsNone(patterns.Pattern(evil).find(data, 0))
                self.assertLess(time.monotonic() - t, 20)

    def test_the_clock_is_asked(self):
        def stop():
            raise search.TimeUp()
        with self.assertRaises(search.TimeUp):
            patterns.Pattern(r"[\x00-\xff]+Q", check=stop).find(bytes(200_000), 0)

    def test_long_match_is_cut_and_said(self):
        self.assertEqual(patterns.Pattern("a+").find(b"a" * 5000, 0), (0, patterns.MAX_MATCH, True))


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)
        self.case = cases.new_case(self.dir / "base")

    def add(self, name, data):
        p = self.dir / name
        p.write_bytes(data)
        return self.case.evidence.add(p)["id"]

    def hits(self, **kw):
        self.result = search.run(self.case, **kw)
        return [(h["offset"], h["encoding"], h.get("path"), h.get("file_offset"), h["state"]) for h in self.result["hits"]]


class TextTests(Base):
    def test_encodings(self):
        body = b"--Geheim--" + "Geheim".encode("utf-16-le") + b"----" + "Geheim".encode("utf-16-be") + b"--geheim"
        self.add("a.bin", body)
        self.assertEqual([(o, e) for o, e, *_ in self.hits(texts=["Geheim"])], [(2, "ASCII"), (10, "UTF-16LE"), (26, "UTF-16BE")])
        self.assertEqual(len(self.hits(texts=["GEHEIM"], ignore_case=True)), 4)
        self.assertEqual(self.hits(texts=["GEHEIM"]), [])

    def test_letters_outside_ascii(self):
        self.add("a.bin", "xÄpfelx".encode() + b"|" + "Äpfel".encode("cp1252") + b"|" + "äpfel".encode())
        self.assertEqual([(o, e) for o, e, *_ in self.hits(texts=["Äpfel"])], [(1, "UTF-8"), (9, "Windows-1252")])
        self.assertEqual([o for o, *_ in self.hits(texts=["Äpfel"], ignore_case=True)], [1, 9, 15])

    def test_across_block_borders_and_no_overlap(self):
        data = bytearray(search.CHUNK * 2 + 100)
        for at in (0, search.CHUNK - 3, search.CHUNK * 2 - 1, len(data) - 6):
            data[at:at + 6] = b"needle"
        data[500:504] = b"zzzz"
        self.add("a.bin", bytes(data))
        self.assertEqual([h[0] for h in self.hits(texts=["needle"])], [0, search.CHUNK - 3, search.CHUNK * 2 - 1, len(data) - 6])
        self.assertEqual([h[0] for h in self.hits(texts=["zz"])], [500, 502])
        self.assertEqual([h[0] for h in self.hits(patterns=["ne+dle"])], [0, search.CHUNK - 3, search.CHUNK * 2 - 1, len(data) - 6])


class PlaceTests(Base):
    def fat(self):
        b = fat_builders.FatImage("16", spc=1)
        b.add_file("/LIVE.TXT", b"a needle that lives here")
        b.add_file("/FRAG.BIN", b"x" * 508 + b"needle" + b"y" * 600, fragmented=True)
        b.add_file("/GONE.TXT", GONE)
        b.delete("/GONE.TXT")
        return b.build()

    def check_fat(self, hits, base=0):
        paths = {h[2] for h in hits}
        self.assertEqual(paths, {"/LIVE.TXT", "/FRAG.BIN", next(p for p in paths if p.endswith("ONE.TXT"))})
        live = next(h for h in hits if h[2] == "/LIVE.TXT")
        self.assertEqual((live[3], live[4]), (2, "file"))
        frag = next(h for h in hits if h[2] == "/FRAG.BIN")
        self.assertEqual((frag[3], frag[4]), (508, "file, over a break between two pieces"))
        gone = [h for h in hits if h[2].endswith("ONE.TXT")]
        self.assertEqual(len(gone), 20)
        self.assertTrue(all("free space" in h[4] for h in gone))
        self.assertGreaterEqual(live[0], base)

    def test_fat_volume(self):
        self.add("fat.dd", self.fat())
        self.check_fat(self.hits(texts=["needle"]))

    def test_fat_partition_and_e01_give_the_same(self):
        vol = self.fat()
        disk = disk_builders.mbr_image([(0x06, 64, len(vol) // 512)], size_sectors=64 + len(vol) // 512 + 64)
        disk = bytearray(disk)
        disk[64 * 512:64 * 512 + len(vol)] = vol
        disk[40 * 512:40 * 512 + 6] = b"needle"
        self.add("disk.dd", bytes(disk))
        raw = self.hits(texts=["needle"])
        gap = [h for h in raw if h[0] == 40 * 512]
        self.assertIn("outside", gap[0][4])
        self.check_fat([h for h in raw if h not in gap], 64 * 512)
        case, self.case = self.case, cases.new_case(self.dir / "second", "T3C")
        paths = ewf_builder.write(self.dir, ewf_builder.build(bytes(disk)), "disk")
        self.case.evidence.add(paths[0] if isinstance(paths, list) else self.dir / "disk.E01")
        self.assertEqual(self.hits(texts=["needle"]), raw)

    def test_slack(self):
        img = bytearray(self.fat())
        at = img.index(b"a needle that lives here")
        img[at + 100:at + 106] = b"needle"
        self.add("fat.dd", bytes(img))
        h = next(h for h in self.hits(texts=["needle"]) if h[0] == at + 100)
        self.assertEqual((h[2], h[4]), ("/LIVE.TXT", "after the end of the file (slack)"))

    def test_ntfs(self):
        b = ntfs_builders.NtfsImage()
        b.add(".", is_dir=True, number=5, parent=5)
        b.add("small.txt", data=b"z" * 90 + b"needle" * 60 + b"z")
        b.add("big.bin", data=b"q" * 5000 + b"needle" + b"q" * 5000, nonresident_data=True)
        b.add("gone.txt", data=b"needle", in_use=False)
        self.add("n.dd", b.build())
        hits = self.hits(texts=["needle"])
        self.assertIn(("/big.bin", 5000, "file"), [(h[2], h[3], h[4]) for h in hits])    
        small = [h for h in hits if h[2] == "/small.txt"]
        self.assertEqual(len(small), 60)             # one of them stands over a sector end, where NTFS swaps two bytes

    def test_deleted_small_ntfs_file_is_said(self):
        b = ntfs_builders.NtfsImage()
        b.add(".", is_dir=True, number=5, parent=5)
        b.add("gone.txt", data=b"needle", in_use=False)
        self.add("n.dd", b.build())
        self.hits(texts=["needle"])
        h = self.result["hits"][0]
        self.assertEqual((h["path"], h["deleted"], h["state"]), ("/gone.txt", True, "deleted file, inside its MFT record"))

    def test_ext4(self):
        b = ext4_builders.Ext()
        b.mkdir("/d")
        b.file("/d/a.txt", b"k" * 1500 + b"needle")
        img = bytearray(b.build())
        img[-1024:-1018] = b"needle"
        self.add("e.dd", bytes(img))
        hits = self.hits(texts=["needle"])
        self.assertEqual((hits[0][2], hits[0][3], hits[0][4]), ("/d/a.txt", 1500, "file"))
        self.assertIsNone(hits[1][2])

    def test_hash_list(self):
        self.add("fat.dd", self.fat())
        frag = b"x" * 508 + b"needle" + b"y" * 600
        lst = self.dir / "list.txt"
        lst.write_text("# known files\n" + hashlib.md5(b"a needle that lives here").hexdigest().upper() + "  one\n"
                       + "file,sha1\n\"two\"," + hashlib.sha1(frag).hexdigest() + "\n" + hashlib.sha256(GONE).hexdigest()
                       + "\nnot a hash\n", encoding="utf-8")
        r = search.run(self.case, hash_lists=[lst])
        got = {(h["path"][-7:], h["algorithm"], h["line"]) for h in r["hash_hits"]}
        self.assertEqual(got, {("IVE.TXT", "MD5", 2), ("RAG.BIN", "SHA-1", 4), ("ONE.TXT", "SHA-256", 5)})
        self.assertEqual(r["hash_lists"][0]["hashes"], 3)
        self.assertEqual(r["hash_lists"][0]["lines_without_hash"], 2)

    def test_extracted_files_are_searched_and_changed_ones_named(self):
        ev = self.add("fat.dd", self.fat())
        from forensicsre.core import addons
        module, manifest = addons.load_entry(cases.ROOT, "disk")
        module.run(self.case, ev, manifest=manifest)
        r = search.run(self.case, texts=["needle"])
        copies = [h for h in r["hits"] if h["source"] == "extracted copy"]
        self.assertEqual({h["path"] for h in copies}, {"/LIVE.TXT", "/FRAG.BIN"})
        victim = next(p for p in (self.case.dir / "work").glob("*-files/*.bin") if b"lives" in p.read_bytes())
        victim.write_bytes(b"changed")
        r = search.run(self.case, texts=["needle"])
        self.assertIn(victim.name, " ".join(r["not_searched"]))
        self.assertEqual({h["path"] for h in r["hits"] if h["source"] == "extracted copy"}, {"/FRAG.BIN"})


class RecordTests(Base):
    def test_record_finding_and_wording(self):
        self.add("a.bin", b"..needle..")
        r = search.run(self.case, texts=["needle", "absent"])
        self.assertEqual([t["hits"] for t in r["terms"]], [1, 0])
        last = self.case.custody.entries()[-1]
        self.assertEqual(last["action"], "search_finished")
        self.assertTrue(self.case.custody.verify()[0])
        text = " ".join(f.title + f.detail + " ".join(f.not_checked) for f in self.case.findings.all())
        self.assertEqual(verdict_words(text), [])
        self.assertIn("not found does not mean", text.lower())
        self.assertIn("compressed", text)

    def test_changed_evidence_is_refused(self):
        self.add("a.bin", b"..needle..")
        (self.dir / "a.bin").write_bytes(b"..nEEdle..")
        with self.assertRaises(ValueError):
            search.run(self.case, texts=["needle"])
        self.assertEqual(self.case.custody.entries()[-1]["action"], "search_refused")

    def test_time_limit_is_said(self):
        self.add("a.bin", bytes(5_000_000) + b"needle")
        r = search.run(self.case, texts=["needle"], max_seconds=0)
        self.assertFalse(r["complete"])
        self.assertIn("time limit", " ".join(r["not_searched"]))

    def test_a_slow_pattern_ends_at_the_time_limit(self):
        self.add("a.bin", b"a" * 3_000_000)
        for evil in ("(a+)+b", "(a?a?a?a?a?a?)*(.*)(.*)b"):
            t = time.monotonic()
            r = search.run(self.case, patterns=[evil], max_seconds=2)
            self.assertLess(time.monotonic() - t, 15)
            self.assertFalse(r["complete"])

    def test_cli(self):
        self.add("a.bin", b"..needle 555-1234..")
        out = io.StringIO()
        base = ["--root", str(self.case.root), "search", "--case", self.case.case_id]
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            codes = [cli.main(base + ["--text", "needle", "--pattern", r"\d{3}-\d{4}"]), cli.main(base + ["--pattern", "(a"]),
                     cli.main(base)]
        self.assertEqual(codes, [0, 2, 2], out.getvalue())
        self.assertIn("555-1234", out.getvalue())
        work = self.case.dir / "work"
        self.assertEqual(json.loads((work / "search-001.json").read_text(encoding="utf-8"))["terms"][0]["hits"], 1)
        self.assertIn("555-1234", (work / "search-001.csv").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
