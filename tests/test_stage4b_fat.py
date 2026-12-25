"""Stage 4b: FAT12 / FAT16 / FAT32 reader (forensicsre/engines/disk/fat.py) and the disk add-on's FAT part.

Read only, budgets and limits, honest incomplete steps. Boot sector checks; FAT chains with loop and cross-link
detection; FAT1 against FAT2; long names with checksum; deleted entries with a low-confidence recovery guess; time
anomalies; extraction into the case work folder under generated names with SHA-256; FAT partitions inside MBR and
GPT images. Hostile images and hostile names never crash and are coded in findings, terminal and report.
"""
import contextlib
import hashlib
import io
import random
import re
import shutil
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import disk_builders as D  # noqa: E402
import fat_builders as F  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import addons  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 13, 12, 0, 0)
EXTRA_WORDS = ("fake", "forged", "authentic", "genuine", "tampered", "real", "safe", "clean", "malicious", "proof")
HOSTILE = "\x1b[2J\x07\u202eevil<script>x"


def fatmod():
    from forensicsre.engines.disk import fat
    return fat


def read(img, extract=False, **kw):
    from forensicsre.engines.disk import ImageReader
    store = {}

    def keep(data, n):
        store[n] = data
        return f"V1-{n:04d}.bin"

    with ImageReader(data=img, read_budget=kw.pop("read_budget", 1 << 30), **kw) as r:
        res = fatmod().read_volume(r, extract_to=keep if extract else None, now=NOW)
    res["_store"] = store
    return res


def by_path(res, path):
    return next(r for r in res["listing"] if r["path"] == path)


def module_words(text):
    cleaned = re.sub(r"not proof", " ", text, flags=re.IGNORECASE)
    found = set(verdict_words(cleaned))
    found |= {w for w in EXTRA_WORDS if re.search(rf"\b{w}\b", cleaned, re.IGNORECASE)}
    return sorted(found)


class BootSectorTests(unittest.TestCase):
    def test_types_by_cluster_count(self):
        for t in ("12", "16", "32"):
            with self.subTest(fat=t):
                res = read(F.sample(t).build())
                self.assertEqual(res["type"], f"FAT{t}")
                self.assertTrue(res["ok"], res["error"])
                b = res["bpb"]
                self.assertEqual((b["bytes_per_sector"], b["sectors_per_cluster"], b["fats"]), (512, 1, 2))
                self.assertEqual(b["label"], "TESTVOL")
                self.assertEqual(b["serial"], "1234-ABCD")
                self.assertEqual(res["volume_label_entry"], "TESTVOL")

    def test_bad_values_refused_not_guessed(self):
        for over, word in (({"bytes_per_sector": 500}, "bytes per sector"), ({"sectors_per_cluster": 3},
                                                                              "sectors per cluster"),
                           ({"fats": 0}, "number of FATs"), ({"reserved_sectors": 0}, "reserved sector")):
            with self.subTest(over=over):
                b = F.FatImage("12")
                b.bpb(**over)
                res = read(b.build())
                self.assertIsNone(res["type"])
                self.assertIn(word, res["error"])
                self.assertEqual(res["listing"], [])

    def test_huge_claimed_size(self):
        b = F.sample("32")
        b.bpb(total_sectors_32=0xFFFFFFFF, fat_size_32=0x00FFFFFF)
        res = read(b.build())
        self.assertFalse(res["ok"])
        self.assertTrue(res["incomplete_steps"] or res["error"])

    def test_claimed_clusters_beyond_image(self):
        b = F.sample("16")
        img = b.build()[:6000 * 512]
        res = read(img)
        self.assertTrue(any("partial copy" in w for w in res["warnings"]))

    def test_small_fat32_is_a_note_not_a_problem(self):
        # mkfs.fat -F 32 -S 4096 makes FAT32 volumes below 65,525 clusters (fat_oracle.py on Ubuntu); Linux and
        # dosfstools accept them, so the layout/count mismatch is a note and raises no attention.
        res = read(F.sample("32", total_sectors=40000).build())
        self.assertEqual(res["type"], "FAT32")
        self.assertEqual(res["bpb"]["problems"], [])
        self.assertTrue(any("cluster-count rule" in n for n in res["bpb"]["notes"]))
        from forensicsre.engines.disk import checks
        found = checks.fat_checks(res, "test")
        self.assertEqual(found["attention"], "none found")
        self.assertIn("cluster-count rule", "\n".join(found["summary_lines"]))

    def test_no_jump_is_a_problem(self):
        b = F.sample("12")
        b.bpb(jump=b"\0\0\0")
        res = read(b.build())
        self.assertTrue(any("jump" in p for p in res["bpb"]["problems"]))
        self.assertFalse(fatmod().looks_like_fat(b.build()[:512]))


class DirectoryTests(unittest.TestCase):
    def test_listing_names_sizes_and_fragments(self):
        for t in ("12", "16", "32"):
            with self.subTest(fat=t):
                res = read(F.sample(t).build())
                paths = sorted(r["path"] for r in res["listing"])
                self.assertEqual(paths, ["/DOCS", "/DOCS/Quarterly report final.docx", "/DOCS/frag.bin",
                                         "/DOCS/secret plan.txt", "/README.TXT"])
                self.assertEqual(by_path(res, "/DOCS/Quarterly report final.docx")["size"], 3000)
                self.assertTrue(by_path(res, "/DOCS/frag.bin")["fragmented"])
                self.assertFalse(by_path(res, "/README.TXT")["fragmented"])
                self.assertEqual(by_path(res, "/README.TXT")["times"]["created"], "2021-03-04 05:06:08")
                self.assertEqual(res["dirs"], 1)

    def test_long_names_in_several_scripts_and_255_chars(self):
        b = F.FatImage("16")
        names = ["اردو فائل.txt", "中文文件.bin",
                 "Русский.doc", "emoji \U0001F600.txt", "a" * 251 + ".txt",
                 HOSTILE]
        for i, n in enumerate(names):
            b.add_file("/" + n, bytes([i]) * 10)
        res = read(b.build())
        got = {r["name"] for r in res["listing"]}
        self.assertEqual(got, set(names))
        self.assertEqual(res["lfn_problems"], [])

    def test_lfn_checksum_error(self):
        b = F.FatImage("12")
        b.add_file("/A long name.txt", b"x")
        b.bad_lfn_checksum("/A long name.txt")
        res = read(b.build())
        self.assertEqual(len(res["lfn_problems"]), 1)
        self.assertEqual(res["listing"][0]["name"], "ALONGN~1.TXT")

    def test_deleted_entry_and_recovery_guess(self):
        res = read(F.sample("16").build())
        d = by_path(res, "/DOCS/secret plan.txt")
        self.assertTrue(d["deleted"])
        self.assertEqual(d["short_name"][0], "?")
        self.assertEqual(d["recovery"]["state"], "possible")
        self.assertEqual(d["recovery"]["confidence"], "low")

    def test_deleted_clusters_reused_not_possible(self):
        b = F.FatImage("12")
        b.add_file("/old.txt", b"o" * 1200)
        b.delete("/old.txt")
        img = bytearray(b.build())
        res0 = read(bytes(img))
        first = by_path(res0, "/old.txt")["first_cluster"]
        # mark the deleted file's first cluster as allocated (end of chain) in both FATs
        fat_off = 512
        o = first + first // 2
        v = int.from_bytes(img[fat_off + o:fat_off + o + 2], "little")
        v = (v & 0x000F) | (0xFFF << 4) if first & 1 else (v & 0xF000) | 0xFFF
        img[fat_off + o:fat_off + o + 2] = v.to_bytes(2, "little")
        res = read(bytes(img))
        self.assertEqual(by_path(res, "/old.txt")["recovery"]["state"], "not possible")

    def test_deleted_size_zero(self):
        b = F.FatImage("12")
        b.add_file("/EMPTY.TXT", b"")
        b.delete("/EMPTY.TXT")
        res = read(b.build())
        self.assertEqual(res["deleted"][0]["recovery"]["state"], "nothing to recover")

    def test_directory_loop(self):
        b = F.FatImage("16")
        b.add_dir("/A")
        b.add_dir("/A/B")
        img = bytearray(b.build())
        res0 = read(bytes(img))
        a_cluster = by_path(res0, "/A")["first_cluster"]
        b_cluster = by_path(res0, "/A/B")["first_cluster"]
        # put an entry for "LOOP" inside B that points back to A
        from forensicsre.engines.disk import ImageReader
        bpb = res0["bpb"]
        off = (bpb["first_data_sector"] + (b_cluster - 2)) * 512 + 64
        e = bytearray(32)
        e[0:11] = b"LOOP       "
        e[11] = 0x10
        e[26:28] = a_cluster.to_bytes(2, "little")
        img[off:off + 32] = e
        res = read(bytes(img))
        self.assertTrue(res["dir_loops"])
        self.assertTrue(res["ok"] or res["incomplete_steps"])


class ChainTests(unittest.TestCase):
    def test_loop(self):
        for t in ("12", "16", "32"):
            with self.subTest(fat=t):
                b = F.sample(t)
                b.loop("/DOCS/frag.bin")
                res = read(b.build())
                self.assertTrue(any(p["problem"].startswith("loop") for p in res["chain_problems"]))

    def test_cross_link(self):
        b = F.sample("16")
        b.crosslink("/README.TXT", "/DOCS/frag.bin")
        res = read(b.build())
        self.assertTrue(res["cross_links"])
        self.assertTrue(res["chain_problems"])

    def test_fat_copies_differ(self):
        b = F.sample("16")
        b.fat2_differs(cluster=200)
        res = read(b.build())
        self.assertEqual(res["fat_compare"]["state"], "differ")
        self.assertGreaterEqual(res["fat_compare"]["entries"], 1)
        self.assertEqual(read(F.sample("16").build())["fat_compare"]["state"], "same")

    def test_extraction_and_hashes(self):
        res = read(F.sample("32").build(), extract=True)
        ex = {x["path"]: x for x in res["extracted"]}
        self.assertEqual(set(ex), {"/README.TXT", "/DOCS/Quarterly report final.docx", "/DOCS/frag.bin"})
        data = bytes(range(256)) * 12
        n = int(ex["/DOCS/frag.bin"]["stored_as"][3:7])
        self.assertEqual(res["_store"][n], data)
        self.assertEqual(ex["/DOCS/frag.bin"]["sha256"], hashlib.sha256(data).hexdigest())

    def test_cross_linked_extraction(self):
        b = F.FatImage("16")
        b.add_file("/A.BIN", b"A" * 700)
        b.add_file("/B.BIN", b"B" * 700)
        b.crosslink("/A.BIN", "/B.BIN")
        res = read(b.build(), extract=True)
        ex = {x["path"]: x for x in res["extracted"]}
        self.assertNotIn("/A.BIN", ex)                     # its chain runs on into B's clusters
        self.assertIn("cross-link", ex["/B.BIN"]["note"])
        self.assertTrue(by_path(res, "/B.BIN")["cross_linked"])

    def test_damaged_chain_not_extracted(self):
        b = F.sample("16")
        b.loop("/DOCS/frag.bin")
        res = read(b.build(), extract=True)
        self.assertNotIn("/DOCS/frag.bin", {x["path"] for x in res["extracted"]})


class TimeTests(unittest.TestCase):
    def test_anomalies(self):
        b = F.FatImage("12")
        b.add_file("/MOD.TXT", b"x", times={"created": (2022, 1, 2, 0, 0, 0), "modified": (2021, 1, 1, 0, 0, 0)})
        b.add_file("/FUT.TXT", b"x", times={"created": (2030, 1, 1, 0, 0, 0), "modified": (2030, 1, 1, 0, 0, 0)})
        b.add_file("/BAD.TXT", b"x", times={"created": {"date": (5 << 9) | (13 << 5) | 0, "time": 0},
                                            "modified": (2021, 1, 1, 0, 0, 0)})
        b.add_file("/OK.TXT", b"x", times={"created": (2020, 1, 1, 0, 0, 0), "modified": (2020, 1, 2, 0, 0, 0)})
        res = read(b.build())
        got = {a["path"]: " ".join(a["problems"]) for a in res["time_anomalies"]}
        self.assertIn("before created", got["/MOD.TXT"])
        self.assertIn("after the analysis time", got["/FUT.TXT"])
        self.assertIn("impossible value", got["/BAD.TXT"])
        self.assertNotIn("/OK.TXT", got)

    def test_decode(self):
        fat = fatmod()
        self.assertEqual(fat.decode_dt(0, 0)["state"], "not set")
        d = fat.decode_dt(((2024 - 1980) << 9) | (2 << 5) | 29, (23 << 11) | (59 << 5) | 29)
        self.assertEqual(d["text"], "2024-02-29 23:59:58")
        self.assertEqual(fat.decode_dt(((2023 - 1980) << 9) | (2 << 5) | 29, 0)["state"], "invalid")


class HostileTests(unittest.TestCase):
    def tiny(self):
        b = F.FatImage("12", total_sectors=48, root_entries=16)
        b.add_file("/A long name.txt", b"a" * 700)
        b.add_dir("/D")
        b.add_file("/D/B.TXT", b"b" * 600)
        b.add_file("/C.TXT", b"c" * 100)
        b.delete("/C.TXT")
        return b.build()

    def test_tiny_image_reads(self):
        res = read(self.tiny())
        self.assertTrue(res["ok"], res["error"])
        self.assertEqual(len(res["listing"]), 4)

    def test_truncated_at_every_position(self):
        img = self.tiny()
        for n in list(range(0, 6144)) + list(range(6144, len(img) + 1, 37)):
            read(img[:n])

    def test_random_and_mutated(self):
        rnd = random.Random(20261213)
        base = self.tiny()
        from forensicsre.engines.disk import checks
        for _ in range(300):
            img = bytearray(base)
            for _ in range(rnd.randint(1, 30)):
                img[rnd.randrange(0, 6144)] = rnd.randrange(256)
            res = read(bytes(img))
            checks.fat_checks(res, "test")
        for _ in range(100):
            img = bytearray(rnd.randbytes(512 * rnd.randint(1, 30)))
            if len(img) >= 512:
                img[0:3] = b"\xeb\x3c\x90"
                img[510:512] = b"\x55\xaa"
            checks.fat_checks(read(bytes(img)), "test")

    def test_time_and_read_budgets(self):
        res = read(F.sample("16").build(), seconds=-1)
        self.assertFalse(res["ok"])
        res = read(F.sample("16").build(), read_budget=2048)
        self.assertFalse(res["ok"])
        self.assertIn("read limit", " ".join(s["reason"] for s in res["incomplete_steps"]))


class AddonTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base)

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def run_disk(self, data, name="vol.img"):
        cases.add_evidence(self.case, name, data)
        module, manifest = addons.load_entry(ROOT, "disk")
        with cases.frozen_time():
            return module.run(self.case, "E001", root=self.base, manifest=manifest)

    def findings(self):
        return self.case.findings.read()[0]

    def test_volume_image(self):
        b = F.sample("16")
        b.loop("/DOCS/frag.bin")
        b.add_file("/" + HOSTILE, b"h")
        img = b.build()
        r = self.run_disk(img)
        self.assertEqual(Path(self.case.evidence.all()[0]["path"]).read_bytes(), img)
        tags = {t for f in self.findings() for t in f.tags}
        self.assertTrue({"fat_deleted", "fat_chain_loop", "fat_extracted"} <= tags)
        summary = next(f for f in self.findings() if "summary" in f.tags)
        self.assertIn("attention:medium", summary.tags)
        for f in self.findings():
            with self.subTest(title=f.title[:50]):
                self.assertEqual(module_words(f.title + "\n" + f.detail + "\n" + "\n".join(f.not_checked)), [])
                self.assertTrue(f.not_checked)
                self.assertNotIn("\n", f.title)
        work = self.case.dir / "work"
        names = sorted(p.name for p in work.iterdir())
        self.assertEqual(names, ["E001-disk-001-fat-V1.json", "E001-disk-001-files", "E001-disk-001.json"])
        for p in (work / "E001-disk-001-files").iterdir():
            self.assertRegex(p.name, r"^V1-[0-9]{4}\.bin$")
        entry = self.case.custody.entries()[-1]
        self.assertEqual(entry["action"], "analysis_finished")
        self.assertEqual(entry["detail"]["extracted_files"], 3)      # frag.bin loops: not extracted
        self.assertTrue(self.case.custody.verify()[0])
        self.assertIn("FAT16", r["summary_text"])

    def test_fat_partitions_in_mbr_and_gpt(self):
        vol = F.sample("12").build()
        n = len(vol) // 512
        mbr = bytearray(D.mbr_image([(0x06, 2048, n), (0x83, 2048 + n, 100)], size_sectors=2048 + n + 200))
        mbr[2048 * 512:2048 * 512 + len(vol)] = vol
        self.run_disk(bytes(mbr), "mbr.dd")
        self.assertIn("partition MBR 1", " ".join(f.title for f in self.findings()))
        self.tearDown()
        self.setUp()
        gpt = bytearray(D.gpt_image([(D.BASIC, 2048, 2047 + n, "data")], size_sectors=2048 + n + 100))
        gpt[2048 * 512:2048 * 512 + len(vol)] = vol
        self.run_disk(bytes(gpt), "gpt.dd")
        self.assertIn("partition GPT 1", " ".join(f.title for f in self.findings()))

    def test_gpt_basic_data_without_fat_is_not_read(self):
        self.run_disk(D.gpt_image([(D.BASIC, 2048, 4095, "data")]), "g.dd")
        summary = next(f for f in self.findings() if "summary" in f.tags)
        self.assertIn("does not start with a FAT or NTFS boot sector", summary.detail)

    def test_cli_and_report_code_hostile_names(self):
        b = F.sample("16")
        b.add_file("/" + HOSTILE, b"h")
        b.add_file("/" + "ا" * 255, b"u")
        b.add_file("/gone " + HOSTILE, b"g")
        b.delete("/gone " + HOSTILE)
        cases.add_evidence(self.case, "h.img", b.build())
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["--root", str(self.base), "analyze", "--case", "T3B", "--evidence", "E001",
                             "--addon", "disk"])
            cli.main(["--root", str(self.base), "finding", "list", "--case", "T3B"])
            for f in self.findings():
                cli.main(["--root", str(self.base), "finding", "show", "--case", "T3B", f.id])
        text = out.getvalue()
        self.assertEqual(code, 0)
        for raw in ("\x1b", "\x07", "‮"):
            self.assertNotIn(raw, text)
        self.assertIn("[U+202E]", text)
        from forensicsre.report.save import save_report
        with cases.frozen_time():
            r = save_report(self.case, formats=("html", "pdf"), recheck=True, share=False)
        self.assertEqual(r["status"], "saved", r)
        html = (self.case.dir / "reports" / "R0001" / "report.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>x", html)
        self.assertNotIn("‮", html)
        self.assertIn("[U+202E]", html)


if __name__ == "__main__":
    unittest.main()
