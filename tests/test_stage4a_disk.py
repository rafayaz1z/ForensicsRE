"""Stage 4a: read-only disk image reader, MBR and GPT partition tables, and the Disk images add-on.

The reader opens images with "rb" only, refuses live devices, checks every read against the image size and stops at
a read budget and a time budget. The MBR parser follows the extended chain with loop detection and a depth limit;
the GPT parser checks both CRCs and compares the backup with the primary. Hostile images (loops, 2^32 claimed
entries, random bytes, truncation at every position) never crash. Findings carry confidence, "not checked" and tags;
the module's wording never uses verdict words. `run.py analyze --addon disk` works like the other add-ons.
"""
import contextlib
import io
import os
import random
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import disk_builders as D  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import addons  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
EXTRA_WORDS = ("fake", "forged", "authentic", "genuine", "tampered", "real", "safe", "clean", "malicious", "proof")


def disk():
    from forensicsre.engines import disk as d
    return d


def analyze(data, **kw):
    d = disk()
    with d.ImageReader(data=data, **kw) as r:
        return d.analyze_image(r)


def indicators(data, **kw):
    from forensicsre.engines.disk import checks
    res = analyze(data, **kw)
    return res, checks.checks(res)


def ids(found):
    return sorted({i["id"] for i in found["indicators"]})


def module_words(text):
    cleaned = re.sub(r"not proof", " ", text, flags=re.IGNORECASE)
    found = set(verdict_words(cleaned))
    found |= {w for w in EXTRA_WORDS if re.search(rf"\b{w}\b", cleaned, re.IGNORECASE)}
    return sorted(found)


class ReaderTests(unittest.TestCase):
    def test_device_paths_refused(self):
        d = disk()
        for p in ("/dev/sda", "/dev/disk/by-id/x", "/dev/nvme0n1p1", "\\\\.\\PhysicalDrive0", "\\\\.\\C:",
                  "\\\\?\\Volume{01234567-0000-0000-0000-000000000000}\\", "//./PhysicalDrive1", "/proc/kcore",
                  "\\\\?\\GLOBALROOT\\Device\\Harddisk0\\Partition0"):
            with self.subTest(path=p):
                self.assertIsNotNone(d.device_problem(p))
                with self.assertRaises(d.DeviceRefused) as cm:
                    d.ImageReader(p)
                self.assertIn("Stage 5", str(cm.exception))
                self.assertIn("copy", str(cm.exception))

    def test_regular_file_accepted_and_opened_read_only(self):
        d = disk()
        tmp = Path(tempfile.mkdtemp())
        try:
            img = tmp / "disk.dd"
            img.write_bytes(D.mbr_image([(0x83, 2048, 1024)]))
            before = img.read_bytes()
            mtime = os.stat(img).st_mtime_ns
            with d.ImageReader(img) as r:
                self.assertEqual(r._handle.mode, "rb")
                res = d.analyze_image(r)
            self.assertEqual(res["scheme"], "MBR")
            self.assertEqual(img.read_bytes(), before)
            self.assertEqual(os.stat(img).st_mtime_ns, mtime)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_reader_source_never_writes(self):
        src = (ROOT / "forensicsre" / "engines" / "disk" / "reader.py").read_text(encoding="utf-8")
        opens = re.findall(r"open\(([^)]*)\)", src)
        self.assertEqual(len([o for o in opens if "rb" in o]), 1, opens)
        self.assertFalse([o for o in opens if re.search(r"['\"][wax+]|r\+", o)])
        for word in (".write(", ".truncate(", ".flush(", "os.remove", "unlink("):
            self.assertNotIn(word, src)

    def test_bounds_and_budgets(self):
        d = disk()
        from forensicsre.engines.disk import reader as rd
        with d.ImageReader(data=bytes(1024)) as r:
            self.assertEqual(r.read(1000, 24), bytes(24))
            with self.assertRaises(rd.Damaged):
                r.read(1000, 25)
            with self.assertRaises(rd.Damaged):
                r.read(-1, 2)
        with d.ImageReader(data=bytes(4096), read_budget=1024) as r:
            r.read(0, 1024)
            with self.assertRaises(rd.ReadLimit):
                r.read(0, 1)

    def test_time_budget_is_an_incomplete_step(self):
        res = analyze(D.gpt_image([(D.LINUX, 100, 200, "a")]), seconds=-1)
        self.assertFalse(res["ok"])
        self.assertTrue(res["incomplete_steps"])
        self.assertEqual(res["incomplete_steps"][0]["reason"], "time limit")
        self.assertEqual(res["partitions"], [])

    def test_read_budget_is_an_incomplete_step(self):
        res = analyze(D.gpt_image([(D.LINUX, 100, 200, "a")]), read_budget=2048)
        self.assertFalse(res["ok"])
        self.assertIn("read limit", [s["reason"] for s in res["incomplete_steps"]])


class MBRTests(unittest.TestCase):
    def test_two_partitions_and_gaps(self):
        res, found = indicators(D.mbr_image([(0x0C, 2048, 4096, 0x80), (0x83, 8192, 4096)], size_sectors=20480))
        self.assertEqual(res["scheme"], "MBR")
        self.assertEqual([(p["start"], p["end"], p["type"]) for p in res["partitions"]],
                         [(2048, 6143, "0x0C"), (8192, 12287, "0x83")])
        self.assertEqual(res["partitions"][0]["type_name"], "FAT32 (LBA)")
        self.assertTrue(res["partitions"][0]["bootable"])
        self.assertEqual([(g["start"], g["end"]) for g in res["gaps"]], [(6144, 8191), (12288, 20479)])
        self.assertEqual(ids(found), ["unallocated_gap"])
        self.assertEqual(found["attention"], "none found")
        self.assertTrue(res["ok"])

    def test_no_signature(self):
        res, found = indicators(D.mbr_image([(0x83, 2048, 100)], signature=b"\0\0"))
        self.assertEqual(res["scheme"], "none")
        self.assertEqual(res["partitions"], [])
        self.assertIn("no partition table", found["headline"])

    def test_extended_chain(self):
        ebrs = D.logical_chain(4096, [100, 200, 300])
        res, found = indicators(D.mbr_image([(0x83, 2048, 1000), (0x0F, 4096, 2000)], size_sectors=8192, ebrs=ebrs))
        logical = [p for p in res["partitions"] if p["table"] == "MBR logical"]
        self.assertEqual([(p["index"], p["start"], p["sectors"]) for p in logical],
                         [(5, 4097, 100), (6, 4198, 200), (7, 4399, 300)])
        self.assertTrue(res["mbr"]["chain"]["complete"])
        self.assertNotIn("mbr_chain_loop", ids(found))

    def test_extended_chain_loop(self):
        ebrs = {4096: [(0x83, 1, 10), (0x05, 100, 20)], 4196: [(0x83, 1, 10), (0x05, 0, 20)]}
        res, found = indicators(D.mbr_image([(0x05, 4096, 2000)], size_sectors=8192, ebrs=ebrs))
        self.assertEqual(res["mbr"]["chain"]["loop_at"], 4096)
        self.assertIn("mbr_chain_loop", ids(found))
        self.assertEqual(found["attention"], "medium")
        self.assertEqual(len([p for p in res["partitions"] if p["table"] == "MBR logical"]), 2)

    def test_self_loop(self):
        ebrs = {4096: [(0x83, 1, 10), (0x05, 0, 20)]}
        res, found = indicators(D.mbr_image([(0x05, 4096, 2000)], size_sectors=8192, ebrs=ebrs))
        self.assertIn("mbr_chain_loop", ids(found))

    def test_depth_limit(self):
        ebrs = D.logical_chain(1000, [1] * 200)
        res, found = indicators(D.mbr_image([(0x05, 1000, 500)], size_sectors=2048, ebrs=ebrs))
        self.assertTrue(res["mbr"]["chain"]["depth_limit_hit"])
        self.assertEqual(len(res["mbr"]["logical"]), 128)
        self.assertIn("mbr_chain_limit", ids(found))
        self.assertFalse(res["ok"])

    def test_ebr_outside_image(self):
        res, found = indicators(D.mbr_image([(0x05, 900000, 10)], size_sectors=100))
        self.assertIn("mbr_chain_problem", ids(found))

    def test_beyond_end_and_overlap(self):
        res, found = indicators(D.mbr_image([(0x83, 2048, 4096), (0x07, 4000, 1000), (0x83, 6000, 99999)],
                                            size_sectors=8192))
        self.assertEqual([(o["from"], o["to"]) for o in res["overlaps"]], [(4000, 4999), (6000, 6143)])
        self.assertEqual([b["index"] for b in res["beyond_end"]], [3])
        self.assertIn("partition_overlap", ids(found))
        self.assertIn("partition_beyond_end", ids(found))
        self.assertEqual(found["attention"], "medium")

    def test_invalid_status(self):
        res, found = indicators(D.mbr_image([(0x83, 2048, 100, 0x12)]))
        self.assertIn("mbr_status_invalid", ids(found))


class GPTTests(unittest.TestCase):
    PARTS = [(D.ESP, 2048, 4095, "EFI system partition"), (D.BASIC, 4096, 6143, "Basic data")]

    def test_clean_gpt(self):
        res, found = indicators(D.gpt_image(self.PARTS))
        self.assertEqual(res["scheme"], "GPT")
        self.assertTrue(res["gpt"]["primary"]["header_crc_ok"])
        self.assertTrue(res["gpt"]["entries_crc_ok"])
        self.assertTrue(res["gpt"]["backup_entries_crc_ok"])
        self.assertEqual(res["gpt"]["backup_differs"], [])
        self.assertEqual([(p["start"], p["end"], p["type_name"], p["name"]) for p in res["partitions"]],
                         [(2048, 4095, "EFI system partition", "EFI system partition"),
                          (4096, 6143, "Microsoft basic data", "Basic data")])
        self.assertEqual(res["gpt"]["primary"]["disk_guid"], D.DISK_GUID)
        self.assertEqual(ids(found), [])          # the space after 6143 is 2,015 sectors, under 1 MiB
        self.assertEqual(found["attention"], "none found")
        self.assertTrue(res["ok"])

    def test_header_crc_mismatch(self):
        res, found = indicators(D.gpt_image(self.PARTS, break_header_crc=True))
        self.assertFalse(res["gpt"]["primary"]["header_crc_ok"])
        self.assertIn("gpt_crc_mismatch", ids(found))
        self.assertEqual(found["attention"], "medium")

    def test_entries_crc_mismatch(self):
        res, found = indicators(D.gpt_image(self.PARTS, break_entries_crc=True))
        self.assertFalse(res["gpt"]["entries_crc_ok"])
        self.assertIn("gpt_crc_mismatch", ids(found))

    def test_backup_missing(self):
        res, found = indicators(D.gpt_image(self.PARTS, backup="none"))
        self.assertIn("gpt_backup_missing", ids(found))
        self.assertFalse(res["ok"])

    def test_backup_differs(self):
        res, found = indicators(D.gpt_image(self.PARTS, backup="differs",
                                            backup_guid="87654321-4321-8765-cba9-876543210fed"))
        self.assertEqual([d["field"] for d in res["gpt"]["backup_differs"]], ["disk_guid"])
        self.assertIn("gpt_backup_differs", ids(found))

    def test_backup_entries_differ(self):
        res, found = indicators(D.gpt_image(self.PARTS, backup_entries_change=True))
        fields = [d["field"] for d in res["gpt"]["backup_differs"]]
        self.assertIn("entries_crc", fields)
        self.assertIn("entry list bytes", fields)
        self.assertIn("gpt_backup_differs", ids(found))

    def test_huge_claimed_entry_count(self):
        for claim in (2 ** 32 - 1, 5000, 100000):
            with self.subTest(claim=claim):
                res, found = indicators(D.gpt_image(self.PARTS, claim_count=claim))
                self.assertFalse(res["ok"])
                self.assertIsNone(res["gpt"]["entries_crc_ok"])
                self.assertTrue(any(s["step"] == "GPT entries (primary)" for s in res["incomplete_steps"]))
                self.assertEqual(res["partitions"], [])

    def test_bad_header_size(self):
        res, _ = indicators(D.gpt_image(self.PARTS, header_size=10))
        self.assertIsNone(res["gpt"]["primary"]["header_crc_ok"])

    def test_without_protective_mbr(self):
        res, found = indicators(D.gpt_image(self.PARTS, protective=False))
        self.assertIn("gpt_without_protective_mbr", ids(found))

    def test_hybrid(self):
        res, found = indicators(D.gpt_image(self.PARTS, extra_mbr=[(0x0C, 2048, 2048)]))
        self.assertEqual(res["scheme"], "GPT (hybrid MBR)")
        self.assertIn("hybrid_mbr", ids(found))

    def test_protective_without_gpt(self):
        img = bytearray(D.gpt_image(self.PARTS))
        img[512:520] = b"NOT PART"
        res, found = indicators(bytes(img))
        self.assertIsNone(res["gpt"])
        self.assertIn("protective_mbr_without_gpt", ids(found))

    def test_overlap_and_beyond_end_and_outside_usable(self):
        parts = [(D.LINUX, 2048, 5000, "a"), (D.LINUX, 4000, 6000, "b"), (D.LINUX, 7000, 99999, "c")]
        res, found = indicators(D.gpt_image(parts))
        got = ids(found)
        for want in ("partition_overlap", "partition_beyond_end", "partition_outside_usable"):
            self.assertIn(want, got)

    def test_cut_off_image(self):
        img = D.gpt_image(self.PARTS, size_sectors=8192)[:5000 * 512]
        res, found = indicators(img)
        self.assertIn("gpt_backup_missing", ids(found))
        self.assertTrue(any("cut off" in p for p in res["gpt"]["problems"]))

    def test_names_in_utf16_kept_exactly(self):
        name = "‮x\x1b[31mاردو 中文 \U0001F600"
        res, _ = indicators(D.gpt_image([(D.LINUX, 2048, 4095, name)]))
        self.assertEqual(res["partitions"][0]["name"], name)

    def test_unknown_type_guid(self):
        res, _ = indicators(D.gpt_image([("01234567-89ab-cdef-0123-456789abcdef", 2048, 4095, "x")]))
        self.assertEqual(res["partitions"][0]["type_name"], "unknown type")


class FilesystemAndKindTests(unittest.TestCase):
    def test_volume_image(self):
        img = D.fat_boot_sector() + bytes(512 * 100)
        res, found = indicators(img)
        self.assertEqual(res["scheme"], "none (filesystem boot sector)")
        self.assertEqual(res["filesystem"]["kind"], "FAT16")
        self.assertEqual(res["partitions"], [])
        self.assertIn("volume image", found["headline"])
        self.assertEqual(disk().disk_kind(img[:1024]), "volume_image")

    def test_table_in_filesystem_boot_sector(self):
        img = D.fat_boot_sector(with_entries=[(0x83, 63, 1000)]) + bytes(512 * 2000)
        res, found = indicators(img)
        self.assertIn("table_in_filesystem_boot_sector", ids(found))

    def test_disk_kind(self):
        d = disk()
        self.assertEqual(d.disk_kind(D.mbr_image([(0x83, 2048, 100)])[:1024]), "disk_image")
        self.assertEqual(d.disk_kind(D.gpt_image([(D.LINUX, 2048, 4095, "a")])[:1024]), "disk_image")
        self.assertIsNone(d.disk_kind(bytes(1024)))
        self.assertIsNone(d.disk_kind(b"MZ" + bytes(1022)))
        self.assertIsNone(d.disk_kind(b"\x89PNG"))

    def test_rule_table_types_disk_image(self):
        from forensicsre.helper import rules
        tmp = Path(tempfile.mkdtemp())
        try:
            p = tmp / "x.bin"
            p.write_bytes(D.mbr_image([(0x83, 2048, 100)]))
            self.assertEqual(rules.content_type({"type": "unidentified", "path": str(p)}), "disk_image")
            p.write_bytes(D.fat_boot_sector() + bytes(1024))
            self.assertEqual(rules.content_type({"type": "unidentified", "path": str(p)}), "volume_image")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class HostileTests(unittest.TestCase):
    def test_truncated_at_every_position(self):
        img = D.gpt_image([(D.LINUX, 10, 20, "a"), (D.BASIC, 21, 25, "b")], size_sectors=40, count=4,
                          extra_mbr=[(0x05, 30, 5)])
        for n in range(len(img) + 1):
            res = analyze(img[:n])
            self.assertIsInstance(res, dict)

    def test_truncated_mbr_chain_every_sector(self):
        ebrs = D.logical_chain(64, [4, 4, 4])
        img = D.mbr_image([(0x83, 2, 10), (0x0F, 64, 30)], size_sectors=100, ebrs=ebrs)
        for n in range(0, len(img) + 1, 64):
            analyze(img[:n])

    def test_random_bytes(self):
        rnd = random.Random(20261213)
        from forensicsre.engines.disk import checks
        for _ in range(300):
            img = bytearray(rnd.randbytes(512 * rnd.randint(1, 40)))
            if len(img) >= 512 and rnd.random() < 0.8:
                img[510:512] = b"\x55\xaa"
            if len(img) >= 1024 and rnd.random() < 0.5:
                img[512:520] = b"EFI PART"
            res = analyze(bytes(img))
            checks.checks(res)

    def test_mutated_gpt(self):
        rnd = random.Random(7)
        from forensicsre.engines.disk import checks
        base = D.gpt_image([(D.LINUX, 40, 60, "a")], size_sectors=80, count=8, extra_mbr=[(0x05, 70, 5)])
        for _ in range(400):
            img = bytearray(base)
            for _ in range(rnd.randint(1, 12)):
                img[rnd.randrange(0, 2048)] = rnd.randrange(256)
            checks.checks(analyze(bytes(img)))

    def test_empty_and_tiny(self):
        for data in (b"", b"\x55", bytes(511)):
            res = analyze(data)
            self.assertFalse(res["ok"])
            self.assertTrue(res["error"])


class AddonTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base)

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def run_disk(self, data, name="disk.dd"):
        ev = cases.add_evidence(self.case, name, data)["id"]
        module, manifest = addons.load_entry(ROOT, "disk")
        with cases.frozen_time():
            return ev, module.run(self.case, ev, root=self.base, manifest=manifest)

    def test_manifest(self):
        items = {i["id"]: i for i in addons.list_addons(ROOT)}
        self.assertEqual(items["disk"]["status"], "partial")
        self.assertIn("disk_image", items["disk"]["suggests_for"])

    def test_full_run(self):
        img = D.gpt_image([(D.LINUX, 2048, 4095, "root"), (D.LINUX, 3000, 5000, "home")], break_entries_crc=True)
        ev, r = self.run_disk(img)
        path = Path(self.case.evidence.all()[0]["path"])
        self.assertEqual(path.read_bytes(), img)
        findings = self.case.findings.read()[0]
        summary = [f for f in findings if "summary" in f.tags]
        self.assertEqual(len(summary), 1)
        self.assertIn("attention:medium", summary[0].tags)
        self.assertIn("disk_image", summary[0].tags)
        tags = {t for f in findings for t in f.tags}
        self.assertTrue({"partition_overlap", "gpt_crc_mismatch"} <= tags)
        for f in findings:
            with self.subTest(finding=f.title[:50]):
                self.assertEqual(f.source, "disk")
                self.assertIn(f.confidence, ("low", "medium", "high"))
                self.assertTrue(f.not_checked)
                self.assertEqual(module_words(f.title + "\n" + f.detail + "\n" + "\n".join(f.not_checked)), [])
                self.assertNotIn("\n", f.title)
        work = sorted(p.name for p in (self.case.dir / "work").iterdir())
        self.assertEqual(work, ["E001-disk-001.json"])
        actions = [e["action"] for e in self.case.custody.entries()]
        self.assertEqual(actions[-2:], ["analysis_started", "analysis_finished"])
        self.assertTrue(self.case.custody.verify()[0])

    def test_changed_evidence_refused(self):
        ev = cases.add_evidence(self.case, "d.dd", D.mbr_image([(0x83, 2048, 100)]))["id"]
        Path(self.case.evidence.all()[0]["path"]).write_bytes(D.mbr_image([(0x83, 2048, 200)]))
        module, manifest = addons.load_entry(ROOT, "disk")
        with self.assertRaises(ValueError):
            module.run(self.case, ev, root=self.base, manifest=manifest)
        self.assertEqual(self.case.custody.entries()[-1]["action"], "analysis_refused")

    def test_cli_hostile_name_coded(self):
        name = "\x1b[2J‮evil\x07 اردو"
        img = D.gpt_image([(D.LINUX, 2048, 4095, name)])
        cases.add_evidence(self.case, "h.dd", img)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["--root", str(self.base), "analyze", "--case", "T3B", "--evidence", "E001",
                             "--addon", "disk"])
        text = out.getvalue()
        self.assertEqual(code, 0)
        for raw in ("\x1b", "‮", "\x07"):
            self.assertNotIn(raw, text)
        self.assertIn("[U+001B]", text)
        self.assertIn("[U+202E]", text)
        self.assertIn("GPT, 1 partition", text)

    def test_report_for_hostile_image_passes_honesty(self):
        from forensicsre.report.save import save_report
        name = "<script>alert(1)</script>‮"
        self.run_disk(D.gpt_image([(D.LINUX, 2048, 4095, name)], backup="none"))
        with cases.frozen_time():
            r = save_report(self.case, formats=("html",), recheck=True, share=False)
        self.assertEqual(r["status"], "saved", r)
        html = (self.case.dir / "reports" / "R0001" / "report.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>alert", html)
        self.assertIn("[U+202E]", html)


if __name__ == "__main__":
    unittest.main()
