"""Stage 4 optional task (session 2026-12-13b): NTFS boot sector and MFT record reader
(forensicsre/engines/disk/ntfs.py) and the disk add-on's NTFS part. Read only; fixups checked; $STANDARD_INFORMATION
and $FILE_NAME times both kept and compared (an indicator, never a verdict); resident and non-resident attributes;
deleted (not in use) records; hostile images never crash; names coded in findings and reports."""
import contextlib
import io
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
import ntfs_builders as N  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import addons  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
HOSTILE = "\x1b[2J\x07‮evil<script>x"
EXTRA_WORDS = ("fake", "forged", "authentic", "genuine", "tampered", "timestomped", "real", "safe", "clean",
               "malicious", "proof")


def mod():
    from forensicsre.engines.disk import ntfs
    return ntfs


def read(img, **kw):
    from forensicsre.engines.disk import ImageReader
    with ImageReader(data=img, read_budget=kw.pop("read_budget", 1 << 30), **kw) as r:
        return mod().read_volume(r)


def rec(res, name):
    return next(r for r in res["records"] if name in (r.get("names") or []))


def module_words(text):
    cleaned = re.sub(r"not proof", " ", text, flags=re.IGNORECASE)
    found = set(verdict_words(cleaned))
    found |= {w for w in EXTRA_WORDS if re.search(rf"\b{w}\b", cleaned, re.IGNORECASE)}
    return sorted(found)


class BootTests(unittest.TestCase):
    def test_boot_fields(self):
        res = read(N.sample().build())
        b = res["bpb"]
        self.assertTrue(res["ok"], res["error"])
        self.assertEqual((b["bytes_per_sector"], b["cluster_size"], b["record_size"], b["mft_lcn"]),
                         (512, 4096, 1024, 4))
        self.assertEqual(b["serial"], "1122334455667788")

    def test_bad_boot_values(self):
        for over, word in (({"bytes_per_sector": 300}, "bytes per sector"), ({"sectors_per_cluster": 3},
                                                                              "sectors per cluster"),
                           ({"record_size": 5}, "record size"), ({"mft_lcn": 10 ** 12}, "outside the volume"),
                           ({"oem": b"NOTNTFS "}, "name field")):
            with self.subTest(over=over):
                b = N.sample()
                b.boot(**over)
                res = read(b.build())
                self.assertFalse(res["bpb"]["usable"])
                self.assertIn(word, res["error"])
                self.assertEqual(res["records"], [])

    def test_large_cluster_encoding(self):
        ntfs = mod()
        b = bytearray(N.sample().build()[:512])
        b[13] = 0xF4                       # 2^(256-244) = 4096 sectors per cluster
        self.assertEqual(ntfs.parse_boot(bytes(b))["sectors_per_cluster"], 4096)


class RecordTests(unittest.TestCase):
    def setUp(self):
        self.res = read(N.sample().build())

    def test_records_and_attributes(self):
        r = rec(self.res, "report.docx")
        self.assertTrue(r["in_use"])
        self.assertEqual(r["names"], ["report.docx", "REPORT~1.DOC"])
        self.assertEqual([a["name"] for a in r["attributes"]],
                         ["$STANDARD_INFORMATION", "$FILE_NAME", "$FILE_NAME", "$DATA"])
        big = rec(self.res, "big.bin")
        data = next(a for a in big["attributes"] if a["type"] == "0x80")
        self.assertFalse(data["resident"])
        self.assertEqual(data["size"], 10240)
        self.assertEqual(len(data["runs"]), 1)
        self.assertTrue(rec(self.res, "Documents")["is_dir"])
        ads = [a for a in rec(self.res, "notes.txt")["attributes"] if a.get("stream_name")]
        self.assertEqual(ads[0]["stream_name"], "Zone.Identifier")

    def test_mft_runs_followed_when_fragmented(self):
        b = N.NtfsImage(mft_fragmented=True)
        for i in range(40):
            b.add(f"f{i}.txt", data=b"x")
        res = read(b.build())
        self.assertEqual(len(res["mft_runs"]), 2)
        self.assertIn("f39.txt", [n for r in res["records"] for n in (r.get("names") or [])])

    def test_deleted_record(self):
        self.assertEqual([d["names"] for d in self.res["deleted"]], [["gone.txt"]])
        self.assertEqual(rec(self.res, "gone.txt")["state"], "not in use (deleted or free)")

    def test_si_fn_comparison(self):
        notes = {n["names"][0]: n["notes"] for n in self.res["time_notes"]}
        self.assertEqual(list(notes), ["stomped.exe"])
        text = " ".join(notes["stomped.exe"])
        self.assertIn("earlier than $FILE_NAME created", text)
        self.assertIn("zero fraction", text)
        r = rec(self.res, "stomped.exe")
        self.assertTrue(r["si"]["created"]["text"].startswith("2015-01-01 00:00:00"))
        self.assertTrue(r["fn"][0]["times"]["created"]["text"].startswith("2024-06-01 12:00:00"))

    def test_filetime(self):
        ntfs = mod()
        self.assertEqual(ntfs.filetime(0)["text"], "not set")
        self.assertEqual(ntfs.filetime(N.T(2024, 2, 29, 23, 59, 59, frac=1))["text"], "2024-02-29 23:59:59.0000001 UTC")
        self.assertIn("out of range", ntfs.filetime(2 ** 64 - 1)["text"])

    def test_fixup_error(self):
        b = N.sample()
        b.break_fixup(2)
        res = read(b.build())
        self.assertEqual([e["number"] for e in res["fixup_errors"]], [2])
        self.assertEqual(res["records"][2]["state"], "fixup error")
        self.assertNotIn("attributes", res["records"][2])

    def test_bad_attribute_length(self):
        for value in (0, 7, 0xFFFFFFFF, 0x10000):
            with self.subTest(value=value):
                b = N.sample()
                b.bad_attr_length(1, value)
                res = read(b.build())
                self.assertTrue(any(p["number"] == 1 for p in res["record_problems"]))


class HostileTests(unittest.TestCase):
    def test_truncated_at_every_record_boundary_and_inside(self):
        img = N.sample().build()
        for n in list(range(0, 1024, 7)) + list(range(16384, 16384 + 8 * 1024 + 1, 13)):
            read(img[:n])

    def test_random_and_mutated(self):
        rnd = random.Random(1213)
        base = N.sample().build()
        from forensicsre.engines.disk import checks
        for _ in range(300):
            img = bytearray(base)
            for _ in range(rnd.randint(1, 40)):
                pos = rnd.choice((rnd.randrange(0, 512), rnd.randrange(16384, 16384 + 8 * 1024)))
                img[pos] = rnd.randrange(256)
            checks.ntfs_checks(read(bytes(img)), "test")
        for _ in range(60):
            img = bytearray(rnd.randbytes(512 * rnd.randint(1, 40)))
            img[3:11] = b"NTFS    "
            if len(img) >= 512:
                img[510:512] = b"\x55\xaa"
            checks.ntfs_checks(read(bytes(img)), "test")

    def test_runlist_limits(self):
        ntfs = mod()
        runs, why = ntfs.decode_runs(bytes([0x11, 1, 1] * 600) + b"\0", 0, 1801)
        self.assertIn("more than", why)
        runs, why = ntfs.decode_runs(bytes([0x11, 5, 0x80]) + b"\0", 0, 4)
        self.assertIn("before the start", why)
        runs, why = ntfs.decode_runs(bytes([0x19, 1]), 0, 2)
        self.assertIn("does not fit", why)

    def test_budgets(self):
        self.assertFalse(read(N.sample().build(), seconds=-1)["ok"])
        res = read(N.sample().build(), read_budget=4096)
        self.assertFalse(res["ok"])
        self.assertIn("read limit", res["error"])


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

    def test_volume_image_findings(self):
        b = N.sample()
        b.add(HOSTILE, data=b"h", in_use=False)
        b.break_fixup(3)
        r = self.run_disk(b.build())
        fs = self.case.findings.read()[0]
        tags = {t for f in fs for t in f.tags}
        self.assertTrue({"ntfs_si_fn_times", "ntfs_deleted", "ntfs_fixup_error"} <= tags)
        for f in fs:
            with self.subTest(title=f.title[:50]):
                self.assertEqual(module_words(f.title + "\n" + f.detail + "\n" + "\n".join(f.not_checked)), [])
                self.assertTrue(f.not_checked)
        self.assertIn("NTFS volume in the whole image", r["summary_text"])
        names = sorted(p.name for p in (self.case.dir / "work").iterdir())
        # since NTFS content (2026-12-14): in-use files are extracted into the -files folder
        self.assertEqual(names, ["E001-disk-001-files", "E001-disk-001-ntfs-V1.json", "E001-disk-001.json"])
        self.assertTrue(self.case.custody.verify()[0])

    def test_ntfs_partitions_in_mbr_and_gpt(self):
        vol = N.sample().build()
        n = len(vol) // 512
        mbr = bytearray(D.mbr_image([(0x07, 2048, n)], size_sectors=2048 + n + 64))
        mbr[2048 * 512:2048 * 512 + len(vol)] = vol
        self.run_disk(bytes(mbr), "m.dd")
        self.assertIn("partition MBR 1", " ".join(f.title for f in self.case.findings.read()[0]))
        self.tearDown()
        self.setUp()
        gpt = bytearray(D.gpt_image([(D.BASIC, 2048, 2047 + n, "data")], size_sectors=2048 + n + 100))
        gpt[2048 * 512:2048 * 512 + len(vol)] = vol
        r = self.run_disk(bytes(gpt), "g.dd")
        self.assertIn("NTFS volume in partition GPT 1", r["summary_text"])

    def test_hostile_names_coded_on_screen_and_in_report(self):
        b = N.sample()
        b.add(HOSTILE, data=b"h", in_use=False)
        b.add("اردو " + HOSTILE, data=b"u", si=(N.T(2010, 1, 1, frac=0),) * 4)
        cases.add_evidence(self.case, "h.img", b.build())
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["--root", str(self.base), "analyze", "--case", "T3B", "--evidence", "E001",
                             "--addon", "disk"])
            for f in self.case.findings.read()[0]:
                cli.main(["--root", str(self.base), "finding", "show", "--case", "T3B", f.id])
        text = out.getvalue()
        self.assertEqual(code, 0)
        for raw in ("\x1b", "\x07", "‮"):
            self.assertNotIn(raw, text)
        self.assertIn("[U+202E]", text)
        from forensicsre.report.save import save_report
        with cases.frozen_time():
            r = save_report(self.case, formats=("html",), recheck=True, share=False)
        self.assertEqual(r["status"], "saved", r)
        html = (self.case.dir / "reports" / "R0001" / "report.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>x", html)
        self.assertNotIn("‮", html)


if __name__ == "__main__":
    unittest.main()
