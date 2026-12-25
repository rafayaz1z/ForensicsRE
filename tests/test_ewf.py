"""E01 (EWF) reader, branch img-01: segment files, chunks, checksums, stored hashes, case details, and the disk add-on
giving the same answers on an E01 as on the raw image. Damage is reported, never filled in."""
import hashlib
import json
import random
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import disk_builders as D  # noqa: E402
import ewf_builder as W  # noqa: E402
import fat_builders as F  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import addons  # noqa: E402
from forensicsre.engines import disk  # noqa: E402
from forensicsre.engines.disk import ewf, ewf_checks  # noqa: E402
from forensicsre.engines.disk.reader import Damaged  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CHUNK = 8 * 512


def sample(n=41, seed=3):
    r = random.Random(seed)
    return b"".join(r.randbytes(512) if i % 3 else bytes([i % 251]) * 512 for i in range(n))


class Folder(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name)

    def open(self, segments, **kw):
        src = ewf.EwfSource(W.write(self.dir, segments, **kw))
        self.addCleanup(src.close)
        return src


class ReadTests(Folder):
    def test_every_byte_in_every_layout(self):
        data = sample()
        for comp in ("all", "none", "mixed"):
            for per in (None, 1, 2, 5):
                for ts in (None, 2):
                    with self.subTest(comp=comp, per=per, ts=ts):
                        src = self.open(W.build(data, compress=comp, per_segment=per, table_size=ts))
                        self.assertEqual(src.size, len(data))
                        self.assertEqual(src.read(0, len(data)), data)
                        self.assertEqual(src.problems, [])
                        v = src.verify()
                        self.assertEqual((v["md5"], v["sha1"], v["sha256"]),
                                         tuple(hashlib.new(h, data).hexdigest() for h in ("md5", "sha1", "sha256")))
                        self.assertEqual(v["stored"], {"md5": "match", "sha1": "match"})
                        src.close()

    def test_old_layout_chunks_behind_the_table(self):
        data = sample(16)
        a, b = zlib.compress(data[:CHUNK]), data[CHUNK:] + W.adler(data[CHUNK:])
        seg = bytearray(W.EVF + b"\x01\x01\x00\x00\x00")
        seg += W.section(b"volume", len(seg), W.volume(2, 8, 512, 16))
        start = 76 + 24 + 8
        t = W.table([start | 0x80000000, start + len(a)], len(seg))[:-4]        # no checksum behind the entries
        seg += W.section(b"table", len(seg), t + a + b)
        seg += W.section(b"done", len(seg), b"", last=True)
        src = self.open([bytes(seg)])
        self.assertEqual((src.read(0, len(data)), src.problems), (data, []))

    def test_random_reads_match(self):
        data = sample(200)
        src = self.open(W.build(data, per_segment=7))
        r = random.Random(1)
        for _ in range(300):
            a = r.randrange(len(data))
            n = r.randrange(0, min(9000, len(data) - a) + 1)
            self.assertEqual(src.read(a, n), data[a:a + n])

    def test_image_reader_keeps_its_rules(self):
        data = sample()
        src = self.open(W.build(data))
        with disk.ImageReader(source=src, read_budget=1024) as r:
            self.assertEqual((r.size, r.sector(3)), (len(data), data[1536:2048]))
            with self.assertRaises(Damaged):
                r.read(len(data) - 10, 11)
            r.read(0, 512)
            with self.assertRaises(disk.reader.ReadLimit):
                r.read(0, 1)
        self.assertEqual(src.read(0, 4), data[:4])                 # the shared source stays open

    def test_segment_names(self):
        want = {1: "E01", 99: "E99", 100: "EAA", 101: "EAB", 125: "EAZ", 126: "EBA", 775: "EZZ", 776: "FAA"}
        for n, ext in want.items():
            self.assertEqual(ewf.segment_extension("E01", n), ext)
        self.assertEqual(ewf.segment_extension("e01", 100), "eaa")
        self.assertEqual(ewf.segment_extension("s01", 2), "s02")
        self.assertIsNone(ewf.segment_extension("E01", 10 ** 6))

    def test_more_than_99_segments(self):
        data = sample(8 * 103)
        segs = W.build(data, per_segment=1)
        self.assertEqual(len(segs), 103)
        names = [f"disk.{ewf.segment_extension('E01', n)}" for n in range(1, 104)]
        src = self.open(segs, names=names)
        self.assertEqual(src.read(0, len(data)), data)
        self.assertEqual(len(src.segments), 103)

    def test_case_details(self):
        h2 = dict(W.CASE, a="Größe 日本", m="1766397903", u="1766397904")
        info = self.open(W.build(sample(), header2=h2)).info
        d = info["details"]
        self.assertEqual((d["case_number"], d["evidence_number"], d["examiner"], d["notes"], d["description"]),
                         ("CASE-7", "ITEM-3", "Test Examiner", "note one", "Größe 日本"))
        self.assertEqual(d["acquired"], "2025-12-22T10:05:03+00:00")
        self.assertEqual((info["sectors"], info["bytes_per_sector"], info["chunk_size"]), (41, 512, CHUNK))
        d = self.open(W.build(sample())).info["details"]
        self.assertIn("no time zone", d["acquired"])
        self.assertIn("2026-12-22 10:05:03", d["acquired"])

    def test_password_hash_is_named_never_shown(self):
        src = self.open(W.build(sample(), header=dict(W.CASE, p="abc123deadbeef")))
        self.assertTrue(src.info["password_hash_stored"])
        self.assertNotIn("abc123deadbeef", json.dumps(src.info))
        self.assertFalse(self.open(W.build(sample())).info["password_hash_stored"])

    def test_acquisition_errors_listed(self):
        self.assertEqual(self.open(W.build(sample(), errors=[(5, 2), (30, 1)])).info["read_errors"], [[5, 2], [30, 1]])


class DamageTests(Folder):
    def test_missing_segment(self):
        data = sample(80)
        segs = W.build(data, per_segment=3)
        first = W.write(self.dir, segs)
        (self.dir / "disk.E02").rename(self.dir / "elsewhere.bin")
        src = ewf.EwfSource(first)
        self.addCleanup(src.close)
        self.assertEqual(src.size, len(data))
        self.assertEqual(src.read(0, 3 * CHUNK), data[:3 * CHUNK])
        for at in (3 * CHUNK, 7 * CHUNK):
            with self.assertRaises(Damaged) as cm:
                src.read(at, 1)
            self.assertIn("disk.E02", str(cm.exception))
        self.assertTrue(any("disk.E02" in p and "missing" in p for p in src.problems))
        self.assertTrue(any("disk.E03" in p for p in src.problems))
        v = src.verify()
        self.assertEqual(v["stored"], {})                  # the hash is in E04, which could not be used
        self.assertIsNone(v["md5"])
        self.assertEqual(v["unreadable"][0]["first_sector"], 24)
        self.assertEqual(v["unreadable"][0]["last_sector"], 79)

    def test_last_segment_missing_means_no_stored_hash(self):
        segs = W.build(sample(80), per_segment=5)
        src = self.open(segs[:-1])
        self.assertEqual(src.verify()["stored"], {})
        self.assertTrue(any("missing" in p for p in src.problems))

    def test_damaged_chunks(self):
        data = sample(80)
        for comp in ("all", "none"):
            with self.subTest(comp=comp):
                seg = W.build(data, compress=comp)[0]
                src = self.open([W.flip(seg, W.find(seg, b"sectors") + 76 + 40)])
                with self.assertRaises(Damaged) as cm:
                    src.read(0, 10)
                self.assertIn("chunk 1", str(cm.exception))
                self.assertEqual(src.read(CHUNK, CHUNK), data[CHUNK:2 * CHUNK])
                v = src.verify()
                self.assertEqual([(u["first_sector"], u["last_sector"]) for u in v["unreadable"]], [(0, 7)])
                self.assertEqual(v["stored"]["md5"], "not compared")
                src.close()

    def test_table2_used_when_table_is_damaged(self):
        data = sample()
        src = self.open(W.build(data, bad_table=True))
        self.assertEqual(src.read(0, len(data)), data)
        self.assertTrue(any("second copy" in p for p in src.problems))
        src = self.open(W.build(data, bad_table2=True))
        self.assertEqual(src.read(0, len(data)), data)
        self.assertTrue(any("table2" in p for p in src.problems))

    def test_both_tables_damaged_stops_placing(self):
        src = self.open(W.build(sample(), bad_table=True, bad_table2=True))
        with self.assertRaises(Damaged):
            src.read(0, 1)

    def test_stored_hash_differs(self):
        src = self.open(W.build(sample(), md5=b"\x11" * 16))
        self.assertEqual(src.verify()["stored"], {"md5": "DIFFERENT", "sha1": "match"})

    def test_no_stored_hash(self):
        self.assertEqual(self.open(W.build(sample(), hashes=False)).verify()["stored"], {})

    def test_segment_of_another_set(self):
        data = sample(80)
        src = self.open(W.build(data, per_segment=5, guids={2: b"X" * 16}))
        self.assertTrue(any("another" in p for p in src.problems))
        self.assertEqual(src.read(0, 5 * CHUNK), data[:5 * CHUNK])
        with self.assertRaises(Damaged):
            src.read(5 * CHUNK, 1)

    def test_every_truncation_and_random_damage_is_clean(self):
        data = sample(20)
        seg = W.build(data)[0]
        r = random.Random(9)
        variants = [seg[:n] for n in range(0, len(seg), 97)]
        for _ in range(250):
            b = bytearray(seg)
            for _ in range(r.randrange(1, 6)):
                b[r.randrange(8, len(b))] = r.randrange(256)
            variants.append(bytes(b))
        for v in variants:
            try:
                src = ewf.EwfSource(W.write(self.dir, [v]))
            except ewf.NotReadable:
                continue
            try:
                for at in range(0, src.size, CHUNK):
                    n = min(CHUNK, src.size - at)
                    try:
                        got = src.read(at, n)
                    except Damaged:
                        continue
                    if src.size == len(data):
                        self.assertEqual(got, data[at:at + n])     # right bytes or no bytes
                src.verify()
            finally:
                src.close()

    def test_section_loop(self):
        seg = bytearray(W.build(sample())[0])
        at = W.find(seg, b"sectors")
        seg[at + 16:at + 24] = (13).to_bytes(8, "little")
        seg[at + 72:at + 76] = W.adler(bytes(seg[at:at + 72]))
        src = self.open([bytes(seg)])
        self.assertTrue(any("section" in p for p in src.problems))


class RefusedTests(Folder):
    def refuse(self, data, name="x.E01"):
        p = self.dir / name
        p.write_bytes(data)
        with self.assertRaises(ewf.NotReadable) as cm:
            ewf.EwfSource(p)
        return str(cm.exception)

    def test_other_kinds_named(self):
        for head, word in ((b"EVF2\r\n\x81\x00", "Ex01"), (b"LEF2\r\n\x81\x00", "Lx01"), (W.LVF, "L01"),
                           (b"ADCRYPT\x00", "encrypted")):
            with self.subTest(word=word):
                self.assertIn(word, self.refuse(head + bytes(600)))
                self.assertIsNotNone(ewf.kind(head + bytes(600)))
                self.assertEqual(disk.disk_kind(head + bytes(2040)), "disk_image")

    def test_logical_files_inside_evf(self):
        self.assertIn("L01", self.refuse(W.build(sample(), media=0x0E)[0]))

    def test_second_segment_given(self):
        text = self.refuse(W.build(sample(80), per_segment=3)[1], "x.E02")
        self.assertIn("segment 2", text)
        self.assertIn("first", text)

    def test_no_volume_or_impossible_values(self):
        self.refuse(W.EVF + b"\x01\x01\x00\x00\x00")
        self.refuse(W.build(sample(), spc=8, sectors=0)[0])

    def test_raw_is_not_ewf(self):
        self.assertIsNone(ewf.kind(D.mbr_image([(0x83, 2048, 1024)])[:16]))


class AddonTests(Folder):
    def setUp(self):
        super().setUp()
        self.case = cases.new_case(self.dir / "base")

    def run_disk(self, path, **kw):
        with cases.frozen_time():
            item = self.case.evidence.add(path)
        module, manifest = addons.load_entry(ROOT, "disk")
        res = module.run(self.case, item["id"], root=self.case.root, manifest=manifest, **kw)
        rep = json.loads(Path(res["report_path"]).read_text(encoding="utf-8"))
        return res, rep, [f for f in self.case.findings.all() if f.id in res["findings"]]

    def disk_image(self):
        vol = F.sample("16").build()
        img = bytearray(D.mbr_image([(0x06, 2048, len(vol) // 512)], size_sectors=2048 + len(vol) // 512 + 4096))
        img[2048 * 512:2048 * 512 + len(vol)] = vol
        return bytes(img)

    def test_same_answers_as_raw(self):
        data = self.disk_image()
        raw = self.dir / "disk.dd"
        raw.write_bytes(data)
        _, a, fa = self.run_disk(raw, carve=True)
        _, b, fb = self.run_disk(W.write(self.dir, W.build(data, spc=64, per_segment=40)), carve=True)
        self.assertEqual(a["result"], b["result"])
        for k in ("partitions", "size"):
            self.assertTrue(b["result"][k])

        def clean(rep):
            return json.loads(json.dumps(rep).replace("E002-disk", "E001-disk"))
        for k in ("fat_volumes", "carving", "encrypted_files", "exfil_traces"):
            self.assertEqual(clean(a)[k], clean(b)[k], k)
        self.assertEqual([f.title for f in fa], [f.title for f in fb if "ewf" not in f.tags])
        c = b["container"]
        self.assertEqual(c["verify"]["stored"], {"md5": "match", "sha1": "match"})
        self.assertIsNone(a["container"])
        self.assertEqual(len(c["segments"]), len(list(self.dir.glob("disk.E*"))))
        from forensicsre.core.hashing import hash_file
        for s in c["segments"]:
            self.assertEqual(s["sha256"], hash_file(self.dir / s["name"])["sha256"])

    def test_same_answers_for_volumes_and_timeline(self):
        import ext4_builders
        import ntfs_builders
        from forensicsre.core import timeline
        for n, (key, img) in enumerate({"ntfs_volumes": ntfs_builders.sample().build(),
                                        "ext_volumes": ext4_builders.sample().build()}.items()):
            with self.subTest(key=key):
                raw = self.dir / f"v{n}.dd"
                img = img + bytes(-len(img) % 512)
                raw.write_bytes(img)
                case = self.case = cases.new_case(self.dir / f"a{n}")
                _, a, _ = self.run_disk(raw)
                ta = timeline.build(case)
                case = self.case = cases.new_case(self.dir / f"b{n}")
                _, b, _ = self.run_disk(W.write(self.dir, W.build(img, spc=16, per_segment=50), stem=f"v{n}"))
                tb = timeline.build(case)
                self.assertTrue(a[key] and a[key][0]["read"])
                self.assertEqual(a[key], b[key])
                self.assertEqual(a["result"], b["result"])
                self.assertTrue(ta["events"])
                ea, eb = ([{k: v for k, v in e.items() if k != "findings"} for e in t["events"]] for t in (ta, tb))
                self.assertEqual(ea, eb)                    # finding numbers move by one: the container finding

    def test_refused_file_in_report(self):
        from forensicsre.report import model
        p = self.dir / "x.L01"
        p.write_bytes(W.LVF + bytes(4000))
        self.run_disk(p)
        data = model.build_report_data(self.case, cases.FIXED, root=self.case.root)
        self.assertFalse(data["warnings"])

    def test_findings_wording_and_hash_mismatch(self):
        _, rep, fs = self.run_disk(W.write(self.dir, W.build(self.disk_image(), spc=64, md5=b"\x11" * 16,
                                                              errors=[(9, 1)])))
        by = {t: f for f in fs for t in f.tags}
        self.assertEqual(by["ewf_hash_mismatch"].severity, "high")
        self.assertIn("ewf_read_errors", by)
        self.assertIn("attention:high", fs[0].tags)
        for f in fs:
            if "ewf" in f.tags:
                self.assertTrue(f.not_checked)
                self.assertEqual(verdict_words(f.title + " " + f.detail), [], f.title)

    def test_missing_segment_is_a_finding_and_the_rest_is_read(self):
        data = self.disk_image()
        segs = W.build(data, spc=64, per_segment=60)
        _, rep, fs = self.run_disk(W.write(self.dir, segs[:2]))
        self.assertTrue(rep["result"]["partitions"])
        f = next(f for f in fs if "ewf_damaged" in f.tags)
        self.assertIn("disk.E03", f.detail)

    def test_changed_registered_segment_refused(self):
        first = W.write(self.dir, W.build(self.disk_image(), spc=64, per_segment=60))
        with cases.frozen_time():
            self.case.evidence.add(self.dir / "disk.E02")
        p = self.dir / "disk.E02"
        p.write_bytes(p.read_bytes() + b"x")
        with self.assertRaises(ValueError) as cm:
            self.run_disk(first)
        self.assertIn("disk.E02", str(cm.exception))
        self.assertEqual(self.case.custody.entries()[-1]["action"], "analysis_refused")

    def test_refused_kind_is_a_finding(self):
        p = self.dir / "x.Ex01"
        p.write_bytes(b"EVF2\r\n\x81\x00" + bytes(4000))
        res, rep, fs = self.run_disk(p)
        self.assertEqual(len(fs), 1)
        self.assertIn("Ex01", fs[0].title + fs[0].detail)
        self.assertIn("could-not-parse", fs[0].tags)
        self.assertIn("not read", res["summary_text"])
        self.assertTrue(self.case.custody.verify()[0])

    def test_cli_chooses_disk_by_content(self):
        first = W.write(self.dir, W.build(self.disk_image(), spc=64))
        with cases.frozen_time():
            item = self.case.evidence.add(first)
        self.assertEqual(cli.choose_addon(self.case, item["id"]), ("disk", "disk_image"))

    def test_evidence_unchanged(self):
        first = W.write(self.dir, W.build(self.disk_image(), spc=64, per_segment=60))
        before = {p.name: p.read_bytes() for p in self.dir.glob("disk.E*")}
        self.run_disk(first, carve=True)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.dir.glob("disk.E*")})


class RuleTests(unittest.TestCase):
    def test_module_never_writes(self):
        text = (ROOT / "forensicsre" / "engines" / "disk" / "ewf.py").read_text(encoding="utf-8")
        for bad in ('"wb"', '"r+b"', '"ab"', ".write(", "import pyewf"):
            self.assertNotIn(bad, text)
        self.assertTrue(ewf_checks.NOT_CHECKED)


if __name__ == "__main__":
    unittest.main()
