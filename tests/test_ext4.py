"""ext2/ext3/ext4 reader and the disk add-on 0.4.0 (overnight session 2026-12-14b, checkpoints E1 to E4).

Hand-built images only (tests/ext4_builders.py, written from scratch); the real mke2fs images are compared in the lab
oracle (lab/ext4_oracle.py, Ubuntu). Hostile images: truncation, an extent loop, a huge extent count, a bad group
count, an unknown INCOMPAT feature, random and mutated bytes, budgets; hostile names coded on screen and in the report.
"""
import contextlib
import io
import json
import random
import re
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import disk_builders as D  # noqa: E402
import ext4_builders as E  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import addons  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
HOSTILE = "\x1b[2J\x07‮evil<script>x"
EXTRA_WORDS = ("fake", "forged", "authentic", "genuine", "tampered", "timestomped", "real", "safe", "clean",
               "malicious", "proof", "recovered")


def mod():
    from forensicsre.engines.disk import ext4
    return ext4


def read(img, extract=False, **kw):
    from forensicsre.engines.disk import ImageReader
    store = (lambda d, n: f"f{n}") if extract else None
    with ImageReader(data=img, read_budget=kw.pop("read_budget", 1 << 30), **kw) as r:
        return mod().read_volume(r, extract_to=store)


def entry(res, path):
    return next(e for e in res["entries"] if e["path"] == path)


def sha(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


def module_words(text):
    cleaned = re.sub(r"not proof", " ", text, flags=re.IGNORECASE)
    found = set(verdict_words(cleaned))
    found |= {w for w in EXTRA_WORDS if re.search(rf"\b{w}\b", cleaned, re.IGNORECASE)}
    return sorted(found)


class ChecksumTests(unittest.TestCase):
    def test_crc32c_and_crc16_known_values(self):
        m = mod()
        self.assertEqual(m.crc32c_raw(0xFFFFFFFF, b"123456789") ^ 0xFFFFFFFF, 0xE3069283)
        self.assertEqual(m.crc16(0, b"123456789"), 0xBB3D)          # CRC-16/ARC check value


class SuperblockTests(unittest.TestCase):
    def test_fields_features_and_checksums(self):
        for bs, bit64, csum in ((1024, False, False), (2048, True, True), (4096, True, True), (4096, False, True),
                                (65536, True, True)):
            with self.subTest(bs=bs, bit64=bit64, csum=csum):
                b = E.sample(bs=bs, blocks=64 if bs >= 4096 else 256, bit64=bit64, csum=csum)
                res = read(b.build())
                sb = res["sb"]
                self.assertTrue(res["ok"], res["error"])
                self.assertEqual(sb["block_size"], bs)
                self.assertEqual(sb["desc_size"], 64 if bit64 else 32)
                self.assertEqual(("64bit" in sb["features"]), bit64)
                self.assertIn("extent", sb["features"])
                self.assertEqual(sb["kind"], "ext4")
                self.assertEqual(sb["label"], "testvol")
                self.assertEqual(sb["checksum"], "matches" if csum else "not used (metadata_csum is off)")
                if csum:
                    self.assertEqual(res["group_checksums"], {"matches": 1, "does not match": 0})
                    self.assertEqual(res["inode_checksums"]["does not match"], 0)
                    self.assertGreater(res["inode_checksums"]["matches"], 5)

    def test_superblock_checksum_does_not_match(self):
        img = bytearray(E.sample(csum=True).build())
        img[1024 + 0x34] ^= 1                                     # the mount count
        res = read(bytes(img))
        self.assertEqual(res["sb"]["checksum"], "does not match")
        self.assertTrue(res["ok"])                                 # reading goes on

    def test_group_checksums_crc32c_and_crc16(self):
        for kw in ({"csum": True}, {"gdt_csum": True}, {"gdt_csum": True, "bit64": True}):
            with self.subTest(**kw):
                b = E.sample(**kw)
                img = bytearray(b.build())
                self.assertEqual(read(bytes(img))["group_checksums"]["matches"], 1)
                img[2048 + 0x0C] ^= 0xFF                           # free block count of group 0
                res = read(bytes(img))
                self.assertEqual(res["group_checksums"]["does not match"], 1)
                self.assertEqual(res["group_mismatches"][0]["group"], 0)

    def test_inode_checksum_does_not_match(self):
        b = E.sample(csum=True)
        img = bytearray(b.build())
        img[b.inode_offset(b.paths["/one"]) + 0x10] ^= 1           # mtime of /one
        res = read(bytes(img))
        self.assertEqual(res["inode_checksums"]["does not match"], 1)
        self.assertEqual(res["inode_mismatches"][0]["path"], "/one")
        self.assertEqual(entry(res, "/one")["inode_checksum"], "does not match")

    def test_kinds_ext2_ext3(self):
        res = read(E.sample(extents=False, journal=False).build())
        self.assertEqual(res["sb"]["kind"], "ext2")
        res = read(E.sample(extents=False, journal=True).build())
        self.assertEqual(res["sb"]["kind"], "ext3")

    def test_unknown_incompat_feature_stops_without_guessing(self):
        img = bytearray(E.sample().build())
        struct.pack_into("<I", img, 1024 + 0x60, struct.unpack_from("<I", img, 1024 + 0x60)[0] | 0x40000000)
        res = read(bytes(img))
        self.assertFalse(res["ok"])
        self.assertIn("unknown bits 0x40000000", res["error"])
        self.assertEqual(res["entries"], [])
        self.assertIn("nothing is guessed", res["error"])

    def test_bad_values(self):
        cases_ = {"magic": (0x38, "<H", 0x1234, "magic"), "block size": (0x18, "<I", 9, "block size code"),
                  "inodes per group": (0x28, "<I", 0, "zero"), "inode size": (0x58, "<H", 100, "inode size")}
        for name, (off, fmt, val, text) in cases_.items():
            with self.subTest(name):
                img = bytearray(E.sample().build())
                struct.pack_into(fmt, img, 1024 + off, val)
                res = read(bytes(img))
                self.assertFalse(res["ok"])
                self.assertIn(text, res["error"])

    def test_bad_group_count(self):
        img = bytearray(E.sample().build())
        struct.pack_into("<I", img, 1024, 64 * 5000)               # inode count says 5,000 groups
        res = read(bytes(img))
        self.assertIn("group count", " ".join(res["sb"]["problems"]))
        self.assertEqual(res["groups_read"], 1)
        self.assertTrue(any(e["path"] == "/one" for e in res["entries"]))


class InodeTests(unittest.TestCase):
    def test_contents_hashes_and_types(self):
        for kw in ({}, {"extents": False}, {"bs": 4096, "blocks": 64, "bit64": True, "csum": True}):
            with self.subTest(**kw):
                res = read(E.sample(**kw).build(), extract=True)
                self.assertEqual(entry(res, "/docs/hello.txt")["sha256"], sha(b"hello world\n"))
                self.assertEqual(entry(res, "/empty")["sha256"], sha(b""))
                self.assertEqual(entry(res, "/one")["sha256"], sha(b"x"))
                self.assertEqual(entry(res, "/multi.bin")["sha256"], sha(bytes(range(256)) * 12))
                self.assertEqual(entry(res, "/docs")["type"], "folder")
                self.assertEqual(entry(res, "/link")["target"], "docs/hello.txt")
                self.assertEqual(entry(res, "/link")["link_kind"], "fast")
                self.assertEqual(entry(res, "/longlink")["target"], "d/" * 40 + "target")
                self.assertEqual(entry(res, "/longlink")["link_kind"], "slow")
                self.assertEqual(entry(res, "/docs/hard")["inode"], entry(res, "/docs/hello.txt")["inode"])
                self.assertEqual(entry(res, "/docs/hard")["links"], 2)
                self.assertEqual(entry(res, "/docs/deep/inner.txt")["sha256"], sha(b"inner"))
                self.assertEqual(entry(res, "/multi.bin")["storage"], "extents" if kw.get("extents", True)
                                 else "block map")

    def test_times_with_nanoseconds(self):
        res = read(E.sample().build())
        t = entry(res, "/one")["times"]
        self.assertEqual(t["modified"], "2023-11-14 22:13:22.000000002 UTC")
        self.assertEqual(t["created"], "2023-11-14 22:11:40.000000004 UTC")
        self.assertEqual(t["deleted"], "not set")
        res = read(E.sample(isz=128).build())
        self.assertEqual(entry(res, "/one")["times"]["modified"], "2023-11-14 22:13:22 UTC")
        self.assertNotIn("created", entry(res, "/one")["times"])

    def test_extent_index_level_and_fragments(self):
        b = E.Ext(blocks=512)
        data = bytes(random.Random(1).randrange(256) for _ in range(20 * 1024))
        b.file("/frag", data, frag=True)                           # 20 one-block extents: needs an index node
        b.file("/idx", b"abc" * 1000, index=True)
        res = read(b.build())
        self.assertEqual(entry(res, "/frag")["sha256"], sha(data))
        self.assertEqual(entry(res, "/idx")["sha256"], sha(b"abc" * 1000))
        self.assertTrue(res["ok"])

    def test_double_indirect_block_map(self):
        b = E.Ext(blocks=600, extents=False)
        data = bytes(random.Random(2).randrange(256) for _ in range(300 * 1024))   # 300 blocks: double indirect
        b.file("/big", data)
        res = read(b.build())
        self.assertEqual(entry(res, "/big")["sha256"], sha(data))
        self.assertEqual(entry(res, "/big")["storage"], "block map")

    def test_sparse_and_unwritten_read_as_zeros(self):
        b = E.Ext(blocks=128)
        b.file("/sparse", size=50 * 1024, holes={0: b"A" * 1024, 40: b"B" * 10})
        b.file("/unw", b"C" * 3072, unwritten={1})
        res = read(b.build(), extract=True)
        expect = b"A" * 1024 + bytes(39 * 1024) + b"B" * 10 + bytes(1014) + bytes(9 * 1024)
        self.assertEqual(entry(res, "/sparse")["sha256"], sha(expect))
        self.assertIn("zeros", entry(res, "/sparse")["sparse"])
        self.assertEqual(entry(res, "/unw")["sha256"], sha(b"C" * 1024 + bytes(1024) + b"C" * 1024))
        self.assertEqual(res["sparse_files"], 2)

    def test_sparse_file_in_block_map(self):
        b = E.Ext(blocks=128, extents=False)
        b.file("/sparse", size=20 * 1024, holes={15: b"Z" * 1024})
        res = read(b.build())
        self.assertEqual(entry(res, "/sparse")["sha256"], sha(bytes(15 * 1024) + b"Z" * 1024 + bytes(4 * 1024)))

    def test_inline_data(self):
        b = E.Ext(inline=True)
        b.file("/small", b"tiny", inline=True)
        b.file("/bigger", bytes(range(100)), inline=True)          # 60 bytes in the inode + 40 in system.data
        res = read(b.build())
        self.assertEqual(entry(res, "/small")["sha256"], sha(b"tiny"))
        self.assertEqual(entry(res, "/bigger")["sha256"], sha(bytes(range(100))))
        self.assertEqual(entry(res, "/bigger")["storage"], "inline")


class DirectoryTests(unittest.TestCase):
    def test_htree_folder_read_as_linear(self):
        b = E.Ext(blocks=256, ipg=128)
        b.mkdir("/h", htree=True)
        names = [f"file-{i:03d}-" + "n" * 40 for i in range(60)]
        for n in names:
            b.file(f"/h/{n}", n.encode())
        res = read(b.build())
        found = {e["path"] for e in res["entries"]}
        self.assertTrue({f"/h/{n}" for n in names} <= found)
        self.assertEqual(res["deleted"], [])
        self.assertEqual(res["problems"], [])

    def test_deleted_entries_listed_only(self):
        b = E.sample(csum=True)
        b.delete("/one")
        b.delete("/docs/deep/inner.txt")
        res = read(b.build(), extract=True)
        d = {x["name"]: x for x in res["deleted"]}
        self.assertEqual(set(d), {"one", "inner.txt"})
        self.assertEqual(d["one"]["inode_state"], "inode marked deleted")
        self.assertEqual(d["inner.txt"]["inode_state"], "inode marked deleted")
        self.assertFalse(any(x["path"].endswith("/one") for x in res["entries"]))
        self.assertFalse(any("one" in x["path"] for x in res["extracted"]))

    def test_rename_leftover_points_to_a_live_inode(self):
        b = E.sample()
        ino = b.paths["/one"]
        b.delete("/one")
        b.inodes[ino].update({"links": 1, "dtime": 0, "data": b"x", "size": 1})
        b._link("/renamed", ino, E.S_REG)
        res = read(b.build())
        d = next(x for x in res["deleted"] if x["name"] == "one")
        self.assertEqual(d["inode_state"], "inode in use (a rename or a reused inode)")

    def test_type_mismatch_and_loop(self):
        b = E.sample()
        for e in b.dirs[2]:
            if e[0] == b"one":
                e[2] = 2                                            # entry says folder, inode says file
        docs = b.paths["/docs"]
        b.dirs[docs].append([b"back", 2, 2, False])                # a second name for the root folder
        res = read(b.build())
        self.assertEqual(res["type_mismatches"][0]["path"], "/one")
        self.assertEqual(res["loops"][0]["path"], "/docs/back")

    def test_extraction_generated_names(self):
        res = read(E.sample().build(), extract=True)
        stored = [x["stored_as"] for x in res["extracted"]]
        self.assertEqual(stored, [f"f{i}" for i in range(1, len(stored) + 1)])
        self.assertEqual(len(stored), 5)                            # the hard link is stored once
        self.assertEqual(entry(res, "/docs/hard")["extracted"], entry(res, "/docs/hello.txt")["extracted"])


class HostileTests(unittest.TestCase):
    def small(self):
        b = E.Ext(blocks=48, ipg=32)
        b.file("/a", b"a" * 1500)
        b.symlink("/l", "a")
        b.mkdir("/d")
        b.file("/d/b", b"b")
        return b.build()

    def test_truncated_everywhere(self):
        img = self.small()
        cuts = list(range(0, 4096)) + list(range(4096, len(img) + 1, 64))
        for cut in cuts:
            res = read(img[:cut])
            self.assertIn("ok", res)
        self.assertFalse(read(img[:1500])["ok"])

    def test_random_and_mutated(self):
        rnd = random.Random(7)
        img = self.small()
        for _ in range(300):
            m = bytearray(img)
            for _ in range(rnd.randrange(1, 40)):
                m[rnd.randrange(1024, len(m))] = rnd.randrange(256)
            read(bytes(m), extract=True)
        for _ in range(50):
            read(bytes(rnd.randrange(256) for _ in range(8192)))

    def test_extent_loop(self):
        b = E.Ext(blocks=128)
        b.file("/loop", b"q" * 3000, index=True)
        img = bytearray(b.build())
        leaf = b.inodes[b.paths["/loop"]]["leaf_block"]
        # make the leaf an index node of depth 1 that points to itself
        struct.pack_into("<HHHHI", img, leaf * 1024, 0xF30A, 1, 84, 1, 0)
        struct.pack_into("<IIHH", img, leaf * 1024 + 12, 0, leaf, 0, 0)
        root = b.inode_offset(b.paths["/loop"]) + 0x28
        struct.pack_into("<HHHHI", img, root, 0xF30A, 1, 4, 2, 0)
        res = read(bytes(img))
        self.assertIn("not read", entry(res, "/loop")["content"])
        self.assertTrue(any("twice" in p or "depth" in p for p in res["problems"]), res["problems"])

    def test_huge_extent_count(self):
        b = E.Ext(blocks=128)
        b.file("/huge", b"h" * 2000)
        img = bytearray(b.build())
        root = b.inode_offset(b.paths["/huge"]) + 0x28
        struct.pack_into("<HH", img, root + 2, 65535, 65535)
        res = read(bytes(img))
        self.assertIn("not read", entry(res, "/huge")["content"])
        self.assertTrue(any("room for 4" in p for p in res["problems"]), res["problems"])

    def test_extent_outside_volume(self):
        b = E.Ext(blocks=128)
        b.file("/out", b"o" * 100)
        img = bytearray(b.build())
        root = b.inode_offset(b.paths["/out"]) + 0x28
        struct.pack_into("<I", img, root + 12 + 8, 10_000_000)
        res = read(bytes(img))
        self.assertIn("outside the volume", entry(res, "/out")["content"])

    def test_budgets(self):
        img = E.sample().build()
        res = read(img, read_budget=3000)
        self.assertFalse(res["ok"])
        self.assertTrue(any(s["reason"] == "read limit" for s in res["incomplete_steps"]))
        res = read(img, seconds=0)
        self.assertFalse(res["ok"])

    def test_deep_folders_limit(self):
        b = E.Ext(blocks=512, ipg=128)
        path = ""
        for i in range(40):
            path += f"/d{i}"
            b.mkdir(path)
        res = read(b.build())
        self.assertTrue(any("deeper than 32" in s["reason"] for s in res["incomplete_steps"]))


class KindTests(unittest.TestCase):
    def test_ext_volume_is_a_volume_image_for_the_chat_helper(self):
        from forensicsre.engines.disk import disk_kind
        img = E.sample().build()
        self.assertEqual(disk_kind(img[:2048]), "volume_image")
        self.assertIsNone(disk_kind(img[:1024]))
        self.assertIsNone(disk_kind(bytes(2048)))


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

    def test_manifest_version(self):
        m = json.loads((ROOT / "addons" / "disk" / "addon.json").read_text(encoding="utf-8"))
        self.assertEqual(m["version"], "0.9.0")  # 0.4.1 limit options, 0.5.0 NTFS paths, 0.6.0 NTFS content, 0.7.0 encrypted files, 0.8.0 exfiltration traces, 0.8.1 archives listed once; encrypted files
        self.assertIn("ext4", m["description"])

    def test_volume_image_findings(self):
        b = E.sample(csum=True)
        b.delete("/one")
        img = bytearray(b.build())
        img[b.inode_offset(b.paths["/multi.bin"]) + 0x10] ^= 1
        r = self.run_disk(bytes(img))
        fs = self.case.findings.read()[0]
        tags = {t for f in fs for t in f.tags}
        self.assertTrue({"ext4", "ext_deleted_entries", "ext_inode_checksum"} <= tags, tags)
        for f in fs:
            with self.subTest(title=f.title[:60]):
                self.assertEqual(module_words(f.title + "\n" + f.detail + "\n" + "\n".join(f.not_checked)), [])
                self.assertTrue(f.not_checked)
        deleted = next(f for f in fs if "ext_deleted_entries" in f.tags)
        self.assertEqual(deleted.confidence, "low")
        self.assertIn("ext4 clears", deleted.detail)
        summary = next(f for f in fs if "summary" in f.tags)
        self.assertIn("journal was not replayed", "\n".join(summary.not_checked))
        self.assertIn("ext4 volume in the whole image", r["summary_text"])
        work = self.case.dir / "work"
        names = sorted(p.name for p in work.iterdir())
        self.assertEqual(names, ["E001-disk-001-ext4-V1.json", "E001-disk-001-files", "E001-disk-001.json"])
        listing = json.loads((work / "E001-disk-001-ext4-V1.json").read_text(encoding="utf-8"))
        hello = next(e for e in listing["entries"] if e["path"] == "/docs/hello.txt")
        stored = work / hello["extracted"]
        self.assertEqual(sha(stored.read_bytes()), sha(b"hello world\n"))
        self.assertTrue(self.case.custody.verify()[0])
        fin = self.case.custody.entries()[-1]
        self.assertEqual(fin["detail"]["extracted_files"], 4)

    def test_ext_partitions_in_mbr_and_gpt(self):
        vol = E.sample().build()
        n = len(vol) // 512
        mbr = bytearray(D.mbr_image([(0x83, 2048, n)], size_sectors=2048 + n + 64))
        mbr[2048 * 512:2048 * 512 + len(vol)] = vol
        r = self.run_disk(bytes(mbr), "m.dd")
        self.assertIn("ext4 volume in partition MBR 1", r["summary_text"])
        self.tearDown()
        self.setUp()
        gpt = bytearray(D.gpt_image([(D.LINUX, 2048, 2047 + n, "root")], size_sectors=2048 + n + 100))
        gpt[2048 * 512:2048 * 512 + len(vol)] = vol
        r = self.run_disk(bytes(gpt), "g.dd")
        self.assertIn("ext4 volume in partition GPT 1", r["summary_text"])

    def test_hostile_names_coded_on_screen_and_in_report(self):
        b = E.Ext(blocks=256)
        b.file("/x", b"1", name=HOSTILE.encode("utf-8"))
        b.file("/y", b"2", name=("اردو " + HOSTILE).encode("utf-8"))
        b.file("/z", b"3", name=b"N" * 255)
        b.file("/w", b"4", name=b"bad\xff\xfe")
        b.file("/v", b"5", name="中文 😀".encode("utf-8"))
        b.file("/gone", b"6", name=("‮" + "gone").encode("utf-8"))
        b.delete("/gone")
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
            r = save_report(self.case, formats=("html", "pdf"), recheck=True, share=False)
        self.assertEqual(r["status"], "saved", r)
        html = (self.case.dir / "reports" / "R0001" / "report.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>x", html)
        self.assertNotIn("‮", html)
        listing = json.loads(next((self.case.dir / "work").glob("*-ext4-V1.json")).read_text(encoding="utf-8"))
        names = {bytes.fromhex(e["name_bytes_hex"]) for e in listing["entries"]}
        self.assertIn(b"N" * 255, names)
        self.assertIn(b"bad\xff\xfe", names)


if __name__ == "__main__":
    unittest.main()
