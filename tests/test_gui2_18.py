"""GUI v2 round 3, item 3b (branch gui2-18): deleted file recovery on the demo images, end to end, compared file by
file with Sleuth Kit (icat -r, docs/oracle/recover-2026-12-23/*-tsk.json, made in the lab VM) and with the planted
ground truth. Needs scenario1.img / scenario2.img (2 GiB each, lab only) in lab/out/scen/ or lab/demo/ with the
SHA-256 of lab/demo/images.sha256; skipped when they are not there. Plus a unit test of the rename note."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fat_builders as F  # noqa: E402
from gui2test import V2Case, run_cli  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
ORACLE = REPO / "docs" / "oracle" / "recover-2026-12-23"
IMAGES = {"scenario1.img": "3a3323bcce89948d57c21da08a2e307d712d68cf2cc972374b5b2d4751b8c761",
          "scenario2.img": "5a898ec90439cb970f60054b6135337297fbb82d0c6c585b03113a46115592b3"}
# (file system of the listing, tried, recovered, same SHA-256 as Sleuth Kit), and planted recovered per volume
EXPECT = {"scenario1.img": ({"fat": (12, 8, 8), "ntfs": (2, 2, 2)}, {"V1": (2, 2), "V2": (10, 8)}),
          "scenario2.img": ({"fat": (1, 1, 1)}, {"V1": (60, 0), "V2": (1, 1)})}


def find_image(name):
    for d in (REPO / "lab" / "out" / "scen", REPO / "lab" / "demo"):
        p = d / name
        if p.is_file() and p.stat().st_size == 2 ** 31:
            return p
    return None


def sha_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while chunk := f.read(8 << 20):
            h.update(chunk)
    return h.hexdigest()


class RenameNote(V2Case):
    def test_rename_leftover_names_the_live_file(self):
        b = F.FatImage("16")
        b.add_dir("/D")
        b.add_file("/D/old name.txt", b"R" * 700)
        b.delete("/D/old name.txt")
        img = bytearray(b.build())
        # a live entry for the same clusters (as a rename leaves it): copy the deleted short entry, live again
        i = img.find(b"\xe5" + b"LDNAM~1TXT"[0:10])
        self.assertGreater(i, 0)
        entry = bytes(img[i:i + 32])
        free = next(o for o in range(i + 32, len(img), 32) if img[o:o + 32] == bytes(32))   # a free slot after it
        img[free:free + 32] = b"NEWNAME TXT" + entry[11:]
        first = int.from_bytes(entry[26:28], "little")
        bps, res, nfats, fsz = (int.from_bytes(img[11:13], "little"), int.from_bytes(img[14:16], "little"), img[16],
                                int.from_bytes(img[22:24], "little"))
        for k in range(nfats):
            o = (res + k * fsz) * bps + first * 2
            img[o:o + 2] = b"\xff\xff"
        p = self.tmp / "renamed.img"
        p.write_bytes(bytes(img))
        run_cli(self.root, "init", "--case-id", "RN-1", "--examiner", "T", "--title", "Rename", "--authorized")
        run_cli(self.root, "evidence", "add", str(p), "--case", "RN-1")
        self.assertEqual(run_cli(self.root, "analyze", "--case", "RN-1", "--evidence", "E001")[0], 0)
        code, out = run_cli(self.root, "recover", "--case", "RN-1", "--evidence", "E001", "--all")
        self.assertEqual(code, 0, out)
        self.assertIn("0 of 1 recovered", out)
        self.assertIn("starts the live file /D/NEWNAME.TXT", out)


class DemoImages(V2Case):
    def run_image(self, name):
        img = find_image(name)
        if img is None:
            self.skipTest(f"{name} (lab only, 2 GiB) is not in lab/out/scen/ or lab/demo/")
        if sha_file(img) != IMAGES[name]:
            self.skipTest(f"{img} is not the image of docs/oracle/recover-2026-12-23")
        cid = "E2E-" + name[8]
        run_cli(self.root, "init", "--case-id", cid, "--examiner", "T", "--title", name, "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", cid)
        self.assertEqual(run_cli(self.root, "analyze", "--case", cid, "--evidence", "E001", "--addon", "disk",
                                 "--max-read-mib", "8192", "--max-seconds", "1800", "--ntfs-records", "100000")[0], 0)
        code, out = run_cli(self.root, "recover", "--case", cid, "--evidence", "E001", "--all")
        self.assertEqual(code, 0, out)
        work = self.root / "cases" / cid / "work"
        ours = json.loads((work / "E001-recover-001.json").read_text(encoding="utf-8"))
        tsk = json.loads((ORACLE / name.replace(".img", "-tsk.json")).read_text(encoding="utf-8"))
        truth = json.loads((ORACLE / name.replace(".img", "-truth-deleted.json")).read_text(encoding="utf-8"))
        tsk_by = {(i["volume_start"], i["path"].lower().replace("?", "_")): i for i in tsk["items"] if i["deleted"]}
        want, planted_want = EXPECT[name]
        got = {}
        for r in ours["results"]:
            fs = r["listing"].split("-")[3]
            base = json.loads((work / r["listing"]).read_text(encoding="utf-8"))["base"]
            t = tsk_by.get((base, r["path"].lower().replace("?", "_")))
            row = got.setdefault(fs, [0, 0, 0])
            row[0] += 1
            if r.get("stored_as"):
                row[1] += 1
                data = (work / r["stored_as"]).read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(), r["sha256"])
                self.assertIsNotNone(t, r["path"])
                self.assertEqual(t["sha256"], r["sha256"], r["path"])        # never different from Sleuth Kit
                row[2] += 1
        self.assertEqual({k: tuple(v) for k, v in got.items()}, want)
        recovered = {r["sha256"] for r in ours["results"] if r.get("stored_as")}
        for vol, (n, hit) in planted_want.items():
            items = [i for i in truth["items"] if i["volume"] == vol]
            self.assertEqual(len(items), n, vol)
            self.assertEqual(sum(i["sha256"] in recovered for i in items), hit, vol)
        self.assertEqual(sha_file(img), IMAGES[name])                          # the evidence was only read

    def test_scenario1(self):
        self.run_image("scenario1.img")

    def test_scenario2(self):
        self.run_image("scenario2.img")


if __name__ == "__main__":
    unittest.main()
