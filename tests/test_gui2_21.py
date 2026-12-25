"""GUI v2 round 3, item 5 (branch gui2-21): every live file in the tree can be opened in Hex, Text and Strings. A live
file the analysis did not save (its limits: 500 files / 64 MiB per volume) gets an Extract button that reads it from
the evidence into the case work folder with its SHA-256 and a file_extracted custody entry; then the tabs read that
copy and it can be exported. run.py extract and the GUI use the same code (core/extract.py)."""
import hashlib
import json
import sys
from pathlib import Path
from unittest import mock
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ext4_builders as XB  # noqa: E402
import ntfs_builders as NB  # noqa: E402
from gui2test import A_TXT, B_BIN, V2Case, custody_actions, demo_image, run_cli  # noqa: E402

from forensicsre.core import extract as XS  # noqa: E402
from forensicsre.engines.disk import ext4, fat, ntfs  # noqa: E402

sha = lambda b: hashlib.sha256(b).hexdigest()   # noqa: E731
LISTING = "E001-disk-001-fat-V1.json"


class Extract(V2Case):
    def make(self, cid, img_bytes, patch):
        img = self.tmp / f"{cid}.img"
        img.write_bytes(img_bytes)
        run_cli(self.root, "init", "--case-id", cid, "--examiner", "T", "--title", "Extract", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", cid)
        with mock.patch.object(*patch):
            self.assertEqual(run_cli(self.root, "analyze", "--case", cid, "--evidence", "E001")[0], 0)
        return img

    def view(self, cid, node):
        status, d = self.v2_json(f"c/{cid}/api/view?node={quote(node)}")
        self.assertEqual(status, 200, d)
        return d

    def detail(self, cid, row, tab="meta"):
        return self.v2_json(f"c/{cid}/api/detail?row={quote(row)}&tab={tab}")

    def unsaved(self, cid, listing):
        lst = json.loads((self.root / "cases" / cid / "work" / listing).read_text(encoding="utf-8"))
        rows = lst.get("entries") or lst.get("records")
        return [r for r in rows if not r.get("deleted") and r.get("in_use", True) and not r.get("is_dir")
                and r.get("type", "file") == "file" and not XS.stored(r.get("extracted"))
                and r.get("content") != "no unnamed $DATA stream" and (r.get("path") or r.get("names"))]

    def test_fat_unsaved_live_file_extract_in_gui(self):
        img = self.make("XT-1", demo_image(), (fat, "MAX_EXTRACT_FILES", 1))
        img_sha = sha(img.read_bytes())
        (b,) = [r for r in self.unsaved("XT-1", LISTING) if r["path"] == "/DOCS/b.bin"]
        row = next(r for r in self.view("XT-1", f"dir:{LISTING}:/DOCS")["rows"] if r["name"] == "b.bin")
        self.assertNotIn("_export", row)
        status, d = self.detail("XT-1", row["_row"])
        self.assertEqual(d["group"], "listed")
        self.assertIn("Extract reads it", d["nocontent"])
        self.assertEqual(d["extract"]["row"], row["_row"])
        self.assertNotIn("recover", d)
        status, res = self.v2_post_json("c/XT-1/do/extract", {"row": row["_row"], "fmt": "json"})
        self.assertEqual(status, 200, res)
        self.assertEqual(res["result"]["sha256"], sha(B_BIN))
        status, d = self.detail("XT-1", row["_row"], "hex")
        self.assertEqual(d["group"], "file")
        self.assertNotIn("extract", d)
        self.assertIn("00 01 02 03", d["text"])
        status, d = self.detail("XT-1", row["_row"], "strings")
        self.assertIn("strings", d)
        status, d = self.detail("XT-1", row["_row"], "meta")
        self.assertIn("(extracted on request)", dict(d["fields"])["Content saved as"])
        self.assertTrue(d["export"])
        self.assertTrue(next(r for r in self.view("XT-1", f"dir:{LISTING}:/DOCS")["rows"] if r["name"] == "b.bin")["_export"])
        self.assertIn("file_extracted", custody_actions(self.root, "XT-1"))
        self.assertEqual(sha(img.read_bytes()), img_sha)
        code, out = run_cli(self.root, "export", "--case", "XT-1", "--path", "/DOCS/b.bin")
        self.assertEqual(code, 0, out)
        self.assertIn(sha(B_BIN), out)
        # a second Extract of the same file is refused: open the saved copy
        code, out = run_cli(self.root, "extract", "--case", "XT-1", "--evidence", "E001", "--listing", LISTING,
                            "--path", "/DOCS/alpha report.txt")
        self.assertEqual(code, 2)
        self.assertIn("saved by the analysis already", out)

    def test_every_live_file_opens_after_extract_cli(self):
        self.make("XT-2", demo_image(), (fat, "MAX_EXTRACT_FILES", 0))
        un = self.unsaved("XT-2", LISTING)
        self.assertEqual(sorted(r["path"] for r in un), ["/DOCS/alpha report.txt", "/DOCS/b.bin"])
        args = []
        for r in un:
            args += ["--path", r["path"]]
        code, out = run_cli(self.root, "extract", "--case", "XT-2", "--evidence", "E001", "--listing", LISTING, *args)
        self.assertEqual(code, 0, out)
        self.assertIn("2 of 2 extracted", out)
        for r in self.view("XT-2", f"dir:{LISTING}:/DOCS")["rows"]:
            if r["deleted"] == "no" and r["kind"] != "folder":
                status, d = self.detail("XT-2", r["_row"], "text")
                self.assertEqual(d["group"], "file", r["path"])
        status, d = self.detail("XT-2", next(r["_row"] for r in self.view("XT-2", f"dir:{LISTING}:/DOCS")["rows"]
                                             if r["name"] == "alpha report.txt"), "text")
        self.assertEqual(d["text"], A_TXT.decode())

    def test_ntfs_and_ext_extract(self):
        b = NB.sample()
        self.make("XT-3", b.build(), (ntfs, "MAX_EXTRACT_FILES", 0))
        listing = "E001-disk-001-ntfs-V1.json"
        from forensicsre.core.recover import entry_path
        un = {r["names"][0]: entry_path("ntfs", r) for r in self.unsaved("XT-3", listing) if r.get("names")}
        self.assertIn("big.bin", un)
        code, out = run_cli(self.root, "extract", "--case", "XT-3", "--evidence", "E001", "--listing", listing,
                            "--path", un["big.bin"], "--path", un["report.docx"])
        self.assertEqual(code, 0, out)
        self.assertIn(sha(bytes(range(256)) * 40), out)
        self.assertIn(sha(b"R" * 300), out)
        e = XB.sample()
        self.make("XT-4", e.build(), (ext4, "MAX_EXTRACT_FILES", 0))
        listing = "E001-disk-001-ext4-V1.json"
        code, out = run_cli(self.root, "extract", "--case", "XT-4", "--evidence", "E001", "--listing", listing,
                            "--path", "/multi.bin", "--path", "/docs/hello.txt")
        self.assertEqual(code, 0, out)
        self.assertIn(sha(bytes(range(256)) * 12), out)
        self.assertIn(sha(b"hello world\n"), out)

    def test_refusals(self):
        self.make("XT-5", demo_image(), (fat, "MAX_EXTRACT_FILES", 0))
        rows = self.view("XT-5", f"dir:{LISTING}:/DOCS")["rows"]
        gone = next(r for r in rows if r["name"].endswith("one plan.txt"))
        folder = next(r for r in self.view("XT-5", f"dir:{LISTING}:/")["rows"] if r["kind"] == "folder")
        for fields in ({"row": gone["_row"]}, {"row": folder["_row"]}, {"row": "f:F0001"}, {"row": "file:../x:0"}, {}):
            status, d = self.v2_post_json("c/XT-5/do/extract", dict(fields, fmt="json"))
            self.assertEqual(status, 400, fields)
        code, out = run_cli(self.root, "extract", "--case", "XT-5", "--evidence", "E001", "--listing", LISTING,
                            "--path", "/DOCS/nothing.txt")
        self.assertEqual(code, 2)
        code, out = run_cli(self.root, "extract", "--case", "XT-5", "--evidence", "E001", "--listing", "../x.json",
                            "--path", "/DOCS/b.bin")
        self.assertEqual(code, 2)
        status, _ = self.v2_post("c/XT-5/do/extract", {"row": rows[0]["_row"]}, csrf=False)
        self.assertIn(status, (400, 403))
        self.assertNotIn("file_extracted", custody_actions(self.root, "XT-5"))

    def test_script_has_extract(self):
        js = self.v2("static/app.js")[1]
        self.assertIn('"do/extract"', js)
        self.assertIn('"data-do": "extract"', js)
