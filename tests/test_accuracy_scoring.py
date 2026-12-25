"""Demo build item 3 (docs/DEMO_PLAN.md): Accuracy Scoring add-on, ground truth and found-list formats, `run.py score`.

The add-on (standard library only, addons/accuracy_scoring/analyze.py) reads a ground truth
(forensicsre-groundtruth/1) and other tools' found lists (forensicsre-found/1), refusing a broken file whole. It
builds ForensicsRE's own found list from the disk add-on's work files after checking their SHA-256 against the
custody log, scores every tool against the planted truth, compares ForensicsRE with each other tool, writes a
comparison sheet (Markdown) and a work file, adds one finding and one custody entry. It never runs another tool.
Format and matching rules: docs/GROUND_TRUTH_FORMAT.md.
"""
import contextlib
import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import fat_builders as F  # noqa: E402
import image_builders as I  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import addons  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
H = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731

A_TXT = b"alpha file\n" * 20
B_BIN = bytes(range(256)) * 9
GONE = b"G" * 1500
PNG = I.png(width=40, height=20)


def fat_image():
    b = F.FatImage("16")
    b.add_dir("/DOCS")
    b.add_file("/DOCS/alpha report.txt", A_TXT)
    b.add_file("/DOCS/b.bin", B_BIN)
    b.add_file("/DOCS/gone plan.txt", GONE)
    b.add_file("/PIC.PNG", PNG)
    b.delete("/DOCS/gone plan.txt")
    b.delete("/PIC.PNG")
    return b.build()


def truth_for(img, **over):
    t = {"format": "forensicsre-groundtruth/1",
         "image": {"name": "f.img", "size": len(img), "sha256": H(img)},
         "built_by": "tests/test_accuracy_scoring.py",
         "volumes": [{"id": "V1", "start": 0, "fs": "FAT16"}],
         "items": [
             {"id": "T1", "kind": "file", "volume": "V1", "path": "/DOCS/alpha report.txt", "size": len(A_TXT),
              "sha256": H(A_TXT)},
             {"id": "T2", "kind": "file", "volume": "V1", "path": "/DOCS/b.bin", "size": len(B_BIN),
              "sha256": H(B_BIN)},
             {"id": "T3", "kind": "file", "volume": "V1", "path": "/DOCS/never planted here.txt", "size": 3,
              "sha256": H(b"abc")},
             {"id": "T4", "kind": "deleted_file", "volume": "V1", "path": "/DOCS/gone plan.txt",
              "size": len(GONE), "sha256": H(GONE)},
             {"id": "T5", "kind": "carve", "offset": 0, "size": len(PNG), "sha256": H(PNG)}]}
    t.update(over)
    return t


def other_tool(img):
    """A hand-made found list in the place of an outside tool: agrees on alpha, differs on b.bin's content,
    has a file ForensicsRE does not list, and no carving."""
    return {"format": "forensicsre-found/1", "tool": {"name": "Other Tool", "version": "1.0"},
            "image_sha256": H(img),
            "items": [
                {"volume_start": 0, "path": "/DOCS", "type": "folder", "deleted": False, "size": None,
                 "sha256": None},
                {"volume_start": 0, "path": "/DOCS/alpha report.txt", "type": "file", "deleted": False,
                 "size": len(A_TXT), "sha256": H(A_TXT)},
                {"volume_start": 0, "path": "/DOCS/b.bin", "type": "file", "deleted": False, "size": len(B_BIN),
                 "sha256": H(b"different")},
                {"volume_start": 0, "path": "/DOCS/only other.txt", "type": "file", "deleted": False, "size": 1,
                 "sha256": H(b"x")},
                {"volume_start": 0, "path": "/DOCS/gone plan.txt", "type": "file", "deleted": True,
                 "size": len(GONE), "sha256": H(GONE)}]}


def module():
    return addons.load_entry(ROOT, "accuracy_scoring")[0]


class FormatTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.img = fat_image()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, obj, name="x.json"):
        p = self.dir / name
        p.write_text(obj if isinstance(obj, str) else json.dumps(obj), encoding="utf-8")
        return p

    def test_good_truth_and_found_load(self):
        m = module()
        t = m.load_truth(self.write(truth_for(self.img)))
        self.assertEqual(len(t["items"]), 5)
        f = m.load_found(self.write(other_tool(self.img), "o.json"))
        self.assertEqual(f["tool"]["name"], "Other Tool")

    def test_bad_truth_refused_whole(self):
        m = module()
        good = truth_for(self.img)
        item = good["items"][0]
        bad = {
            "not json": "{",
            "wrong format": {**good, "format": "x/1"},
            "unknown field": {**good, "extra": 1},
            "bad sha": {**good, "items": [{**item, "sha256": "12"}]},
            "negative size": {**good, "items": [{**item, "size": -1}]},
            "relative path": {**good, "items": [{**item, "path": "DOCS/a"}]},
            "control character": {**good, "items": [{**item, "path": "/DOCS/a\nb"}]},
            "unknown volume": {**good, "items": [{**item, "volume": "V9"}]},
            "unknown kind": {**good, "items": [{**item, "kind": "file2"}]},
            "duplicate id": {**good, "items": [item, item]},
            "carve without offset": {**good, "items": [{"id": "C", "kind": "carve", "size": 1, "sha256": H(b"")}]},
            "bool as size": {**good, "items": [{**item, "size": True}]},
        }
        for name, obj in bad.items():
            with self.subTest(name), self.assertRaises(ValueError):
                m.load_truth(self.write(obj))
        with self.assertRaises(ValueError):
            m.load_truth(self.write("x" * (4 * 1024 * 1024 + 1)))

    def test_bad_found_refused_whole(self):
        m = module()
        good = other_tool(self.img)
        it = good["items"][1]
        for name, obj in {"unknown type": {**good, "items": [{**it, "type": "blob"}]},
                          "unknown field": {**good, "items": [{**it, "x": 1}]},
                          "bad image sha": {**good, "image_sha256": "zz"},
                          "deleted not bool": {**good, "items": [{**it, "deleted": "no"}]}}.items():
            with self.subTest(name), self.assertRaises(ValueError):
                m.load_found(self.write(obj))


class ScoreTests(unittest.TestCase):
    def test_score_and_agreement_logic(self):
        m = module()
        img = fat_image()
        truth = truth_for(img)
        other = other_tool(img)
        s = m.score(truth, other)
        self.assertEqual(s["file"]["planted"], 3)
        self.assertEqual(s["file"]["path_matched"], 2)
        self.assertEqual(s["file"]["hash_matched"], 1)
        self.assertEqual(s["file"]["content_differs"], ["T2"])
        self.assertEqual(s["file"]["missed"], ["T3"])
        self.assertEqual(s["deleted_file"]["path_matched"], 1)
        self.assertEqual(s["deleted_file"]["hash_matched"], 1)
        self.assertIs(s["carve"]["attempted"], False)
        ours = {**other, "tool": {"name": "ForensicsRE", "version": "0"},
                "items": [other["items"][1], {**other["items"][2], "sha256": H(B_BIN)}]}
        a = m.agreement(ours, other)
        self.assertEqual(a["file"]["reference"], 3)
        self.assertEqual(a["file"]["path_matched"], 2)
        self.assertEqual(a["file"]["hash_compared"], 2)
        self.assertEqual(a["file"]["hash_matched"], 1)
        self.assertEqual(a["folder"]["reference"], 1)
        self.assertEqual(a["folder"]["path_matched"], 0)

    def test_fat_deleted_first_character_lost(self):
        m = module()
        img = fat_image()
        found = {**other_tool(img), "items": [
            {"volume_start": 0, "path": "/DOCS/_one plan.txt", "type": "file", "deleted": True, "size": None,
             "sha256": None}]}
        s = m.score(truth_for(img), found)
        self.assertEqual(s["deleted_file"]["path_matched"], 0)
        self.assertEqual(s["deleted_file"]["first_character_lost"], 1)
        self.assertEqual(s["deleted_file"]["missed"], [])


class CaseTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base)
        self.img = fat_image()
        cases.add_evidence(self.case, "f.img", self.img)
        self.truth = self.base / "gt.json"
        self.truth.write_text(json.dumps(truth_for(self.img)), encoding="utf-8")
        self.other = self.base / "other.json"
        self.other.write_text(json.dumps(other_tool(self.img)), encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(["--root", str(self.base), *argv])
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue() + err.getvalue()

    def analyze(self):
        code, out = self.cli("analyze", "--case", "T3B", "--evidence", "E001", "--addon", "disk", "--carve")
        self.assertEqual(code, 0, out)

    def score(self, *extra):
        return self.cli("score", "--case", "T3B", "--evidence", "E001", "--truth", str(self.truth),
                        "--compare", f"Other Tool={self.other}", *extra)

    def test_refused_without_disk_analysis(self):
        code, out = self.score()
        self.assertEqual(code, 2, out)
        self.assertIn("analyze --addon disk", out)

    def test_end_to_end(self):
        self.analyze()
        code, out = self.score()
        self.assertEqual(code, 0, out)
        work = self.case.dir / "work"
        sheet = (work / "E001-accuracy-001.md").read_text(encoding="utf-8")
        result = json.loads((work / "E001-accuracy-001.json").read_text(encoding="utf-8"))
        ours = result["scores"]["ForensicsRE"]
        self.assertEqual(ours["file"]["path_matched"], 2)
        self.assertEqual(ours["file"]["hash_matched"], 2)
        self.assertEqual(ours["file"]["missed"], ["T3"])
        self.assertEqual(ours["deleted_file"]["path_matched"] + ours["deleted_file"]["first_character_lost"], 1)
        self.assertEqual(ours["carve"]["hash_matched"], 1)
        other = result["scores"]["Other Tool"]
        self.assertIs(other["carve"]["attempted"], False)
        agree = result["agreement"]["Other Tool"]
        self.assertEqual(agree["file"]["reference"], 3)
        self.assertEqual(agree["file"]["path_matched"], 2)
        self.assertEqual(agree["file"]["hash_matched"], 1)
        for text in ("ForensicsRE", "Other Tool", "carving not attempted", "missed", "T3",
                     "made outside ForensicsRE"):
            self.assertIn(text, sheet)
        self.assertNotIn("Other Tool, carved files missed", sheet)   # not attempted is not "missed"
        # inputs copied byte for byte, hashes in custody
        self.assertEqual((work / "E001-accuracy-001-truth.json").read_bytes(), self.truth.read_bytes())
        self.assertEqual((work / "E001-accuracy-001-compare-1.json").read_bytes(), self.other.read_bytes())
        entry = self.case.custody.entries()[-1]
        self.assertEqual(entry["action"], "accuracy_scored")
        d = entry["detail"]
        self.assertEqual(d["truth"]["sha256"], H(self.truth.read_bytes()))
        self.assertEqual(d["compare"][0]["sha256"], H(self.other.read_bytes()))
        self.assertEqual(d["compare"][0]["tool"], {"name": "Other Tool", "version": "1.0"})
        self.assertEqual(d["outputs"]["E001-accuracy-001.md"]["sha256"], H(sheet.encode("utf-8")))
        self.assertTrue(self.case.custody.verify()[0])
        f = next(f for f in self.case.findings.read()[0] if "accuracy_scoring" in f.tags)
        self.assertEqual(f.severity, "info")
        self.assertTrue(f.not_checked)
        code, out = self.cli("report", "--case", "T3B", "--format", "html")
        self.assertEqual(code, 0, out)

    def test_changed_work_file_refused(self):
        self.analyze()
        listing = next((self.case.dir / "work").glob("E001-disk-001-fat-V1.json"))
        listing.write_text(listing.read_text(encoding="utf-8").replace("alpha", "omega"), encoding="utf-8")
        code, out = self.score()
        self.assertEqual(code, 2, out)
        self.assertIn("changed since", out)
        self.assertEqual(self.case.custody.entries()[-1]["action"], "accuracy_refused")
        self.assertFalse((self.case.dir / "work" / "E001-accuracy-001.md").exists())

    def test_truth_for_another_image_refused(self):
        self.analyze()
        self.truth.write_text(json.dumps(truth_for(self.img, image={"name": "x", "size": 1, "sha256": "0" * 64})),
                              encoding="utf-8")
        code, out = self.score()
        self.assertEqual(code, 2, out)
        self.assertIn("another image", out)

    def test_bad_compare_argument(self):
        self.analyze()
        for arg in ("no-equals-sign", "=x.json", "Name=" + str(self.base / "missing.json")):
            with self.subTest(arg=arg):
                code, out = self.cli("score", "--case", "T3B", "--evidence", "E001", "--truth", str(self.truth),
                                     "--compare", arg)
                self.assertEqual(code, 2, out)

    def test_manifest_and_board(self):
        m = json.loads((ROOT / "addons" / "accuracy_scoring" / "addon.json").read_text(encoding="utf-8"))
        self.assertEqual((m["status"], m["version"], m["entry"]), ("partial", "0.2.1", "analyze.py"))
        self.assertIn("Accuracy Scoring", (ROOT / "docs" / "COVERAGE_BOARD.md").read_text(encoding="utf-8"))
        self.assertIn("forensicsre-groundtruth/1",
                      (ROOT / "docs" / "GROUND_TRUTH_FORMAT.md").read_text(encoding="utf-8"))

    def test_no_outside_tool_in_the_product(self):
        import re
        code = (ROOT / "addons" / "accuracy_scoring" / "analyze.py").read_text(encoding="utf-8").lower()
        for word in ("subprocess", "os.system", "os.popen", "fls", "icat", "mmls", "sleuthkit", "pytsk"):
            self.assertIsNone(re.search(rf"\b{re.escape(word)}\b", code), word)
        for p in (ROOT / "forensicsre").rglob("*.py"):
            text = p.read_text(encoding="utf-8").lower()
            self.assertNotIn("pytsk", text, p)
            self.assertNotIn("import tsk", text, p)


if __name__ == "__main__":
    unittest.main()
