"""GUI v2 step 8 (branch gui2-08): the Finding tab and the Metadata tab of a finding. A finding opens on the Finding
tab; it shows title, severity, confidence, how it was found (add-on, version, the custody entry and work files of
the analysis that made it), the full detail, the evidence with its hash, the "not checked" list, the guides whose
trigger fits it, and links to the rows it names. Metadata shows every stored field of the finding."""
import json
import sys
import unittest
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from builders import build_pe  # noqa: E402
from gui2test import V2Case, demo_image, run_cli  # noqa: E402


class FindingDetail(V2Case):
    def setUp(self):
        super().setUp()
        img = self.tmp / "laptop.001"
        img.write_bytes(demo_image())
        pe = self.tmp / "tool.exe"
        pe.write_bytes(build_pe(imports=[("ws2_32.dll", ["connect", "send"])]))
        run_cli(self.root, "init", "--case-id", "FD-1", "--examiner", "T", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", "FD-1")
        run_cli(self.root, "evidence", "add", str(pe), "--case", "FD-1")
        self.assertEqual(run_cli(self.root, "analyze", "--case", "FD-1", "--evidence", "E001", "--addon", "disk", "--carve")[0], 0)
        self.assertEqual(run_cli(self.root, "analyze", "--case", "FD-1", "--evidence", "E002", "--addon", "programs_malware")[0], 0)
        self.stored = {}
        for line in (self.root / "cases/FD-1/findings.jsonl").read_text(encoding="utf-8").splitlines():
            d = json.loads(line)
            self.stored[d["id"]] = d

    def fid(self, words, source=None):
        return next(i for i, d in self.stored.items() if words in d["title"] and (source is None or d["source"] == source))

    def detail(self, row, tab):
        status, d = self.v2_json(f"c/FD-1/api/detail?row={quote(row)}&tab={tab}")
        self.assertEqual(status, 200, d)
        return d

    def test_finding_tab_has_everything(self):
        fid = self.fid("Deleted directory entries")
        d = self.detail(f"f:{fid}", "finding")
        f, s = d["finding"], self.stored[fid]
        self.assertEqual((f["title"], f["severity"], f["confidence"]), (s["title"], s["severity"], s["confidence"]))
        self.assertEqual(f["not_checked"], s["not_checked"])
        self.assertIn("Recovery guesses were not extracted", f["detail"])
        how = d["how"]
        self.assertEqual((how["addon"], how["action"]), ("disk", "analysis_finished"))
        self.assertTrue(how["version"])
        self.assertIn("E001-disk-001.json", how["work_files"])
        self.assertIsInstance(how["custody_seq"], int)
        ev = d["evidence"]
        reg = json.loads((self.root / "cases/FD-1/evidence.json").read_text(encoding="utf-8"))
        reg = reg if isinstance(reg, list) else reg.get("items") or reg.get("evidence")
        e1 = next(e for e in reg if e["id"] == "E001")
        self.assertEqual((ev["id"], ev["sha256"], ev["name"]), ("E001", e1["sha256"], "laptop.001"))
        rows = {x["row"]: x for x in d["links"]}
        self.assertIn("ev:E001", rows)
        gone = [x for x in d["links"] if x["label"].endswith("gone plan.txt")]
        self.assertEqual(len(gone), 1, d["links"])
        q = parse_qs(urlsplit(gone[0]["href"]).query)
        self.assertEqual(q["row"][0], gone[0]["row"])
        t = self.detail(gone[0]["row"], "meta")
        self.assertIn("gone plan.txt", t["title"])
        self.assertIn("yes", json.dumps(t["fields"]))                  # marked deleted

    def test_guides_that_fit(self):
        fid = next(i for i, d in self.stored.items() if d["source"] == "programs_malware" and "pe" in (d.get("tags") or []))
        d = self.detail(f"f:{fid}", "finding")
        ids = [g["id"] for g in d["guides"]]
        self.assertTrue(set(ids) & {"pe-analysis", "windows-program"}, ids)
        g = d["guides"][0]
        self.assertTrue(g["title"] and g["meaning"] and g["next_steps"] and g["pack"])
        self.assertIn("finding tag", g["why"])
        fid = self.fid("Disk image summary")
        self.assertEqual(self.detail(f"f:{fid}", "finding")["guides"], [])

    def test_metadata_shows_every_stored_field(self):
        run_cli(self.root, "finding", "add", "--case", "FD-1", "--title", "Examiner note", "--detail", "seen on screen",
                "--severity", "low", "--evidence", "E001", "--confidence", "medium")
        for line in (self.root / "cases/FD-1/findings.jsonl").read_text(encoding="utf-8").splitlines():
            d = json.loads(line)
            self.stored[d["id"]] = d
        for fid, s in self.stored.items():
            m = self.detail(f"f:{fid}", "meta")
            self.assertEqual({k for k, _ in m["fields"]}, set(s), fid)
            self.assertEqual(json.loads(m["pretty"]), s)

    def test_page_opens_a_finding_on_the_finding_tab(self):
        fid = self.fid("Deleted directory entries")
        status, text = self.v2(f"c/FD-1/?node=findings&row=f:{fid}")
        self.assertIn('data-start-tab="finding"', text)
        status, text = self.v2(f"c/FD-1/?node=findings&row=f:{fid}&tab=meta")
        self.assertIn('data-start-tab="meta"', text)
        status, text = self.v2(f"c/FD-1/?node=findings&row=f:{fid}&tab=hex")   # gui2-15: Hex does not fit a finding
        self.assertIn('data-start-tab=""', text)

    def test_unknown_and_bad_rows(self):
        self.assertEqual(self.v2_json("c/FD-1/api/detail?row=f:F9999&tab=finding")[0], 404)
        self.assertEqual(self.v2_json("c/FD-1/api/detail?row=f:../x&tab=finding")[0], 400)


if __name__ == "__main__":
    unittest.main()
