"""Coverage Board corrections (branch board-corrections, 2026-12-17): notes that fell behind the code are corrected,
Threat Intelligence (CLAUDE.md section 9.1) is on the Board as Planned, and the saved board file equals the data."""
import json
import unittest
from pathlib import Path

from forensicsre.core import addons, coverage

ROOT = Path(__file__).resolve().parent.parent


class BoardCorrectionTests(unittest.TestCase):
    def setUp(self):
        self.rows = {r["name"]: r for r in coverage.build_board(ROOT)}

    def note(self, name):
        return self.rows[name]["note"]

    def test_threat_intelligence_is_planned_and_not_runnable(self):
        row = self.rows["Threat Intelligence"]
        self.assertEqual((row["kind"], row["status"], row["where"]), ("Add-on", "planned", "Level 2, Stage 3b"))
        for must in ("not built", "never merged into one verdict", "off by default"):
            self.assertIn(must, row["note"])
        with self.assertRaises(ValueError):
            addons.load_entry(ROOT, "threat_intelligence")

    def test_threat_intelligence_adds_no_chat_suggestion(self):
        m = json.loads((ROOT / "addons" / "threat_intelligence" / "addon.json").read_text(encoding="utf-8"))
        self.assertEqual(m["suggests_for"], [])

    def test_ntfs_paths_and_contents_are_not_called_missing(self):
        note = self.note("File and disk explorer")
        self.assertNotIn("not yet NTFS folders", note)
        for must in ("folder paths", "--ntfs-records", "G41"):
            self.assertIn(must, note)
        disk = self.note("Disk images")
        self.assertNotIn("Not yet: exFAT, timeline", disk)
        self.assertNotIn("first 200 MFT records only", disk)

    def test_scoring_note_ntfs_hashes(self):
        note = self.note("Accuracy Scoring")
        self.assertNotIn("NTFS and deleted-file contents not hashed", note)
        self.assertIn("deleted FAT and ext files by path only", note)

    def test_web_page_was_opened_in_a_browser(self):
        self.assertNotIn("not opened in a browser", self.note("Chat helper"))
        self.assertIn("Chrome", self.note("Chat helper"))
        self.assertNotIn("HTML seen only in headless", self.note("Report maker"))
        self.assertIn("other browsers and printing not checked", self.note("Report maker"))

    def test_guide_count_and_version_are_those_of_the_pack(self):
        folder = ROOT / "packs" / "guide_packs" / "starter-guides"
        version = json.loads((folder / "pack.json").read_text(encoding="utf-8"))["version"]
        count = len(json.loads((folder / "guides.json").read_text(encoding="utf-8"))["guides"])
        self.assertIn(f"{count} guides (starter-guides {version})", self.note("Chat helper"))

    def test_second_guide_pack_count_and_version(self):
        folder = ROOT / "packs" / "guide_packs" / "windows-and-scan-guides"
        version = json.loads((folder / "pack.json").read_text(encoding="utf-8"))["version"]
        count = len(json.loads((folder / "guides.json").read_text(encoding="utf-8"))["guides"])
        self.assertIn(f"{count} guides for Windows", self.note("Chat helper"))
        self.assertIn(f"(windows-and-scan-guides {version})", self.note("Chat helper"))

    def test_rule_pack_version_and_count_are_those_of_the_pack(self):
        folder = ROOT / "packs" / "rule_packs" / "capabilities-core"
        version = json.loads((folder / "pack.json").read_text(encoding="utf-8"))["version"]
        count = sum(len(json.loads(p.read_text(encoding="utf-8"))["rules"]) for p in (folder / "rules").glob("*.json"))
        self.assertIn(f"({count} rules in version {version},", self.note("Programs and Malware"))

    def test_2026_12_19_refresh(self):
        self.assertNotIn("Not yet: decompiler (Stage 1b)", self.note("Programs and Malware"))
        self.assertIn("one finding", self.note("Programs and Malware"))
        self.assertIn("in other add-ons", self.note("Anti-Cover-up Checks"))
        self.assertIn("Tested only on our own image files", self.note("Evidence copier (disk imaging)"))
        self.assertIn("chooses the add-on by content", self.note("Evidence identifier"))
        self.assertIn("formula", self.note("Timeline and search"))

    def test_descriptions_do_not_promise_unbuilt_parts(self):
        data = {p.parent.name: json.loads(p.read_text(encoding="utf-8")) for p in (ROOT / "addons").glob("*/addon.json")}
        for aid, words in {"vulnerability_check": ("fixes",), "web_activity": ("cookies", "bookmarks")}.items():
            built = data[aid]["description"].split("(later:")[0]
            for w in words:
                with self.subTest(addon=aid, word=w):
                    self.assertNotIn(w, built)

    def test_pictures_note_names_carving(self):
        self.assertNotIn("deleted picture recovery", self.note("Pictures"))
        self.assertIn("--carve", self.note("Pictures"))

    def test_saved_board_equals_the_data(self):
        saved = (ROOT / "docs" / "COVERAGE_BOARD.md").read_text(encoding="utf-8")
        self.assertEqual(saved.strip(), coverage.render_markdown(coverage.build_board(ROOT)).strip())


if __name__ == "__main__":
    unittest.main()
