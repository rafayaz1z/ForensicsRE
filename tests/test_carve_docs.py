"""Carving close (session 2026-12-14b, Part B): docs/DISK_FORMAT.md has a carving section (possible files, confidence
rule, fragmented files not handled), gap G48 exists, the board data and the manifest name carving."""
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class CarveDocsTests(unittest.TestCase):
    def test_disk_format_carving_section(self):
        text = (ROOT / "docs" / "DISK_FORMAT.md").read_text(encoding="utf-8")
        self.assertIn("### Carving", text)
        sec = text.split("### Carving")[1].split("\n## ")[0]
        for must in ("possible file", "high", "CRC", "fragmented files are not handled", "G48", "free clusters"):
            self.assertIn(must, sec)
        self.assertNotIn("A\n  carving engine was planned", text)

    def test_gap_and_board(self):
        self.assertIn("| G48 |", (ROOT / "docs" / "GAPS.md").read_text(encoding="utf-8"))
        data = json.loads((ROOT / "forensicsre" / "data" / "core_components.json").read_text(encoding="utf-8"))
        rows = data if isinstance(data, list) else data.get("components", [])
        row = next(r for r in rows if r["name"] == "File and disk explorer")
        self.assertIn("carving", row["note"])
        self.assertIn("G48", row["note"])
        m = json.loads((ROOT / "addons" / "disk" / "addon.json").read_text(encoding="utf-8"))
        self.assertIn("carving", m["description"])


if __name__ == "__main__":
    unittest.main()
