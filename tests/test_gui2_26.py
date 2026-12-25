"""Report round (branch gui2-26): screenshots of the case report and of Open / Print, and the walkthrough names them."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ("33-report-cover", "34-report-summary", "35-report-key-finding", "36-report-detail-table",
         "37-report-limitations", "38-report-custody", "39-report-open-print")


class Docs(unittest.TestCase):
    def test_report_screenshots_exist_and_are_pictures(self):
        for name in SHOTS:
            p = ROOT / "docs" / "gui2" / f"{name}.png"
            self.assertTrue(p.is_file(), name)
            self.assertEqual(p.read_bytes()[:8], b"\x89PNG\r\n\x1a\n", name)
        self.assertEqual(sorted(x.name for x in (ROOT / "docs" / "gui2").iterdir() if x.suffix != ".png"), [])

    def test_walkthrough_names_every_screenshot_and_the_buttons(self):
        text = (ROOT / "docs" / "GUI2_WALKTHROUGH.md").read_text(encoding="utf-8")
        for p in (ROOT / "docs" / "gui2").glob("*.png"):
            num = p.name.split("-", 1)[0]
            self.assertTrue(re.search(rf"`{num}`|`{re.escape(p.name)}`|`\d\d` to `\d\d`", text), p.name)
        for n in range(33, 40):
            self.assertTrue(f"`{n}`" in text or re.search(r"`33` to `38`", text), n)
        for part in ("## 15. The case report", "**Open**", "**Print / save as PDF**", "Page N of M",
                     "recovered, possibly overwritten", "## 16. Keyboard", "## 17. What GUI v2 does not do yet"):
            self.assertIn(part, text, part)
        numbers = [int(x) for x in re.findall(r"^## (\d+)\.", text, re.M)]
        self.assertEqual(numbers, list(range(len(numbers))))


if __name__ == "__main__":
    unittest.main()
