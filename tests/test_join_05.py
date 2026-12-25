"""join-05: the user documents and the Coverage Board say what the joined 1.1 GUI items do, not what 1.0 could not do yet."""
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def text(name):
    return (ROOT / name).read_text(encoding="utf-8")


class Documents(unittest.TestCase):
    def test_jump_lists_and_recycle_bin_records_are_recognised(self):
        for name in ("docs/USER_GUIDE.md", "docs/DEMO_RUNBOOK.md"):
            for line in text(name).splitlines():
                if "Jump lists and Recycle Bin" in line:
                    self.assertNotIn("not recognised", line, name)
        note = next(c["note"] for c in json.loads(text("forensicsre/data/core_components.json"))
                    if c["name"] == "Evidence identifier")
        self.assertNotIn("not recognised: jump lists", note)
        self.assertRegex(note, r"the workbench also recognises [^;]*jump lists, Recycle Bin")
        self.assertIn("not recognised", note)                        # the limit that is left is still said (G38)

    def test_tools_page_and_stop_are_in_the_user_guide(self):
        guide = text("docs/USER_GUIDE.md")
        self.assertRegex(guide, r"(?m)^\| \*\*Tools\*\* \|.*verify.*score.*copy.*search.*CVE")
        self.assertRegex(guide, r"(?i)recover all.*Stop")

    def test_the_pdf_is_described_as_the_case_report(self):
        self.assertNotIn("earlier plain layout", text("docs/GUI2_WALKTHROUGH.md"))
        self.assertRegex(text("docs/USER_GUIDE.md"), r"\*\*Reports\*\* \|.*report\.pdf")


if __name__ == "__main__":
    unittest.main()
