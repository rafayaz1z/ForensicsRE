"""E5 close (session 2026-12-14b): the ext oracle result is saved and says N/N, docs/DISK_FORMAT.md has an ext section
(read only, journal not replayed, leftover entries confidence low, no content for deleted files), docs/ORACLE_CHECKS.md
records the oracle, the Coverage Board data names ext2/3/4 and gap G47, and the saved board file is regenerated."""
import json
import re
import unittest
from pathlib import Path

from forensicsre.core import coverage

ROOT = Path(__file__).resolve().parent.parent


class Ext4DocsTests(unittest.TestCase):
    def test_oracle_result_saved(self):
        text = (ROOT / "docs" / "oracle" / "ext4-oracle-2026-12-14.txt").read_text(encoding="utf-8")
        m = re.search(r"RESULT: (\d+)/(\d+) checks equal", text)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), m.group(2))
        self.assertGreater(int(m.group(2)), 1000)
        for layout in ("ext4-4k-64bit-csum", "ext4-1k-no64bit-nocsum", "ext4-2k-inline", "ext4-1k-htree",
                       "ext3-1k", "ext2-1k-inode128"):
            self.assertIn(f"== {layout}", text)

    def test_disk_format_ext_section(self):
        text = (ROOT / "docs" / "DISK_FORMAT.md").read_text(encoding="utf-8")
        self.assertIn("### ext2, ext3 and ext4 volumes", text)
        sec = text.split("### ext2, ext3 and ext4 volumes")[1].split("\n## ")[0]
        for must in ("read only", "not replayed", "confidence low", "clears the block map", "CRC32C", "inline",
                     "sparse", "G47", "ext4-oracle-2026-12-14.txt"):
            self.assertIn(must, sec)
        self.assertNotIn("nothing in this add-on reads ext4", text)

    def test_oracle_checks_doc(self):
        text = (ROOT / "docs" / "ORACLE_CHECKS.md").read_text(encoding="utf-8")
        self.assertIn("ext2/ext3/ext4", text)
        self.assertIn("21236/21236", text)

    def test_board_data_and_file(self):
        data = json.loads((ROOT / "forensicsre" / "data" / "core_components.json").read_text(encoding="utf-8"))
        rows = data if isinstance(data, list) else data.get("components", [])
        row = next(r for r in rows if r["name"] == "File and disk explorer")
        self.assertEqual(row["status"], "partial")
        for must in ("ext2/3/4", "G47", "debugfs"):
            self.assertIn(must, row["note"])
        self.assertNotIn("not yet NTFS folders and file contents, ext4", row["note"])
        board = (ROOT / "docs" / "COVERAGE_BOARD.md").read_text(encoding="utf-8")
        self.assertIn("ext2/3/4", board)
        names = {r["name"]: r for r in coverage.build_board(ROOT)}
        self.assertEqual(names["Disk images"]["status"], "partial")


if __name__ == "__main__":
    unittest.main()
