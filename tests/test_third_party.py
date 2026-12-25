"""Release 1.0: every bundled data file is named in docs/THIRD_PARTY.md with its origin, and the licence files are in place."""
import hashlib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "docs" / "THIRD_PARTY.md").read_text(encoding="utf-8")
USER_MADE = {"debian_weak_keys.bin", "debian_weak_tls.bin"}          # made by the user, never part of the tool (.gitignore)


class ThirdParty(unittest.TestCase):
    def test_every_data_file_is_listed(self):
        for path in sorted((ROOT / "forensicsre" / "data").iterdir()):
            if path.is_file() and path.name not in USER_MADE:
                self.assertIn(f"`forensicsre/data/{path.name}`", PAGE)

    def test_every_pack_is_listed(self):
        for manifest in sorted((ROOT / "packs").glob("*/*/pack.json")):
            self.assertIn(manifest.parent.relative_to(ROOT).as_posix() + "/", PAGE)

    def test_licence_files(self):
        text = (ROOT / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(hashlib.sha256(text).hexdigest(), "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30")   # apache.org/licenses/LICENSE-2.0.txt
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        for name in ("app_ids.json", "shell_names.json", "tls_ciphers.json", "libarchive", "Apache POI", "msoffcrypto-tool", "Kotlin", "Inno Setup", "uClibc-ng"):
            self.assertIn(name, notice)

    def test_user_made_lists_are_ignored_by_git(self):
        self.assertIn("forensicsre/data/debian_weak_*.bin", (ROOT / ".gitignore").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
