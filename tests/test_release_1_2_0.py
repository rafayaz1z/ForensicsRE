"""Release 1.2.0: every place that names the current version says the same, and the live system's RELEASE file and label take the tag v1.2.0."""
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from forensicsre import __version__
from forensicsre.web import gui
from forensicsre.web.v2 import layout

ROOT = Path(__file__).resolve().parent.parent
SHORT = __version__.rsplit(".", 1)[0]


def text(name):
    return (ROOT / name).read_text(encoding="utf-8")


class Version(unittest.TestCase):
    def test_number(self):
        self.assertEqual(__version__, "1.2.0")
        self.assertEqual((gui.__version__, layout.__version__), (__version__, __version__))

    def test_documents_name_the_current_version(self):
        for name in ("README.md", "QUICKSTART.md", "docs/DEMO_RUNBOOK.md"):
            found = set(re.findall(r"`ForensicsRE (\d+\.\d+\.\d+)`", text(name)))
            self.assertEqual(found, {__version__}, name)
        self.assertTrue(text("README.md").startswith(f"# ForensicsRE {SHORT}\n"))
        self.assertTrue(text("docs/USER_GUIDE.md").startswith(f"# ForensicsRE user guide (version {SHORT})\n"))
        self.assertIn(f"ForensicsRE {__version__} (tag `v{__version__}`)", text("docs/DEMO_RUNBOOK.md"))
        self.assertIn(f"tool {__version__},", text("CLAUDE.md"))


@unittest.skipUnless(shutil.which("bash"), "bash not found")
class LiveSystem(unittest.TestCase):
    def run_script(self, name, *args):
        r = subprocess.run([shutil.which("bash"), (ROOT / "liveusb" / name).as_posix(), *args], capture_output=True, timeout=30)
        return r.returncode, r.stdout.decode()

    def test_release_file_takes_the_tag_and_the_label_stays_the_commit(self):
        tag = f"v{__version__}"
        code, out = self.run_script("release_file.sh", "abc1234", "a" * 64, "20261225-120000", tag)
        self.assertEqual((code, out.splitlines()[:2]), (0, [f"tag={tag}", "commit=abc1234"]))
        self.assertEqual(self.run_script("medium_label.sh", tag), (2, ""))              # a label has no dots
        self.assertEqual(self.run_script("medium_label.sh", "abc1234"), (0, "FRE-ABC1234\n"))


if __name__ == "__main__":
    unittest.main()
