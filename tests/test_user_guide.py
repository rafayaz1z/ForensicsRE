"""Release 1.0: the documents for a new user name every command, every option and every page that exists, and their links lead somewhere."""
import argparse
import re
import unittest
from pathlib import Path

from forensicsre.cli import build_parser
from forensicsre.web import gui

ROOT = Path(__file__).resolve().parent.parent
DOCS = ("README.md", "QUICKSTART.md", "docs/USER_GUIDE.md", "CONTRIBUTING.md", "SECURITY.md")


def commands(parser, before=""):
    """(command, options) of every run.py command that does something itself."""
    subs = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    if not subs:
        yield before.strip(), [a.option_strings[-1] for a in parser._actions if a.option_strings and a.dest != "help"]
    for sub in subs:
        for name, child in sub.choices.items():
            yield from commands(child, f"{before} {name}")


class UserGuide(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / "docs" / "USER_GUIDE.md").read_text(encoding="utf-8")

    def test_every_command_with_its_options(self):
        sections = dict(re.findall(r"^#### `([a-z ]+)`\n(.*?)(?=^#{2,4} |\Z)", self.text, re.M | re.S))
        found = dict(commands(build_parser()))
        self.assertGreater(len(found), 40)
        self.assertEqual(sorted(found), sorted(sections))
        for name, options in found.items():
            for option in options:
                with self.subTest(command=name, option=option):
                    self.assertRegex(sections[name], re.escape(option) + r"(?![a-z-])")

    def test_every_page(self):
        for _, title in gui.CASE_PAGES:
            self.assertIn(f"**{title}**", self.text)
        for title in ("Start", "New Case", "Case home", "Add Data Source", "Choose analyses", "Jobs", "Workbench", "Vulnerability workspace", "Assistant", "Reports"):
            self.assertIn(f"**{title}**", self.text)

    def test_links_and_named_files(self):
        for doc in DOCS:
            text = (ROOT / doc).read_text(encoding="utf-8")
            for link in re.findall(r"\]\(([^)#]+)\)", text):
                if not link.startswith("http"):
                    self.assertTrue(((ROOT / doc).parent / link).exists(), f"{doc}: {link}")
            for name in re.findall(r"`((?:docs|lab|forensicsre)[/\\][\w./\\-]+\.(?:md|py|sh|E01|pcap|xml))`", text):
                self.assertTrue((ROOT / name.replace("\\", "/")).exists(), f"{doc}: {name}")


if __name__ == "__main__":
    unittest.main()
