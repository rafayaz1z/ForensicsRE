"""re-38 (gap G4): the script inside our own compiled AutoIt files, compared with its source word by word. Other people's files stay closed."""
import random
import re
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from builders import build_pe  # noqa: E402
from forensicsre.engines.binary import autoit, packages  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "packages"
WORD = re.compile(r'"(?:[^"]|"")*"|[$@.]?\w+(?:\.\d+)?|[<>=+\-*/&]=|<>|[^\s\w]')


def words(text):
    """Rows of words. Capitals count only inside quotes: AutoIt stores the names of functions and variables in capitals."""
    text = text.replace("+ -", "-")                                     # AutoIt stores "-7" as "+ -7"
    return [[w if w[0] == '"' else w.upper() for w in WORD.findall(line)] for line in text.splitlines() if line.strip() and line.strip()[0] != ";"]


class ScriptTests(unittest.TestCase):
    def test_every_word_as_in_the_source(self):
        res = autoit.read((DATA / "words.a3x").read_bytes())
        self.assertEqual((res["notes"], [n for n, _ in res["members"]]), ([], ["script.au3", "words-note.txt"]))
        self.assertEqual(res["members"][1][1].splitlines(), (DATA / "words-note.txt").read_bytes().splitlines())     # Git may store other line ends
        want, have = words((DATA / "words.au3").read_text(encoding="utf-8")), words(res["members"][0][1].decode())
        self.assertEqual(len(want), len(have))
        for a, b in zip(want, have):
            self.assertEqual([str(int(w, 16)) if w.startswith("0X") else w for w in a], b)

    def test_indent(self):
        text = autoit.read((DATA / "words.a3x").read_bytes())["members"][0][1].decode()
        want = (DATA / "words.au3").read_text(encoding="utf-8")
        depth = lambda t: [len(r) - len(r.lstrip("\t")) for r in t.splitlines() if r.strip() and not r.startswith(";")]  # noqa: E731
        self.assertEqual(depth(text), depth(want))

    def test_damaged(self):
        raw, rng = (DATA / "words.a3x").read_bytes(), random.Random(38)
        good = autoit.read(raw)["members"]
        for _ in range(25):
            bad = bytearray(raw)
            bad[rng.randrange(40, len(bad))] ^= 1 << rng.randrange(8)
            for member in autoit.read(bytes(bad))["members"]:
                self.assertTrue(member in good or member[0] != "script.au3", "a changed script was passed off as the right one")
        self.assertIn("check value", " ".join(autoit.read(raw[:900] + bytes([raw[900] ^ 1]) + raw[901:])["notes"]))
        self.assertTrue(autoit.read(raw[:700])["notes"])
        self.assertIn("end mark is missing", " ".join(autoit.read(raw[:-8])["notes"]))
        for text in (struct.pack("<I", 1) + b"\xee", struct.pack("<IB", 1, 0x36) + b"\xff\xff\xff\x7f", struct.pack("<IBi", 1, 0, 99)):
            self.assertRaises(ValueError, autoit._text, text)


class OwnerRuleTests(unittest.TestCase):
    def test_our_own_file_is_opened(self):
        res = packages.read((DATA / "words.a3x").read_bytes(), None)
        self.assertEqual((res["kind"], res["opened"], len(res["members"])), ("AutoIt", True, 2))
        self.assertIn("test file of our own", packages.finding(res)["detail"])

    def test_any_other_file_stays_closed_and_the_reason_is_shown(self):
        raw = (DATA / "words.a3x").read_bytes()
        for data in (raw + b"\0", raw[:-1]):
            res = packages.read(data, None)
            self.assertEqual((res["opened"], res["members"]), (False, []))
            self.assertIn(autoit.WHY_NOT, packages.finding(res)["not_checked"])
        self.assertFalse(autoit.own(build_pe() + raw))

    def test_in_a_case(self):
        with tempfile.TemporaryDirectory() as box:
            case = cases.new_case(Path(box))
            cases.analyze(case, cases.add_evidence(case, "words.a3x", (DATA / "words.a3x").read_bytes())["id"])
            found = next(f for f in case.findings.all() if "AutoIt package" in f.title)
        self.assertEqual(found.title, "An AutoIt package: opened, 2 entries")


if __name__ == "__main__":
    unittest.main()
