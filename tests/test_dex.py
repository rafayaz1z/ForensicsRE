"""re-17 (G67): Android DEX. round.dex: our own lab/JavaRound.java and JavaRound2.java, made with dalvik-exchange; round.dexdump.txt is what
dexdump says about it (lab/oracle_dex.py compares larger files)."""
import random
import re
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_java import DATA, analyze, jar  # noqa: E402

from forensicsre.engines.binary import dex  # noqa: E402

ROUND = (DATA / "round.dex").read_bytes()


def plain(text):
    """Only the hex digits of a number are compared: int, float or double is the reader's choice."""
    return re.sub(r"#(?:int|long|float|double) \S+ (?=// #)", "", text).replace("nop // spacer", "nop")


class DexTests(unittest.TestCase):
    def test_same_instructions_as_dexdump(self):
        want = [plain(x) for x in (DATA / "round.dexdump.txt").read_text(encoding="utf-8").splitlines()]
        d = dex.Dex(ROUND)
        got = [plain(f"{at:04x}: {name} {text}".strip()) for c in d.classes() for m in c["methods"] if m["code"]
               for at, name, text, _ in d.instructions(d.code(m["code"])["units"])]
        self.assertEqual(got, want)
        self.assertEqual(len(got), 1099)

    def test_listing(self):
        counts = {}
        text = "\n".join(dex.listing(dex.Dex(ROUND), counts))
        self.assertEqual((counts["classes"], counts["methods"], counts["instructions"], counts["not_decoded"]), (2, 41, 1099, 0))
        for must in ("public class JavaRound2 implements java.lang.Comparable", "java.util.List items", "catch java.lang.NumberFormatException at ", "catch everything at "):
            self.assertIn(must, text)

    def test_checksums(self):
        self.assertEqual(dex.Dex(ROUND).checks, {"adler32": True, "sha1": True})
        changed = bytearray(ROUND)
        changed[-1] ^= 1
        self.assertEqual(dex.Dex(bytes(changed)).checks, {"adler32": False, "sha1": False})

    def test_every_opcode_has_a_size(self):
        gaps = [op for op in range(256) if op not in dex.OPS]
        self.assertEqual(gaps, [*range(0x3E, 0x44), 0x73, 0x79, 0x7A, *range(0xE3, 0xFA)])        # unused in the format
        for name, form, _ in dex.OPS.values():
            self.assertIn(form[0], "12345", name)

    def test_damaged_files_never_crash(self):
        rng = random.Random(17)
        for _ in range(500):
            broken = bytearray(ROUND)
            for _ in range(rng.randrange(1, 6)):
                broken[rng.randrange(32, len(broken))] = rng.randrange(256)
            try:
                d = dex.Dex(bytes(broken[:rng.choice((len(broken), len(broken), rng.randrange(8, len(broken))))]))
            except dex.NotReadable:
                continue
            for _ in dex.listing(d, {}):
                pass

    def test_huge_counts_stop(self):
        broken = bytearray(ROUND)
        struct.pack_into("<I", broken, 96, 0x7FFFFFFF)
        with self.assertRaises(dex.NotReadable):
            dex.Dex(bytes(broken))


class DexAddonTests(unittest.TestCase):
    analyze = analyze

    def test_apk(self):
        case, _, found = self.analyze(jar(classes_dot_dex=ROUND, classes2_dot_dex=b"nothing", AndroidManifest_dot_xml="x"))
        f = found[0]
        self.assertEqual([x.title for x in found[1:]], ["App signature: none found"])
        self.assertEqual((f.severity, f.title), ("info", "Android code listing: 2 classes, 41 methods, 1099 instructions (Dalvik, not source code)"))
        self.assertTrue(any("classes2.dex" in n for n in f.not_checked))
        self.assertTrue(any("manifest could not be read" in n for n in f.not_checked))
        self.assertIn("invoke-direct {v0}, Ljava/lang/Object;.<init>:()V", (case.dir / "work" / "E001-code_viewer-001.txt").read_text(encoding="utf-8"))
        for word in ("safe", "clean", "malicious", "proof"):
            self.assertNotIn(word, (f.title + " ".join(f.not_checked)).lower())

    def test_changed_dex_is_said(self):
        changed = bytearray(ROUND)
        changed[-1] ^= 1
        self.assertIn("adler32 does not fit", self.analyze(bytes(changed))[2][0].detail)

    def test_damaged_dex(self):
        self.assertEqual(self.analyze(ROUND[:300])[2][0].title, "No Android code listing was made")


if __name__ == "__main__":
    unittest.main()
