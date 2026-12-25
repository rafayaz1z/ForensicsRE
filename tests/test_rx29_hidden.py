"""rx-29 (G5): hidden texts whose key the code builds (found by reading the code, nothing is run) and short XOR texts. The samples in
tests/data/rx29 are C programs built by gcc in the lab (lab/oracle_hidden_rx29.py; -O0 and -O2, stripped); their sources stand next to
them and answers.txt holds the planted texts. Repeating patterns that a cipher makes from repeated bytes are not texts."""
import os
import unittest
from pathlib import Path

from forensicsre.engines.binary import elf, hidden_deep, strings

DATA = Path(__file__).resolve().parent / "data" / "rx29"
ANSWERS = {row.split("\t")[0]: row.split("\t")[1:] for row in (DATA / "answers.txt").read_text(encoding="utf-8").splitlines() if row}


def texts(name):
    data = (DATA / name).read_bytes()
    res = hidden_deep.decode(data, elf.parse(data), strings.extract(data))
    return res["texts"]


class KeysBuiltByCode(unittest.TestCase):
    def check(self, name, method_part):
        found = texts(name)
        for want in ANSWERS[name]:
            rows = [r for r in found if r["decoded"].rstrip("\0") == want]
            self.assertTrue(rows, (name, want, [r["decoded"] for r in found]))
            self.assertIn(method_part, rows[0]["method"] + " " + rows[0]["key_from"])
        planted = ANSWERS[name]
        self.assertEqual([r["decoded"] for r in found if not any(p in r["decoded"] for p in planted)], [])   # nothing else

    def test_aes_key_written_onto_the_stack_by_code_O0(self):
        self.check("aes128cbc-keycode-O0", "the code at offset")

    def test_aes_key_written_onto_the_stack_by_code_O2(self):
        self.check("aes128cbc-keycode-O2", "AES-128-CBC")                   # gcc -O2 keeps the key in the data and copies it: found there

    def test_short_xor_key_in_the_loop(self):
        self.check("xor1-loop-O0", "XOR")
        self.check("xor1-loop-O2", "XOR")

    def test_short_xor_four_byte_key_written_by_code(self):
        self.check("xor4-stack-O0", "4-byte key")
        self.check("xor4-stack-O2", "4-byte key")

    def test_short_xor_key_from_outside_only_known_names(self):
        self.check("xor1-outside-O0", "XOR")
        self.check("xor1-outside-O2", "XOR")
        for r in texts("xor1-outside-O0"):
            self.assertEqual(r["confidence"], "low")                     # no key in the program: a known name, nothing more


class Repeats(unittest.TestCase):
    def test_repeating_patterns_are_not_texts(self):
        for s in ("HzC" * 30, "'\t\"" * 30, "##c" * 30, "_,}" * 30, "^a!" * 30, "ab" * 20, "x" * 40):
            self.assertTrue(hidden_deep._repeats(s), s)
        for s in ("message open never key garden quiet morning river people", "http://10.0.0.5/a", "VirtualAlloc"):
            self.assertFalse(hidden_deep._repeats(s), s)

    def test_short_names_need_an_exact_known_name(self):
        self.assertTrue(hidden_deep._known_short(b"VirtualAlloc"))
        self.assertTrue(hidden_deep._known_short(b"kernel32.dll"))
        self.assertTrue(hidden_deep._known_short(b"cmd.exe /c whoami"))
        self.assertTrue(hidden_deep._known_short(b"http://10.0.0.5/a"))
        self.assertTrue(hidden_deep._known_short(b"KERNEL32.DLL"))
        self.assertTrue(hidden_deep._known_short(b"WinHttp.dll"))
        for s in (b"Virtualalloc", b"hello", b"abcdefg", b"xQ#v!lk", b"VirtualAllocXX", b".dll", b"net", b"6llLli.dll", b"Lli.dll", b"sc msw",
                  b"/dev/hd"):
            self.assertFalse(hidden_deep._known_short(s), s)

    def test_capitals_are_not_a_hidden_name(self):
        blob = b"\0CONNECT\0SELECT\0SOCKET\0LISTEN\0" * 4                   # XOR 0x20 would give connect, select ...: left out
        self.assertEqual(hidden_deep._short_names(blob, [(0, len(blob))], {}, [], 10 ** 12), [])
        code = b"\x34\x20\x88\x04\x0a\x48\xff\xc1\x48\x39\xd1\x75\xf3" * 2      # xor al, 0x20 in a loop: not taken as a key
        self.assertNotIn(0x20, hidden_deep._code_keys([(0, code)], 10 ** 12)[0])

    def test_random_data_gives_no_short_names(self):
        blob = os.urandom(1 << 16)
        found = hidden_deep._short_names(blob, [(0, len(blob))], {}, [], 10 ** 12)
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
