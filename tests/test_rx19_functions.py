"""rx-19 (G23): function names in stripped static programs built with uClibc-ng and with the C libraries of 32-bit MIPS, and Go programs
whose names were replaced on purpose. Checked against unstripped twins and garble builds in lab/oracle_functions.py and lab/oracle_go_garble.py
(docs/oracle/functions-rx19-2026-12-22.txt); here: the pieces hold, and one real MIPS twin (musl, MIT licence) is named as its symbols say."""
import struct
import unittest
from pathlib import Path

from forensicsre.engines.binary import elf, functions, gocode

DATA = Path(__file__).resolve().parent / "data" / "rx19"


def header(big: bool, bits: int = 32, machine: int = 8) -> bytes:
    order = ">" if big else "<"
    return b"\x7fELF" + bytes([1 if bits == 32 else 2, 2 if big else 1, 1]) + bytes(9) + struct.pack(order + "HH", 2, machine) + bytes(40)


class MipsTests(unittest.TestCase):
    def test_machine_knows_both_byte_orders_of_32_bit_mips(self):
        self.assertEqual(functions.machine(header(True)), "mips")
        self.assertEqual(functions.machine(header(False)), "mipsel")
        self.assertEqual(functions.machine(header(True, 64)), "mips64")         # since reva-final-05
        self.assertEqual(functions.machine(header(False, 64, 62)), "64")

    def test_patterns_of_the_new_file(self):
        for kind in ("mips", "mipsel", "64", "32", "arm", "arm64"):
            with self.subTest(kind):
                p = functions.patterns(kind)
                self.assertTrue(any("uClibc-ng 1.0.54" in name for name in p["libraries"]))
                self.assertGreater(len(p[kind]), 100)
        self.assertTrue(all(type(k) is tuple for k in functions.patterns("mips")["mips"]))

    def test_a_stripped_mips_program_is_named_as_its_twin_says(self):
        data = (DATA / "mips32-musl-stripped").read_bytes()
        res = functions.scan(data, elf.parse(data))
        self.assertEqual(res["machine"], "mips")
        names = functions.names(res)
        for must in ("socket", "connect", "execve", "dup2", "fork", "getaddrinfo"):       # nm of the unstripped twin
            self.assertIn(must, names)
        self.assertTrue(res["libraries"][0]["name"].startswith("musl 1.2.5"))
        found = {f["address"]: f["names"] for f in res["recognised"]}
        self.assertIn("socket", found[0x00407040])
        self.assertIn("execve", found[0x00407180])
        finding = functions.finding(res, True)
        self.assertIn("32-bit MIPS (big-endian)", finding["not_checked"][0])


class GoTests(unittest.TestCase):
    @staticmethod
    def res(names):
        return {"functions": {0x1000 + i: (16, n) for i, n in enumerate(names)}, "version": "", "form": "1.20"}

    def test_made_up_package_names_are_seen(self):
        plain = ["runtime.main", "net/http.(*Client).Do", "main.main", "github.com/x/y.Run", "expandAVX512_1"] * 20
        garbled = plain + ["EdjZFi.(*HtIkag).cy6qRo", "Wv9eSnQfV.init", "a_GUPN2SG.Decrypt"] * 20
        self.assertFalse(gocode.replaced(self.res(plain))["likely"])
        got = gocode.replaced(self.res(garbled))
        self.assertTrue(got["likely"])
        self.assertEqual(got["replaced"], 60)
        self.assertIn("names replaced on purpose", gocode.finding(self.res(garbled))["title"])
        self.assertNotIn("replaced on purpose", gocode.finding(self.res(plain))["title"])

    def test_a_few_odd_names_are_not_enough(self):
        self.assertFalse(gocode.replaced(self.res(["runtime.main"] * 500 + ["Ab12.x"] * 10))["likely"])


if __name__ == "__main__":
    unittest.main()
