"""reva-more-05 (G23): C library names in stripped static programs from more library versions: glibc 2.24 to 2.43 and
musl 1.1.19 to 1.2.5 for MIPS32, MIPS64 in its n64 form, PowerPC and RISC-V (forensicsre/data/libc_patterns_cross.json.gz)."""
import gzip
import json
import lzma
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, functions  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "more05"
# least right names: about 90% of what the oracle run gave for these files (docs/oracle/functions-more05-2026-12-23.txt)
WANTED = {"musl-1.2.5-r13-v3.22-riscv64": ("riscv64", 130), "musl-1.2.2-r5-v3.14-ppc64le": ("ppc64le", 170),
          "glibc-2.42-mips64el": ("mips64el", 850)}


def plain(n):
    return re.sub(r"^(_+|libc_|GI_|nocancel_)+|@.*$", "", n).replace("_nocancel", "")


def load(name):
    data = lzma.decompress((DATA / (name + ".xz")).read_bytes())
    truth = {int(row.split()[0], 16): row.split()[1:] for row in (DATA / (name + ".txt")).read_text(encoding="utf-8").splitlines()}
    return data, elf.parse(data), truth


def clear():
    functions.patterns.cache_clear()
    functions._grouped.cache_clear()


def named(name):
    data, parsed, truth = load(name)
    got = functions.find(data, parsed)
    known = functions.recognise(got["image"], got["starts"])
    right = [a for a, (names, _s, _l) in known.items() if a in truth and {plain(n) for n in names} & {plain(n) for n in truth[a]}]
    wrong = [(hex(a), known[a][0], truth[a]) for a in known if a in truth and a not in right]
    return data, right, wrong


class Names(unittest.TestCase):
    def test_names_against_the_unstripped_twins(self):
        for name, (kind, least) in WANTED.items():
            with self.subTest(name):
                data, right, wrong = named(name)
                self.assertEqual(functions.machine(data), kind)
                self.assertGreaterEqual(len(right), least)
                self.assertEqual(wrong, [])

    def test_without_the_new_file_far_fewer_names(self):
        with mock.patch.object(functions, "CROSS_FILE", DATA / "no-such-file.json.gz"):
            clear()
            before = {n: len(named(n)[1]) for n in WANTED}
        clear()
        after = {n: len(named(n)[1]) for n in WANTED}
        for n in WANTED:
            self.assertGreater(after[n], 2 * before[n] + 50, (n, before[n], after[n]))


class PatternFile(unittest.TestCase):
    def test_file_is_gzip_json_of_the_known_format_with_every_group(self):
        raw = json.loads(gzip.decompress(functions.CROSS_FILE.read_bytes()))
        self.assertEqual(raw["format"], "forensicsre-code-patterns/1")
        self.assertEqual(sorted(raw["patterns"]), ["mips", "mips64", "mips64el", "mipsel", "ppc", "ppc64", "ppc64le", "riscv64"])
        self.assertTrue(any(x.startswith("glibc 2.24 ") for x in raw["libraries"]))
        self.assertTrue(any(x.startswith("musl 1.2.5 ") for x in raw["libraries"]))
        self.assertTrue(all(" n64 " in x for x in raw["libraries"] if " mips64" in x))

    def test_known_libraries_names_only_those_of_the_processor(self):
        risc, ppc = functions._known_libraries("riscv64"), functions._known_libraries("ppc64le")
        self.assertIn("2.43", risc)
        self.assertNotIn("ppc64el", risc)
        self.assertNotIn("riscv64", ppc)
        self.assertIn("musl", ppc)

    def test_damaged_or_missing_file_is_skipped_not_a_crash(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            for content in (b"", b"\x1f\x8b\x08\x00 cut", gzip.compress(b"{not json")):
                bad = tmp / "libc_patterns_cross.json.gz"
                bad.write_bytes(content)
                with mock.patch.object(functions, "CROSS_FILE", bad):
                    clear()
                    book = functions.patterns("riscv64")
                    self.assertIn("riscv64", book)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
            clear()

    def test_damaged_and_cut_off_programs_do_not_stop_it(self):
        for name in WANTED:
            data, _parsed, _ = load(name)
            for cut in (300, 5000, len(data) // 2):
                parsed = elf.parse(data[:cut])
                if parsed.get("ok"):
                    functions.scan(data[:cut], parsed)


if __name__ == "__main__":
    unittest.main()
