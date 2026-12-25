"""rx-06 (G23): functions found behind the end of another one (ARM, 64-bit ARM, x86), musl and Android fingerprints, and the index that Go programs carry.
Real programs: lab/oracle_functions.py and lab/oracle_go.py (docs/oracle/functions-more-2026-12-20.txt)."""
import random
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from builders import build_elf  # noqa: E402

from forensicsre.engines.binary import armflow, callmap, codeflow, elf, functions as fn, gocode, native  # noqa: E402

DATA = Path(__file__).resolve().parent / "data"


def later():
    return time.monotonic() + 20


class FlowTests(unittest.TestCase):
    def real(self, name):
        data = (DATA / name).read_bytes()
        p = elf.parse(data)
        image = callmap.Image(data, p)
        names = {a: n for a, n in native._symbols(image).items() if n.startswith("f_")}
        self.assertGreater(len(names), 20)
        return p, image, names

    def test_arm_functions_stand_behind_each_other(self):
        for name in ("risc/arm", "risc/thumb"):
            with self.subTest(name):
                p, image, names = self.real(name)
                first = min(names)
                ranges = [(a, c) for a, _o, c in image.code]
                got = armflow.more(ranges, {first & ~1: bool(first & 1)}, later())
                self.assertLessEqual(len({a & ~1 for a in names} - {first & ~1} - set(got)), 1)     # ARM: one switch by adding to pc, nothing is concluded there
                self.assertEqual({got[a & ~1] for a in names if a & ~1 in got}, {name == "risc/thumb"})

    def test_arm64_and_x86(self):
        for name, kind in (("risc/arm64", "arm64"), ("flow/shapes64", "64"), ("flow/shapes32", "32")):
            with self.subTest(name):
                p, image, names = self.real(name)
                known = sorted(names)[::2]
                got = codeflow.more([(a, c) for a, _o, c in image.code], known, kind, later())
                missed = set(names) - set(known) - set(got)               # behind a switch, and behind a call that never comes back, nothing is concluded
                self.assertLessEqual(len(missed), 3, [names[a] for a in missed])

    def test_a_jump_to_an_unknown_place_ends_the_walk(self):
        code = bytes.fromhex("ffe0" "90" * 1 + "c3" * 20)                  # jmp rax
        self.assertEqual(codeflow.more([(0x1000, code)], [0x1000], "64", later()), {})

    def test_numbers_behind_thumb_code_are_no_function(self):
        # ldr r0,[pc,#4]; bx lr; (2 numbers); push {r4,lr}; pop {r4,pc}
        code = struct.pack("<4H", 0x4801, 0x4770, 0xBF00, 0xBF00) + struct.pack("<II", 0x12345678, 0x00020001) + struct.pack("<2H", 0xB510, 0xBD10)
        self.assertEqual(armflow.more([(0x8000, code)], {0x8000: True}, later()), {0x8010: True})

    def test_any_bytes(self):
        r = random.Random(6)
        for _ in range(60):
            code = r.randbytes(400)
            armflow.more([(0, code)], {0: bool(r.randrange(2))}, later())
            for kind in ("64", "32", "arm64"):
                codeflow.more([(0, code)], [0], kind, later())


class PatternTests(unittest.TestCase):
    def test_new_libraries_are_there_for_every_processor(self):
        for kind in ("64", "32", "arm", "arm64"):
            known = fn._known_libraries(kind)
            for text in ("musl 1.1.22", "1.2.5", "Android NDK r21e", "NDK r29", "glibc"):
                self.assertIn(text, known)
            self.assertGreater(sum(map(len, fn.patterns(kind)[kind].values())), 12_000)

    def test_short_shapes_are_left_out_on_arm64(self):
        for rows in fn.patterns("arm64")["arm64"].values():
            for size, holes, _d, _n, _l in rows:
                self.assertGreaterEqual(size - sum(n for _a, n in holes), 40 if holes else 24)


ROWS = [("main.main", 48), ("main.(*box).Grow", 16), ("runtime.main", 32), ("example.org/lantern/part.Run", 16), ("strings.Map[...]", 16)]


def go_program(form="1.20", bits=64, big=False, start_known=True, rows=ROWS, build=True, magic=None):
    """A small ELF file with the function table of the given form, as the Go source (runtime/symtab.go) describes it."""
    order, word = ">" if big else "<", bits // 8
    kind = "Q" if word == 8 else "I"
    text = bytes(range(256)) * 1
    machine = {(64, False): 62, (32, False): 3, (32, True): 8, (64, True): 8}[bits, big]

    def make(base, table_at):
        names, places = bytearray(b"\0"), []
        for name, _n in rows:
            places.append(len(names))
            names += name.encode() + b"\0"
        small = form in ("1.18", "1.20")
        step = 4 if small else word
        starts = [0]
        for _name, n in rows:
            starts.append(starts[-1] + n)
        count = {"1.2": 1, "1.16": 7}.get(form, 8)
        head = 8 + count * word
        unit = "I" if small else kind
        rel = 0 if small else base
        index = (2 * len(rows) + 1) * step
        begin = head if form == "1.2" else head + len(names) + -(head + len(names)) % 8
        infos = b"".join(struct.pack(f"{order}{unit}i", s + rel, p + (head + index + 64 * len(rows) if form == "1.2" else 0)) for s, p in zip(starts, places))
        size = step + 4
        shift = begin if form == "1.2" else 0
        body = b"".join(struct.pack(f"{order}2{unit}", s + rel, shift + index + i * size) for i, s in enumerate(starts[:-1])) + struct.pack(f"{order}{unit}", starts[-1] + rel)
        out = struct.pack(f"{order}I4B", magic or {v: k for k, v in gocode.MAGICS.items()}[form], 0, 0, 1, word)
        if form == "1.2":
            out += struct.pack(f"{order}{kind}", len(rows)) + body + infos
            return out.ljust(head + index + 64 * len(rows), b"\0") + bytes(names)
        numbers = [len(rows), 1] + ([base if start_known else 0] if small else []) + [head, 0, 0, 0, begin]
        return (out + struct.pack(f"{order}{count}{kind}", *numbers) + bytes(names)).ljust(begin, b"\0") + body + infos

    info = b""
    if build:
        told = b"0w\xaf\x0c\x92t\x08\x02A\xe1\xc1\x07\xe6\xd6\x18\xe6path\texample.org/lantern\nmod\texample.org/lantern\t(devel)\t\ndep\texample.org/other\tv1.2.3\th1:x=\nbuild\tGOOS=linux\n" + b"\xf92C1\x86\x18 r\x00\x82B\x10A\x16\xd8\xf2"
        info = (gocode.BUILD + b"\x08\x02").ljust(32, b"\0") + b"\x08go1.26.8" + bytes([len(told) & 127 | 128, len(told) >> 7]) + told
    for base in (0, None):
        if base is None:
            base = next(s["addr"] for s in elf.parse(data)["sections"] if s["name"] == ".text")
        data = build_elf(bits=bits, machine=machine, dynamic=False, interp=None, etype=2, text=text, rodata=make(base, 0) + info, **({"endian": "big"} if big else {}))
    return data, base


def look(data):
    return gocode.read(callmap.Image(data, elf.parse(data)))


class GoTests(unittest.TestCase):
    def test_all_forms(self):
        for form in gocode.MAGICS.values():
            for bits in (64, 32):
                with self.subTest(form=form, bits=bits):
                    data, base = go_program(form, bits)
                    res = look(data)
                    self.assertEqual(res["form"], form)
                    self.assertEqual([(a - base, n, name) for a, (n, name) in res["functions"].items()],
                                     [(0, 48, "main.main"), (48, 16, "main.(*box).Grow"), (64, 32, "runtime.main"), (96, 16, "example.org/lantern/part.Run"), (112, 16, "strings.Map[...]")])

    def test_since_1_26_the_start_of_the_code_is_not_in_the_table(self):
        data, base = go_program(start_known=False)
        self.assertEqual(min(look(data)["functions"]), base)

    def test_build_information(self):
        res = look(go_program()[0])
        self.assertEqual((res["version"], res["path"], res["module"], res["needs"], res["settings"]),
                         ("go1.26.8", "example.org/lantern", "example.org/lantern (devel)", ["example.org/other v1.2.3"], {"GOOS": "linux"}))
        self.assertEqual(gocode.own_parts(res), {"main": 2, "example.org/lantern/part": 1})

    def test_a_table_that_does_not_fit_is_not_used(self):
        for change in ({"rows": [("a", 3000)]}, {"rows": []}):
            data, _ = go_program(build=False, **change)
            self.assertIsNone(look(data))
        self.assertIsNone(look(build_elf()))

    def test_damaged(self):
        r = random.Random(9)
        for form in gocode.MAGICS.values():
            whole, _ = go_program(form)
            for _ in range(60):
                data = bytearray(whole)
                for _ in range(8):
                    data[r.randrange(64, len(data))] = r.randrange(256)
                p = elf.parse(bytes(data))
                if p.get("ok"):
                    gocode.read(callmap.Image(bytes(data), p))

    def test_finding_and_listing(self):
        data, base = go_program()
        with tempfile.TemporaryDirectory() as tmp:
            case = cases.new_case(Path(tmp))
            ev = cases.add_evidence(case, "p", data)
            cases.analyze(case, ev["id"])
            f = next(f for f in case.findings.all() if "go" in f.tags)
        self.assertEqual((f.title, f.severity), ("Go program (go1.26.8): 5 functions with names", "info"))
        self.assertIn("main.(*box).Grow, main.main", f.detail)
        self.assertIn("example.org/other v1.2.3", f.detail)
        self.assertTrue(any("can be changed" in n for n in f.not_checked))
        program = native.read(data, elf.parse(data))
        self.assertEqual(program.name(base), "main.main")


if __name__ == "__main__":
    unittest.main()
