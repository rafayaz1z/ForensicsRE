"""rx-12 (gaps G4, G8): compiled Python, 3.8 to 3.14, rebuilt as source.

samples.zip: sample.py of the same folder (our own harmless program) compiled with the seven versions by lab/make_python_samples.sh.
The whole standard library of each version was compared in the lab: docs/oracle/python-source-2026-12-20.txt."""
import ast
import contextlib
import io
import itertools
import json
import marshal
import random
import struct
import sys
import tempfile
import time
import unittest
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from builders import build_pe  # noqa: E402
from test_packages import package  # noqa: E402

from forensicsre.core import addons  # noqa: E402
from forensicsre.engines.binary import pycode, pymarshal, pysource, python_code  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "python_code"
VERSIONS = [(3, v) for v in range(8, 15)]
HERE = sys.version_info[:2]


def samples() -> dict:
    with zipfile.ZipFile(DATA / "samples.zip") as z:
        return {tuple(map(int, n[7:-4].split("."))): z.read(n) for n in z.namelist()}


SAMPLES = samples()


def output(text: str) -> str:
    """What our own sample program prints."""
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        exec(compile(text, "sample.py", "exec", dont_inherit=True), {"__name__": "__main__"})
    return said.getvalue()


def rebuilt(text: str) -> tuple:
    """Source -> compiled by the Python that runs this test -> source again."""
    data = marshal.dumps(compile(text, "t.py", "exec", dont_inherit=True))
    out, _, failed = pysource.rebuild(pymarshal.load(data, HERE), HERE)
    return out, [why for _, why in failed]


def story(text: str) -> list:
    """What f(a) does, step by step, for every answer its helpers can give (a value, nothing, or one of two errors)."""
    class E(Exception):
        pass

    class F(Exception):
        pass

    class G(F):
        pass
    rows = []
    for way in itertools.product((0, 1, "E", "F"), repeat=5):
        steps, answers = [], iter(way)

        def helper(name):
            def do(*args):
                got = next(answers, 0)
                steps.append((name, [type(x).__name__ if isinstance(x, Exception) else x for x in args], got))
                if got in ("E", "F"):
                    raise (E if got == "E" else F)(name)
                return got
            return do

        @contextlib.contextmanager
        def w():
            steps.append("in")
            try:
                yield
            finally:
                steps.append("out")
        box = {k: helper(k) for k in "ghkm"} | {"E": E, "F": F, "G": G, "w": w}
        E.n = way[4]
        sys.modules["n"] = type("N", (), {"ok": staticmethod(helper("ok"))})
        try:
            exec(compile(text, "t.py", "exec", dont_inherit=True), box)
            out = box["f"](1)
            steps.append(("gives", list(out) if hasattr(out, "__next__") else out))
        except Exception as exc:
            steps.append(("error", type(exc).__name__))
        finally:
            del sys.modules["n"]
        rows.append(steps)
    return rows


def library(modules: dict) -> bytes:
    body, toc = bytes(17), []
    for name, code in modules.items():
        packed = zlib.compress(code)
        toc.append((name, (0, len(body), len(packed))))
        body += packed
    return b"PYZ\0" + body[4:8] + struct.pack("!I", len(body)) + body[12:] + marshal.dumps(toc)


class SampleTests(unittest.TestCase):
    def test_every_version_gives_a_program_that_does_the_same(self):
        self.assertEqual(sorted(SAMPLES), VERSIONS)
        want = output((DATA / "sample.py").read_text("utf-8"))
        for v, data in SAMPLES.items():
            with self.subTest(version=v):
                box = python_code.open_file(data)
                _, text, n, _ = python_code.source(box)
                self.assertEqual((box["version"], n["modules"], n["not_rebuilt"], n["not_read"]), (v, 1, 0, 0))
                self.assertEqual(output("\n".join(text)), want)

    def test_names_and_forms_of_the_original(self):
        for v, data in SAMPLES.items():
            with self.subTest(version=v):
                text = "\n".join(python_code.source(python_code.open_file(data))[1])
                for part in ("import os.path as paths", "from functools import reduce, wraps", "@noisy(times=3, sign='*')", "def noisy(times=2, *, sign='+'):",
                             "def mixed(a, b=2, /, c=3, *rest, d, e=5, **more):", "nonlocal count", "self.side, self.__secret = ", "except ValueError as problem:",
                             "finally:", "got = (yield n)", "end = (yield from numbers(9))", "async with contextlib.AsyncExitStack() as stack:",
                             "[y async for y in steps(x) if y]", "first, *middle, last = [", "assert a < b <= c, 'order'", "return i, cell", "del table[1][:]"):
                    self.assertIn(part.replace("return i, cell", "return (i, cell)"), text)

    def test_listing(self):
        listing, _, _, texts = python_code.source(python_code.open_file(SAMPLES[3, 12]))
        self.assertTrue(any(x.startswith("code <module>.Shape.of (line ") for x in listing))
        self.assertTrue(any("an error between" in x for x in listing))
        self.assertIn("aGFybWxlc3M=", texts)


class DamagedTests(unittest.TestCase):
    def test_damaged_files_never_crash(self):
        rng, start = random.Random(12), time.monotonic()
        for v, data in SAMPLES.items():
            for _ in range(40):
                bad = bytearray(data)
                for _ in range(rng.choice((1, 1, 3))):
                    bad[rng.randrange(16, len(bad))] = rng.randrange(256)
                if rng.random() < 0.2:
                    bad = bad[:rng.randrange(17, len(bad))]
                try:
                    box = python_code.open_file(bytes(bad))
                except python_code.NotReadable:
                    continue
                python_code.source(box, 20)                               # must not raise
        self.assertLess(time.monotonic() - start, 60)

    def test_lengths_that_lie(self):
        head = SAMPLES[3, 12][:16]
        for tail in (b"c" + b"\xff" * 40, b"c" + bytes(20) + b"(\xff\xff\xff\x7f", b"c" + b"(\x01\x00\x00\x00" * 5000, b"cr\x00\x00\x00\x00" * 9):
            _, text, n, _ = python_code.source(python_code.open_file(head + tail))
            self.assertEqual((n["modules"], n["not_read"]), (0, 1))
            self.assertIn("could not be read", "\n".join(text))

    def test_other_versions_are_named(self):
        for number in (3394, 3700):                                       # 3.7, and a later one
            with self.assertRaisesRegex(python_code.NotReadable, "3.8 to 3.14"):
                python_code.open_file(struct.pack("<H", number) + b"\r\n" + bytes(12) + b"\xe3" + bytes(50))
        self.assertFalse(python_code.is_pyc(b"\x55\x0d\r\n" + bytes(40)))

    def test_time_limit(self):
        box = python_code.open_file(SAMPLES[3, 12])
        n = python_code.source(box, 0)[2]
        self.assertEqual((n["modules"], n["left_out"]), (0, ["(module)"]))


@unittest.skipUnless(HERE in VERSIONS, "this Python is not one of the versions that are read")
class FormTests(unittest.TestCase):
    """Small pieces, compiled by the Python at hand: the text must come back, or at least compile to the same steps."""

    SAME = [
        "for a in b:\n    for c in a:\n        if c:\n            break\n    else:\n        d()\ne()",
        "try:\n    a()\nexcept (B, C) as e:\n    d(e)\nelse:\n    f()\nfinally:\n    g()",
        "x = a if b else c if d else e", "x = a < b < c or not d and e", "x = [*a, *b]", "f(*a, b, *c, d=1, **e)",
        "x[1:2, ::3] = y", "x.y[z] += 1", "a = b = c", "a, (b, *c) = d", "x = f'{a!r:>{w}}{b}'", "x = lambda a, *b, c=1, **d: (a, b, c, d)",
        "from . import a", "import a.b.c.d as e", "import a.b", "import a.b as c", "from ..b import c as d", "raise A from b", "x = (y := f(x)) + y", "x = [a for b in c if d for a in b if e]",
        "x = {a: b for a, b in c}", "x = {a for a in b}", "x = not not a", "x = (a for a in b)",
    ]

    STEPS = ["while a:\n    if b:\n        continue\n    c()\nelse:\n    d()", "x = {**a, 'b': 1, **c}", "del a.b, c[0]", "with a as (b, c), d:\n    e()"]

    def test_other_spelling_same_steps(self):
        for text in self.STEPS:
            with self.subTest(text=text):
                out, failed = rebuilt(text)
                self.assertEqual(failed, [])
                self.assertEqual(compile(out, "t.py", "exec").co_code, compile(text, "t.py", "exec").co_code)

    def test_forms(self):
        for text in self.SAME:
            with self.subTest(text=text):
                out, failed = rebuilt(text)
                self.assertEqual(failed, [])
                self.assertEqual(ast.dump(ast.parse(out)), ast.dump(ast.parse(text)))

    def test_old_f_strings(self):
        """Up to 3.11 no backslash may stand inside the brackets: written with format() instead."""
        clean = pysource.Clean()
        clean.old, clean.exact = True, False
        text = "'\\n'.join(a)"
        tree = clean.visit(ast.parse("f'{{x}} {" + text + "!r:>{w}} {b}'", mode="eval"))
        self.assertEqual(ast.unparse(tree), "'{{x}} {!r:>{}} {}'.format('\\n'.join(a), w, b)")

    def test_class_private_names_and_module(self):
        text = "class _A(B, metaclass=C):\n    __module__ = 're'\n    __x = 1\n\n    def __f(self):\n        return self.__x, super().g()"
        out, failed = rebuilt(text)
        self.assertEqual(failed, [])
        for part in ("class _A(B, metaclass=C):", "__module__ = 're'", "    __x = 1", "def __f(self):", "self.__x"):
            self.assertIn(part, out)

    def test_a_file_that_ends_early(self):
        for text in ("while True:\n    try:\n        a()\n    except B:\n        c()\n    else:\n        break", "if a:\n    b()\nelse:\n    c()\n    if d:\n        e()",
                     "from __future__ import annotations\na: int\nif b:\n    c: str = ''"):
            out, failed = rebuilt(text)
            self.assertEqual(failed, [])
            compile(out, "t.py", "exec")
            self.assertNotIn("return", out)

    def test_where_a_statement_stands_is_kept(self):
        """Found by running Python's own tests on the rebuilt library: the same steps at the wrong place are another program."""
        for text in (
            "def f(a):\n    while True:\n        try:\n            b = g(a)\n        except E as e:\n            e.x = 1\n            if e.n:\n                raise F(e)\n            if h(e):\n                raise G(e)\n            raise e\n        if not b:\n            break",
            "def f(a):\n    with w():\n        try:\n            g(a)\n        except E:\n            try:\n                g(a + 1)\n            except E as e:\n                if h(e):\n                    return None\n    return k(a)",
            "def f(a):\n    if a:\n        try:\n            import n\n            if not n.ok():\n                return False\n        except E:\n            return False\n    try:\n        return g(a)\n    except F:\n        return h(a)",
            "def f(a):\n    try:\n        if a:\n            return g(a)\n        try:\n            return h(a)\n        except E:\n            try:\n                return k(a)\n            except E:\n                pass\n    except F:\n        return 1\n    raise G(a)",
            "def f(a):\n    try:\n        g(a)\n    finally:\n        if a and not h(a):\n            try:\n                k(a)\n            except E:\n                pass\n        m(a)",
            "def f(a):\n    while False:\n        yield None",
        ):
            with self.subTest(text=text):
                out, failed = rebuilt(text)
                self.assertEqual(failed, [])
                self.assertEqual(story(out), story(text))

    def test_order_of_annotated_names(self):
        out, failed = rebuilt("class A:\n    b: int\n    c: str = ''\n    d: list\n    e: dict = None")
        self.assertEqual(failed, [])
        self.assertEqual([x.split(":")[0].strip() for x in out.splitlines() if ": " in x], ["b", "c", "d", "e"])

    def test_kinds_kept_as_text(self):
        out, failed = rebuilt("from __future__ import annotations\ndef f(a: int | None, b: 'x') -> list[str]:\n    pass")
        self.assertEqual(failed, [])
        self.assertIn("def f(a: int | None, b: 'x') -> list[str]:", out)

    def test_not_rebuilt_is_said(self):
        out, failed = rebuilt("def good():\n    return 1\n\ndef bad(a, b):\n    b = ((1 and k(b)) == (b if m(a) else b))\n    return b")
        self.assertEqual(len(failed), 1)
        self.assertIn("return 1", out)
        self.assertIn("not rebuilt as source", out)
        self.assertIn("COMPARE_OP", out)
        compile(out, "t.py", "exec")


class CaseTests(unittest.TestCase):
    def analyze(self, name, data):
        with tempfile.TemporaryDirectory() as tmp:
            box = Path(tmp)
            (box / name).write_bytes(data)
            case = cases.new_case(box / "cases")
            case.evidence.add(box / name)
            res = cases.analyze(case, "E001", "code_viewer")
            report = json.loads(Path(res["report_path"]).read_text("utf-8"))
            files = {f.name: f.read_text("utf-8") for f in (case.dir / "work").iterdir()}
            finding = case.findings.all()[-1]
            return finding if isinstance(finding, dict) else vars(finding), report, files

    def test_pyc(self):
        finding, report, files = self.analyze("x.pyc", SAMPLES[3, 8])
        self.assertIn("Python 3.8 bytecode, not source code", finding["title"])
        self.assertEqual(report["rebuilt_source"]["not_rebuilt"], 0)
        self.assertIn("class Shape:", files[report["rebuilt_source"]["file"]])

    def test_pyinstaller_program(self):
        raw = SAMPLES[3, 12][16:]
        data = build_pe() + package([("pyiboot01_bootstrap", b"s", 1, raw), ("start_here", b"s", 1, raw), ("PYZ.pyz", b"z", 0, library({"json": raw, "json.decoder": raw, "helper23": raw}))])
        finding, report, files = self.analyze("tool.exe", data)
        self.assertEqual((report["python"]["scripts"], report["python"]["modules"]), (["start_here"], ["helper23"]))
        self.assertEqual(sorted(report["python"]["standard_modules"]), ["json", "json.decoder", "pyiboot01_bootstrap"])
        self.assertIn("# ===== script start_here", files[report["rebuilt_source"]["file"]])
        self.assertTrue(any("by its name alone" in x for x in finding["not_checked"]))

    def test_locked_modules_are_said(self):
        raw = SAMPLES[3, 12][16:]
        lib = bytearray(library({"helper23": raw}))
        lib[17:60] = bytes(43)
        finding, report, _ = self.analyze("tool.exe", build_pe() + package([("start_here", b"s", 1, raw), ("PYZ.pyz", b"z", 0, bytes(lib))]))
        self.assertTrue(any("--key" in x for x in finding["not_checked"]))

    def test_old_python_falls_back_to_machine_code(self):
        finding, report, _ = self.analyze("tool.exe", build_pe() + package([("start_here", b"s", 1, b"x")], version=307))
        self.assertNotIn("python", report)
        self.assertIn("Python 3.7", json.dumps([finding, report], default=str))


if __name__ == "__main__":
    unittest.main()
