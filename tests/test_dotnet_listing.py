"""Code Viewer 0.1.0 (branch dotnet-listing, plan Stage 1b): classes, methods and IL instructions of a .NET program,
read by our own metadata reader. Never C# source, never run. The sample is lab/demo/dotnet/DemoLogin.cs, our own
harmless program, compiled with the .NET Framework csc.exe and kept as text in tests/data/dotnet_demologin.b64."""
import base64
import json
import random
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from builders import build_elf, build_pe  # noqa: E402

from forensicsre.core import addons, coverage  # noqa: E402
from forensicsre.core.case import Case  # noqa: E402
from forensicsre.engines.binary import dotnet, pe  # noqa: E402

SAMPLE = base64.b64decode((ROOT / "tests" / "data" / "dotnet_demologin.b64").read_text(encoding="ascii"))


def load(data=SAMPLE):
    return dotnet.read(data, pe.parse(data))


def method(program, name):
    return next(m for t in program.types for m in t["methods"] if f"{t['name']}::{m['name']}" == name)


def text(program, name):
    return "\n".join(program.method_lines(method(program, name)))


class ReaderTests(unittest.TestCase):
    def test_types_and_methods(self):
        p = load()
        self.assertEqual(p.assembly["name"], "DemoLogin")
        self.assertTrue(p.runtime.startswith("v4.0"))
        self.assertEqual({t["name"]: t["kind"] for t in p.types if t["name"] != "<Module>"},
                         {"Demo.Login": "class", "Demo.IShape": "interface", "Demo.Box`1": "class",
                          "Demo.Box`1/Inner": "class"})
        login = next(t for t in p.types if t["name"] == "Demo.Login")
        self.assertEqual([m["name"] for m in login["methods"]],
                         ["GetTickCount", "CheckPassword", "Sum", "Describe", "Main"])

    def test_declarations(self):
        p = load()
        for name, want in (("Demo.Login::CheckPassword", "public static bool CheckPassword(string password)"),
                           ("Demo.Login::Sum", "public static int Sum(int[] marks)"),
                           ("Demo.Box`1::Get", "public T Get()"),
                           ("Demo.Box`1/Inner::Half", "public double Half(double x)"),
                           ("Demo.IShape::Area", "public abstract virtual double Area()")):
            with self.subTest(name):
                self.assertEqual(method(p, name)["declaration"], want)

    def test_password_check_reads_like_the_source(self):
        self.assertEqual([line.strip() for line in load().method_lines(method(load(), "Demo.Login::CheckPassword"))[1:]],
                         ["IL_0000: ldarg.0    // password", 'IL_0001: ldstr "falcon-2026"',
                          "IL_0006: call bool System.String::op_Equality(string, string)", "IL_000B: ret"])

    def test_switch_branches_numbers_and_other_scripts(self):
        p = load()
        self.assertRegex(text(p, "Demo.Login::Describe"), r"switch \(IL_[0-9A-F]{4}(, IL_[0-9A-F]{4}){3}\)")
        self.assertIn('ldstr "unknown – اردو"', text(p, "Demo.Login::Describe"))
        self.assertIn("ldc.r8 2.5", text(p, "Demo.Box`1/Inner::Half"))
        self.assertIn("ldc.i8 1234567890123", text(p, "Demo.Box`1/Inner::Big"))
        self.assertRegex(text(p, "Demo.Login::Sum"), r"blt\.s IL_[0-9A-F]{4}")

    def test_try_catch(self):
        self.assertRegex(text(load(), "Demo.Login::Main"),
                         r"try IL_0000 to IL_[0-9A-F]{4}, catch \(System\.IndexOutOfRangeException\) IL_")

    def test_native_windows_function(self):
        p = load()
        self.assertEqual(p.native, [{"method": "Demo.Login::GetTickCount", "library": "kernel32.dll",
                                     "function": "GetTickCount"}])
        self.assertIn("no IL: calls GetTickCount in kernel32.dll", text(p, "Demo.Login::GetTickCount"))

    def test_generic_names_belong_to_the_member_not_to_the_caller(self):
        p = load()
        p.owner_type, p.owner_method = (0x02, 3), None
        real = p._row
        p._row = lambda t, i: [(0x01, 1), 0, 1] if (t, i) == (0x0A, 999) else real(t, i)
        p.heaps["#Blob"] = b"\x00\x05\x20\x01\x01\x13\x00" + p.heaps["#Blob"]      # void (!0)
        p.generics[((0x02, 3), 0)] = "T"
        self.assertTrue(p._member(0x0A, 999).endswith("(!0)"), p._member(0x0A, 999))

    def test_counts_and_strings(self):
        p = load()
        listing = list(p.listing())
        self.assertEqual((p.counts["types"], p.counts["methods"], p.counts["not_decoded"]), (4, 11, 0))
        self.assertIn("falcon-2026", p.strings)
        self.assertEqual(sum(1 for line in listing if line.strip().startswith("IL_")), p.counts["instructions"])
        self.assertEqual(p.limits, [])

    def test_not_dotnet(self):
        for data in (build_pe(), build_pe(clr="fake"), build_elf(), b"hello"):
            with self.assertRaises(dotnet.NotReadable):
                load(data)

    def test_method_limit_is_said(self):
        p = dotnet.read(SAMPLE, pe.parse(SAMPLE), max_methods=3)
        list(p.listing())
        self.assertEqual(p.counts["methods"], 3)
        self.assertTrue(any("first 3 methods" in x for x in p.limits), p.limits)

    def test_hidden_characters_become_codes(self):
        data = SAMPLE.replace("falcon".encode("utf-16-le"), "fal‮c\n".encode("utf-16-le"))
        out = text(load(data), "Demo.Login::CheckPassword")
        self.assertIn("[U+202E]", out)
        self.assertIn("[U+000A]", out)

    def test_damaged_files_never_crash_or_hang(self):
        rng, start, read = random.Random(11), time.monotonic(), 0
        for _ in range(1500):
            bad = bytearray(SAMPLE)
            for _ in range(rng.randint(1, 6)):
                bad[rng.randrange(0x200, 0xE00)] = rng.randrange(256)
            try:
                p = load(bytes(bad))
                list(p.listing())
                read += 1
            except dotnet.NotReadable:
                pass
        self.assertGreater(read, 300)
        self.assertLess(time.monotonic() - start, 90)

    def test_cut_files_never_crash(self):
        for size in range(0, len(SAMPLE), 37):
            try:
                list(load(SAMPLE[:size]).listing())
            except dotnet.NotReadable:
                pass


class AddonTests(unittest.TestCase):
    def analyze(self, data):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        sample = Path(tmp.name) / "sample.bin"
        sample.write_bytes(data)
        case = Case.create(tmp.name, "NET-1", examiner="t", title="t", authorized=True)
        case.evidence.add(sample)
        module, manifest = addons.load_entry(ROOT, "code_viewer")
        result = module.run(case, "E001", root=ROOT, manifest=manifest)
        self.assertEqual(sample.read_bytes(), data)
        return case, result, case.findings.all()

    def test_finding_and_listing_file(self):
        case, result, found = self.analyze(SAMPLE)
        self.assertEqual(len(found), 1)
        f = found[0]
        self.assertEqual((f.severity, f.confidence), ("info", "high"))
        self.assertIn(".NET code listing: 4 types, 11 methods", f.title)
        self.assertIn("IL instructions, not source code", f.title)
        self.assertIn("GetTickCount in kernel32.dll", f.detail)
        listing = (case.dir / "work" / "E001-code_viewer-001.txt").read_text(encoding="utf-8")
        self.assertIn('ldstr "falcon-2026"', listing)
        self.assertIn('ldstr "falcon-2026"', result["summary_text"])
        data = json.loads((case.dir / "work" / "E001-code_viewer-001.json").read_text(encoding="utf-8"))
        self.assertEqual(data["counts"]["methods"], 11)
        log = case.custody.entries()
        self.assertEqual([e["action"] for e in log][-2:], ["analysis_started", "analysis_finished"])
        self.assertTrue(case.custody.verify()[0])

    def test_limits_are_said(self):
        text_ = " | ".join(self.analyze(SAMPLE)[2][0].not_checked)
        for must in ("not run", "source code", "behaviour", "obfuscat", "precompiled"):
            self.assertIn(must, text_)

    def test_not_a_dotnet_program(self):                    # since 0.4.0 (re-15) its machine code is listed
        _, result, found = self.analyze(build_pe())
        self.assertEqual(len(found), 1)
        self.assertIn("Machine code listing: 1 functions, 1 x86 instructions (not source code)", found[0].title)
        self.assertEqual(found[0].severity, "info")
        self.assertIn("not a .NET program", found[0].detail)

    def test_wording(self):
        f = self.analyze(SAMPLE)[2][0]
        low = " ".join([f.title, *f.not_checked]).lower()
        for word in ("safe", "clean", "malicious", "proof", "decompiled"):
            self.assertNotIn(word, low)

    def test_changed_evidence_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "s.bin"
            sample.write_bytes(SAMPLE)
            case = Case.create(tmp, "NET-2", examiner="t", title="t", authorized=True)
            case.evidence.add(sample)
            sample.write_bytes(SAMPLE + b"x")
            module, manifest = addons.load_entry(ROOT, "code_viewer")
            with self.assertRaises(ValueError):
                module.run(case, "E001", root=ROOT, manifest=manifest)
            self.assertEqual(case.findings.all(), [])

    def test_board(self):
        row = {r["name"]: r for r in coverage.build_board(ROOT)}["Code Viewer"]
        self.assertEqual((row["status"], row["where"]), ("partial", "Level 3, Stage 1b"))
        for must in ("IL", "not C# source", "Java", "G8"):
            self.assertIn(must, row["note"])


if __name__ == "__main__":
    unittest.main()
