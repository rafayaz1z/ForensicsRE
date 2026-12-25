"""reva-final-07 (G67): the resource table and signature of a bundle, the source stamp, and what the Kotlin compiler writes about classes."""
import io
import random
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre.engines.binary import android, android_set, apksig, dex, java, kotlin_meta  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "final07"
with zipfile.ZipFile(Path(__file__).resolve().parent / "data" / "android_set" / "samples.zip") as _z:
    FILES = {n: _z.read(n) for n in _z.namelist()}


def file(name):
    return (DATA / name).read_bytes()


class BundleTable(unittest.TestCase):
    def test_same_resources_as_in_the_finished_app(self):
        with zipfile.ZipFile(io.BytesIO(FILES["app.aab"])) as z:
            got = android_set.table(z.read("base/resources.pb"))
        want = []
        for name in FILES:
            if name.endswith(".apk") and name.startswith("base"):
                with zipfile.ZipFile(io.BytesIO(FILES[name])) as z:
                    want = android.resources(z.read("resources.arsc"))["items"]
                break
        self.assertTrue(got["items"])
        self.assertEqual({(n, label, v, one) for n, label, v, one, _ in want} - {(n, label, v, one) for n, label, v, one, _ in got["items"]}, set())

    def test_variants(self):
        self.assertEqual(android_set._variant(b""), "default")
        self.assertEqual(android_set._variant(b"\x1a\x05de-AT" + b"\xc0\x01\x15"), "de-rAT-v21")
        self.assertEqual(android_set._variant(b"\x90\x01\xc0\x02"), "xhdpi")

    def test_damaged_table_is_a_problem_not_a_crash(self):
        with zipfile.ZipFile(io.BytesIO(FILES["app.aab"])) as z:
            raw = z.read("base/resources.pb")
        rng = random.Random(3)
        for _ in range(200):
            bad = bytearray(raw[:rng.randrange(1, len(raw))])
            bad[rng.randrange(len(bad))] = rng.randrange(256)
            box = io.BytesIO()
            with zipfile.ZipFile(io.BytesIO(FILES["app.aab"])) as z, zipfile.ZipFile(box, "w") as to:
                for i in z.infolist():
                    to.writestr(i.filename, bytes(bad) if i.filename == "base/resources.pb" else z.read(i))
            self.assertEqual(android_set.read(box.getvalue())["kind"], "bundle")


class Stamp(unittest.TestCase):
    def test_stamp_fits_for_all_three_schemes(self):
        got = apksig.read(file("stamped.apk"))
        self.assertEqual([(x["scheme"], x["fits"]) for x in got["stamp"]["schemes"]], [("v1", True), ("v2", True), ("v3", True), ("its own notes (time, older keys)", True)])
        self.assertTrue(got["stamp"]["named"])
        f = apksig.finding(got)
        self.assertIn("the package fits its signature", f["title"])
        self.assertIn("'Lab Store'", f["detail"])
        self.assertIn("as it says itself", f["detail"])

    def test_a_changed_stamp_does_not_fit(self):
        data = file("stamped.apk")
        at = data.index(b"\x0d\x80\xff\x6d")                              # the number of the stamp's part
        size = int.from_bytes(data[at - 8:at], "little")
        for step in (size - 60, size - 300, size // 2):
            bad = bytearray(data)
            bad[at + step] ^= 1
            f = apksig.finding(apksig.read(bytes(bad)))
            self.assertNotIn("the package fits", f["title"])

    def test_a_stamp_that_was_taken_out(self):
        data = bytearray(file("stamped.apk"))
        at = data.index(b"\x0d\x80\xff\x6d")
        data[at:at + 4] = b"\x01\x02\x03\x04"
        got = apksig.read(bytes(data))
        self.assertIsNone(got["stamp"])
        self.assertTrue(any("taken out" in n for n in got["notes"]))
        self.assertIn("taken out", apksig.finding(got)["title"])

    def test_bundle_signature(self):
        self.assertEqual(apksig.bundle_finding(apksig.bundle(file("signed.aab")))["title"], "App bundle signature (v1): the bundle fits its signature")
        f = apksig.bundle_finding(apksig.bundle(FILES["app.aab"]))
        self.assertEqual((f["title"], f["severity"]), ("App bundle signature: none found", "info"))
        box = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(file("signed.aab"))) as z, zipfile.ZipFile(box, "w") as to:
            for i in z.infolist():
                to.writestr(i.filename, z.read(i) + b"x" * (i.filename == "base/dex/classes.dex"))
        f = apksig.bundle_finding(apksig.bundle(box.getvalue()))
        self.assertEqual(f["severity"], "medium")
        self.assertIn("changed files: base/dex/classes.dex", f["detail"])


class Kotlin(unittest.TestCase):
    def test_dex_and_jar_say_the_same(self):
        a = dict(kotlin_meta.of_dex(dex.Dex(file("kotlin.dex"))))
        b = dict(x for _, c in java.open_file(file("kotlin.jar"))["classes"] if (x := kotlin_meta.of_java(c)))
        self.assertEqual(len(a), 4)
        self.assertEqual({k: kotlin_meta.read(v) for k, v in a.items() if k in b}, {k: kotlin_meta.read(v) for k, v in b.items()})

    def test_words_of_kotlin(self):
        notes = dict(kotlin_meta.of_dex(dex.Dex(file("kotlin.dex"))))
        text = kotlin_meta.lines("kotlin.Pair", kotlin_meta.read(notes["Lkotlin/Pair;"]))
        self.assertEqual(text[:2], ["// kotlin.Pair", "data class kotlin.Pair<A, B>(first: A, second: B) : java.io.Serializable"])
        self.assertIn("    val first: A", text)
        self.assertEqual(kotlin_meta.lines("x", kotlin_meta.read(notes["Lkotlin/text/MatchGroup;"]))[1], "data class kotlin.text.MatchGroup(value: String, range: kotlin.ranges.IntRange)".replace("kotlin.ranges", "ranges"))
        self.assertEqual(kotlin_meta.read(notes["Lkotlin/DeprecationLevel;"])["entries"], ["WARNING", "ERROR", "HIDDEN"])

    def test_renamed_class(self):
        notes = dict(kotlin_meta.of_dex(dex.Dex(file("kotlin.dex"))))
        got = kotlin_meta.collect([("La/b;", notes["Lkotlin/Pair;"]), ("Lkotlin/text/MatchGroup;", notes["Lkotlin/text/MatchGroup;"])])
        self.assertEqual((got["renamed"], got["classes"], got["unread"]), ([("a.b", "kotlin.Pair")], 2, 0))

    def test_older_form_with_seven_bits_in_a_letter(self):
        raw = bytes(range(1, 90)) + b"\xff\x80\x00\x7f"
        out, bit, held = [], 0, 0
        for b in raw:                                                     # the way back: 8 bits into letters of 7 bits, each one higher
            held |= b << bit
            bit += 8
            while bit >= 7:
                out.append(chr((held & 0x7F) + 1 & 0x7F))
                held, bit = held >> 7, bit - 7
        out.append(chr((held & 0x7F) + 1 & 0x7F))
        self.assertEqual(kotlin_meta._bytes(["\uffff" + "".join(out)])[:len(raw)], raw)

    def test_damaged_notes(self):
        rng = random.Random(9)
        for name in ("kotlin.dex",):
            data = file(name)
            for _ in range(150):
                bad = bytearray(data)
                for _ in range(4):
                    bad[rng.randrange(112, len(bad))] = rng.randrange(256)
                kotlin_meta.collect(kotlin_meta.of_dex(dex.Dex(bytes(bad))))
        for notes in ({}, {"k": 1, "d1": ["\0\x05"], "d2": []}, {"k": 1, "d1": [3], "d2": None}, {"k": "x", "d1": ["a"]}, {"k": 4, "d1": ["a/b"]}):
            kotlin_meta.collect([("La;", notes)])


class InTheTool(unittest.TestCase):
    def look(self, name):
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "project").mkdir()
            case = cases.new_case(Path(t) / "project")
            (Path(t) / name).write_bytes(file(name))
            cases.analyze(case, case.evidence.add(Path(t) / name)["id"], "code_viewer")
            work = {p.name: p.read_text(encoding="utf-8") for p in (case.dir / "work").glob("*.txt")}
            return [f for f in case.findings.all() if f.source == "code_viewer"], work

    def test_kotlin_notes(self):
        for name, count in (("kotlin.dex", 4), ("kotlin.jar", 3)):
            found, work = self.look(name)
            self.assertTrue(any(f"Notes of the Kotlin compiler: {count} classes" in f.detail for f in found), name)
            self.assertIn("data class kotlin.Pair<A, B>", next(v for k, v in work.items() if k.endswith("-kotlin.txt")))

    def test_bundle(self):
        found, work = self.look("signed.aab")
        self.assertIn("App bundle signature (v1): the bundle fits its signature", [f.title for f in found])
        self.assertTrue(any(k.endswith("-resources.txt") for k in work))
        self.assertFalse(any("shown name: '@" in f.detail for f in found))


if __name__ == "__main__":
    unittest.main()
