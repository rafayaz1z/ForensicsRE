"""re-14 (Stage 1b): Java classes and .jar files. shapes.class: our own lab/JavaShapes.java, shapes.javap.txt is what javap says.
round-*.class: lab/JavaRound.java; the .java.txt files were compiled again and printed the same lines (lab/java_roundtrip.py)."""
import io
import json
import random
import re
import sys
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_dotnet_listing import AddonTests as _Base  # noqa: E402

from forensicsre.engines.binary import java, java_source  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "java"
ROUND = (DATA / "round-g.class").read_bytes()
SHAPES = (DATA / "shapes.class").read_bytes()
analyze = _Base.analyze
del _Base


def jar(**files):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as box:
        for name, data in files.items():
            box.writestr(name.replace("__", "/").replace("_dot_", "."), data)
    return out.getvalue()


class ReaderTests(unittest.TestCase):
    def test_same_instructions_as_javap(self):
        want = re.findall(r"(?m)^ +(\d+): ([a-z]\w*)", (DATA / "shapes.javap.txt").read_text(encoding="utf-8"))
        c = java.JavaClass(SHAPES)
        got = [(str(at), name) for m in c.methods for body in [c.code(m)] if body for at, name, _ in c.instructions(body["code"])]
        self.assertEqual(got, want)
        self.assertGreater(len(got), 250)

    def test_names_and_types(self):
        text = "\n".join(java.listing(java.JavaClass(SHAPES)))
        for must in ("class lab.shapes.JavaShapes extends java.util.ArrayList implements java.lang.Comparable", "protected volatile boolean on",
                     "static long wide(long, float, double)", "Method java/lang/Integer.parseInt:(Ljava/lang/String;)I"):
            self.assertIn(must, text)

    def test_modified_utf8(self):
        self.assertEqual(java.utf8(b"a\xc0\x80\xed\xa0\xbd\xed\xb8\x80"), "a\0\U0001F600")

    def test_damaged_classes_never_crash(self):
        rng = random.Random(14)
        for _ in range(400):
            broken = bytearray(ROUND)
            for _ in range(rng.randrange(1, 5)):
                broken[rng.randrange(8, len(broken))] = rng.randrange(256)
            try:
                c = java.JavaClass(bytes(broken[:rng.choice((len(broken), len(broken), rng.randrange(10, len(broken))))]))
            except java.NotReadable:
                continue
            list(java.listing(c))                           # from here on damage is said in the text
            list(java_source.source([c], {}))

    def test_not_java(self):
        for data in (b"", b"hello", b"\xca\xfe\xba\xbe\0\0\0\2" + bytes(40), b"PK\3\4broken"):
            with self.assertRaises(java.NotReadable):
                java.open_file(data)


class SourceTests(unittest.TestCase):
    def test_the_texts_that_were_compiled_again(self):
        for name in ("g", "gnone"):
            numbers = {}
            text = "\n".join(java_source.source([java.JavaClass((DATA / f"round-{name}.class").read_bytes())], numbers))
            self.assertEqual(text.splitlines(), (DATA / f"round-{name}.java.txt").read_text(encoding="utf-8").splitlines())
            self.assertEqual((numbers["methods"], numbers["not_rebuilt"]), (19, 0))

    def test_finally_synchronized_and_generics(self):       # lab/JavaRound2.java, compiled again: the same output in 3 of 3 builds (re-17)
        for name in ("g", "gnone"):
            numbers = {}
            text = "\n".join(java_source.source([java.JavaClass((DATA / f"round2-{name}.class").read_bytes())], numbers))
            self.assertEqual(text.splitlines(), (DATA / f"round2-{name}.java.txt").read_text(encoding="utf-8").splitlines())
            self.assertEqual(numbers["not_rebuilt"], 0)
            self.assertEqual((text.count(" finally\n"), text.count(" synchronized (")), (9, 4))
            for must in ("class JavaRound2<T extends java.lang.Comparable<T>> implements java.lang.Comparable<JavaRound2<T>> {",
                         "final java.util.List<T> items;", "static <E> E first(java.util.List<? extends E> ", "    static {",
                         "<K, V extends java.lang.Number> java.util.Map<K, java.util.List<V>> group("):
                self.assertIn(must, text)

    def test_copies_of_a_finally_block_that_differ_are_refused(self):
        raw = (DATA / "round2-g.class").read_bytes()
        c = java.JavaClass(raw)
        body = next(c.code(m) for m in c.methods if m["name"] == "looped")
        code = bytes(body["code"])
        at = code.index(b"\x84\x01\x64")                       # s += 100, the first of the copies
        numbers = {}
        changed = raw.replace(code, code[:at + 2] + b"\x63" + code[at + 3:])
        text = "\n".join(java_source.source([java.JavaClass(changed)], numbers))
        self.assertIn("// not rebuilt: a finally block whose copies differ", text)
        self.assertEqual(numbers["not_rebuilt"], 1)

    def test_what_is_not_rebuilt_says_why(self):
        numbers = {}
        text = "\n".join(java_source.source([java.JavaClass(SHAPES)], numbers))
        self.assertEqual(numbers["not_rebuilt"], text.count("// not rebuilt: "))
        self.assertEqual(numbers["not_rebuilt"], sum(numbers["reasons"].values()))


class JavaAddonTests(unittest.TestCase):
    analyze = analyze

    def test_jar(self):
        data = jar(**{"META-INF__MANIFEST_dot_MF": "Main-Class: JavaRound\r\n", "JavaRound_dot_class": ROUND, "bad_dot_class": b"nothing", "a_dot_txt": "x"})
        case, result, found = self.analyze(data)
        f = found[0]
        self.assertEqual((len(found), f.severity), (1, "info"))
        self.assertTrue(f.title.startswith("Java code listing: 1 classes, 19 methods, "), f.title)
        self.assertIn('start class: "JavaRound"', f.detail)
        self.assertTrue(any("bad.class" in n for n in f.not_checked))
        work = case.dir / "work"
        self.assertIn("iload_1", (work / "E001-code_viewer-001.txt").read_text(encoding="utf-8"))
        self.assertIn("while (", (work / "E001-code_viewer-001-source.txt").read_text(encoding="utf-8"))
        self.assertEqual(json.loads((work / "E001-code_viewer-001.json").read_text(encoding="utf-8"))["java"]["main_class"], "JavaRound")
        for word in ("safe", "clean", "malicious", "proof"):
            self.assertNotIn(word, (f.title + " ".join(f.not_checked)).lower())

    def test_zip_without_java(self):
        found = self.analyze(jar(a_dot_txt="x"))[2]
        self.assertEqual(found[0].title, "No Java code listing was made")


if __name__ == "__main__":
    unittest.main()
