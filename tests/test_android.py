"""re-28 (G67): the manifest and resources of an Android app and the source rebuilt from DEX. All data are built here or come from round.dex (our own program)."""
import random
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_dex import ROUND  # noqa: E402
from test_java import analyze, jar  # noqa: E402

from forensicsre.engines.binary import android, dex, dex_source  # noqa: E402
from forensicsre.engines.binary.java import NotReadable  # noqa: E402

NONE = 0xFFFFFFFF
SPACE = "http://schemas.android.com/apk/res/android"


def chunk(kind, head, body=b""):
    return struct.pack("<HHI", kind, 8 + len(head), 8 + len(head) + len(body)) + head + body


def pool(texts, utf8=False):
    places, raw = [], b""
    for t in texts:
        places.append(len(raw))
        raw += bytes([len(t), len(t.encode())]) + t.encode() + b"\0" if utf8 else struct.pack("<H", len(t)) + t.encode("utf-16-le") + b"\0\0"
    raw += b"\0" * (-len(raw) % 4)
    return chunk(1, struct.pack("<5I", len(texts), 0, 0x100 if utf8 else 0, 28 + 4 * len(texts), 0), struct.pack(f"<{len(texts)}I", *places) + raw)


def manifest(tree, utf8=False):
    """tree: (name, {attribute: (kind, number) or text}, [children])"""
    texts = []

    def at(t):
        if t not in texts:
            texts.append(t)
        return texts.index(t)
    out = [chunk(0x100, struct.pack("<II", 1, NONE), struct.pack("<II", at("android"), at(SPACE)))]

    def walk(node):
        name, row, inner = node
        rows = b""
        for k, v in row.items():
            raw, kind, number = (at(v), 3, at(v)) if type(v) is str else (NONE, *v)
            rows += struct.pack("<IIIHBBI", NONE if k == "package" else at(SPACE), at(k), raw, 8, 0, kind, number)
        out.append(chunk(0x102, struct.pack("<II", 7, NONE), struct.pack("<IIHHHHHH", NONE, at(name), 20, 20, len(row), 0, 0, 0) + rows))
        for x in inner:
            walk(x)
        out.append(chunk(0x103, struct.pack("<II", 7, NONE), struct.pack("<II", NONE, at(name))))
    walk(tree)
    return chunk(3, b"", pool(texts, utf8) + b"".join(out))


def table():
    entry = struct.pack("<HHIHBBI", 8, 0, 0, 8, 0, 3, 0)
    config = struct.pack("<I", 28) + bytes(24)
    german = struct.pack("<IHH2s", 28, 0, 0, b"de") + bytes(18)
    types = b"".join(chunk(0x201, struct.pack("<BBHII", 1, 0, 0, 1, 20 + 28 + 4) + c, struct.pack("<I", 0) + entry[:-4] + struct.pack("<I", n)) for n, c in enumerate((config, german)))
    kinds, keys = pool(["string"]), pool(["app_name"])
    head = struct.pack("<I", 0x7F) + "org.example.box".encode("utf-16-le").ljust(256, b"\0") + struct.pack("<5I", 288, 0, 288 + len(kinds), 0, 0)
    return chunk(2, struct.pack("<I", 1), pool(["My Box", "Meine Kiste"], True) + chunk(0x200, head, kinds + keys + types))


TREE = ("manifest", {"package": "org.example.box", "versionName": "1.2"}, [
    ("uses-sdk", {"minSdkVersion": (0x10, 21), "targetSdkVersion": (0x10, 34)}, []),
    ("uses-permission", {"name": "android.permission.READ_SMS"}, []),
    ("uses-permission", {"name": "android.permission.INTERNET"}, []),
    ("application", {"label": (1, 0x7F010000), "debuggable": (0x12, NONE)}, [
        ("receiver", {"name": ".Start", "exported": (0x12, NONE)}, [("intent-filter", {}, [("action", {"name": "android.intent.action.BOOT_COMPLETED"}, [])])]),
        ("service", {"name": ".Quiet", "exported": (0x12, 0)}, [])])])


class ManifestTests(unittest.TestCase):
    def test_facts(self):
        for utf8 in (False, True):
            res = android.read(jar(AndroidManifest_dot_xml=manifest(TREE, utf8), resources_dot_arsc=table()))
            f = res["facts"]
            self.assertEqual(res["problems"], [])
            self.assertEqual((f["package"], f["version"], f["label"], f["min_sdk"], f["target_sdk"], f["debuggable"]), ("org.example.box", "1.2", "My Box", "21", "34", True))
            self.assertEqual(f["permissions"], ["android.permission.READ_SMS", "android.permission.INTERNET"])
            self.assertEqual([(p["kind"], p["name"], p["exported"], p["actions"]) for p in f["parts"]],
                             [("receiver", ".Start", "true", ["android.intent.action.BOOT_COMPLETED"]), ("service", ".Quiet", "false", [])])

    def test_text(self):
        text = android.xml_text(android.xml(manifest(("a", {"name": 'x<"&'}, [("b", {}, [])]))))
        self.assertEqual(text, '<a android:name="x&lt;&quot;&amp;">\n  <b/>\n</a>')

    def test_resources(self):
        self.assertEqual(android.resources(table())["items"], [(0x7F010000, "string/app_name", "default", "My Box", []), (0x7F010000, "string/app_name", "de", "Meine Kiste", [])])

    def test_values(self):
        for kind, number, want in ((0x10, NONE, "-1"), (0x12, 1, "true"), (5, 0x1001, "16dip"), (6, 0x3F000030, "49.21875%"), (4, 0x3FC00000, "1.5"), (0x1C, 0xFF00FF00, "#ff00ff00"), (1, 0, "@null")):
            self.assertEqual(android.value(kind, number, []), want)

    def test_damaged(self):
        rng = random.Random(28)
        for good, read in ((manifest(TREE), android.xml), (table(), android.resources)):
            for _ in range(400):
                broken = bytearray(good)
                for _ in range(rng.randrange(1, 5)):
                    broken[rng.randrange(len(broken))] = rng.randrange(256)
                try:
                    read(bytes(broken[:rng.choice((len(broken), rng.randrange(len(broken))))]))
                except (NotReadable, struct.error, IndexError, KeyError):           # read() turns these into a sentence
                    pass
        res = android.read(jar(AndroidManifest_dot_xml=manifest(TREE)[:200]))
        self.assertIsNone(res["manifest"])
        self.assertTrue(res["problems"])


def method(units, kind="(II)I", registers=4, ins=2, name="f"):
    """One static method rebuilt from instructions written by hand."""
    class Book(dex.Dex):
        def __init__(self):
            pass

        def code(self, at):
            return {"registers": registers, "in": ins, "out": 0, "units": tuple(units), "catches": []}
    return "\n".join(dex_source.Method(Book(), "LA;", {"code": 1, "type": kind, "flags": 8, "name": name}).lines("f"))


class SourceTests(unittest.TestCase):
    def test_if(self):                                                  # if-ge v2, v3 +4; sub-int v0, v3, v2; return v0; add-int v0, v2, v3; return v0
        text = method([0x3235, 5, 0x0091, 0x0203, 0x000F, 0x0090, 0x0302, 0x000F])
        self.assertIn("if (p1 >= p2) {\n        return p1 + p2;\n    }\n    return p2 - p1;", text)

    def test_loop(self):                                                # const v0 0; if-ge v0, v2 +5; add v3 v3 v0; add-int/lit8 v0 v0 1; goto -6; return v3
        text = method([0x0012, 0x2035, 7, 0x0390, 0x0003, 0x00D8, 0x0100, 0xFA28, 0x030F])
        self.assertIn("v0 = 0;\n    while (true) {\n        if (v0 >= p1) {\n            break;\n        }\n        p2 = p2 + v0;\n        v0 = v0 + 1;\n    }\n    return p2;", text)

    def test_old_value_is_not_lost(self):                               # add v0 v2 v3; move v2 v3; mul v1 v0 v2; return v1
        text = method([0x0090, 0x0302, 0x3201, 0x0192, 0x0200, 0x010F])
        self.assertIn("v0 = p1 + p2;", text)                             # written before p1 changes
        self.assertLess(text.index("v0 = p1 + p2;"), text.index("return"))
        self.assertIn("return v0 * p2;", text)

    def test_float_constant_and_compare(self):                          # const v0 1.5f; cmpl-float v1 v3 v0; if-ltz v1 +3; return v3; return v0
        text = method([0x0014, 0, 0x3FC0, 0x012D, 0x0003, 0x013A, 3, 0x030F, 0x000F], "(FF)F")
        self.assertIn("!(p2 >= 1.5f)", text)
        self.assertIn("v0 = 1.5f;", text)                                # kept for the other block, and written as the number it is

    def test_packed_switch(self):                                       # packed-switch v2 +6; return v2; return v3; nop; table 5 -> 4
        text = method([0x022B, 6, 0, 0x020F, 0x030F, 0, 0x0100, 1, 5, 0, 4, 0])
        self.assertIn("switch (p1) {", text)
        self.assertIn("case 5:\n        return p2;\n    default:\n        return p1;", text)

    def test_own_program(self):
        counts = {}
        text = "\n".join(dex_source.source(dex.Dex(ROUND), counts))
        self.assertEqual((counts["not_rebuilt"], counts["rebuilt"]), (0, 41))
        self.assertIn("} catch (java.lang.NumberFormatException) {", text)
        calls = {m: sum(1 for c in dex.Dex(ROUND).classes() for x in c["methods"] if x["code"] for _, n, t, _ in dex.Dex(ROUND).instructions(dex.Dex(ROUND).code(x["code"])["units"])
                        if n.startswith("invoke") and f".{m}:" in t) for m in ("append", "println")}
        self.assertEqual({m: text.count(f".{m}(") for m in calls}, calls)

    def test_damaged(self):
        rng = random.Random(29)
        for _ in range(200):
            broken = bytearray(ROUND)
            for _ in range(rng.randrange(1, 8)):
                broken[rng.randrange(112, len(broken))] = rng.randrange(256)
            for _ in dex_source.source(dex.Dex(bytes(broken)), {}):
                pass


class AddonTests(unittest.TestCase):
    analyze = analyze

    def test_app(self):
        case, _, found = self.analyze(jar(classes_dot_dex=ROUND, AndroidManifest_dot_xml=manifest(TREE), resources_dot_arsc=table()))
        self.assertEqual(len(found), 3)                                     # code, manifest, and since re-36 the signature
        self.assertIn("none found", next(x for x in found if "signature" in x.title.lower()).title)
        f = next(x for x in found if "permissions" in x.title)
        self.assertEqual((f.severity, f.title), ("info", 'Android app "org.example.box": 2 permissions asked for, 2 entry points'))
        for must in ("READ_SMS", "debuggable", "BOOT_COMPLETED", '"My Box"', "Receiver entries: 1, open to other apps: 1"):
            self.assertIn(must, f.detail)
        self.assertIn("<manifest package=", (case.dir / "work" / "E001-code_viewer-001-manifest.txt").read_text(encoding="utf-8"))
        self.assertIn("app_name (de) Meine Kiste", (case.dir / "work" / "E001-code_viewer-001-resources.txt").read_text(encoding="utf-8"))
        self.assertIn("Not the original source", (case.dir / "work" / "E001-code_viewer-001-source.txt").read_text(encoding="utf-8"))
        for x in found:
            for word in ("safe", "clean", "malicious", "proof"):
                self.assertNotIn(word, (x.title + x.detail + " ".join(x.not_checked)).lower())


if __name__ == "__main__":
    unittest.main()
