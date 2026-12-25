"""rx-10 (G67): machine code inside Android apps, apps in several pieces, v4 signatures. The samples are our own app, built by lab/make_split_app.sh; nothing is run."""
import io
import random
import re
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre.core import codes  # noqa: E402
from forensicsre.engines.binary import android, android_set, apksig, elf  # noqa: E402

with zipfile.ZipFile(Path(__file__).resolve().parent / "data" / "android_set" / "samples.zip") as _z:
    FILES = {n: _z.read(n) for n in _z.namelist()}


def judge(data, side):
    r = apksig.read(data, side)
    return r, apksig.finding(r)


class Signatures(unittest.TestCase):
    def test_v4_fits(self):
        for name, schemes in (("base.apk", "v1, v2, v3, v4"), ("v4ec.apk", "v1, v2, v3, v4"), ("dsa.apk", "v1, v2, v4"), ("rotated.apk", "v1, v2, v3, v4"), ("rotated31.apk", "v1, v2, v3.1, v3, v4, v4.1")):
            r, f = judge(FILES[name], FILES[name + ".idsig"])
            self.assertEqual(f["title"], f"App signature ({schemes}): the package fits its signature", name)

    def test_dsa_is_compared(self):
        r = apksig.read(FILES["dsa.apk"])
        self.assertEqual({(x["kind"], x["fits"]) for s in r["signers"] for x in s["signature"]}, {("DSA with sha256", True)})
        self.assertEqual(r["signers"][0]["certificate"]["key_bits"], 2048)

    def test_history_of_keys(self):
        s = next(s for s in apksig.read(FILES["rotated.apk"])["signers"] if s["scheme"] == "v3")
        self.assertEqual((len(s["history"]["signers"]), s["history"]["fits"]), (2, True))
        self.assertIn("the older keys vouch for the new one: 'Lab App one'", apksig.finding(apksig.read(FILES["rotated.apk"]))["detail"])

    def test_changed_bytes(self):
        rng = random.Random(4)
        for i in range(24):
            data, side = bytearray(FILES["base.apk"]), bytearray(FILES["base.apk.idsig"])
            target = (data, side)[i % 2]
            target[rng.randrange(len(target))] ^= 1 << rng.randrange(8)
            f = judge(bytes(data), bytes(side))[1]
            self.assertNotIn("v4): the package fits", f["title"], i)

    def test_file_of_another_package(self):
        self.assertEqual(judge(FILES["base.apk"], FILES["v4ec.apk.idsig"])[1]["severity"], "medium")

    def test_damaged(self):
        side, rng = FILES["rotated31.apk.idsig"], random.Random(5)
        for _ in range(150):
            bad = bytearray(side[:rng.choice((len(side), rng.randrange(60, 2500)))])
            bad[rng.randrange(min(len(bad), 2000))] = rng.randrange(256)
            apksig.finding(apksig.v4(bytes(bad)))


class Pieces(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual([android_set.kind(FILES[n]) for n in ("base.apk", "good.apks", "app.aab")], ["apk", "set", "bundle"])
        self.assertIsNone(android_set.kind(b"PK\3\4 nothing"))

    def test_good_set(self):
        r = android_set.read(FILES["good.apks"])
        self.assertEqual(sorted(p["facts"]["split"] or "" for p in r["pieces"]), ["", "config.arm64_v8a", "config.armeabi_v7a", "config.x86_64", "config.xhdpi", "extra"])
        self.assertEqual(android_set.together(r), [])

    def test_set_that_does_not_belong_together(self):
        notes = android_set.together(android_set.read(FILES["bad.apks"]))
        self.assertEqual(sorted(n[0] for n in notes), ["low", "medium"])
        self.assertTrue(any("cpu-x86.apk: version code 8, the base has 7" in n[1] for n in notes))
        self.assertTrue(any("cpu-x86_64.apk: signed with another certificate" in n[1] for n in notes))

    def test_bundle_manifest_is_the_same(self):
        rows = lambda r: [(d, n, v) for d, n, v, _ in r if n != "#text"]  # noqa: E731
        with zipfile.ZipFile(io.BytesIO(FILES["whole-u.apk"])) as z:
            self.assertEqual(rows(android_set.read(FILES["app.aab"])["modules"][0]["rows"]), rows(android.xml(z.read("AndroidManifest.xml"))))

    def test_damaged(self):
        rng = random.Random(6)
        for name in ("good.apks", "app.aab"):
            for _ in range(25):
                bad = bytearray(FILES[name])
                for _ in range(4):
                    bad[rng.randrange(len(bad))] = rng.randrange(256)
                r = android_set.read(bytes(bad))
                if r:
                    android_set.together(r)


class MachineCode(unittest.TestCase):
    def test_names_of_jni(self):
        self.assertEqual(android_set.entry_names("Lorg/a_b/C$D;", "go", "([ILjava/lang/String;)V"), ("Java_org_a_1b_C_00024D_go", "Java_org_a_1b_C_00024D_go___3ILjava_lang_String_2"))

    def test_ready_lists_in_every_form(self):
        """The four libraries keep their pointers as REL, ANDROID_REL, RELR and RELA with RELR."""
        with zipfile.ZipFile(io.BytesIO(FILES["whole.apk"])) as z:
            for x in android_set.read(FILES["whole.apk"])["pieces"][0]["libraries"]:
                blob = z.read(x["path"])
                parsed = elf.parse(blob)
                (name, kinds, address), = android_set.registered(blob, parsed)
                self.assertEqual((name, kinds), ("later", "(I)I"))
                part = next(s for s in parsed["segments"] if s["vaddr"] <= address < s["vaddr"] + s["filesz"])
                self.assertTrue(part["executable"], x["path"])

    def test_links(self):
        natives = [("La/B;", "one", "()V"), ("La/B;", "two", "(I)I"), ("La/C;", "two", "(I)I"), ("La/B;", "none", "()V")]
        r = android_set.matches(natives, {"l.so": {"Java_a_B_one", "Java_a_Z_old"}}, {"l.so": [("two", "(I)I", 64)]})
        self.assertEqual((len(r["found"]), [x[1:] for x in r["listed"]], r["open"], r["unused"]), (1, [(64, "l.so", 2)] * 2, [natives[3]], [("l.so", "Java_a_Z_old")]))


class InTheCodeViewer(unittest.TestCase):
    def look(self, *names, change=None):
        with tempfile.TemporaryDirectory() as t:
            case = cases.new_case(Path(t) / "project") if (Path(t) / "project").mkdir() is None else None
            for n in names:
                (Path(t) / n).write_bytes(FILES[n])
            ids = [case.evidence.add(Path(t) / n)["id"] for n in names]
            if change:
                (Path(t) / change).write_bytes(b"other")
            cases.analyze(case, ids[0], "code_viewer")
            work = {p.name: p.read_text(encoding="utf-8") for p in (case.dir / "work").glob("*.txt")}
            return [f for f in case.findings.all() if f.source == "code_viewer"], work

    def test_whole_app(self):
        found, work = self.look("whole.apk", "whole.apk.idsig")
        titles = [f.title for f in found]
        self.assertIn("Machine code in the app: 4 libraries or programs, 5 of 5 native methods linked to their code", titles)
        self.assertIn("App signature (v1, v2, v3, v4): the package fits its signature", titles)
        links = next(v for k, v in work.items() if k.endswith("native-methods.txt"))
        self.assertIn("org.lab.lantern.Calc.twice (II)I -> Java_org_lab_lantern_Calc_twice__II in lib/arm64-v8a/liblantern.so", links)
        self.assertRegex(links, r"Calc\.later \(I\)I -> 0x[0-9a-f]+ in lib/arm64-v8a/liblantern\.so \(from its ready list")
        self.assertIn("(no such method in the app) -> Java_org_lab_lantern_Calc_gone", links)
        self.assertTrue(re.search(r"Java_org_lab_lantern_Calc_add", next(v for k, v in work.items() if k.endswith("native-pseudo.txt"))))

    def test_set(self):
        found, _ = self.look("bad.apks")
        f = next(f for f in found if f.title.startswith("Android app in pieces"))
        self.assertEqual((f.severity, f.title), ("medium", "Android app in pieces: 7 read; points that do not fit together: 2"))

    def test_bundle_and_signature_alone(self):
        self.assertTrue(any(f.title.startswith("Android app in pieces: 1 read") for f in self.look("app.aab")[0]))
        self.assertEqual([f.title for f in self.look("base.apk.idsig")[0]], ["Android v4 signature without its package"])

    def test_changed_signature_file_is_not_used(self):
        found, _ = self.look("base.apk", "base.apk.idsig", change="base.apk.idsig")
        self.assertTrue(any("has changed since it was registered; it was not used" in f.detail for f in found))


class FastText(unittest.TestCase):
    def test_same_as_the_slow_way(self):
        rng, parts = random.Random(7), ["a", "\"", "[U+", "[U", "\n", "\r\n", "\t", "\x7f", "\u202e", "é", " ", "~", "+"]

        class Slow(str):
            def isascii(self):
                return False
            def __str__(self):
                return self
        for _ in range(3000):
            text = "".join(rng.choices(parts, k=rng.randrange(6)))
            for one in (False, True):
                for quoted in (False, True):
                    self.assertEqual(codes.code_text(text, one, quoted), codes.code_text(Slow(text), one, quoted))


if __name__ == "__main__":
    unittest.main()
