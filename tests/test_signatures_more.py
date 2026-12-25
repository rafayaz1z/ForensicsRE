"""re-36 (gaps G3, G67): further signatures in a program, app signatures, revocation. Samples: lab/more_signature_samples.sh, never run."""
import io
import random
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre import revocation_check  # noqa: E402
from forensicsre.engines.binary import apksig, authenticode, pe, revocation  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "signed36"
FILES = {p.name: p.read_bytes() for p in DATA.iterdir()}
ROOT = Path(__file__).resolve().parent.parent


def check(data):
    return authenticode.check(bytes(data), pe.parse(bytes(data)))


class FurtherSignatures(unittest.TestCase):
    def test_every_signature_is_compared(self):
        for name, count, pages in (("two-good.exe", 1, 1), ("three.exe", 2, 1)):
            r = check(FILES[name])
            self.assertEqual((r["status"], r["algorithm"], r["other_signatures"]), ("match", "SHA-1", count))
            self.assertEqual([(m["status"], m["algorithm"]) for m in r["more"]], [("match", "SHA-256")] * count)
            self.assertEqual(sum(bool(m["pages"]) and m["pages"]["equal"] == m["pages"]["pages"] for m in r["more"]), pages)
            self.assertIn("Signature 2 (inside the signature before it, SHA-256, signer 'Lab Signer", authenticode.finding(r)["detail"])

    def test_changed_byte_shows_in_all(self):
        bad = bytearray(FILES["two-good.exe"])
        bad[700] ^= 1
        r = check(bad)
        self.assertEqual([r["status"]] + [m["status"] for m in r["more"]], ["mismatch"] * 2)
        self.assertEqual(len(r["more"][0]["pages"]["changed"]), 1)

    def test_only_the_second_differs(self):
        data = bytearray(FILES["two-good.exe"])
        stored = bytes.fromhex(check(data)["more"][0]["stored_hash"])
        at = data.find(stored)
        data[at] ^= 1
        f = authenticode.finding(check(data))
        self.assertIn("NOT that of a further signature", f["title"])
        self.assertEqual(f["severity"], "medium")


class AppSignatures(unittest.TestCase):
    def test_all_schemes_fit(self):
        for name, kind in (("m-rsa.apk", "RSA"), ("m-ec.apk", "EC")):
            r = apksig.read(FILES[name])
            self.assertEqual([s["scheme"] for s in r["signers"]], ["v1", "v2", "v3"], name)
            self.assertEqual([x["fits"] for s in r["signers"] for x in s["content"] + s["signature"]], [True] * 7, r)
            self.assertTrue(all(s["key_fits"] and s["certificate"]["key_kind"] == kind for s in r["signers"]))
            self.assertIn("the package fits its signature", apksig.finding(r)["title"])

    def test_changes_are_seen(self):
        for name in ("m-rsa.apk", "m-ec.apk"):
            good = FILES[name]
            for at in (60, good.find(b"assets/a.txt") + 2, good.rfind(b"PK\1\2") + 12):
                bad = bytearray(good)
                bad[at] ^= 1
                f = apksig.finding(apksig.read(bytes(bad)))
                self.assertIn("does NOT fit", f["title"], at)
                self.assertEqual(f["severity"], "medium")

    def test_name_in_front_is_not_protected_by_v1(self):
        bad = bytearray(FILES["m-rsa.apk"])
        bad[35] ^= 1
        r = apksig.read(bytes(bad))
        self.assertEqual([[x["fits"] for x in s["content"]] for s in r["signers"]], [[True, True], [False], [False]])
        self.assertIn("v1 does not protect it", r["notes"][0])

    def test_block_taken_out(self):
        data = FILES["m-rsa.apk"]
        end = data.rfind(b"PK\5\6")
        table, = struct.unpack_from("<I", data, end + 16)
        start = table - struct.unpack_from("<Q", data, table - 24)[0] - 8
        bare = bytearray(data[:start] + data[table:])
        struct.pack_into("<I", bare, len(bare) - (len(data) - end) + 16, start)
        r = apksig.read(bytes(bare))
        self.assertEqual([s["scheme"] for s in r["signers"]], ["v1"])
        self.assertIn("a signature was taken out", apksig.finding(r)["title"])

    def test_without_signature(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("AndroidManifest.xml", "x")
        self.assertIn("none found", apksig.finding(apksig.read(out.getvalue()))["title"])

    def test_damage_never_crashes(self):
        rng = random.Random(36)
        for _ in range(250):
            bad = bytearray(FILES["m-ec.apk"])
            for _ in range(3):
                bad[rng.randrange(len(bad))] = rng.randrange(256)
            apksig.finding(apksig.read(bytes(bad[:rng.randint(len(bad) // 2, len(bad))])))


class RevocationTests(unittest.TestCase):
    def certs(self, name):
        return revocation.certificates(revocation_check._blobs(FILES[name])[0])

    def states(self, name, **kw):
        rows = revocation.check(self.certs(name), kw.get("lists", []), kw.get("hosts", set()), "2026-12-20T00:00:00Z", kw.get("fetch"))
        return [(a["state"], a.get("reason")) for r in rows for a in r["answers"]]

    def test_list_from_a_file(self):
        crl = [("root.crl", FILES["root.crl"])]
        self.assertEqual(self.states("two-good.exe", lists=crl), [("not on the list", None)])
        self.assertEqual(self.states("two-bad.exe", lists=crl), [("revoked", "the key was stolen")])
        bad = bytearray(FILES["root.crl"])
        bad[-5] ^= 1
        self.assertEqual(self.states("two-bad.exe", lists=[("x", bytes(bad))]), [("not known", None)])
        self.assertEqual(self.states("two-bad.exe", lists=[("x", b"nothing")]), [("not known", None)])

    def test_single_answers(self):
        asked = []

        def fetch(url, body):
            asked.append(url)
            return FILES[name] if "ocsp" in url else FILES["root.crl"]
        for who, state in (("good", "good"), ("bad", "revoked")):
            for name in (f"{who}.ocsp", f"{who}-direct.ocsp"):
                self.assertEqual(self.states(f"two-{who}.exe", hosts={"ocsp.lab-plant.test"}, fetch=fetch)[0][0], state, name)
        name = "good.ocsp"                                                  # an answer about another certificate
        self.assertEqual(self.states("two-bad.exe", hosts={"ocsp.lab-plant.test"}, fetch=fetch)[0][0], "not known")
        self.assertEqual({u for u in asked}, {"http://ocsp.lab-plant.test/"})

    def test_nothing_is_asked_without_agreement(self):
        def never(*_):
            raise AssertionError("a server was asked")
        self.assertEqual(self.states("two-bad.exe", fetch=never), [])
        for url in ("http://127.0.0.1/x", "http://192.168.1.1/x", "file:///etc/passwd", "http://user@example.com/"):
            with self.assertRaises(authenticode._Bad, msg=url):
                revocation.ask(url)

    def test_in_a_case(self):
        with tempfile.TemporaryDirectory() as box:
            case = cases.new_case(Path(box), "REVO")
            case.evidence.add(DATA / "two-bad.exe")
            revocation_check.run(case, ROOT, "E001", [], [])
            revocation_check.run(case, ROOT, "E001", [str(DATA / "root.crl")], [])
            first, second = case.findings.all()
            self.assertIn("nothing could be looked up", first.title)
            self.assertIn("ocsp.lab-plant.test", first.detail)
            self.assertEqual((second.title, second.severity), ("Certificate revocation: 1 of 1 certificates were taken back by their issuer", "medium"))


if __name__ == "__main__":
    unittest.main()
