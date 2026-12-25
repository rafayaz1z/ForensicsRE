"""reva-final-04 (gap G3): lists of changes (delta), lists for a part of the certificates, the time of signing against the time of revocation, the certificates of the stamping
service, the values of further signatures, time stamp and root of a catalog. Samples: lab/revocation_more_samples.sh (own test CA, a hand-built program); never run.
answers.txt is OpenSSL's own judgement."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from forensicsre import revocation_check  # noqa: E402
from forensicsre.engines.binary import authenticode, catalog, certchain, pe, revocation, stamps  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "final04"
NOW = "2026-12-23T00:00:00Z"
ROOT = Path(__file__).resolve().parent.parent


def blob(name):
    return (DATA / name).read_bytes()


def answers(who, *lists, **more):
    certs = [revocation.certificate(blob(f"{n}.der")) for n in (who, "root")]
    row, = revocation.check(certs, [(n, blob(f"{n}.crl")) for n in lists], more.get("hosts", set()), NOW, more.get("fetch"), **{k: v for k, v in more.items() if k == "got"})
    return row["answers"]


class ListTests(unittest.TestCase):
    def test_the_same_judgement_as_openssl(self):
        lines = (DATA / "answers.txt").read_text().splitlines()
        self.assertEqual(len(lines), 36)
        for line in lines:
            who, lists, said = (x.strip() for x in line.split("|"))
            if who == "later" and lists in ("full far", "delta"):         # wanted difference: the changes have no full list to belong to, so OpenSSL leaves them out;
                said = "revoked"                                            # but the issuer signed that this certificate was taken back, and we say so
            states = {a["state"] for a in answers(who, *lists.split())}
            ours = "revoked" if "revoked" in states else "ok" if states & {"not on the list", "was on hold, taken off the list later"} else "not known"
            self.assertEqual(ours, "revoked" if "revoked" in said else "ok" if "OK" in said else "not known", (line, states))

    def test_a_list_of_changes_says_what_it_is(self):
        full, delta = answers("later", "full", "delta")
        self.assertEqual((full["state"], full["number"]), ("not on the list", 5))
        self.assertEqual((delta["state"], delta["number"], delta["base"], delta["reason"]), ("revoked", 6, 5, "replaced"))
        full, delta = answers("hold", "full", "delta")
        self.assertEqual((full["state"], delta["state"]), ("was on hold, taken off the list later", "taken off the list"))
        self.assertIn("holds only the changes since", str(answers("good", "far")[0]["why"]).replace("it holds", "holds"))
        self.assertEqual(answers("hold", "delta", "full7")[1]["state"], "revoked")                    # list 7 is newer than the changes: it counts

    def test_a_list_for_other_certificates_is_not_an_all_clear(self):
        self.assertIn("only about certificates of issuers", answers("good", "onlyca")[0]["why"])
        self.assertIn("another part", answers("good", "part2")[0]["why"])
        self.assertIn("some of the reasons", answers("good", "reasons")[0]["why"])

    def test_the_place_of_the_changes_is_asked_when_agreed(self):
        asked, got = [], {}

        def fetch(url, _body):
            asked.append(url)
            return blob("delta.crl" if "delta" in url else "part1.crl")
        out = answers("later", hosts={"crl.lab-plant.test"}, fetch=fetch, got=got)
        self.assertEqual([a["state"] for a in out], ["not on the list", "revoked"])
        self.assertEqual(asked, ["http://crl.lab-plant.test/part1.crl", "http://crl.lab-plant.test/delta.crl"])
        self.assertEqual(sorted(got), sorted(asked))

    def test_damage(self):
        for name in ("delta.crl", "part1.crl", "reasons.crl"):
            data = blob(name)
            wrapper = len(data) - 276                                      # 4 bytes in front, and the name of the method behind the signed part: these are not signed
            for at in [*range(4, wrapper, 3), *range(len(data) - 256, len(data), 9)]:
                bad = data[:at] + bytes([data[at] ^ 0x41]) + data[at + 1:]
                certs = [revocation.certificate(blob(f"{n}.der")) for n in ("good", "root")]
                for a in revocation.check(certs, [("x", bad)], set(), NOW)[0]["answers"]:
                    self.assertEqual(a["state"], "not known", (name, at))


class TimeOfSigningTests(unittest.TestCase):
    def test_before_and_after(self):
        for name, words in (("bad-before.exe", "BEFORE the certificate was taken back, but a stolen key"), ("bad-after.exe", "taken back ALREADY")):
            with tempfile.TemporaryDirectory() as folder:
                case = cases.new_case(Path(folder))
                path = Path(folder) / name
                path.write_bytes(blob(name))
                case.evidence.add(path)
                revocation_check.run(case, ROOT, "E001", [str(DATA / "full.crl")], [])
                f = case.findings.all()[-1]
                self.assertIn(words, f.detail)
                self.assertIn("'Lab tsa'", f.detail)
                self.assertIn("for the time stamp", f.detail)
                self.assertRegex(f.detail, "file full.crl, SHA-256 [0-9a-f]{64}")

    def test_certificates_of_the_stamping_service(self):
        raw = revocation_check._blobs(blob("bad-after.exe"))[0]
        self.assertEqual([revocation.certificate(d)["subject"] for d in stamps.token_certificates(raw)][:1], ["Lab tsa"])
        self.assertEqual(stamps.token_certificates(b"\x30\x03\x02\x01\x01"), [])


class FurtherSignatureTests(unittest.TestCase):
    def check(self, data):
        return authenticode.check(data, pe.parse(data))

    def test_value_certificates_and_time_stamp_of_a_further_signature(self):
        res = self.check(blob("two.exe"))
        row, = res["more"]
        self.assertEqual((row["status"], row["chain"]["broken"], row["chain"]["signature_value_checked"]), ("match", False, True))
        self.assertIn("time stamp 2025-01-01", row["chain"]["summary"])
        f = authenticode.finding(res)
        self.assertEqual(f["severity"], "info")
        self.assertIn("revocation of the certificates of the further signatures", f["not_checked"])

    def test_a_further_signature_that_was_changed(self):
        data = bytearray(blob("two.exe"))
        inner = certchain.read_blob(revocation_check._blobs(bytes(data))[1])
        self.assertEqual(inner["signer_signature"], "verified")
        raw = revocation_check._blobs(bytes(data))[1]
        at = bytes(data).find(raw) + raw.find(bytes.fromhex("06092a864886f70d0101010500048201"), raw.find(b"Lab hold")) + 40
        data[at] ^= 1
        f = authenticode.finding(self.check(bytes(data)))
        self.assertEqual(f["severity"], "medium")
        self.assertIn("a further signature does NOT verify", f["title"])


if __name__ == "__main__":
    unittest.main()
