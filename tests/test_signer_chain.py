"""Piece 7 (gap G3): the certificates inside a program's embedded signature are listed and the chain from the signer
upward is checked: names, dates, and whether each certificate's RSA signature verifies with the next one's key.
Test files: tests/data/signed (an invented "ForensicsRE Lab" chain made with openssl in the VM, signed with
osslsigncode, on a hand-built PE; lab/make_signed_samples.sh). Thumbprints by openssl: thumbprints.txt."""
import unittest
from pathlib import Path
from unittest import mock

from forensicsre.engines.binary import certchain, pe

DATA = Path(__file__).resolve().parent / "data" / "signed"
THUMB = {line.split()[0]: line.split("=")[1].replace(":", "").strip().lower()
         for line in (DATA / "thumbprints.txt").read_text().splitlines() if line.strip()}


def read(name, now="2026-12-18T12:00:00Z"):
    data = (DATA / name).read_bytes()
    return certchain.read(data, pe.parse(data), now=now)


class ChainTests(unittest.TestCase):
    def test_full_chain(self):
        r = read("signed-chain.exe")
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["signer"]["subject"], "ForensicsRE Lab Signer")
        self.assertEqual(r["signer"]["thumbprint_sha1"], THUMB["leaf"])
        self.assertEqual([c["thumbprint_sha1"] for c in r["chain"]], [THUMB["leaf"], THUMB["inter"], THUMB["root"]])
        self.assertEqual([c["link"] for c in r["chain"]], ["verified", "verified", "verified (self-signed)"])
        self.assertTrue(r["ends_at_self_signed"])
        self.assertEqual(r["certificates"], 3)

    def test_dates(self):
        r = read("signed-chain.exe")
        self.assertEqual(r["signer"]["not_after"], "2028-12-17T00:22:09Z")
        self.assertEqual(r["signer"]["serial"], "2002")
        self.assertEqual(r["expired_now"], [])

    def test_expired_signer(self):
        r = read("signed-expired.exe")
        self.assertEqual(r["signer"]["thumbprint_sha1"], THUMB["leaf-expired"])
        self.assertEqual(r["signer"]["not_after"], "2020-01-02T00:00:00Z")
        self.assertEqual(r["expired_now"], ["ForensicsRE Lab Signer"])
        self.assertEqual(r["chain"][0]["link"], "verified")

    def test_leaf_only(self):
        r = read("signed-leaf-only.exe")
        self.assertEqual(len(r["chain"]), 1)
        self.assertFalse(r["ends_at_self_signed"])
        self.assertEqual(r["chain"][0]["link"], "issuer not in the file")

    def test_signer_signature_over_attributes(self):
        self.assertEqual(read("signed-chain.exe")["signer_signature"], "verified")

    def test_changed_certificate_byte_breaks_the_link(self):
        data = bytearray((DATA / "signed-chain.exe").read_bytes())
        at = data.find(b"ForensicsRE Lab Signer")    # first copy: the subject inside the signer certificate
        data[at] ^= 0x01
        r = certchain.read(bytes(data), pe.parse(bytes(data)), now="2026-12-18T12:00:00Z")
        self.assertEqual(r["chain"][0]["link"], "signature does not verify with the issuer's key")

    def test_not_signed_and_not_pe(self):
        from tests.builders import build_pe
        data = build_pe()
        self.assertIsNone(certchain.read(data, pe.parse(data)))
        self.assertIsNone(certchain.read(b"hello", {"ok": False}))


class AddonTests(unittest.TestCase):
    """Owner decision 2026-12-18: the chain is a finding of its own, right after the signature finding."""

    def analyze(self, data):
        import json
        import tempfile
        from tests import cases
        with tempfile.TemporaryDirectory() as tmp, mock.patch("forensicsre.engines.binary.stamps.from_this_computer", lambda: None):
            case = cases.new_case(Path(tmp))
            ev = cases.add_evidence(case, "s.exe", data)
            out = cases.analyze(case, ev["id"])
            report = json.loads(Path(out["report_path"]).read_text(encoding="utf-8"))
            return out, report, case.findings.all()

    def test_chain_is_a_finding_after_the_signature_finding(self):
        out, report, found = self.analyze((DATA / "signed-chain.exe").read_bytes())
        self.assertEqual(report["signer_chain"]["signer"]["subject"], "ForensicsRE Lab Signer")
        self.assertEqual(len(report["signer_chain"]["chain"]), 3)
        titles = [f.title for f in found]
        at = next(i for i, t in enumerate(titles) if t.startswith("Digital signature:"))
        self.assertEqual(titles[at + 1], "Signature chain: signer ForensicsRE Lab Signer, 3 certificates, checked up to "
                                         "a self-signed root in the file; signer trust not checked")
        self.assertEqual(sum(t.startswith("Signature chain") for t in titles), 1)

    def test_summary_and_signature_finding_say_what_is_true_now(self):
        out, _, found = self.analyze((DATA / "signed-chain.exe").read_bytes())
        sig = next(f for f in found if f.title.startswith("Digital signature:"))
        self.assertTrue(sig.title.endswith("; signer trust not checked"), sig.title)
        self.assertNotIn("certificate chain not checked", sig.title)
        self.assertIn("certificate chain checked up to a self-signed root in the file: 3 certificates; signer trust "
                      "was not checked", out["summary_text"])
        limits = " | ".join(sig.not_checked)
        self.assertIn("signer trust", limits)
        self.assertIn("revocation", limits)
        self.assertNotIn("signature value itself", limits)       # the signer's signature was checked here

    def test_expired_summary_does_not_point_at_the_file(self):
        out, _, _ = self.analyze((DATA / "signed-expired.exe").read_bytes())
        self.assertIn("1 expired by now, no time stamp", out["summary_text"])
        self.assertIn("An expired certificate alone does not mean that something is wrong with the file", out["summary_text"])
        same_file_not_expired, _, _ = self.analyze((DATA / "signed-chain.exe").read_bytes())
        self.assertEqual(out["attention"], same_file_not_expired["attention"])     # expiry does not raise it

    def test_changed_file_says_the_chain_is_about_the_signature_not_the_file(self):
        data = bytearray((DATA / "signed-chain.exe").read_bytes())
        data[0x4E] ^= 0x20
        out, _, found = self.analyze(bytes(data))
        chain = next(f for f in found if f.title.startswith("Signature chain"))
        self.assertIn("The file does NOT match the hash in this signature", chain.detail)
        self.assertEqual(out["attention"], "medium")

    def test_unreadable_chain_keeps_the_old_wording_and_adds_no_finding(self):
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from test_signature_check import signed_pe           # its certificates are stand-ins, not real ones
        out, report, found = self.analyze(signed_pe())
        self.assertFalse(report["signer_chain"]["ok"])
        self.assertFalse(any(f.title.startswith("Signature chain") for f in found))
        self.assertIn("signer trust and the certificate chain were not checked", out["summary_text"])


class FindingTests(unittest.TestCase):
    def test_finding_text(self):
        f = certchain.finding(read("signed-chain.exe"))
        self.assertEqual(f["severity"], "info")
        self.assertIn("ForensicsRE Lab Signer", f["title"])
        self.assertTrue(any("trust store" in n for n in f["not_checked"]))
        self.assertTrue(any("revoked" in n for n in f["not_checked"]))
        for w in ("safe", "clean", "malicious", "proof", "trusted"):
            self.assertNotIn(w, (f["title"] + f["detail"]).lower())

    def test_expired_is_info_with_a_note(self):
        # Old programs often carry expired certificates and a time stamp: expiry alone is not raised.
        f = certchain.finding(read("signed-expired.exe"))
        self.assertEqual(f["severity"], "info")
        self.assertIn("Past their end date on 2026-12-18", f["detail"])
        self.assertIn("(1 expired by now, timestamp not checked)", f["title"])
        for must in ("does not mean that something is wrong with the file", "normally expire some time after signing",
                     "when it carries a trusted timestamp", "Timestamp not checked", "cannot say when the file was signed"):
            self.assertIn(must, f["detail"])

    def test_broken_link_is_low(self):
        data = bytearray((DATA / "signed-chain.exe").read_bytes())
        at = data.find(b"ForensicsRE Lab Signer")
        data[at] ^= 0x01
        f = certchain.finding(certchain.read(bytes(data), pe.parse(bytes(data)), now="2026-12-18T12:00:00Z"))
        self.assertEqual(f["severity"], "low")
        self.assertIn("does NOT verify", f["title"])

    def test_signer_only_is_said_in_the_singular(self):
        f = certchain.finding(read("signed-leaf-only.exe"))
        self.assertIn("1 certificate, checked as far as the file goes", f["title"])


if __name__ == "__main__":
    unittest.main()
