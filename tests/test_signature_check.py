"""Signature check (branch signature-check, gap G3): does the file match the hash stored in its embedded signature?
Only that. Signer trust, the certificate chain and the signature value are never claimed. The test signatures are
built here byte by byte and the expected hash is computed here too, not by the code under test."""
import hashlib
import random
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from builders import build_elf, build_pe, signature_blob  # noqa: E402

from forensicsre.core import addons  # noqa: E402
from forensicsre.core.case import Case  # noqa: E402
from forensicsre.engines.binary import authenticode, pe  # noqa: E402

IMPORTS = [("KERNEL32.dll", ["CreateFileW", "ReadFile", "CloseHandle", "GetLastError", "ExitProcess", "Sleep"])]
SHA256 = bytes.fromhex("608648016503040201")
SHA1 = bytes.fromhex("2b0e03021a")


def der(tag, *parts):
    body = b"".join(parts)
    n = len(body)
    size = bytes([n]) if n < 128 else bytes([0x82]) + n.to_bytes(2, "big")
    return bytes([tag]) + size + body


def oid(hexa):
    return der(6, bytes.fromhex(hexa))


def alg(raw):
    return der(0x30, der(6, raw), b"\x05\x00")


def name(cn):
    return der(0x30, der(0x31, der(0x30, oid("550403"), der(0x0C, cn.encode()))))


def certificate(cn, serial):
    key = der(0x30, alg(bytes.fromhex("2a864886f70d010101")), der(3, b"\x00" + b"\x11" * 70))
    dates = der(0x30, der(0x17, b"260101000000Z"), der(0x17, b"270101000000Z"))
    tbs = der(0x30, der(0xA0, b"\x02\x01\x02"), der(2, serial), alg(SHA256), name("Test Root"), dates, name(cn), key)
    return der(0x30, tbs, alg(SHA256), der(3, b"\x00" + b"\x22" * 64))


def signature(digest, algorithm=SHA256, hasher=hashlib.sha256, attr=None, cn="Lab Signer", unsigned=b""):
    """PKCS#7 signedData around an Authenticode SpcIndirectDataContent. The signature value is filler."""
    content = der(0x30, der(6, bytes.fromhex("2b06010401823702010f")), der(0x30, b"\x03\x01\x00")) + \
        der(0x30, alg(algorithm), der(4, digest))
    attr = hasher(content).digest() if attr is None else attr
    attrs = der(0xA0, der(0x30, oid("2a864886f70d010903"), der(0x31, oid("2b060104018237020104"))),
                der(0x30, oid("2a864886f70d010904"), der(0x31, der(4, attr))))
    signer = der(0x30, b"\x02\x01\x01", der(0x30, name("Test Root"), der(2, b"\x07")), alg(algorithm), attrs,
                 alg(bytes.fromhex("2a864886f70d010101")), der(4, b"\x33" * 64), unsigned)
    inner = der(0x30, b"\x02\x01\x01", der(0x31, alg(algorithm)),
                der(0x30, oid("2b060104018237020104"), der(0xA0, der(0x30, content))),
                der(0xA0, certificate("Test Root CA", b"\x01"), certificate(cn, b"\x07")), der(0x31, signer))
    return der(0x30, oid("2a864886f70d010702"), der(0xA0, inner))


def fields(data):
    """(checksum offset, certificate directory offset, table offset, table size), read by hand."""
    opt = struct.unpack_from("<I", data, 0x3C)[0] + 24
    dirs = opt + (112 if struct.unpack_from("<H", data, opt)[0] == 0x20B else 96)
    return (opt + 64, dirs + 32) + struct.unpack_from("<II", data, dirs + 32)


def expected_hash(data, hasher):
    c, d, off, size = fields(data)
    return hasher(data[:c] + data[c + 4:d] + data[d + 8:off] + data[off + size:]).digest()


def signed_pe(algorithm=SHA256, hasher=hashlib.sha256, overlay=b"", **kw):
    size = hasher().digest_size
    pad = lambda blob: blob + bytes(-(len(blob) + 8) % 8)                                        # noqa: E731
    first = build_pe(imports=IMPORTS, overlay=overlay, cert=pad(signature(bytes(size), algorithm, hasher, **kw)))
    final = build_pe(imports=IMPORTS, overlay=overlay,
                     cert=pad(signature(expected_hash(first, hasher), algorithm, hasher, **kw)))
    assert len(first) == len(final)
    return final


def check(data):
    return authenticode.check(data, pe.parse(data))


class EngineTests(unittest.TestCase):
    def test_match(self):
        for label, algorithm, hasher in (("SHA-256", SHA256, hashlib.sha256), ("SHA-1", SHA1, hashlib.sha1)):
            with self.subTest(label):
                data = signed_pe(algorithm, hasher)
                res = check(data)
                self.assertEqual((res["status"], res["algorithm"]), ("match", label), res)
                self.assertEqual(res["stored_hash"], expected_hash(data, hasher).hex())
                self.assertEqual(res["computed_hash"], res["stored_hash"])
                self.assertEqual(res["signer_name"], "Lab Signer")
                self.assertFalse(res["signer_checked"])

    def test_one_changed_byte_is_a_mismatch(self):
        good = signed_pe()
        for pos in (0x4E, fields(good)[0] - 10, fields(good)[2] - 1):
            with self.subTest(pos=pos):
                bad = bytearray(good)
                bad[pos] ^= 1
                parsed = pe.parse(good)
                res = authenticode.check(bytes(bad), parsed)
                self.assertEqual(res["status"], "mismatch")
                self.assertNotEqual(res["computed_hash"], res["stored_hash"])

    def test_checksum_field_is_left_out(self):
        data = bytearray(signed_pe())
        data[fields(data)[0]] ^= 0xFF
        self.assertEqual(check(bytes(data))["status"], "match")

    def test_bytes_added_after_the_signature_are_a_mismatch(self):
        res = check(signed_pe() + b"extra data")
        self.assertEqual(res["status"], "mismatch")
        self.assertIn("10 bytes follow the signature", res["reason"])

    def test_replaced_hash_without_the_signed_copy_is_a_mismatch(self):
        """The signed attributes hold a hash of the block that stores the file hash: the two must agree."""
        res = check(signed_pe(attr=b"\x55" * 32))
        self.assertEqual(res["status"], "mismatch")
        self.assertIn("inside the signature", res["reason"])

    def test_no_signature(self):
        self.assertEqual(check(build_pe(imports=IMPORTS))["status"], "none")
        self.assertIsNone(authenticode.check(build_elf(), {"format": "elf", "ok": True}))

    def test_unreadable_signature_is_said_not_guessed(self):
        shaped = build_pe(imports=IMPORTS, cert=signature_blob())
        unknown = signed_pe(algorithm=bytes.fromhex("2a0304"))
        for label, data in (("only shaped like one", shaped), ("unknown hash kind", unknown)):
            with self.subTest(label):
                res = check(data)
                self.assertEqual(res["status"], "not_read")
                self.assertTrue(res["reason"])

    def test_second_signature_is_counted_not_checked(self):
        nested = der(0xA1, der(0x30, oid("2b060104018237020401"), der(0x31, signature(b"\x01" * 32))))
        res = check(signed_pe(unsigned=nested))
        self.assertEqual((res["status"], res["other_signatures"]), ("match", 1))

    def test_damaged_signatures_never_crash_or_hang(self):
        good = signed_pe()
        _, _, off, size = fields(good)
        rng, start = random.Random(7), time.monotonic()
        for n in range(1500):
            bad = bytearray(good)
            for _ in range(rng.randint(1, 4)):
                bad[rng.randrange(off + 8, off + size)] = rng.randrange(256)
            res = check(bytes(bad))
            self.assertIn(res["status"], ("match", "mismatch", "not_read"))
        self.assertLess(time.monotonic() - start, 60)


class DemoSampleTests(unittest.TestCase):
    def test_changed_copy_differs_in_one_byte_and_nothing_is_overwritten(self):
        sys.path.insert(0, str(ROOT / "lab" / "demo"))
        self.addCleanup(sys.path.pop, 0)
        import signature_build
        data = bytes(0x4E) + signature_build.TEXT + bytes(100)
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "original.exe"
            source.write_bytes(data)
            signature_build.build(source, tmp)
            a, b = ((Path(tmp) / n).read_bytes() for n in ("program_signed.bin", "program_changed.bin"))
            self.assertEqual((a, source.read_bytes()), (data, data))
            self.assertEqual([i for i in range(len(a)) if a[i] != b[i]], [0x4E])
            with self.assertRaises(FileExistsError):
                signature_build.build(source, tmp)


class AddonTests(unittest.TestCase):
    def analyze(self, data):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        sample = Path(tmp.name) / "sample.bin"
        sample.write_bytes(data)
        case = Case.create(tmp.name, "SIG-1", examiner="t", title="t", authorized=True)
        case.evidence.add(sample)
        module, manifest = addons.load_entry(ROOT, "programs_malware")
        result = module.run(case, "E001", root=ROOT, manifest=manifest)
        found = [f for f in case.findings.all() if "signature" in f.tags]
        return result, found

    def test_match_finding(self):
        result, found = self.analyze(signed_pe())
        self.assertEqual(len(found), 1)
        f = found[0]
        self.assertEqual(f.severity, "info")
        self.assertIn("the file matches its signed hash", f.title)
        self.assertIn("signer trust and certificate chain not checked", f.title)
        self.assertIn("Lab Signer", f.detail)
        self.assertEqual(result["attention"], "none found")
        self.assertIn("matches the hash stored in it", result["summary_text"])

    def test_mismatch_finding_raises_attention(self):
        good = signed_pe()
        bad = bytearray(good)
        bad[0x4E] ^= 0x20
        result, found = self.analyze(bytes(bad))
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].severity, found[0].confidence), ("medium", "high"))
        self.assertIn("does NOT match its signed hash", found[0].title)
        self.assertIn("signer trust and certificate chain not checked", found[0].title)
        self.assertEqual(result["attention"], "medium")

    def test_limits_are_said_plainly(self):
        good = signed_pe()
        bad = good[:0x4E] + bytes([good[0x4E] ^ 1]) + good[0x4F:]
        for data in (good, bad):
            text = " | ".join(self.analyze(data)[1][0].not_checked)
            for must in ("signer trust", "certificate chain", "expiry", "revocation", "signature value"):
                self.assertIn(must, text)

    def test_wording(self):
        for data in (signed_pe(), signed_pe() + b"x", build_pe(imports=IMPORTS, cert=signature_blob())):
            f = self.analyze(data)[1][0]
            text = " ".join([f.title, f.detail, *f.not_checked]).lower()
            for word in ("safe", "clean", "malicious", "proof", "genuine", "authentic ", "valid signature"):
                self.assertNotIn(word, text)

    def test_unsigned_program_gets_no_extra_finding(self):
        self.assertEqual(self.analyze(build_pe(imports=IMPORTS))[1], [])

    def test_unreadable_signature_finding(self):
        result, found = self.analyze(build_pe(imports=IMPORTS, cert=signature_blob()))
        self.assertEqual(found[0].severity, "info")
        self.assertIn("could not be read", found[0].title)
        self.assertEqual(result["attention"], "none found")


if __name__ == "__main__":
    unittest.main()
