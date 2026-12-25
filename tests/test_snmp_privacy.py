"""vx-11 (gap G58): SNMPv3 with encryption (authPriv): DES (RFC 3414) and AES-128, -192, -256 (RFC 3826, longer keys as net-snmp makes them).

tests/data/snmpv3-priv.json holds real answers that net-snmp 5.9.4's snmpd encrypted (lab/vx11_record_answers.py, made-up test passwords).
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import cases  # noqa: E402

from forensicsre import cli, vulncheck  # noqa: E402
from forensicsre.engines.scan import snmpask  # noqa: E402

DATA = json.loads((ROOT / "tests" / "data" / "snmpv3-priv.json").read_text(encoding="utf-8"))


def engine_of(raw: bytes) -> bytes:
    parts = snmpask._items(snmpask._items(raw)[0][1])
    return snmpask._items(snmpask._items(parts[2][1])[0][1])[0][1]


class Privacy(unittest.TestCase):
    def test_real_answers_of_net_snmp(self):
        self.assertEqual(len(DATA["rows"]), 6)
        for row in DATA["rows"]:
            raw = bytes.fromhex(row["answer"])
            secret = snmpask.privacy_key(DATA["privacy_password"], row["auth"], engine_of(raw), row["privacy"])
            *_, tag, body = snmpask._open(raw, row["privacy"], secret)
            self.assertEqual(tag, 0xA2, row["user"])
            self.assertEqual(snmpask.named(snmpask._values(body))["place"], "ForensicsRE vx-11 test room", row["user"])

    def test_wrong_password_is_named(self):
        row = next(r for r in DATA["rows"] if r["privacy"] == "AES")
        raw = bytes.fromhex(row["answer"])
        with self.assertRaisesRegex(ValueError, "could not be decrypted"):
            snmpask._open(raw, "AES", snmpask.privacy_key("another-password", "SHA", engine_of(raw), "AES"))
        with self.assertRaisesRegex(ValueError, "encrypted"):
            snmpask._open(raw)

    def test_seal_and_unseal(self):
        for privacy, size in snmpask.PRIVACY.items():
            secret = bytes(range(size))
            for length in (0, 1, 15, 16, 17, 100):
                plain = b"\x30" + bytes([length]) + os.urandom(length)
                sealed = snmpask.seal(privacy, secret, 7, 99, b"12345678", plain)
                self.assertEqual(snmpask.unseal(privacy, secret, 7, 99, b"12345678", sealed)[:len(plain)], plain)
                self.assertNotEqual(sealed[:len(plain)], plain)
        with self.assertRaises(ValueError):
            snmpask.unseal("DES", bytes(16), 1, 1, b"1234567", b"x" * 8)

    def test_key_lengths(self):
        engine = bytes.fromhex("000000000000000000000002")             # RFC 3414 A.3
        self.assertEqual(snmpask.key("maplesyrup", "MD5", engine).hex(), "526f5eed9fcce26f8964c2930787d82b")
        self.assertEqual(snmpask.privacy_key("maplesyrup", "MD5", engine, "DES").hex(), "526f5eed9fcce26f8964c2930787d82b")
        long = snmpask.privacy_key("maplesyrup", "SHA", engine, "AES-256")
        self.assertEqual(len(long), 32)
        self.assertEqual(long[:20], snmpask.key("maplesyrup", "SHA", engine))

    def test_command_needs_both_passwords_and_keeps_none(self):
        with tempfile.TemporaryDirectory() as box:
            cases.new_case(Path(box), "SNMPPRIV")
            argv = ["--root", str(ROOT), "vuln", "snmp", "--case", "SNMPPRIV", "--target", "127.0.0.1", "--user", "u", "--privacy", "AES", "--authorized"]
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()), mock.patch.object(cli, "_case", lambda a: None):
                self.assertEqual(cli.main(argv), 2)
            self.assertIn("--privacy needs", err.getvalue())
            case = cases.new_case(Path(box) / "b", "SNMPPRIV2")
            with mock.patch.object(snmpask, "user", lambda *a: {"state": "answers", "system": {"place": "x"}}):
                result = vulncheck.check_snmp(case, ROOT, "127.0.0.1", 161, None, "u", "secret-auth-1", "SHA", 1, "AES", "secret-priv-1")
            found = case.findings.all()[0]
            self.assertIn("were encrypted", found.title)
            self.assertIn("encryption (AES)", found.detail)
            for path in Path(box).rglob("*"):
                if path.is_file():
                    text = path.read_bytes()
                    self.assertNotIn(b"secret-auth-1", text, path)
                    self.assertNotIn(b"secret-priv-1", text, path)
            self.assertTrue(result["findings"])


if __name__ == "__main__":
    unittest.main()
