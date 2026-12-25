"""vx-17: SNMPv3 3DES-EDE and Cisco's AES-192/256 (longer keys after draft-reeder-snmpv3-usm-3desede), with our own ciphers.
The answers in tests/data/vx17/answers.json were made by other programs (net-snmp 5.9.4 snmpd built with --enable-blumenthal-aes,
and the pysnmp 7.1.38 agent for 3DES) and recorded by lab/record_snmp_privacy.py; here they are decrypted with our code only."""
import contextlib
import io
import json
import unittest
from pathlib import Path

from forensicsre import cli
from forensicsre.engines.scan import snmpask

ROOT = Path(__file__).resolve().parents[1]
ANSWERS = json.loads((ROOT / "tests" / "data" / "vx17" / "answers.json").read_text(encoding="utf-8"))


def _read(row, privacy=None):
    engine = bytes.fromhex(row["engine"])
    privacy = privacy or row["privacy"]
    tag, body = snmpask._open(bytes.fromhex(row["answer"]), privacy, snmpask.privacy_key("privpass123", row["auth"], engine, privacy))[-2:]
    return snmpask._values(body)


class OtherProgramsAnswers(unittest.TestCase):
    def test_every_recorded_answer_is_read(self):
        kinds = set()
        for row in ANSWERS:
            with self.subTest(user=row["user"]):
                values = _read(row)
                self.assertEqual(values["1.3.6.1.2.1.1.1.0"], row["description"])
                kinds.add((row["privacy"], row["auth"]))
        self.assertTrue({("3DES", "SHA"), ("3DES", "MD5"), ("AES-192-C", "SHA"), ("AES-256-C", "MD5"), ("AES-256", "SHA")} <= kinds)

    def test_the_other_way_of_making_the_key_does_not_read_them(self):
        for row in ANSWERS:
            other = {"AES-192-C": "AES-192", "AES-256-C": "AES-256", "AES-256": "AES-256-C", "3DES": "DES"}.get(row["privacy"])
            with self.subTest(user=row["user"], tried=other), self.assertRaises(ValueError):
                _read(row, other)


class Keys(unittest.TestCase):
    ENGINE = bytes.fromhex("000000000000000000000002")                  # RFC 3414 A.3

    def test_both_longer_keys_start_with_the_normal_key(self):
        for auth, size in (("SHA", 20), ("MD5", 16)):
            first = snmpask.key("maplesyrup", auth, self.ENGINE)
            for privacy, length in (("AES-192", 24), ("AES-192-C", 24), ("AES-256", 32), ("AES-256-C", 32), ("3DES", 32)):
                with self.subTest(auth=auth, privacy=privacy):
                    long = snmpask.privacy_key("maplesyrup", auth, self.ENGINE, privacy)
                    self.assertEqual(len(long), length)
                    self.assertEqual(long[:size], first)
            self.assertNotEqual(snmpask.privacy_key("maplesyrup", auth, self.ENGINE, "AES-256"), snmpask.privacy_key("maplesyrup", auth, self.ENGINE, "AES-256-C"))

    def test_reeder_growth_is_the_key_used_as_a_password_again(self):
        first = snmpask.key("maplesyrup", "SHA", self.ENGINE)
        self.assertEqual(snmpask.privacy_key("maplesyrup", "SHA", self.ENGINE, "AES-256-C")[20:], snmpask.key(first, "SHA", self.ENGINE)[:12])

    def test_3des_seal_and_unseal(self):
        secret = snmpask.privacy_key("maplesyrup", "SHA", self.ENGINE, "3DES")
        plain = b"\x30\x0b" + b"scoped pdu" + b"!"
        sealed = snmpask.seal("3DES", secret, 3, 77, b"\0\0\0\3abcd", plain)
        self.assertEqual(len(sealed) % 8, 0)
        self.assertEqual(snmpask.unseal("3DES", secret, 3, 77, b"\0\0\0\3abcd", sealed)[:len(plain)], plain)
        with self.assertRaises(ValueError):
            snmpask.unseal("3DES", secret, 3, 77, b"\0\0\0\3abcd", sealed[:-1])


class Command(unittest.TestCase):
    def test_new_forms_are_offered(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["vuln", "snmp", "--help"])
        for name in ("3DES", "AES-192-C", "AES-256-C"):
            self.assertIn(name, out.getvalue())

    def test_unknown_form_is_refused(self):
        with self.assertRaises(ValueError):
            snmpask.user("127.0.0.1", 9, "u", "authpass123", "SHA", 0.1, "AES-512", "privpass123")


if __name__ == "__main__":
    unittest.main()
