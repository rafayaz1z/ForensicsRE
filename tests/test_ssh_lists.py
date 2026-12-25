"""va-10 (gap G58): the lists an SSH server offers. Small servers of this test on 127.0.0.1; real ones: docs/oracle/ssh-lists-2026-12-19.txt."""
import random
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from test_service_check import server  # noqa: E402

from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.scan import sshlists  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def lists(kex="curve25519-sha256,kex-strict-s-v00@openssh.com", keys="ssh-ed25519", ciphers="aes128-ctr", macs="hmac-sha2-256"):
    parts = [kex, keys, ciphers, ciphers, macs, macs, "none", "none", "", ""]
    return b"\x14" + bytes(16) + b"".join(struct.pack(">I", len(p)) + p.encode() for p in parts) + bytes(5)


def packet(body):
    pad = 8 - (len(body) + 5) % 8 + 4
    return struct.pack(">IB", len(body) + pad + 1, pad) + body + bytes(pad)


def greeting(**kw):
    return b"a line before the name\r\nSSH-2.0-Test_1.0\r\n" + packet(lists(**kw))


class SshListTests(unittest.TestCase):
    def test_reading_and_what_is_sent(self):
        seen = []
        with server(greeting(), seen=seen) as port:
            got = sshlists.read("127.0.0.1", port, 2)
            end = time.monotonic() + 5                          # the server of this test writes down what it got in a thread of its own
            while not seen and time.monotonic() < end:
                time.sleep(0.01)
        self.assertEqual((got["banner"], got["lists"]["ciphers"], got["lists"]["languages"]), ("SSH-2.0-Test_1.0", ["aes128-ctr"], []))
        self.assertEqual(seen, [sshlists.HELLO])

    def test_filling_before_the_lists(self):
        with server(b"SSH-2.0-Test_1.0\r\n" + packet(b"\2" + bytes(9)) + packet(b"\4" + bytes(9)) + packet(lists())) as port:
            self.assertEqual(sshlists.read("127.0.0.1", port, 2)["lists"]["ciphers"], ["aes128-ctr"])

    def test_weak_names(self):
        for kind, weak, fine in (("ciphers", ["3des-cbc", "aes256-cbc", "arcfour128", "none"], ["aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes256-ctr"]),
                                 ("macs", ["hmac-sha1", "hmac-sha1-etm@openssh.com", "umac-64@openssh.com", "umac-64-etm@openssh.com", "hmac-md5"],
                                  ["hmac-sha2-256", "umac-128@openssh.com", "hmac-sha2-512-etm@openssh.com"]),
                                 ("kexalgorithms", ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"], ["diffie-hellman-group14-sha256", "mlkem768x25519-sha256"]),
                                 ("hostkeyalgorithms", ["ssh-dss", "ssh-rsa"], ["rsa-sha2-512", "ssh-ed25519"])):
            self.assertEqual([n for n, _, _ in sshlists.judge(kind, weak + fine)], weak)
        self.assertTrue(all(source for _k, _r, _w, source in sshlists.WEAK))

    def test_terrapin(self):
        self.assertFalse(sshlists.terrapin(sshlists.parse(lists(ciphers="chacha20-poly1305@openssh.com"))))
        self.assertTrue(sshlists.terrapin(sshlists.parse(lists(kex="curve25519-sha256", ciphers="chacha20-poly1305@openssh.com"))))
        self.assertFalse(sshlists.terrapin(sshlists.parse(lists(kex="curve25519-sha256"))))

    def test_damaged_lists(self):
        rng, good = random.Random(10), lists()
        for _ in range(3000):
            bad = bytearray(good)
            bad[rng.randrange(len(bad))] = rng.randrange(256)
            try:
                sshlists.parse(bytes(bad[:rng.randint(0, len(bad))]))
            except ValueError:
                pass
        for reply in (b"HTTP/1.1 400 no\r\n\r\n", b"SSH-2.0-x\r\n\xff\xff\xff\xff\1", b"SSH-2.0-x\r\n" + packet(b"\x01" + bytes(80))):
            with server(reply) as port, self.assertRaises(ValueError):
                sshlists.read("127.0.0.1", port, 0.5)

    def test_finding(self):
        with tempfile.TemporaryDirectory() as box, server(greeting(macs="hmac-sha2-256,hmac-sha1")) as port:
            case = cases.new_case(Path(box), "SSHL")
            result = vulncheck.check_ssh_lists(case, ROOT, "127.0.0.1", port, 2)
            found = case.findings.all()[0]
            self.assertEqual((found.severity, "hmac-sha1" in found.detail, "CIS 5.1.15" in found.detail), ("low", True, True))
            self.assertIn("1 weak name offered", found.title)
            self.assertTrue(Path(result["report_path"]).is_file())
            with self.assertRaises(ValueError):
                vulncheck.check_ssh_lists(case, ROOT, "8.8.8.8")

    def test_output_of_sshd_t(self):
        text = "port 22\nciphers aes256-ctr,aes128-cbc\nmacs hmac-sha2-256,umac-64@openssh.com\nkexalgorithms curve25519-sha256\n"
        self.assertEqual([r["state"] for r in sshlists.rows(sshlists.from_sshd_t(text))], ["differs", "as recommended", "differs"])
        with self.assertRaises(ValueError):
            sshlists.from_sshd_t("port 22\n")
        with tempfile.TemporaryDirectory() as box:
            (Path(box) / "etc/ssh").mkdir(parents=True)
            (Path(box) / "etc/ssh/sshd_config").write_text("Port 22\n", encoding="utf-8")
            (Path(box) / "t.txt").write_text(text, encoding="utf-8")
            case = cases.new_case(Path(box) / "c", "SSHT")
            vulncheck.check_settings(case, ROOT, box, str(Path(box) / "t.txt"))
            text = "\n".join(f.detail for f in case.findings.all())
            self.assertIn("weak: umac-64@openssh.com (output of sshd -T)", text)
            self.assertNotIn("the program's own list is used", text)


if __name__ == "__main__":
    unittest.main()
