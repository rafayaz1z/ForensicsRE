"""vx-08: host keys of SSH servers. A small server of this test plays the first steps of the key exchange; real ones: docs/oracle/ssh-keys-2026-12-20.txt."""
import base64
import contextlib
import hashlib
import random
import socket
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent)]
import cases  # noqa: E402
from test_ssh_lists import lists, packet  # noqa: E402

from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.scan import checks, collect, sshkeys, sshlists  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def s(*parts):
    return b"".join(struct.pack(">I", len(p)) + p for p in parts)


def number(bits):
    raw = (1 << bits - 1 | 1).to_bytes((bits + 7) // 8, "big")
    return b"\0" + raw if raw[0] & 0x80 else raw


RSA, DSA, ED, EC = s(b"ssh-rsa", b"\1\0\1", number(2048)), s(b"ssh-dss", number(1024), number(160), b"\2", b"\3"), s(b"ssh-ed25519", bytes(32)), s(b"ecdsa-sha2-nistp384", b"nistp384", b"\4" + bytes(96))
CERT = (s(b"ssh-ed25519-cert-v01@openssh.com", bytes(32), bytes(32)) + struct.pack(">QI", 7, 2) + s(b"web 1", s(b"web.lab")) + struct.pack(">2Q", 1767225600, 2 ** 64 - 1) + s(b"", b"", b"", ED, b"signature"))


@contextlib.contextmanager
def server(keys, kex="curve25519-sha256", smallest=2048, bye=None):
    """keys: {name: blob}. Plays until the key was shown; writes down what it was asked."""
    asked, stop, door = [], threading.Event(), socket.create_server(("127.0.0.1", 0))
    door.settimeout(0.1)

    def one(link):
        with link, link.makefile("rb") as f:
            link.settimeout(5)
            link.sendall(b"SSH-2.0-Test_1.0\r\n" + packet(b"\4\0" + s(b"hello", b"")) + packet(lists(kex=kex, keys=",".join(keys))))

            def get():
                size, pad = struct.unpack(">IB", f.read(5))
                return f.read(size - 1)[:size - 1 - pad]
            f.readline()
            mine = sshlists.parse(get())
            asked.append((mine["kexalgorithms"][0], mine["hostkeyalgorithms"][0]))
            first = get()
            if bye:
                return link.sendall(packet(b"\1" + struct.pack(">I", 3) + s(bye, b"")))
            reply = b"\x1f"
            if first[0] == 34:
                least = struct.unpack(">3I", first[1:13])
                asked.append(least)
                if least[2] < smallest:
                    return link.sendall(packet(b"\1" + struct.pack(">I", 3) + s(b"no matching group", b"")))
                link.sendall(packet(b"\x1f" + s(number(max(smallest, least[0])), b"\2")))
                first, reply = get(), b"\x21"
            asked.append(len(first))
            link.sendall(packet(reply + s(keys[mine["hostkeyalgorithms"][0]], b"public", b"signature")))

    def work():
        while not stop.is_set():
            try:
                link, _ = door.accept()
            except TimeoutError:
                continue
            with contextlib.suppress(OSError, struct.error, ValueError):
                one(link)
    worker = threading.Thread(target=work)
    worker.start()
    try:
        yield door.getsockname()[1], asked
    finally:
        stop.set()
        worker.join()
        door.close()


class Keys(unittest.TestCase):
    def test_kinds_and_lengths(self):
        for blob, kind, bits in ((RSA, "ssh-rsa", 2048), (DSA, "ssh-dss", 1024), (ED, "ssh-ed25519", 256), (EC, "ecdsa-sha2-nistp384", 384), (s(b"ssh-ed448", bytes(57)), "ssh-ed448", 456),
                                 (s(b"sk-ssh-ed25519@openssh.com", bytes(32), b"ssh:"), "sk-ssh-ed25519@openssh.com", 256), (s(b"new-kind", b"x"), "new-kind", None)):
            got = sshkeys.describe(blob)
            self.assertEqual((got["type"], got["bits"]), (kind, bits))
            self.assertEqual(base64.b64decode(got["fingerprint"][7:] + "="), hashlib.sha256(blob).digest())
        self.assertEqual([sshkeys.short(sshkeys.describe(b)) for b in (RSA, DSA, ED, EC)], [False, True, False, False])
        self.assertIsNone(sshkeys.short(sshkeys.describe(s(b"new-kind", b"x"))))

    def test_certificate(self):
        got = sshkeys.describe(CERT)
        self.assertEqual({k: v for k, v in got["certificate"].items() if k != "signer"}, {"for": "a host", "name": "web 1", "from": "2026-01-01", "to": "always"})
        self.assertEqual(got["certificate"]["signer"]["fingerprint"], sshkeys.describe(ED)["fingerprint"])
        self.assertIn('certificate for a host "web 1"', sshkeys.text(got))
        with self.assertRaises(ValueError):
            sshkeys.describe(CERT.replace(s(ED), s(CERT)))

    def test_one_name_per_key(self):
        self.assertEqual(sshkeys.wanted(["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "rsa-sha2-512-cert-v01@openssh.com", "ssh-ed25519", "x509v3-sign-rsa"]), ["rsa-sha2-512", "rsa-sha2-512-cert-v01@openssh.com", "ssh-ed25519"])

    def test_every_way_of_exchanging(self):
        for way, size in (("curve25519-sha256", 37), ("ecdh-sha2-nistp256", 70), ("ecdh-sha2-nistp384", 102), ("ecdh-sha2-nistp521", 138), ("diffie-hellman-group14-sha256", 69), ("mlkem768x25519-sha256", 1221), ("sntrup761x25519-sha512", 1195)):
            with server({"ssh-ed25519": ED}, way) as (port, asked):
                got = sshkeys.key("127.0.0.1", port, "ssh-ed25519", 2)
            self.assertEqual((got["bits"], asked), (256, [(way, "ssh-ed25519"), size]), way)
        self.assertIsNone(sshkeys._way(["rsa1024-sha1", "ext-info-s"]))

    def test_groups(self):
        way = "diffie-hellman-group-exchange-sha256"
        with server({"rsa-sha2-512": RSA, "ssh-rsa": RSA, "ssh-dss": DSA}, way) as (port, asked):
            got = sshkeys.read("127.0.0.1", port, sshlists.read("127.0.0.1", port, 2)["lists"], 2, 0)
        self.assertEqual([k["type"] for k in got["keys"]], ["ssh-rsa", "ssh-dss"])
        self.assertEqual((got["groups"], got["problems"]), ({"way": way, "asked": [1024, 2048], "bits": 2048}, []))
        with server({"ssh-rsa": RSA}, way, smallest=1024) as (port, _):
            self.assertEqual(sshkeys.smallest_group("127.0.0.1", port, way, (1024, 2048), 2)["bits"], 1024)

    def test_hanging_up_and_damage(self):
        with server({"ssh-ed25519": ED, "ssh-rsa": RSA}, bye=b"Not allowed at this time") as (port, asked):
            got = sshkeys.read("127.0.0.1", port, sshlists.read("127.0.0.1", port, 2)["lists"], 2, 0)
        self.assertEqual((got["keys"], len(asked)), ([], 1))                 # after such an answer we do not go on asking
        self.assertIn("Not allowed", got["problems"][0])
        rng = random.Random(8)
        for blob in (RSA, DSA, ED, EC, CERT) * 800:
            bad = bytearray(blob)
            for _ in range(rng.randint(1, 3)):
                bad[rng.randrange(len(bad))] = rng.randrange(256)
            with contextlib.suppress(ValueError, struct.error):
                sshkeys.text(sshkeys.describe(bytes(bad[:rng.randint(1, len(bad))])))

    def test_finding_and_checks(self):
        keys, way = {"ssh-rsa": RSA, "ssh-dss": DSA, "ecdsa-sha2-nistp384": EC}, "curve25519-sha256,diffie-hellman-group-exchange-sha256"
        with tempfile.TemporaryDirectory() as box, server(keys, way, smallest=1024) as (port, _):
            case = cases.new_case(Path(box), "SSHKEY")
            result = vulncheck.check_ssh_lists(case, ROOT, "127.0.0.1", port, 2)
            text, found = "\n".join(result["lines"]), case.findings.all()[0]
            row = {"address": "127.0.0.1", "port": port, "protocol": "tcp", "state": "open", "service": "ssh", "product": "", "version": "", "extra": "", "greeting": "SSH-2.0-Test", "tls": ""}
            facts, _problems = collect.facts(row, 2)
        self.assertIn("Host key ssh-dss, 1024 bits, SHA256:", text)
        self.assertIn("Smallest group it gives out (diffie-hellman-group-exchange-sha256): 1024 bits", text)
        self.assertIn("No weakness is known", text)
        self.assertEqual(found.severity, "medium")
        self.assertIn("compare its fingerprint", " ".join(found.not_checked))
        known, problems = checks.load(ROOT)
        seen = {r["id"] for r in checks.run(known, "service", facts) if r["state"] == "seen"}
        self.assertEqual(problems, [])
        self.assertLessEqual({"ssh.hostkey-short", "ssh.group-short", "ssh.hostkey-dsa"}, seen)


if __name__ == "__main__":
    unittest.main()
