"""va-17 (gap G58): TLS versions, ciphers and certificates. Test servers of our own on 127.0.0.1; old versions are played by a small fake server."""
import socket
import struct
import sys
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.scan import checks, collect, tlslook  # noqa: E402

CERTS = ROOT / "tests" / "data" / "tls17"
ID = {v: k for k, v in tlslook.NAMES.items()}


class Fake:
    """Answers a ClientHello like a server with a fixed list; no key is ever used."""

    def __init__(self, versions: dict, chain=(), compression=0, safe=True, dh=0, greet=b""):
        self.versions, self.chain, self.compression, self.safe, self.dh, self.greet = versions, chain, compression, safe, dh, greet
        self.link = socket.create_server(("127.0.0.1", 0))
        self.port = self.link.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            one, _ = self.link.accept()
            with one:
                try:
                    one.settimeout(2)
                    if self.greet:
                        one.sendall(self.greet)
                        for _ in range(2):
                            if b"STARTTLS" in one.recv(200):
                                one.sendall(b"220 go\r\n")
                                break
                            one.sendall(b"250 hello\r\n")
                    one.sendall(self.answer(one.recv(8192)))
                except OSError:
                    pass

    def answer(self, data):
        body = data[9:]
        version, at = struct.unpack_from(">H", body)[0], 35 + body[34]
        size = struct.unpack_from(">H", body, at)[0]
        offered = struct.unpack_from(f">{size // 2}H", body, at + 2)
        if b"\0\x2b\0\3\2\3\4" in body:
            version = 0x0304
        mine = next((c for c in self.versions.get(version, []) if ID[c] in offered), None)
        if mine is None:
            return b"\x15" + struct.pack(">HH", min(version, 0x303), 2) + b"\2\x28"
        ext = (b"\0\x2b\0\2\3\4" if version == 0x0304 else b"") + (b"\xff\1\0\1\0" if self.safe else b"")
        comp = self.compression if b"\1\0" == body[at + 3 + size:at + 5 + size] else 0
        rows = [(2, struct.pack(">H", min(version, 0x303)) + (tlslook.RETRY if version == 0x0304 else bytes(32)) + b"\0" + struct.pack(">HB", ID[mine], comp) + struct.pack(">H", len(ext)) + ext)]
        if version < 0x0304:
            some = b"".join(len(c).to_bytes(3, "big") + c for c in self.chain)
            rows += [(11, len(some).to_bytes(3, "big") + some)] + ([(12, struct.pack(">H", self.dh // 8) + b"\xff" * (self.dh // 8))] if "_DHE_" in mine else []) + [(14, b"")]
        raw = b"".join(bytes([k]) + len(b).to_bytes(3, "big") + b for k, b in rows)
        return b"".join(b"\x16\3\3" + struct.pack(">H", len(raw[i:i + 700])) + raw[i:i + 700] for i in range(0, len(raw), 700))


def der(name):
    return (CERTS / f"{name}.der").read_bytes()


class Versions(unittest.TestCase):
    def test_every_cipher_is_found(self):
        want = {0x0300: ["TLS_RSA_WITH_RC4_128_SHA"], 0x0301: ["TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"],
                0x0303: ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_NULL_SHA", "TLS_DH_anon_WITH_AES_128_CBC_SHA"], 0x0304: ["TLS_AES_256_GCM_SHA384"]}
        got = tlslook.read("127.0.0.1", Fake(want, [der("small")], 1, False, 1024).port, 2.0, gap=0, roots=[])
        self.assertEqual(got["versions"], ["SSL 3.0", "TLS 1.0", "TLS 1.2", "TLS 1.3"])
        self.assertEqual({v: sorted(c) for v, c in got["ciphers_of"].items()}, {v: sorted(want[tlslook.VERSIONS[v]]) for v in got["versions"]})
        self.assertEqual((got["compression"], got["renegotiation_safe"], got["certificate"]["key_bits"]), (True, False, 1024))
        seen = {r["id"] for r in checks.run(checks.load(ROOT)[0], "service", {"service": "http", "version": "", "tls": "x", "tlsinfo": got}) if r["state"] == "seen"}
        self.assertLessEqual({"tls.ssl3", "tls.tls10", "tls.cipher-null", "tls.cipher-anon", "tls.cipher-rc4", "tls.cipher-64bit", "tls.cipher-static-rsa", "tls.compression", "tls.renegotiation", "cert.rsa-small", "cert.old-hash", "cert.self-signed"}, seen)
        self.assertNotIn("tls.tls11", seen)

    def test_dh_group(self):
        got = tlslook.read("127.0.0.1", Fake({0x0303: ["TLS_DHE_RSA_WITH_AES_128_CBC_SHA"]}, [der("leaf"), der("ca")], dh=1024).port, 2.0, gap=0, roots=[der("ca")])
        self.assertEqual((got["dh_bits"], got["certificate"]["trusted"], got["certificate"]["chain"]), (1024, True, ["leaf.lab.test", "ca.lab.test"]))

    def test_starttls(self):
        server = Fake({0x0303: ["TLS_RSA_WITH_AES_128_CBC_SHA"]}, [der("leaf")], greet=b"220 mail\r\n")
        self.assertEqual(tlslook.read("127.0.0.1", server.port, 2.0, "smtp", gap=0, roots=[])["versions"], ["TLS 1.2"])

    def test_no_tls(self):
        link = socket.create_server(("127.0.0.1", 0))

        def talk():
            while True:
                one, _ = link.accept()
                with one:
                    one.recv(2000)
                    one.sendall(b"HTTP/1.1 400 Bad\r\n\r\n")
        threading.Thread(target=talk, daemon=True).start()
        self.assertFalse(tlslook.speaks("127.0.0.1", link.getsockname()[1]))
        row = {"address": "127.0.0.1", "port": link.getsockname()[1], "protocol": "tcp", "service": "", "product": "", "version": "", "extra": "", "greeting": "", "tls": ""}
        facts, problems = collect.facts(row, 1.0)
        self.assertEqual((facts.get("tlsinfo"), problems), (None, []))


class Certificates(unittest.TestCase):
    NOW = datetime(2026, 12, 20, tzinfo=timezone.utc)

    def test_facts(self):
        good = tlslook.describe([der("good")], "a.wild.test", self.NOW, [])
        self.assertEqual((good["names"], good["name_fits"], good["self_signed"], good["hash"], good["key_bits"]), (["good.lab.test", "*.wild.test"], True, True, "sha256", 2048))
        self.assertNotIn("trusted", good)
        for name, fits in (("GOOD.lab.test", True), ("b.a.wild.test", False), ("wild.test", False), ("other.test", False)):
            self.assertEqual(tlslook.describe([der("good")], name, self.NOW, [])["name_fits"], fits, name)
        self.assertEqual(tlslook.describe([der("ec")], "", self.NOW, [])["names"], ["127.0.0.1"])
        self.assertLess(tlslook.describe([der("old")], "", self.NOW, [])["days"], -2000)
        self.assertFalse(tlslook.describe([der("future")], "", self.NOW, [])["started"])

    def test_chain(self):
        self.assertEqual([tlslook.describe(c, "", self.NOW, [der("ca")])["trusted"] for c in ([der("leaf"), der("ca")], [der("leaf")], [der("good")])], [True, True, False])
        bad = bytearray(der("leaf"))
        bad[-3] ^= 1
        self.assertFalse(tlslook.describe([bytes(bad), der("ca")], "", self.NOW, [der("ca")])["links_fit"])

    def test_a_missing_name_is_not_checked(self):
        rows = {r["id"]: r for r in checks.run(checks.load(ROOT)[0], "service", {"tlsinfo": {"certificate": tlslook.describe([der("good")], "", self.NOW, [])}})}
        self.assertEqual((rows["cert.other-name"]["state"], rows["cert.other-name"]["why"]), ("not checked", "nothing was read about: tlsinfo.certificate.name_fits"))


if __name__ == "__main__":
    unittest.main()
