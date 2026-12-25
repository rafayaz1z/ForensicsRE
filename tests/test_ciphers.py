"""rx-01: our own AES, DES, 3DES, RC2 and ChaCha20, used only to decode and to analyze. Every expected value here is copied from a published
test vector (NIST CAVP files of 2012 and 2011, RFC 2268, 3686, 8439). All NIST files are run by lab/oracle_ciphers.py."""
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines import ciphers as c  # noqa: E402

H = bytes.fromhex


class AesTests(unittest.TestCase):
    def test_three_key_lengths_of_fips_197(self):
        plain = H("00112233445566778899aabbccddeeff")
        for n, want in ((16, "69c4e0d86a7b0430d8cdb78070b4c55a"), (24, "dda97ca4864cdfe06eaf70a0ec0d7191"), (32, "8ea2b7ca516745bfeafc49904b496089")):
            a = c.AES(bytes(range(n)))
            self.assertEqual(a.encrypt(plain).hex(), want)
            self.assertEqual(a.decrypt(H(want)), plain)

    def test_many_blocks_equal_single_blocks(self):
        data = bytes(os.urandom(16 * 37))
        a = c.AES(b"k" * 24)
        enc = a.encrypt(data)
        self.assertEqual(enc, b"".join(a.encrypt(data[i:i + 16]) for i in range(0, len(data), 16)))
        self.assertEqual(a.decrypt(enc), data)

    def test_cbc_of_nist(self):                                            # CBCMMT128.rsp, count 0 (SP 800-38A example)
        key, iv = H("2b7e151628aed2a6abf7158809cf4f3c"), bytes(range(16))
        plain = H("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
        want = H("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2")
        self.assertEqual(c.cbc_encrypt(c.AES(key), iv, plain), want)
        self.assertEqual(c.cbc_decrypt(c.AES(key), iv, want), plain)

    def test_ctr_of_rfc_3686_and_little_endian_counter(self):
        key = H("7E24067817FAE0D743D6CE1F32539163")
        block = H("006CB6DBC0543B59DA48D90B00000001")
        want = H("5104A106168A72D9790D41EE8EDAD388EB2E1EFC46DA57C8FCE630DF9141BE28")
        self.assertEqual(c.ctr(c.AES(key), block, want), bytes(range(32)))
        key = H("FF7A617CE69148E4F1726E2F43581DE2AA62D9F805532EDFF1EED687FB54153D")
        self.assertEqual(c.ctr(c.AES(key), H("001CC5B751A51D70A1C1114800000001"), bytes(range(36)))[:16], H("EB6C52821D0BBBF7CE7594462ACA4FAA"))
        a = c.AES(b"x" * 16)
        self.assertEqual(c.ctr(a, (1).to_bytes(16, "little"), bytes(300 * 16), order="little"),
                         b"".join(a.encrypt(i.to_bytes(16, "little")) for i in range(1, 301)))
        self.assertEqual(c.ctr(a, b"\xff" * 16, bytes(32)), a.encrypt(b"\xff" * 16) + a.encrypt(bytes(16)))        # the counter wraps

    def test_cfb_of_nist(self):                                            # CFB128VarTxt128.rsp, count 127
        a = c.AES(bytes(16))
        self.assertEqual(c.cfb_decrypt(a, b"\xff" * 16, H("3f5b8cc9ea855a0afa7347d23e8d664e")), bytes(16))
        text = os.urandom(70)
        self.assertEqual(c.cfb_decrypt(a, b"i" * 16, c.cfb_encrypt(a, b"i" * 16, text)), text)

    def test_cfb8_of_nist(self):                                           # rx-13: CFB8MMT128.rsp count 3, TCFB8invperm.rsp count 3
        a = c.AES(H("280cf81af5cc7e7363579c1da03390e6"))
        iv = H("5d6cf4722d0e21f1d9ced53a0e36c342")
        self.assertEqual(c.cfb8_encrypt(a, iv, H("b2a22ced")), H("73f3aebf"))
        self.assertEqual(c.cfb8_decrypt(a, iv, H("73f3aebf")), H("b2a22ced"))
        self.assertEqual(c.cfb8_encrypt(c.DES(H("0101010101010101") * 3), H("1000000000000000"), H("4b")), H("00"))
        text = os.urandom(45)
        self.assertEqual(c.cfb8_decrypt(a, iv, c.cfb8_encrypt(a, iv, text)), text)

    def test_cfb1_of_nist(self):                                           # rx-13: CFB1MMT256.rsp count 3 (bits as 0 and 1)
        a = c.AES(H("1774227b35e5a8990826f8b1ef2a09664dd206cf31050a28370329c8a9f6af53"))
        iv = H("595342cf4ae891fbbaf689ed9885a18f")
        self.assertEqual(c.cfb1_bits(a, iv, "0100"), "1101")
        self.assertEqual(c.cfb1_bits(a, iv, "1101", decrypt=True), "0100")
        text = os.urandom(9)
        self.assertEqual(c.cfb1_decrypt(a, iv, c.cfb1_encrypt(a, iv, text)), text)
        with self.assertRaises(ValueError):
            c.cfb1_bits(a, iv, "012")
        with self.assertRaises(ValueError):
            c.cfb8_encrypt(a, iv[:8], b"x")                                 # a start value of the wrong size is refused

    def test_gcm_checks_the_tag(self):                                     # gcmDecrypt128.rsp, first group, count 0
        a, iv, tag = c.AES(H("cf063a34d4a9a76c2c86787d3f96db71")), H("113b9785971864c83b01c787"), H("72ac8493e3a5228b5d130a69d2510e42")
        self.assertEqual(c.gcm_decrypt(a, iv, b"", tag), b"")
        self.assertIsNone(c.gcm_decrypt(a, iv, b"", tag[:-1] + b"\x00"))
        long = os.urandom(5000)                                             # more than the short way takes: both ways must meet
        enc, tag = c.gcm_encrypt(a, iv, long)
        self.assertEqual(c.gcm_decrypt(a, iv, enc, tag), long)
        for nonce in (b"n" * 12, b"another length"):
            enc, tag = c.gcm_encrypt(a, nonce, b"some text of no great length", b"head")
            self.assertEqual(c.gcm_decrypt(a, nonce, enc, tag, b"head"), b"some text of no great length")
            self.assertIsNone(c.gcm_decrypt(a, nonce, enc, tag, b"Head"))


class DesTests(unittest.TestCase):
    def test_des_and_parity_bits(self):
        d = c.DES(H("0123456789abcdef"))                                  # FIPS 81, "Now is the time for all "
        want = H("3fa40e8a984d48156a271787ab8883f9893d51ec4b563b53")
        self.assertEqual(d.encrypt(b"Now is the time for all "), want)
        self.assertEqual(d.decrypt(want), b"Now is the time for all ")
        self.assertEqual(c.DES(H("0022446688aaccee")).encrypt(b"12345678"), c.DES(H("0123456789abcdef")).encrypt(b"12345678"))

    def test_triple_des_cbc_of_nist(self):                                # TCBCMMT3.rsp, count 9
        key = H("b604ec255e04540b" "230b4acef13840c1" "e958b9f2e9139d57")
        enc = H("f7c08a2cf5805bc15c157cfffe5b6749426cde2819c37e9334a2976e75b03b50")
        plain = H("900c63a08fd142a9c162639391e0e2b64697b7a516d69cd77796d490148773fc")
        self.assertEqual(c.cbc_decrypt(c.DES(key), H("586c471f4ecda1de"), enc), plain)
        self.assertEqual(c.cbc_encrypt(c.DES(key), H("586c471f4ecda1de"), plain), enc)
        self.assertEqual(c.DES(key[:16]).encrypt(b"two keys"), c.DES(key[:16] + key[:8]).encrypt(b"two keys"))


class Rc2Tests(unittest.TestCase):
    def test_all_vectors_of_rfc_2268(self):
        rows = [("0000000000000000", 63, "0000000000000000", "ebb773f993278eff"), ("ffffffffffffffff", 64, "ffffffffffffffff", "278b27e42e2f0d49"),
                ("3000000000000000", 64, "1000000000000001", "30649edf9be7d2c2"), ("88", 64, "0000000000000000", "61a8a244adacccf0"),
                ("88bca90e90875a", 64, "0000000000000000", "6ccf4308974c267f"), ("88bca90e90875a7f0f79c384627bafb2", 64, "0000000000000000", "1a807d272bbe5db1"),
                ("88bca90e90875a7f0f79c384627bafb2", 128, "0000000000000000", "2269552ab0f85ca6"),
                ("88bca90e90875a7f0f79c384627bafb216f80a6f85920584c42fceb0be255daf1e", 129, "0000000000000000", "5b78d3a43dfff1f1")]
        for key, bits, plain, want in rows:
            r = c.RC2(H(key), bits)
            self.assertEqual(r.encrypt(H(plain)).hex(), want)
            self.assertEqual(r.decrypt(H(want)).hex(), plain)


class ChaChaTests(unittest.TestCase):
    TEXT = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."

    def test_rfc_8439(self):
        enc = c.chacha20(bytes(range(32)), H("000000000000004a00000000"), self.TEXT, 1)
        self.assertEqual(enc[:16].hex(), "6e2e359a2568f98041ba0728dd0d6981")
        self.assertEqual(c.chacha20(bytes(range(32)), H("000000000000004a00000000"), enc, 1), self.TEXT)
        key, nonce, aad = bytes(range(0x80, 0xA0)), H("070000004041424344454647"), H("50515253c0c1c2c3c4c5c6c7")
        enc, tag = c.chacha20_poly1305_encrypt(key, nonce, self.TEXT, aad)
        self.assertEqual(tag.hex(), "1ae10b594f09e26a7e902ecbd0600691")
        self.assertEqual(c.chacha20_poly1305_decrypt(key, nonce, enc, tag, aad), self.TEXT)
        self.assertIsNone(c.chacha20_poly1305_decrypt(key, nonce, enc, tag, b""))


class UseTests(unittest.TestCase):
    def test_wrong_lengths_are_refused(self):
        for make in (lambda: c.AES(b"short"), lambda: c.DES(b"123"), lambda: c.RC2(b""), lambda: c.RC2(b"k" * 129), lambda: c.AES(b"k" * 16).decrypt(b"15 bytes long.."),
                     lambda: c.cbc_decrypt(c.AES(b"k" * 16), b"iv", bytes(16)), lambda: c.chacha20(b"k", b"n" * 12, b"")):
            self.assertRaises(ValueError, make)

    def test_padding(self):
        self.assertEqual(c.unpad(b"abc" + b"\x05" * 5, 8), b"abc")
        for bad in (b"", b"abcdefgh", b"abc\x05\x05\x05\x05\x04", b"1234567\x00", b"1234567\x09"):
            self.assertIsNone(c.unpad(bad, 8))

    def test_a_large_piece_is_decoded_fast(self):
        import time
        start = time.process_time()
        self.assertEqual(len(c.cbc_decrypt(c.AES(b"k" * 32), bytes(16), bytes(4 << 20))), 4 << 20)
        self.assertLess(time.process_time() - start, 20)

    def test_the_product_never_protects_anything_with_it(self):
        """The ciphers are for reading: no module of the product but this one may call an encrypt function, with the SNMP question as the one exception."""
        for p in [*(ROOT / "forensicsre").rglob("*.py"), *(ROOT / "addons").rglob("*.py")]:
            if p.name not in ("ciphers.py", "snmpask.py"):
                text = p.read_text(encoding="utf-8")
                for name in ("cbc_encrypt", "cfb_encrypt", "gcm_encrypt", "poly1305_encrypt"):
                    self.assertNotIn(name, text, p)


if __name__ == "__main__":
    unittest.main()
