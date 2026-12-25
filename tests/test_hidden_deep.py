"""rx-02 (gap G5): texts behind a cipher whose key stands in the file, behind several layers, or without any marker word. Every sample is planted here
in random or ordinary looking bytes, so the right answer is known."""
import base64
import gzip
import hashlib
import random
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines import ciphers as c  # noqa: E402
from forensicsre.engines.binary import hidden_deep as deep, letters, strings  # noqa: E402

NOTE = b"the meeting is moved to friday, bring the blue folder and tell nobody"
KEY = bytes.fromhex("8f1c7be2053da94466d0b7e91a52c38f")
IV = bytes.fromhex("01e37a9b5cd2448fb06e1d77c985a2f3")


def noise(n, seed=1):
    return random.Random(seed).randbytes(n)


def pad(text, size=16):
    n = size - len(text) % size
    return text + bytes([n]) * n


def run(data, parsed=None):
    return deep.decode(data, parsed, strings.extract(data))


def texts(data, parsed=None):
    return {x["decoded"]: x for x in run(data, parsed)["texts"]}


def words(*items):
    """A data area of a program: texts with zeros between them."""
    return b"\0\0\0\0".join([b"Usage: tool [options]", *items, b"Error: cannot open file %s", b"done"]) + bytes(8)


class ScoreTests(unittest.TestCase):
    def test_text_scores_higher_than_codes(self):
        for good in (NOTE, b"Please enter your password to continue", b"C:\\Users\\Public\\Documents\\report.txt", b"select name from users where id = 4"):
            self.assertGreater(letters.score(good), letters.ENOUGH, good)
        for bad in (b"9xQ#vK2&zR!pL0@wJ7^tB5", b"AAAAAAAAAAAAAAAAAAAAAAA", b"}~|{zyxwvutsrqponmlkji", b"0x8f 0x1c 0x7b 0xe2 0x05", b"VGhlIG1lZXRpbmcgaXMgbW92ZWQgdG8g"):
            self.assertLess(letters.score(bad), letters.ENOUGH, bad)


class CipherTests(unittest.TestCase):
    def found(self, data, way, parsed=None):
        hit = texts(data, parsed).get(NOTE.decode())
        self.assertIsNotNone(hit, run(data, parsed))
        self.assertIn(way, hit["method"] + hit["key_from"])
        return hit

    def test_aes_cbc_in_base64_with_the_key_as_text(self):
        for key in (b"Sixteen byte key", b"a key with twenty-four b", b"a key of exactly 32 letters here"):
            enc = base64.b64encode(c.cbc_encrypt(c.AES(key), IV, pad(NOTE)))
            hit = self.found(words(enc, key, base64.b64encode(IV)), "AES")
            self.assertEqual((hit["key"], hit["iv"]), (key.hex(), IV.hex()))
            self.assertEqual(hit["confidence"], "high")

    def test_the_start_value_may_stand_in_front_be_zero_or_be_the_key(self):
        key = b"Sixteen byte key"
        for iv, front in ((IV, IV), (bytes(16), b""), (key, b"")):
            self.found(words(base64.b64encode(front + c.cbc_encrypt(c.AES(key), iv, pad(NOTE))), key), "AES-128-CBC")

    def test_an_unknown_start_value_costs_only_the_first_block(self):
        key = b"Sixteen byte key"
        hits = run(words(base64.b64encode(c.cbc_encrypt(c.AES(key), noise(16, 9), pad(NOTE))), key))["texts"]
        self.assertEqual([x["decoded"] for x in hits], [NOTE[16:].decode()])
        self.assertIn("which then stays unknown", hits[0]["iv_from"])

    def test_ecb_hex_digits_and_a_key_in_hex_or_hashed(self):
        enc = c.AES(KEY).encrypt(pad(NOTE)).hex().encode()
        self.found(words(enc, KEY.hex().encode()), "AES-128-ECB")
        for name in ("md5", "sha256"):
            key = hashlib.new(name, b"tr0ub4dor").digest()
            hit = self.found(words(base64.b64encode(c.AES(key).encrypt(pad(NOTE))), b"tr0ub4dor"), name.upper())
            self.assertEqual(hit["key"], key.hex())

    def test_utf16_text_as_in_dotnet(self):
        key, wide = b"a key of exactly 32 letters here", lambda t: t.encode("utf-16-le")
        enc = base64.b64encode(c.cbc_encrypt(c.AES(key), IV, pad(wide(NOTE.decode())))).decode()
        self.found(b"\0\0".join([wide(enc), wide(key.decode()), wide(IV.hex()), b""]), "AES-256-CBC")

    def test_gcm_and_chacha_fit_by_their_tag(self):
        key = b"a key of exactly 32 letters here"
        enc, tag = c.gcm_encrypt(c.AES(key), IV[:12], NOTE)
        self.assertEqual(self.found(words(base64.b64encode(IV[:12] + enc + tag), key), "AES-256-GCM")["confidence"], "high")
        enc, tag = c.chacha20_poly1305_encrypt(key, IV[:12], NOTE)
        self.found(words(base64.b64encode(IV[:12] + enc + tag), key), "ChaCha20-Poly1305")

    def test_ctr_with_the_counter_in_front(self):
        key = b"Sixteen byte key"
        self.found(words(base64.b64encode(IV + c.ctr(c.AES(key), IV, NOTE)), key), "AES-128-CTR")

    def test_cfb_and_cfb8_with_the_start_value_in_front(self):                                # rx-13
        key = b"Sixteen byte key"
        self.found(words(base64.b64encode(IV + c.cfb_encrypt(c.AES(key), IV, NOTE)), key), "AES-128-CFB")
        hit = self.found(words(base64.b64encode(IV + c.cfb8_encrypt(c.AES(key), IV, NOTE)), key), "AES-128-CFB8")
        self.assertEqual(hit["iv"], IV.hex())

    def test_cfb1_in_front_and_start_value_nearby(self):                                     # rx-15
        key = b"Sixteen byte key"
        self.found(words(base64.b64encode(IV + c.cfb1_encrypt(c.AES(key), IV, NOTE)), key), "AES-128-CFB1")
        self.found(words(base64.b64encode(c.cfb1_encrypt(c.AES(key), IV, NOTE)), key, base64.b64encode(IV)), "AES-128-CFB1")
        self.assertEqual(run(words(base64.b64encode(IV + c.cfb1_encrypt(c.AES(b"another key 1234"), IV, NOTE)), key))["texts"], [])

    def test_one_block_path_equals_the_plane_path(self):                                    # rx-15
        r = random.Random(5)
        for size in (16, 24, 32):
            for _ in range(50):
                a, b = c.AES(r.randbytes(size)), r.randbytes(16)
                self.assertEqual(a.encrypt_block(b), a._encrypt(b))

    def test_des_and_triple_des(self):
        self.found(words(base64.b64encode(c.cbc_encrypt(c.DES(b"8letters"), b"8letters", pad(NOTE, 8))), b"8letters"), "DES-CBC")
        self.found(words(base64.b64encode(c.DES(b"twenty-four letters key!").encrypt(pad(NOTE, 8))), b"twenty-four letters key!"), "3DES-ECB")

    def test_openssl_files_with_a_salt(self):
        salt, password = b"saltsalt", b"hunter2hunter2"
        a = hashlib.md5(password + salt).digest()
        b = hashlib.md5(a + password + salt).digest()
        c_ = hashlib.md5(b + password + salt).digest()
        self.found(words(base64.b64encode(b"Salted__" + salt + c.cbc_encrypt(c.AES(a + b), c_, pad(NOTE))), password), "OpenSSL")
        both = hashlib.pbkdf2_hmac("sha256", password, salt, 10000, 48)
        self.found(words(base64.b64encode(b"Salted__" + salt + c.cbc_encrypt(c.AES(both[:32]), both[32:], pad(NOTE))), password), "PBKDF2")

    def test_raw_bytes_in_a_program_that_knows_aes(self):
        enc = c.cbc_encrypt(c.AES(KEY), IV, pad(NOTE))
        for rest in (c.SBOX, b"AES_set_decrypt_key\0" + noise(40, 3)):
            data = words(b"x") + bytes(-len(words(b"x")) % 16) + KEY + IV + enc + bytes(32) + rest
            hit = self.found(data, "AES-128-CBC")
            self.assertEqual((hit["key"], hit["iv"]), (KEY.hex(), IV.hex()))
        self.assertNotIn(NOTE.decode(), texts(words(b"x") + KEY + IV + enc))            # nothing in the file speaks of AES: not searched, and said so
        self.assertTrue(any("AES" in x for x in deep.NOT_CHECKED))

    def test_fillings_that_look_like_line_ends(self):
        for n in (9, 10, 13):
            text = (NOTE * 2)[:96 - n]
            data = bytes(64) + KEY + IV + c.cbc_encrypt(c.AES(KEY), IV, pad(text)) + bytes(32) + c.SBOX
            self.assertIn(text.decode(), texts(data))

    def test_arrays_written_onto_the_stack(self):
        enc = c.cbc_encrypt(c.AES(KEY), IV, pad(NOTE))
        code = b""
        for at, row in enumerate(enc[i:i + 16] for i in range(0, len(enc), 16)):                                # movabs rax; movabs rdx; mov [rbp+..], rax; mov [rbp+..], rdx
            code += b"\x48\xb8" + row[:8] + b"\x48\xba" + row[8:] + b"\x48\x89\x45" + bytes([0xA0 + 16 * at - 16 & 255]) + b"\x48\x89\x55" + bytes([0xA8 + 16 * at - 16 & 255])
        lead = b"".join(b"\x48\xb9" + x[:8] + b"\x48\x89\x4d" + bytes([at]) + b"\x48\xb9" + x[8:] + b"\x48\x89\x4d" + bytes([at + 8]) for x, at in ((IV, 0x80), (KEY, 0x00)))
        stack, places = deep._written([(0x400, lead + code)], 1e12)
        self.assertIn(IV + enc, stack)
        self.assertIn(KEY, stack)
        self.assertEqual({o for _, o in places}, {0x400})
        self.assertIn(NOTE.decode(), [r["text"] for r in deep._raw(stack, [(0, len(stack))], 1e12)[0]])

    def test_a_wrong_key_finds_nothing(self):
        enc = base64.b64encode(c.cbc_encrypt(c.AES(b"another key 1234"), IV, pad(NOTE)))
        self.assertEqual(run(words(enc, b"Sixteen byte key", b"more words 12345"))["texts"], [])


class LayerTests(unittest.TestCase):
    def test_base64_then_xor(self):
        for key in (b"\x5a", b"\x13\x37", b"Kj9!x"):
            enc = bytes(b ^ key[i % len(key)] for i, b in enumerate(NOTE * 2))
            hits = texts(words(base64.b64encode(enc)))
            self.assertIn((NOTE * 2).decode(), hits, key)
            hit = hits[(NOTE * 2).decode()]
            self.assertEqual(hit["method"].split(", then ")[0], "base64")
            self.assertIn("XOR", hit["method"])

    def test_base64_xor_aes_in_three_steps(self):
        key, inner = b"Sixteen byte key", None
        inner = c.cbc_encrypt(c.AES(key), bytes(16), pad(NOTE))
        enc = base64.b64encode(bytes(b ^ 0x5A for b in base64.b64encode(inner)))
        hit = texts(words(enc, key))[NOTE.decode()]
        self.assertEqual(hit["method"].split(", then ")[:3], ["base64", "XOR 0x5A", "base64"])
        self.assertIn("AES", hit["method"])

    def test_two_times_base64_hex_and_gzip_and_backwards(self):
        for enc in (base64.b64encode(base64.b64encode(NOTE)), base64.b64encode(NOTE.hex().encode()), gzip.compress(base64.b64encode(NOTE), mtime=0).hex().encode(),
                    base64.b64encode(NOTE)[::-1], base64.b64encode(NOTE[::-1])):
            self.assertIn(NOTE.decode(), texts(words(enc)), enc)

    def test_one_layer_belongs_to_the_other_finding(self):
        self.assertEqual(run(words(base64.b64encode(NOTE)))["texts"], [])

    def test_layers_end(self):
        enc = NOTE
        for _ in range(12):
            enc = base64.b64encode(enc)
        self.assertEqual(run(words(enc))["texts"], [])                                  # deeper than the limit: not followed, no hang


class NoMarkerTests(unittest.TestCase):
    def test_xor_without_a_marker_word(self):
        for key in (0x5A, 0x91, 0x07, 0xFF, 0x02, 0x13):
            data = words(b"x") + noise(400, key) + b"\0" + bytes(b ^ key for b in NOTE) + b"\0" + noise(400, 7)
            hit = next((x for x in run(data)["texts"] if "meeting is moved" in x["decoded"]), None)
            self.assertIsNotNone(hit, hex(key))
            self.assertEqual(hit["method"], f"XOR 0x{key:02X}")

    def test_longer_key_without_a_marker_word(self):
        long = b" ".join([NOTE, b"if the door is locked use the other entrance behind the garage and wait there until somebody comes"])
        for key in (b"\x91\x22\x5c", b"\x10\x93\xa7\x55\x2e\x81"):
            data = noise(300, 5) + bytes(b ^ key[i % len(key)] for i, b in enumerate(long)) + noise(300, 6)
            self.assertTrue(any("locked use the other entrance" in x["decoded"] for x in run(data)["texts"]), key)

    def test_wide_text_under_one_key(self):
        data = noise(300, 5) + bytes(b ^ 0x77 for b in NOTE.decode().encode("utf-16-le")) + noise(300, 6)
        hit = next((x for x in run(data)["texts"] if "meeting is moved" in x["decoded"]), None)
        self.assertIsNotNone(hit)
        self.assertIn("UTF-16", hit["method"])


class AddonTests(unittest.TestCase):
    def test_finding_reaches_the_case(self):
        import tempfile
        from cases import add_evidence, analyze, new_case
        key = b"Sixteen byte key"
        data = words(base64.b64encode(c.cbc_encrypt(c.AES(key), IV, pad(b"see http://203.0.113.9/a for the new list"))), key, base64.b64encode(IV))
        with tempfile.TemporaryDirectory() as tmp:
            case = new_case(Path(tmp))
            add_evidence(case, "note.bin", data)
            analyze(case, "E001")
            found = [f for f in case.findings.all() if "hidden-text-deep" in f.tags]
        self.assertEqual(len(found), 1)
        self.assertIn("http://203.0.113.9/a", found[0].detail)
        self.assertTrue(found[0].not_checked)


class QuietTests(unittest.TestCase):
    def test_ordinary_data_gives_nothing(self):
        table = b"".join(struct.pack("<I", n * 40 + 4096) for n in range(4000))
        for data in (noise(200_000), table, bytes(range(256)) * 40, b"plain words, nothing hidden here at all " * 200, bytes(5000), b"\xff\xfe" * 3000,
                     b"".join(struct.pack("<d", n / 7) for n in range(3000))):
            self.assertEqual(run(data)["texts"], [], data[:20])

    def test_certificates_and_pictures_in_base64_give_nothing(self):
        data = words(*(base64.b64encode(noise(300 + n, n)) for n in range(20)), b"Sixteen byte key", b"a key of exactly 32 letters here")
        self.assertEqual(run(data)["texts"], [])

    def test_finding_names_key_way_and_limits(self):
        key = b"Sixteen byte key"
        res = run(words(base64.b64encode(c.cbc_encrypt(c.AES(key), IV, pad(b"see http://203.0.113.9/a for the new list"))), key, base64.b64encode(IV)))
        f = deep.findings(res)[0]
        self.assertIn("AES-128-CBC", f["detail"])
        self.assertIn(key.hex(), f["detail"])
        self.assertIn("can be chance", f["detail"])
        self.assertEqual(f["severity"], "low")
        self.assertIn(("url", "http://203.0.113.9/a"), [(i["type"], i["value"]) for i in deep.indicators(res)])
        self.assertEqual(deep.findings(run(noise(1000))), [])


if __name__ == "__main__":
    unittest.main()
