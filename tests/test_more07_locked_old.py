"""reva-more-07 (G71): old Word .doc and PowerPoint .ppt files locked with a password, and DESX in the new kind of lock.
The .doc and .ppt files are test files of Apache POI and msoffcrypto-tool (tests/data/more07/SOURCES.txt); lab/oracle_locked_doc_ppt.py
compared our result with msoffcrypto-tool. DESX: one vector of OpenSSL 3.5.5 (lab/oracle_desx.py checked 200 more); the DESX file is our own."""
import base64
import hashlib
import json
import random
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from forensicsre.engines import ciphers  # noqa: E402
from forensicsre.engines.binary.locked import Secrets  # noqa: E402
from forensicsre.engines.document import examine, locked_office, ole  # noqa: E402

HERE = ROOT / "tests" / "data" / "more07"
TRUTH = json.loads((HERE / "truth.json").read_text(encoding="utf-8"))
TEXT = {"msoc_rc4cryptoapi_password.doc": "lorem ipsum", "poi_password_password_cryptoapi.doc": "This is a test",
        "poi_password_tika_binaryrc4.doc": "This is an encrypted Word 2007 File.", "msoc_rc4cryptoapi_password.ppt": "Click to edit Master title style",
        "poi_Password_Protected-hello.ppt": "It does have notes", "poi_Password_Protected-np-hello.ppt": "Properties are not protected",
        "poi_Password_Protected-56-hello.ppt": "This is a protected document"}


def streams(name):
    doc = ole.Ole((HERE / name).read_bytes())
    return {e["path"].lower(): doc.stream(e) for e in doc.entries if not e["is_storage"] and "/" not in e["path"]}


def opener(name):
    return locked_office.word if name.endswith(".doc") else locked_office.slides


def whole(buf, a, b):
    p = a
    while p < b:
        if p + 8 > b:
            return False
        vi, _k, n = struct.unpack_from("<HHI", buf, p)
        if vi & 0xF == 0xF and not whole(buf, p + 8, p + 8 + n):
            return False
        p += 8 + n
    return p == b


class OldFiles(unittest.TestCase):
    def test_opened_as_the_judge_opened_them(self):
        for name, t in TRUTH.items():
            with self.subTest(name):
                got = opener(name)(streams(name), [t["password"]])
                self.assertEqual(got["lock"], t["lock"])
                self.assertEqual({k: hashlib.sha256(v).hexdigest() for k, v in got["streams"].items()}, t["streams"])

    def test_every_part_of_a_presentation_is_whole(self):
        for name in (n for n in TRUTH if n.endswith(".ppt")):
            with self.subTest(name):
                s = streams(name)
                doc = opener(name)(s, [TRUTH[name]["password"]])["streams"]["powerpoint document"]
                edit = struct.unpack_from("<I", s["current user"], 16)[0]
                places = locked_office._persist(s["powerpoint document"], struct.unpack_from("<I", s["powerpoint document"], edit + 20)[0])
                crypt = struct.unpack_from("<I", s["powerpoint document"], edit + 36)[0]
                for pid, at in places.items():
                    if pid != crypt:
                        self.assertTrue(whole(doc, at, at + 8 + struct.unpack_from("<I", doc, at + 4)[0]), pid)

    def test_wrong_or_no_password_opens_nothing(self):
        for name in TRUTH:
            with self.subTest(name):
                with self.assertRaisesRegex(locked_office.NotOpened, "no password fits"):
                    opener(name)(streams(name), ["not it", "hello1", "Password1234"])
                with self.assertRaisesRegex(locked_office.NotOpened, "needs a password"):
                    opener(name)(streams(name), None)

    def test_the_examiner_sees_the_text(self):
        for name, t in TRUTH.items():
            with self.subTest(name):
                secrets = Secrets([t["password"]])
                res = examine.examine((HERE / name).read_bytes(), "ole", name, secrets)
                self.assertEqual(secrets.opened, 1)
                signs = {s["id"]: s for s in res["signs"]}
                self.assertEqual(signs["encrypted"]["severity"], "info")
                self.assertIn(t["lock"], signs["encrypted"]["where"])
                text = {c["name"]: c["text"] for c in res["code"]}["Text of the locked document (text, not code)"]
                self.assertIn(TEXT[name], text)
                self.assertNotIn("links", signs)                          # these files hold no web address
                closed = examine.examine((HERE / name).read_bytes(), "ole", name, None)
                shut = {s["id"]: s for s in closed["signs"]}["encrypted"]
                self.assertEqual(shut["severity"], "low")
                self.assertIn("needs a password", shut["where"][0])
                self.assertEqual(closed["code"], [])

    def test_web_addresses_in_the_text_become_a_sign(self):
        self.assertEqual(examine.web_addresses('see {HYPERLINK "http://lab.example/a?b=1" | here} and ftp://10.0.0.5/x. (https://lab.example/a?b=1)'),
                         ["http://lab.example/a?b=1", "ftp://10.0.0.5/x", "https://lab.example/a?b=1"])

    def test_word_xor_is_named_not_read(self):
        s = streams("poi_password_tika_binaryrc4.doc")
        doc = bytearray(s["worddocument"])
        doc[0x0A:0x0C] = struct.pack("<H", struct.unpack_from("<H", doc, 0x0A)[0] | 0x8000)
        s["worddocument"] = bytes(doc)
        with self.assertRaisesRegex(locked_office.NotOpened, "XOR"):
            locked_office.word(s, ["tika"])

    def test_files_without_a_lock_are_left_alone(self):
        s = streams("poi_password_tika_binaryrc4.doc")
        doc = bytearray(s["worddocument"])
        doc[0x0A:0x0C] = struct.pack("<H", struct.unpack_from("<H", doc, 0x0A)[0] & ~0x0100)
        self.assertIsNone(locked_office.word({**s, "worddocument": bytes(doc)}, ["tika"]))
        s = streams("poi_Password_Protected-hello.ppt")
        user = bytearray(s["current user"])
        user[12:16] = struct.pack("<I", 0xE391C05F)
        self.assertIsNone(locked_office.slides({**s, "current user": bytes(user)}, ["hello"]))

    def test_damaged_files_never_stop_the_tool(self):
        r = random.Random(7)
        for name, t in TRUTH.items():
            data = (HERE / name).read_bytes()
            for _ in range(25):
                bad = bytearray(data)
                for _ in range(6):
                    bad[r.randrange(512, len(bad))] = r.randrange(256)
                examine.examine(bytes(bad[:r.randrange(600, len(bad) + 1)]), "ole", name, Secrets([t["password"]]))


def agile_desx(password: str, data: bytes, order: int) -> tuple:
    """A new-kind file locked with DESX, made by our own writer after MS-OFFCRYPTO 2.3.4.10 (no Office program writes DESX at hand)."""
    r = random.Random(order)
    salt_key, salt_data, secret, word = r.randbytes(16), r.randbytes(16), r.randbytes(24), r.randbytes(16)
    spun = locked_office._spun(password, salt_key, 1000, "SHA1")

    def lock(label, blob):
        k = locked_office._fit(hashlib.sha1(spun + bytes.fromhex(label)).digest(), 24)
        return ciphers.cbc_encrypt(ciphers.DESX(k, order), salt_key[:8], blob)
    parts = [lock("fea7d2763b4b9e79", word), lock("d7aa0f6d3061344e", locked_office._fit(hashlib.sha1(word).digest(), 24, 0)),
             lock("146e0be7abacd0d6", secret)]
    common = 'saltSize="16" blockSize="8" keyBits="192" hashSize="20" cipherAlgorithm="DESX" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA1"'
    b64 = [base64.b64encode(x).decode() for x in (salt_data, salt_key, *parts)]
    xml = ('<?xml version="1.0" encoding="UTF-8"?><encryption xmlns="http://schemas.microsoft.com/office/2006/encryption" '
           'xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password">'
           f'<keyData {common} saltValue="{b64[0]}"/><keyEncryptors><keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password">'
           f'<p:encryptedKey spinCount="1000" {common} saltValue="{b64[1]}" encryptedVerifierHashInput="{b64[2]}" '
           f'encryptedVerifierHashValue="{b64[3]}" encryptedKeyValue="{b64[4]}"/></keyEncryptor></keyEncryptors></encryption>')
    padded = data + bytes(-len(data) % 8)
    body = b"".join(ciphers.cbc_encrypt(ciphers.DESX(secret, order), hashlib.sha1(salt_data + (i // 4096).to_bytes(4, "little")).digest()[:8],
                                        padded[i:i + 4096]) for i in range(0, len(padded), 4096))
    return struct.pack("<HHI", 4, 4, 0x40) + xml.encode(), struct.pack("<Q", len(data)) + body


class Desx(unittest.TestCase):
    def test_the_same_as_openssl(self):
        key = bytes.fromhex("0123456789abcdeffedcba98765432100011223344556677")
        plain = b"ForensicsRE DESX test vector 32b"
        want = bytes.fromhex("168a0406ec0139fd2be75b111f29d8894bfb0e3450979ccd1e21682efa7c9489")
        iv = bytes.fromhex("1020304050607080")
        self.assertEqual(ciphers.cbc_encrypt(ciphers.DESX(key, 1), iv, plain), want)
        self.assertEqual(ciphers.cbc_decrypt(ciphers.DESX(key, 1), iv, want), plain)
        self.assertEqual(ciphers.cbc_encrypt(ciphers.DESX(key[8:16] + key[:8] + key[16:], 0), iv, plain), want)
        with self.assertRaises(ValueError):
            ciphers.DESX(key[:16])

    def test_a_desx_file_opens_in_either_order(self):
        data = bytes(range(256)) * 23
        for order in (0, 1):
            with self.subTest(order=order):
                info, raw = agile_desx("Lab-Pass 7", data, order)
                got = locked_office.package(info, raw, ["Lab-Pass 7"])
                self.assertEqual(got["data"], data)
                self.assertIn("DESX key parts in the order " + ("of the IETF draft" if order == 0 else "of OpenSSL"), got["how"])
                with self.assertRaisesRegex(locked_office.NotOpened, "no password fits"):
                    locked_office.package(info, raw, ["Lab-Pass 8"])


if __name__ == "__main__":
    unittest.main()
