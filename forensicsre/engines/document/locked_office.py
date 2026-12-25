"""Office files locked with a password (reva-final-10, gap G71): own code, written after Microsoft's open specification MS-OFFCRYPTO.

Read: new files (.docx, .xlsx, .xlsm ... in an OLE coat: "agile" and "standard" encryption; DESX since reva-more-07) and old .xls books (XOR, RC4, RC4 with the CryptoAPI);
since reva-more-07 also old Word .doc (RC4, RC4 with the CryptoAPI; MS-DOC 2.2.6) and PowerPoint .ppt files (RC4 with the CryptoAPI; MS-PPT 2.3.7).
Only passwords that the examiner gave are tried, and one more: "VelvetSweatshop". That one is built into Excel itself: Excel opens such a book without asking.

Analogy: a suitcase with a number lock. We try the numbers the owner told us, and 0-0-0, the number the factory sets. We do not turn the wheels until it opens.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import xml.etree.ElementTree as ET

from .. import ciphers

BUILT_IN = "VelvetSweatshop"
MAX_PACKAGE = 64 << 20
MAX_TURNS = 10_000_000
HASHES = {"SHA1": hashlib.sha1, "SHA-1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA384": hashlib.sha384, "SHA512": hashlib.sha512, "MD5": hashlib.md5}
PLAIN = {0x0809, 0x002F, 0x0194, 0x0195, 0x00E1, 0x0196, 0x0138}           # these records are never encrypted
FIRST = (0xAEFC, 0x7B61, 0x4563, 0x0375, 0xD849, 0x6F45, 0xEB23, 0x47D3, 0xB861, 0x45A0, 0xAA51, 0x76B4, 0x3730, 0x3331, 0x1021)
START = (0xE1F0, 0x1D0F, 0xCC9C, 0x84C0, 0x110C, 0x0E10, 0xF1CE, 0x313E, 0x1872, 0xE139, 0xD40F, 0x84F9, 0x280C, 0xA96A, 0x4EC3)
PAD = bytes.fromhex("BBFFFFBAFFFFB98000BE0F00BF0F00")


class NotOpened(ValueError):
    """The reason, in words for the examiner."""


def _tries(secrets):
    """The passwords with a name that can be printed."""
    yield BUILT_IN, "Excel's built-in password"
    for p in secrets or ():
        if p != BUILT_IN:
            yield p, "a password that was given"


def _once(secrets, name, password, make, *settings):
    return secrets.once(name, password, make, *settings) if secrets is not None and hasattr(secrets, "once") else make(password, *settings)


def _spun(password: str, salt: bytes, turns: int, name: str) -> bytes:
    make = HASHES[name]
    h = make(salt + password.encode("utf-16-le")).digest()
    for i in range(turns):
        h = make(i.to_bytes(4, "little") + h).digest()
    return h


# ---- new files: an encrypted package inside an OLE coat

def _cipher(name: str, key: bytes, order: int = 0):
    if name == "AES":
        return ciphers.AES(key)
    if name == "DESX":                                                     # reva-more-07: the file does not say the order of its three key parts
        if len(key) != 24:
            raise NotOpened(f"DESX with {len(key) * 8} key bits is not read (only 192)")
        return ciphers.DESX(key, order)
    if name in ("DES", "3DES", "3DES_112"):
        return ciphers.DES(key)
    if name == "RC2":
        return ciphers.RC2(key)
    raise NotOpened(f"the cipher {name} is not known")


def _fit(raw: bytes, size: int, fill: int = 0x36) -> bytes:
    return raw[:size].ljust(size, bytes([fill]))


def _plain(cipher, chain: str, iv: bytes, data: bytes) -> bytes:
    return ciphers.cbc_decrypt(cipher, iv, data) if chain == "ChainingModeCBC" else ciphers.cfb8_decrypt(cipher, iv, data)


class _Settings:
    def __init__(self, node):
        self.salt = base64.b64decode(node.get("saltValue"))
        self.block, self.bits, self.size = int(node.get("blockSize")), int(node.get("keyBits")), int(node.get("hashSize"))
        self.cipher, self.chain, self.hash = node.get("cipherAlgorithm"), node.get("cipherChaining"), node.get("hashAlgorithm")
        if self.hash not in HASHES or self.chain not in ("ChainingModeCBC", "ChainingModeCFB") or not 8 <= self.block <= 64 or not 0 < self.bits <= 512:
            raise NotOpened(f"the settings ({self.cipher}, {self.chain}, {self.hash}) are not known")


def _agile(info: bytes, secrets):
    root = ET.fromstring(info[8:])
    space = "{http://schemas.microsoft.com/office/2006/encryption}"
    data = _Settings(root.find(f"{space}keyData"))
    lock = root.find(".//{http://schemas.microsoft.com/office/2006/keyEncryptor/password}encryptedKey")
    if lock is None:
        raise NotOpened("it is locked with a certificate, not with a password")
    key, turns = _Settings(lock), int(lock.get("spinCount"))
    if not 0 <= turns <= MAX_TURNS:
        raise NotOpened(f"the password must be hashed {turns} times; this is over the limit")
    parts = [base64.b64decode(lock.get(n)) for n in ("encryptedVerifierHashInput", "encryptedVerifierHashValue", "encryptedKeyValue")]
    orders = (0, 1) if "DESX" in (key.cipher, data.cipher) else (0,)
    for (password, how), order in ((t, o) for t in _tries(secrets) for o in orders):
        spun = _once(secrets, "office-agile", password, _spun, key.salt, turns, key.hash)

        def opened(label: str, blob: bytes) -> bytes:
            k = _fit(HASHES[key.hash](spun + bytes.fromhex(label)).digest(), key.bits // 8)
            return _plain(_cipher(key.cipher, k, order), key.chain, _fit(key.salt, key.block), blob)
        word, seen = opened("fea7d2763b4b9e79", parts[0]), opened("d7aa0f6d3061344e", parts[1])
        if not hmac.compare_digest(HASHES[key.hash](word).digest()[:key.size], seen[:key.size]):
            continue
        cipher = _cipher(data.cipher, opened("146e0be7abacd0d6", parts[2])[:data.bits // 8], order)
        if "DESX" in (key.cipher, data.cipher):
            how += ", DESX key parts in the order " + ("of the IETF draft (XOR, DES, XOR)" if order == 0 else "of OpenSSL (DES, XOR, XOR)")

        def body(raw: bytes) -> bytes:
            out = []
            for i in range(0, len(raw), 4096):
                iv = _fit(HASHES[data.hash](data.salt + (i // 4096).to_bytes(4, "little")).digest(), data.block)
                piece = raw[i:i + 4096]
                out.append(_plain(cipher, data.chain, iv, piece[:len(piece) - len(piece) % data.block]))
            return b"".join(out)
        return body, how, f"{data.cipher} {data.bits} bits, {data.hash}, password hashed {turns:,} times"
    return None


def _standard(info: bytes, secrets):
    size, = struct.unpack_from("<I", info, 8)
    flags, _extra, alg, hashed, bits = struct.unpack_from("<IIIII", info, 12)
    p = 12 + size
    n, = struct.unpack_from("<I", info, p)
    salt, word, _length, seen = info[p + 4:p + 4 + n], info[p + 4 + n:p + 20 + n], info[p + 20 + n:p + 24 + n], info[p + 24 + n:p + 56 + n]
    if alg not in (0x660E, 0x660F, 0x6610) or hashed not in (0, 0x8004) or not flags & 0x20:
        raise NotOpened(f"the cipher number 0x{alg:X} is not known in this kind of file")

    def make(password, salt):
        h = hashlib.sha1(_spun(password, salt, 50000, "SHA1") + bytes(4)).digest()
        return b"".join(hashlib.sha1(bytes(a ^ b for a, b in zip(h.ljust(64, b"\0"), bytes([c]) * 64))).digest() for c in (0x36, 0x5C))[:bits // 8]
    for password, how in _tries(secrets):
        cipher = ciphers.AES(_once(secrets, "office-standard", password, make, salt))
        if hmac.compare_digest(hashlib.sha1(cipher.decrypt(word)).digest(), cipher.decrypt(seen)[:20]):
            return (lambda raw: cipher.decrypt(raw[:len(raw) & ~15])), how, f"AES {bits} bits, SHA1, password hashed 50,000 times"
    return None


def package(info: bytes, raw: bytes, secrets=None) -> dict:
    """The office file inside: {"data", "how", "lock"}. NotOpened says why not."""
    major, minor = struct.unpack_from("<HH", info)
    size, = struct.unpack_from("<Q", raw)
    if size > MAX_PACKAGE or len(raw) - 8 < size:
        raise NotOpened(f"the content has {size:,} bytes; " + ("this is over the limit" if size > MAX_PACKAGE else "not all of it is there"))
    if (major, minor) == (4, 4):
        got = _agile(info, secrets)
    elif minor == 2 and major in (2, 3, 4):
        got = _standard(info, secrets)
    else:
        raise NotOpened(f"the kind of encryption ({major}.{minor}) is not known")
    if not got:
        raise NotOpened("no password fits" if secrets else "Excel's built-in password does not fit, and no password was given")
    body, how, lock = got
    return {"data": body(raw[8:])[:size], "how": how, "lock": lock}


# ---- old .xls books: records with an encrypted body

def _rc4(key: bytes, n: int) -> bytes:
    s, j, out = list(range(256)), 0, bytearray(n)
    for i in range(256):
        j = j + s[i] + key[i % len(key)] & 255
        s[i], s[j] = s[j], s[i]
    i = j = 0
    for p in range(n):
        i = i + 1 & 255
        a = s[i]
        j = j + a & 255
        b = s[i] = s[j]
        s[j] = a
        out[p] = s[a + b & 255]
    return bytes(out)


def _old_key(password: str, salt: bytes):
    h = hashlib.md5((hashlib.md5(password.encode("utf-16-le")).digest()[:5] + salt) * 16).digest()[:5]
    return lambda block: hashlib.md5(h + block.to_bytes(4, "little")).digest()


def _api_key(password: str, salt: bytes, size: int):
    h = hashlib.sha1(salt + password.encode("utf-16-le")).digest()

    def key(block):
        k = hashlib.sha1(h + block.to_bytes(4, "little")).digest()[:size]
        return k.ljust(16, b"\0") if size == 5 else k
    return key


def _ror(b: int, n: int) -> int:
    return b >> n | b << 8 - n & 255


def _xor_words(password: bytes) -> tuple:
    """(key, verifier) of the oldest lock."""
    key, bits = START[len(password) - 1], 0
    for row, c in zip(range(14, -1, -1), reversed(password)):
        words = [FIRST[row]]
        for _ in range(6):
            words.append(words[-1] << 1 & 0xFFFF ^ (0x1021 if words[-1] & 0x8000 else 0))
        for i in range(7):
            key ^= words[i] if c >> i & 1 else 0
    for c in reversed(bytes([len(password)]) + password):
        bits = (bits >> 14 & 1 | bits << 1 & 0x7FFF) ^ c
    return key, bits ^ 0xCE4B


def _xor_array(password: bytes, key: int) -> bytes:
    return bytes(_ror(a ^ (key >> 8 if i & 1 else key & 255), 1) for i, a in enumerate((password + PAD)[:16]))


def _book_lock(body: bytes, b5: bool, secrets):
    """The function (place in the stream, bytes, length of the record) -> plain bytes; how it was opened; the lock in words."""
    kind = 0 if b5 else struct.unpack_from("<H", body)[0]
    if kind == 0:
        key, bits = struct.unpack_from("<HH", body, 0 if b5 else 2)
        for password, how in _tries(secrets):
            try:
                raw = password.encode("cp1252")[:15]
            except UnicodeEncodeError:
                continue
            if raw and _xor_words(raw) == (key, bits):
                pad = _xor_array(raw, key)
                return (lambda at, data, size: bytes(_ror(c ^ pad[at + size + i & 15], 5) for i, c in enumerate(data))), how, "XOR, 16 bits"
        return None
    got = _rc4_key(body[2:], secrets, "book")
    if not got:
        return None
    key, how, lock = got
    blocks = {}

    def plain(at, data, _size):
        return _blocks(key, blocks, at, data, 1024)
    return plain, how, lock


def _rc4_key(head: bytes, secrets, what: str, tries=None):
    """The RC4 lock of an old binary file, from its EncryptionVersionInfo on (MS-OFFCRYPTO 2.3.6.1 and 2.3.5.1):
    (key for a block number, how it was opened, the lock in words), or None when no password fits."""
    major, minor = struct.unpack_from("<HH", head)
    if (major, minor) == (1, 1):
        salt, word, seen, digest, words, lock = head[4:20], head[20:36], head[36:52], hashlib.md5, (_old_key,), "RC4, 40 bits"
    elif minor == 2 and major in (2, 3, 4):
        size, = struct.unpack_from("<I", head, 8)
        alg, _hash, bits = struct.unpack_from("<III", head, 20)
        if alg != 0x6801:
            raise NotOpened(f"the cipher number 0x{alg:X} is not known in this kind of {what}")
        p = 12 + size
        salt, word, seen, digest = head[p + 4:p + 20], head[p + 20:p + 36], head[p + 40:p + 60], hashlib.sha1
        bits = bits or 40
        words, lock = (_api_key, bits // 8), f"RC4 with the CryptoAPI, {bits} bits"
    else:
        raise NotOpened(f"the kind of encryption ({major}.{minor}) is not known")
    if len(salt) != 16 or len(word) != 16 or len(seen) < digest().digest_size:
        raise NotOpened("the lock is cut off")
    for password, how in tries or _tries(secrets):
        key = words[0](password, salt, *words[1:])
        stream = _rc4(key(0), len(word) + len(seen))
        if hmac.compare_digest(digest(ciphers.xor(word, stream)).digest(), ciphers.xor(seen, stream[len(word):])):
            return key, how, lock
    return None


def _blocks(key, blocks: dict, at: int, data: bytes, size: int) -> bytes:
    """RC4 that starts again with a new key at every block of `size` bytes, counted from the start of the stream."""
    out = bytearray()
    while data:
        block, inside = divmod(at, size)
        if block not in blocks:
            if len(blocks) > 64:
                blocks.clear()
            blocks[block] = _rc4(key(block), size)
        piece = data[:size - inside]
        out += ciphers.xor(piece, blocks[block][inside:inside + len(piece)])
        at, data = at + len(piece), data[len(piece):]
    return bytes(out)


def workbook(stream: bytes, secrets=None) -> dict | None:
    """The Workbook stream without its lock: {"data", "how", "lock"}; None when it has none. Records keep their places."""
    if len(stream) > MAX_PACKAGE:
        raise NotOpened("the workbook is over the size limit")
    p, lock, b5 = 0, None, stream[4:6] == b"\0\x05"
    while p + 4 <= len(stream) and not lock:
        kind, size = struct.unpack_from("<HH", stream, p)
        if kind == 0x2F:
            lock = _book_lock(stream[p + 4:p + 4 + size], b5, secrets)
            if not lock:
                raise NotOpened("no password fits" if secrets else "Excel's built-in password does not fit, and no password was given")
        elif kind == 0x0A:
            return None
        p += 4 + size
    if not lock:
        return None
    plain, out, p = lock[0], bytearray(stream), 0
    while p + 4 <= len(stream):
        kind, size = struct.unpack_from("<HH", stream, p)
        skip = 4 if kind == 0x85 else 0                                    # where a sheet begins is always readable
        if kind == 0x2F:
            out[p:p + 2] = b"\xff\xff"                                     # so that the reader does not stop there again
        elif kind not in PLAIN and size > skip:
            data = stream[p + 4 + skip:p + 4 + size]
            out[p + 4 + skip:p + 4 + skip + len(data)] = plain(p + 4 + skip, data, size)
        p += 4 + size
    return {"data": bytes(out), "how": lock[1], "lock": lock[2]}


# ---- old Word and PowerPoint files (reva-more-07): no built-in password; only passwords that were given

def _given(secrets):
    return [(p, "a password that was given") for p in secrets or ()]


def word(streams: dict, secrets=None) -> dict | None:
    """streams: {"worddocument", "0table", "1table", "data"} as bytes. None when the document has no lock.
    {"streams" without the lock, "how", "lock"}; NotOpened says why not (MS-DOC 2.2.6)."""
    doc = streams.get("worddocument", b"")
    if len(doc) < 68 or struct.unpack_from("<H", doc)[0] != 0xA5EC:
        return None
    flags, = struct.unpack_from("<H", doc, 0x0A)
    if not flags & 0x0100:
        return None
    if flags & 0x8000:
        raise NotOpened("it is hidden with Word's XOR method; that method is not read")
    size, = struct.unpack_from("<I", doc, 0x0E)
    table = streams.get("1table" if flags & 0x0200 else "0table")
    if table is None or not 8 <= size <= len(table):
        raise NotOpened("its lock should stand at the start of the table stream, and it is not there")
    if any(len(s) > MAX_PACKAGE for s in streams.values()):
        raise NotOpened("a stream is over the size limit")
    got = _rc4_key(table[:size], secrets, "document", _given(secrets))
    if not got:
        raise NotOpened("no password fits" if secrets else "it needs a password, and none was given")
    key, how, lock = got
    blocks, out = {}, {}
    for name, keep in (("worddocument", 68), ("1table" if flags & 0x0200 else "0table", size), ("data", 0)):
        if name in streams:
            raw = streams[name]
            out[name] = raw[:keep] + _blocks(key, blocks, keep, raw[keep:], 512)
    return {"streams": out, "how": how, "lock": lock}


def slides(streams: dict, secrets=None) -> dict | None:
    """streams: {"current user", "powerpoint document"}. None when the file has no lock.
    {"streams": {"powerpoint document": without the lock}, "how", "lock", "objects"}; NotOpened says why not (MS-PPT 2.3.7)."""
    user, doc = streams.get("current user", b""), streams.get("powerpoint document", b"")
    if len(user) < 20 or len(doc) < 8:
        return None
    token, edit = struct.unpack_from("<II", user, 12)
    if token != 0xF3D1C4DF:
        return None
    if len(doc) > MAX_PACKAGE:
        raise NotOpened("the presentation is over the size limit")
    if edit + 40 > len(doc) or struct.unpack_from("<H", doc, edit + 2)[0] != 0x0FF5:
        raise NotOpened("the place of its last edit is damaged")
    length, = struct.unpack_from("<I", doc, edit + 4)
    if length < 32:
        raise NotOpened("it is marked as encrypted, but its last edit names no lock")
    last, folder, crypt = struct.unpack_from("<I", doc, edit + 16)[0], struct.unpack_from("<I", doc, edit + 20)[0], struct.unpack_from("<I", doc, edit + 36)[0]
    places = _persist(doc, folder)
    if crypt not in places or places[crypt] + 8 > len(doc) or struct.unpack_from("<H", doc, places[crypt] + 2)[0] != 0x2F14:
        raise NotOpened("the lock it names is not there")
    at = places[crypt]
    size, = struct.unpack_from("<I", doc, at + 4)
    got = _rc4_key(doc[at + 8:at + 8 + size], secrets, "presentation", _given(secrets))
    if not got:
        raise NotOpened("no password fits" if secrets else "it needs a password, and none was given")
    key, how, lock = got
    out, done = bytearray(doc), 0
    for pid, place in places.items():
        if pid == crypt or place + 8 > len(doc):
            continue
        head = ciphers.xor(doc[place:place + 8], _rc4(key(pid), 8))
        n = 8 + struct.unpack_from("<I", head, 4)[0]
        if place + n > len(doc):
            continue
        out[place:place + n] = ciphers.xor(doc[place:place + n], _rc4(key(pid), n))
        done += 1
    notes = ["earlier edits were not opened"] if last else []
    return {"streams": {"powerpoint document": bytes(out)}, "how": how, "lock": lock, "objects": done, "notes": notes + ["pictures stay locked"]}


def _persist(doc: bytes, at: int) -> dict:
    """Persist object number -> place in the stream, from a PersistDirectoryAtom (MS-PPT 2.3.4)."""
    if at + 8 > len(doc) or struct.unpack_from("<H", doc, at + 2)[0] != 0x1772:
        raise NotOpened("the list of its parts is damaged")
    size, = struct.unpack_from("<I", doc, at + 4)
    p, end, out = at + 8, min(at + 8 + size, len(doc)), {}
    while p + 4 <= end:
        v, = struct.unpack_from("<I", doc, p)
        first, count = v & 0xFFFFF, v >> 20
        for i in range(count):
            if p + 8 + 4 * i <= end:
                out[first + i] = struct.unpack_from("<I", doc, p + 4 + 4 * i)[0]
        p += 4 + 4 * count
    return out
