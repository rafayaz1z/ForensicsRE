"""Encrypted ZIP, 7z and RAR archives, opened with a password the examiner already knows (gap G8, rx-07).

Analogy: we are handed the key and try it in the lock. No key is made up: only the passwords that were given are tried, at most five.
Every format says itself whether a key fits (a check value or a checksum), so a wrong password never gives a wrong file.

The ciphers are our own (engines/ciphers.py); the key is made from the password with Python's hashlib. A password is never written to a file, a log or a report.
"""
from __future__ import annotations

import hashlib
import hmac
import struct
import time
import zlib

from ..ciphers import AES, DES, RC2, cbc_decrypt, ctr

MAX_PASSWORDS = 5
MAX_OLD = 64 << 20                                                        # the old ZIP cipher works byte by byte: slow in our code
MAX_ROUNDS, MAX_SECONDS = 21, 60                                          # 2 ** 21 rounds are about 4 seconds; 7z makes 2 ** 19, RAR 2 ** 15
WRONG = "the password that was given does not open it"
_crc = [0] * 256
for _i in range(256):
    _v = _i
    for _ in range(8):
        _v = _v >> 1 ^ (0xEDB88320 if _v & 1 else 0)
    _crc[_i] = _v


class WrongPassword(ValueError):
    pass


class Secrets:
    """The passwords that were given. Printing this object shows only how many there are."""
    def __init__(self, passwords=()):
        self._all = [p for p in passwords if p][:MAX_PASSWORDS]
        self._made = {}
        self.opened, self.spent = 0, 0.0

    def __repr__(self):
        return f"<{len(self._all)} password(s), not shown>"

    def __bool__(self):
        return bool(self._all)

    def __iter__(self):
        return iter(self._all)

    def once(self, name: str, password: str, make, *settings):
        """Making a key is slow on purpose; files of one archive often share it."""
        key = name, password, *settings
        if key not in self._made:
            if len(self._made) > 2000:
                self._made.clear()
            if self.spent > MAX_SECONDS:
                raise ValueError(f"not tried: making the keys of this archive took more than {MAX_SECONDS} seconds")
            start = time.monotonic()
            self._made[key] = make(password, *settings)
            self.spent += time.monotonic() - start
        return self._made[key]


def read_passwords(text: str) -> list:
    """One password on each line; empty lines are left out."""
    lines = [line for line in text.lstrip("\ufeff").splitlines() if line]
    if len(lines) > MAX_PASSWORDS:
        raise ValueError(f"{len(lines)} passwords: at most {MAX_PASSWORDS} are taken. This is for known passwords, the tool does not guess")
    return lines


def _bytes(password: str) -> list:
    """The ways a ZIP program may have written the password."""
    out = [password.encode("utf-8")]
    for codec in ("cp437", "cp1252"):
        try:
            out.append(password.encode(codec))
        except UnicodeEncodeError:
            pass
    return list(dict.fromkeys(out))


# ------------------------------------------------------------------------------------------------ ZIP
def _old_zip(raw: bytes, password: bytes, check: int) -> bytes | None:
    """The first ZIP cipher (PKWARE, APPNOTE 6.1). One check byte, so one wrong password in 256 passes here and fails at the checksum."""
    a, b, c, table = 0x12345678, 0x23456789, 0x34567890, _crc
    for x in password:
        a = table[(a ^ x) & 255] ^ a >> 8
        b = (b + (a & 255)) * 134775813 + 1 & 0xFFFFFFFF
        c = table[(c ^ b >> 24) & 255] ^ c >> 8
    out = bytearray(len(raw))
    for i, x in enumerate(raw):
        t = c & 0xFFFF | 2
        x ^= t * (t ^ 1) >> 8 & 255
        out[i] = x
        a = table[(a ^ x) & 255] ^ a >> 8
        b = (b + (a & 255)) * 134775813 + 1 & 0xFFFFFFFF
        c = table[(c ^ b >> 24) & 255] ^ c >> 8
        if i == 11 and x != check:
            return None
    return bytes(out[12:])


def _derive(digest: bytes) -> bytes:
    """From 20 bytes of SHA-1 to a longer key, as Windows does it (CryptDeriveKey)."""
    return b"".join(hashlib.sha1(bytes(a ^ pad for a, _ in zip(digest.ljust(64, b"\0"), range(64)))).digest() for pad in (0x36, 0x5C))


class _Stream:
    """RC4 as a cipher without blocks: every byte is used once, one after the other."""
    size = 1

    def __init__(self, key: bytes):
        self.box, self.i, self.j, j = list(range(256)), 0, 0, 0
        for i in range(256):
            j = (j + self.box[i] + key[i % len(key)]) & 255
            self.box[i], self.box[j] = self.box[j], self.box[i]

    def decrypt(self, data: bytes) -> bytes:
        box, i, j, out = self.box, self.i, self.j, bytearray(data)
        for k, c in enumerate(data):
            i = (i + 1) & 255
            j = (j + box[i]) & 255
            box[i], box[j] = box[j], box[i]
            out[k] = c ^ box[(box[i] + box[j]) & 255]
        self.i, self.j = i, j
        return bytes(out)


STRONG = {0x6601: ("DES", (56, 64)), 0x6603: ("3DES", (168, 192)), 0x6609: ("3DES with two keys", (112, 128)), 0x660E: ("AES-128", (128,)), 0x660F: ("AES-192", (192,)),
          0x6610: ("AES-256", (256,)), 0x6602: ("RC2", range(40, 129, 8)), 0x6702: ("RC2", range(40, 129, 8)), 0x6801: ("RC4", range(40, 129, 8))}


def _strong_ciphers(cipher: int, bits: int) -> list:
    """The ways to make a cipher from the derived key bytes. RC2 has a second number, how much of the key counts: the file does not say it, so each is tried."""
    if cipher in (0x6602, 0x6702):
        return [lambda k, n=n: RC2(k[:bits // 8], n) for n in dict.fromkeys((bits, 128, 40))]
    if cipher == 0x6801:
        return [lambda k: _Stream(k[:bits // 8])]
    if cipher in (0x6601, 0x6603, 0x6609):
        return [lambda k: DES(k[:{0x6601: 8, 0x6603: 24, 0x6609: 16}[cipher]])]
    return [lambda k: AES(k[:bits // 8])]


def _strong_plain(cipher, iv: bytes, data: bytes) -> bytes:
    return cipher.decrypt(data) if cipher.size == 1 else cbc_decrypt(cipher, iv.ljust(cipher.size, b"\0")[:cipher.size], data)


def strong_zip(raw: bytes, method: int, crc: int, size: int, secrets: Secrets):
    """PKWARE's strong encryption with a password (APPNOTE chapter 7): AES, and since reva-final-03 also DES, 3DES, RC2 and RC4.
    The check data carry their own CRC-32 and so does the file: a password or a cipher that does not fit opens nothing."""
    odd = ValueError("encrypted with PKWARE's strong encryption in a form that is not read (no password, or another cipher)")
    if len(raw) < 16:
        raise odd
    n, = struct.unpack_from("<H", raw)
    iv = raw[2:2 + n] if n else struct.pack("<IQ", crc, size)
    at = 2 + n
    if at + 14 > len(raw):
        raise odd
    total, form, cipher, bits, flags, rd = struct.unpack_from("<IHHHHH", raw, at)
    head, body = raw[at + 14:at + 4 + total], raw[at + 4 + total:]
    if form != 3 or cipher not in STRONG or bits not in STRONG[cipher][1] or flags & 3 != 1 or rd < 16 or len(head) < rd + 10 or len(iv) > 16:
        raise odd
    valid, = struct.unpack_from("<H", head, rd + 4)
    check = head[rd + 6:rd + 6 + valid]
    for password in secrets:
        for word in _bytes(password):
            for make in _strong_ciphers(cipher, bits):
                first = _derive(hashlib.sha1(word).digest())
                lock = DES(first[:24]) if flags & 0x4000 else make(first)                        # 0x4000: the random data are always locked with 3DES
                if rd % lock.size or valid < 8 or len(check) != valid:
                    raise odd
                seed = _strong_plain(lock, iv, head[:rd])
                key = make(_derive(hashlib.sha1(iv + (seed[:-lock.size] if lock.size > 1 else seed)).digest()))
                if valid % key.size:
                    raise odd
                plain = _strong_plain(key, iv, check)
                if zlib.crc32(plain[:-4]) == int.from_bytes(plain[-4:], "little"):
                    secrets.opened += 1
                    plain = key.decrypt(body) if key.size == 1 else cbc_decrypt(key, check[-key.size:], body[:len(body) // key.size * key.size])      # the chain goes on
                    yield plain[:size] if not method else plain, method, True                    # behind the last byte there is filling
                    return
    raise WrongPassword(WRONG)


def zip_layers(raw: bytes, flag: int, method: int, crc: int, mtime: int, extra: bytes, secrets: Secrets, size_out: int = 0):
    """Yields (packed data without the encryption, packing method, is the checksum to be looked at?) for every password that seems to fit."""
    if flag & 0x40:
        yield from strong_zip(raw, method, crc, size_out, secrets)
        return
    if method == 99:
        at, note = 0, None
        while at + 4 <= len(extra):
            tag, size = struct.unpack_from("<HH", extra, at)
            if tag == 0x9901 and size >= 7:
                note = struct.unpack_from("<H2sBH", extra, at + 4)
            at += 4 + size
        if note is None or note[2] not in (1, 2, 3):
            raise ValueError("encrypted, and the note about its AES encryption is missing")
        version, _who, strength, method = note
        size, salt = 8 + 8 * strength, raw[:4 + 4 * strength]
        body, seal = raw[len(salt) + 2:-10], raw[-10:]
        for password in secrets:
            for word in _bytes(password):
                keys = secrets.once("zip", password, lambda _p, w, s, n: hashlib.pbkdf2_hmac("sha1", w, s, 1000, n), word, salt, 2 * size + 2)
                if keys[-2:] != raw[len(salt):len(salt) + 2]:
                    continue
                if hmac.new(keys[size:2 * size], body, "sha1").digest()[:10] != seal:
                    raise ValueError("the password seems to fit, but the data were changed or are damaged (its seal does not fit)")
                secrets.opened += 1
                yield ctr(AES(keys[:size]), b"\x01".ljust(16, b"\0"), body, "little"), method, version == 1
                return
        raise WrongPassword(WRONG)
    if len(raw) > MAX_OLD:
        raise ValueError(f"encrypted with the old ZIP cipher and larger than the limit of {MAX_OLD >> 20} MiB for it")
    check = mtime >> 8 if flag & 8 else crc >> 24
    for password in secrets:
        for word in _bytes(password):
            plain = _old_zip(raw, word, check)
            if plain is not None:
                yield plain, method, True


# ------------------------------------------------------------------------------------------------ 7z
def _key_7z(password: str, rounds: int, salt: bytes) -> bytes:
    start = salt + password.encode("utf-16-le")
    if rounds == 0x3F:
        return start.ljust(32, b"\0")[:32]
    h, count = hashlib.sha256(), 1 << rounds
    for first in range(0, count, 4096):
        h.update(b"".join([start + i.to_bytes(8, "little") for i in range(first, min(first + 4096, count))]))
    return h.digest()


def open_7z(data: bytes, props: bytes, secrets: Secrets, password: str) -> bytes:
    """One AES layer of a 7z archive. The format has no check value of its own: the checksum of the result decides."""
    if len(props) < 2:
        raise ValueError("the settings of its encryption are missing")
    rounds, salts = props[0] & 63, (props[0] >> 7) + (props[1] >> 4)
    ivs = (props[0] >> 6 & 1) + (props[1] & 15)
    if rounds > MAX_ROUNDS and rounds != 63:
        raise ValueError(f"its key needs more than 2^{MAX_ROUNDS} rounds; this reader stops there")
    if len(props) < 2 + salts + ivs:
        raise ValueError("the settings of its encryption are not understood")
    key = secrets.once("7z", password, _key_7z, rounds, props[2:2 + salts])
    return cbc_decrypt(AES(key), props[2 + salts:2 + salts + ivs].ljust(16, b"\0"), data[:len(data) // 16 * 16])


# ------------------------------------------------------------------------------------------------ RAR
def _spoil(buffer: bytearray, at: int) -> None:
    """WinRAR's own SHA-1 of that time wrote over the text it was reading, and the key depends on it (passwords of more than 28 letters)."""
    w = list(struct.unpack_from(">16I", buffer, at))
    for t in range(16, 80):
        x = w[t - 3 & 15] ^ w[t - 8 & 15] ^ w[t - 14 & 15] ^ w[t & 15]
        w[t & 15] = (x << 1 | x >> 31) & 0xFFFFFFFF
    struct.pack_into("<16I", buffer, at, *w)


def _key_rar4(password: str, salt: bytes) -> tuple:
    """(key, start value) of RAR 3 and 4: 262,144 rounds of SHA-1."""
    seed, h, iv = bytearray(password.encode("utf-16-le") + salt), hashlib.sha1(), bytearray(16)
    size, done = len(seed), 0
    for i in range(0x40000):
        h.update(seed)
        if size > 64:
            at = 64 - (done & 63)
            while at + 64 <= size:
                _spoil(seed, at)
                at += 64
        h.update(i.to_bytes(3, "little"))
        done += size + 3
        if not i & 0x3FFF:
            iv[i >> 14] = h.copy().digest()[19]
    return struct.pack("<4I", *struct.unpack(">4I", h.digest()[:16])), bytes(iv)


def rar4(data: bytes, salt: bytes, secrets: Secrets, password: str) -> bytes:
    key, iv = secrets.once("rar4", password, _key_rar4, salt)
    return cbc_decrypt(AES(key), iv, data[:len(data) // 16 * 16])


def _keys_rar5(password: str, rounds: int, salt: bytes) -> tuple:
    """(key, key for the checksums, check value)."""
    word, count = password.encode("utf-8"), 1 << rounds
    key, mixed, check = (hashlib.pbkdf2_hmac("sha256", word, salt, count + more) for more in (0, 16, 32))
    short = bytearray(8)
    for i, b in enumerate(check):
        short[i & 7] ^= b
    return key, mixed, bytes(short)


def rar5_password(rounds: int, salt: bytes, check: bytes | None, secrets: Secrets) -> tuple:
    """The keys of the password that fits. Without a check value the first password is taken, and the checksum decides later."""
    if rounds > MAX_ROUNDS:
        raise ValueError(f"its key needs more than 2^{MAX_ROUNDS} rounds; this reader stops there")
    if check and hashlib.sha256(check[:8]).digest()[:4] != check[8:12]:
        check = None
    for password in secrets:
        keys = secrets.once("rar5", password, _keys_rar5, rounds, salt)
        if not check or keys[2] == check[:8]:
            return keys
    raise WrongPassword(WRONG)


def aes256(data: bytes, key: bytes, iv: bytes) -> bytes:
    return cbc_decrypt(AES(key), iv, data[:len(data) // 16 * 16])


def rar5_mixed(mixed: bytes, checksum: bytes) -> bytes:
    """RAR 5 can hide the checksum: it is mixed with the password."""
    return hmac.new(mixed, checksum, "sha256").digest()


def rar5_crc(mixed: bytes, blob: bytes) -> int:
    value = 0
    for x in struct.unpack("<8I", rar5_mixed(mixed, struct.pack("<I", zlib.crc32(blob)))):
        value ^= x
    return value
