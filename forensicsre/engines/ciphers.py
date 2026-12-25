"""Our own ciphers: AES, DES, 3DES, RC2, ChaCha20 (rx-01). Standard library only.

Only for reading what a file or a lab service has encrypted, when the key is at hand. Never for protecting secrets: plain Python needs
different times for different keys, so a watcher on the same computer could learn something about the key.

Analogy: a set of key blanks. With the right key a lock opens; nothing here finds a key or breaks a lock.

AES works on all blocks of a piece at once: byte number 0 of every block lies in one string, byte number 1 in the next, and so on. Every step is
then a table lookup (bytes.translate) or one XOR of two large numbers, which Python does fast.

Checked with the files of NIST's validation program and the RFCs: tests/test_ciphers.py and lab/oracle_ciphers.py.
"""
from __future__ import annotations

import hmac
from functools import lru_cache


def xor(a: bytes, b: bytes) -> bytes:
    n = min(len(a), len(b))
    return (int.from_bytes(a[:n], "little") ^ int.from_bytes(b[:n], "little")).to_bytes(n, "little")


# --- AES (FIPS 197)

def _mul(a: int, b: int) -> int:
    out = 0
    while b:
        if b & 1:
            out ^= a
        a = (a << 1) ^ (0x11B if a & 0x80 else 0)
        b >>= 1
    return out


def _sbox() -> bytes:
    out, p, q = bytearray(256), 1, 1
    while True:                                              # p runs through all values but 0, q is always 1/p
        p = p ^ (p << 1) & 0xFF ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 9
        s = q * 0x101
        out[p] = (q ^ s >> 7 ^ s >> 6 ^ s >> 5 ^ s >> 4) & 0xFF ^ 0x63
        if p == 1:
            out[0] = 0x63
            return bytes(out)


SBOX = _sbox()
INVERSE = bytes(SBOX.index(i) for i in range(256))
_TIMES = {k: bytes(_mul(x, k) for x in range(256)) for k in (1, 2, 3, 9, 11, 13, 14)}
_SUB_TIMES = {k: SBOX.translate(_TIMES[k]) for k in (1, 2, 3)}
_TE = []


def _te() -> list:
    """The four lookup tables of one AES round (SubBytes, ShiftRows and MixColumns of one byte), made once."""
    if not _TE:
        first = [(_mul(s, 2) << 24) | (s << 16) | (s << 8) | _mul(s, 3) for s in SBOX]
        _TE.extend([first] + [[(w >> 8 * r | w << 32 - 8 * r) & 0xFFFFFFFF for w in first] for r in (1, 2, 3)])
    return _TE


PIECE = 1 << 16                               # a piece this large stays in the fast memory of the processor
_INV_MIX = (14, 11, 13, 9)
_MIX = (2, 3, 1, 1)


class AES:
    size = 16

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("an AES key has 16, 24 or 32 bytes")
        n, words = len(key) // 4, [key[i:i + 4] for i in range(0, len(key), 4)]
        self.rounds, rcon = n + 6, 1
        while len(words) < 4 * (self.rounds + 1):
            w = words[-1]
            if len(words) % n == 0:
                w = (w[1:] + w[:1]).translate(SBOX)
                w = bytes([w[0] ^ rcon]) + w[1:]
                rcon = _mul(rcon, 2)
            elif n == 8 and len(words) % 8 == 4:
                w = w.translate(SBOX)
            words.append(xor(w, words[-n]))
        self.keys = b"".join(words)

    def _planes(self, data: bytes) -> tuple:
        if len(data) % 16:
            raise ValueError("the length is not a multiple of 16 bytes")
        n = len(data) // 16
        return n, [int.from_bytes(data[i::16], "little") for i in range(16)], int.from_bytes(b"\x01" * n, "little")

    def _join(self, n: int, planes: list) -> bytes:
        out = bytearray(16 * n)
        for i, p in enumerate(planes):
            out[i::16] = p.to_bytes(n, "little")
        return bytes(out)

    def encrypt(self, data: bytes) -> bytes:
        if len(data) == 16:
            return self.encrypt_block(data)
        return self._pieces(data, self._encrypt)

    def encrypt_block(self, block: bytes) -> bytes:
        """One block with lookup tables (rx-15): about 20 times faster than the plane form for a single block, which is
        what CFB-8 and CFB-1 need (one block per byte or per bit). Same result as _encrypt (tests compare them)."""
        te = _te()
        rk = self.__dict__.get("_rk")
        if rk is None:
            rk = self._rk = [int.from_bytes(self.keys[i:i + 4], "big") for i in range(0, len(self.keys), 4)]
        t0, t1, t2, t3 = te
        s0, s1, s2, s3 = (int.from_bytes(block[i:i + 4], "big") ^ rk[i // 4] for i in (0, 4, 8, 12))
        k = 4
        for _ in range(self.rounds - 1):
            s0, s1, s2, s3 = (t0[s0 >> 24] ^ t1[s1 >> 16 & 255] ^ t2[s2 >> 8 & 255] ^ t3[s3 & 255] ^ rk[k],
                              t0[s1 >> 24] ^ t1[s2 >> 16 & 255] ^ t2[s3 >> 8 & 255] ^ t3[s0 & 255] ^ rk[k + 1],
                              t0[s2 >> 24] ^ t1[s3 >> 16 & 255] ^ t2[s0 >> 8 & 255] ^ t3[s1 & 255] ^ rk[k + 2],
                              t0[s3 >> 24] ^ t1[s0 >> 16 & 255] ^ t2[s1 >> 8 & 255] ^ t3[s2 & 255] ^ rk[k + 3])
            k += 4
        sb = SBOX
        out = [(sb[a >> 24] << 24 | sb[b >> 16 & 255] << 16 | sb[c >> 8 & 255] << 8 | sb[d & 255]) ^ rk[k + i]
               for i, (a, b, c, d) in enumerate(((s0, s1, s2, s3), (s1, s2, s3, s0), (s2, s3, s0, s1), (s3, s0, s1, s2)))]
        return b"".join(w.to_bytes(4, "big") for w in out)

    def decrypt(self, data: bytes) -> bytes:
        return self._pieces(data, self._decrypt)

    def _pieces(self, data: bytes, work) -> bytes:
        if len(data) <= PIECE:
            return work(data)
        return b"".join(work(data[at:at + PIECE]) for at in range(0, len(data), PIECE))

    def _encrypt(self, data: bytes) -> bytes:
        n, p, ones = self._planes(data)
        key = [k * ones for k in self.keys]
        p = [a ^ b for a, b in zip(p, key)]
        for r in range(1, self.rounds + 1):
            raw = [a.to_bytes(n, "little") for a in p]
            out = []
            for i in range(16):
                col, row = i & ~3, i & 3
                if r == self.rounds:
                    v = int.from_bytes(raw[(i + 4 * row) % 16].translate(SBOX), "little")
                else:
                    v = 0
                    for j in range(4):                     # byte j of the column after the rows were shifted
                        v ^= int.from_bytes(raw[(col + j + 4 * j) % 16].translate(_SUB_TIMES[_MIX[(j - row) % 4]]), "little")
                out.append(v ^ key[16 * r + i])
            p = out
        return self._join(n, p)

    def _decrypt(self, data: bytes) -> bytes:
        n, p, ones = self._planes(data)
        key = [k * ones for k in self.keys]
        p = [a ^ b for a, b in zip(p, key[16 * self.rounds:])]
        for r in range(self.rounds - 1, -1, -1):
            raw = [a.to_bytes(n, "little") for a in p]
            p = [int.from_bytes(raw[(i - 4 * (i & 3)) % 16].translate(INVERSE), "little") ^ key[16 * r + i] for i in range(16)]
            if r:
                raw = [a.to_bytes(n, "little") for a in p]
                p = []
                for i in range(16):
                    v = 0
                    for j in range(4):
                        v ^= int.from_bytes(raw[(i & ~3) + j].translate(_TIMES[_INV_MIX[(j - i) % 4]]), "little")
                    p.append(v)
        return self._join(n, p)


# --- DES and 3DES (FIPS 46-3, SP 800-67)

_PC1 = (57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4)
_PC2 = (14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
        41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32)
_P = (16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25)
_S = ("e4d12fb83a6c59070f74e2d1a6cb953841e8d62bfc973a50fc8249175b3ea06d",
      "f18e6b34972dc05a3d47f28ec01a69b50e7ba4d158c6932fd8a13f42b67c05e9",
      "a09e63f51dc7b428d709346a285ecbf1d6498f30b12c5ae71ad069874fe3b52c",
      "7de3069a1285bc4fd8b56f03472c1ae9a690cb7df13e52843f06a1d8945bc72e",
      "2c417ab6853fd0e9eb2c47d150fa3986421bad78f9c5630eb8c71e2d6f09a453",
      "c1af92680d34e75baf427c9561de0b389ef528c3704a1db6432c95fabe17608d",
      "4b2ef08d3c975a61d0b7491ae35c2f8614bdc37eaf6805926bd814a7950fe23c",
      "d2846fb1a93e50c71fd8a374c56b0e927b419ce206adf35821e74a8dfc90356b")


def _pick(value: int, width: int, table: tuple) -> int:
    out = 0
    for at in table:
        out = out << 1 | value >> (width - at) & 1
    return out


def _boxes() -> list:
    out = []
    for n, text in enumerate(_S):
        rows = []
        for x in range(64):
            v = int(text[(x >> 4 & 2 | x & 1) * 16 + (x >> 1 & 15)], 16) << (28 - 4 * n)
            rows.append(_pick(v, 32, _P))
        out.append(rows)
    return out


@lru_cache(None)
def _des_tables() -> tuple:
    """S-boxes joined with the permutation P; the first and last permutation of a block as tables of 8 times 256."""
    first = [58 - 8 * (i % 8) + 2 * (i // 8) for i in range(32)] + [57 - 8 * (i % 8) + 2 * (i // 8) for i in range(32)]
    last = [0] * 64
    for i, at in enumerate(first):
        last[at - 1] = i + 1
    def spread(table):
        return [[_pick(v << (56 - 8 * b), 64, tuple(table)) for v in range(256)] for b in range(8)]
    return _boxes(), spread(first), spread(last)


def _des_keys(key: bytes) -> list:
    k = _pick(int.from_bytes(key, "big"), 64, _PC1)
    c, d, out = k >> 28, k & 0xFFFFFFF, []
    for r in range(16):
        for _ in range(1 if r in (0, 1, 8, 15) else 2):
            c, d = (c << 1 | c >> 27) & 0xFFFFFFF, (d << 1 | d >> 27) & 0xFFFFFFF
        k = _pick(c << 28 | d, 56, _PC2)
        out.append(tuple(k >> (42 - 6 * i) & 63 for i in range(8)))
    return out


class DES:
    """8 bytes: DES. 16 or 24 bytes: 3DES (encrypt, decrypt, encrypt). The lowest bit of each key byte is not used."""
    size = 8

    def __init__(self, key: bytes):
        if len(key) not in (8, 16, 24):
            raise ValueError("a DES key has 8 bytes, a 3DES key 16 or 24")
        parts = [_des_keys(key[i:i + 8]) for i in range(0, len(key), 8)]
        if len(parts) == 2:
            parts.append(parts[0])
        self.forward = [k if i % 2 == 0 else k[::-1] for i, k in enumerate(parts)]
        self.back = [k[::-1] for k in self.forward[::-1]]

    def _run(self, data: bytes, plan: list) -> bytes:
        if len(data) % 8:
            raise ValueError("the length is not a multiple of 8 bytes")
        (s0, s1, s2, s3, s4, s5, s6, s7), first, last = _des_tables()
        out, done = bytearray(), {}
        for at in range(0, len(data), 8):
            block = data[at:at + 8]
            if block in done:
                out += done[block]
                continue
            v = 0
            for t, x in zip(first, block):
                v |= t[x]
            left, right = v >> 32, v & 0xFFFFFFFF
            for keys in plan:
                for a, b, c, d, e, f, g, h in keys:
                    w = (right & 1) << 33 | right << 1 | right >> 31
                    left, right = right, left ^ (s0[w >> 28 & 63 ^ a] | s1[w >> 24 & 63 ^ b] | s2[w >> 20 & 63 ^ c] | s3[w >> 16 & 63 ^ d]
                                                 | s4[w >> 12 & 63 ^ e] | s5[w >> 8 & 63 ^ f] | s6[w >> 4 & 63 ^ g] | s7[w & 63 ^ h])
                left, right = right, left
            v, r = left << 32 | right, 0
            for t, x in zip(last, v.to_bytes(8, "big")):
                r |= t[x]
            done[block] = r.to_bytes(8, "big")
            out += done[block]
            if len(done) > 65536:
                done.clear()
        return bytes(out)

    def encrypt(self, data: bytes) -> bytes:
        return self._run(data, self.forward)

    def decrypt(self, data: bytes) -> bytes:
        return self._run(data, self.back)



class DESX:
    """DESX (reva-more-07): DES between two XOR keys. 24 bytes. The order of the three parts is not the same everywhere:
    order 0 as in the IETF draft that MS-OFFCRYPTO names (XOR key, DES key, XOR key), order 1 as in OpenSSL (DES key, XOR key in, XOR key out)."""
    size = 8

    def __init__(self, key: bytes, order: int = 0):
        if len(key) != 24:
            raise ValueError("a DESX key has 24 bytes")
        a, b, c = key[:8], key[8:16], key[16:]
        (self.k_in, des, self.k_out) = (a, b, c) if order == 0 else (b, a, c)
        self.des = DES(des)

    def encrypt(self, data: bytes) -> bytes:
        n = len(data) // 8
        return xor(self.des.encrypt(xor(data, self.k_in * n)), self.k_out * n)

    def decrypt(self, data: bytes) -> bytes:
        n = len(data) // 8
        return xor(self.des.decrypt(xor(data, self.k_out * n)), self.k_in * n)


# --- RC2 (RFC 2268)

_PI = bytes.fromhex("d978f9c419ddb5ed28e9fd794aa0d89dc67e37832b76538e624c6488448bfba2179a59f587b34f1361456d8d09817d32bd8f40eb86b77b0bf09521225c6b4e82"
                    "54d66593ce60b21c7356c014a78cf1dc1275ca1f3bbee4d1423dd430a33cb6266fbf0eda4669075727f21d9bbc944303f811c7f690ef3ee706c3d52fc8661ed7"
                    "08e8eade8052eef784aa72ac354d6a2a961ad2715a1549744b9fd05e0418a4ecc2e0416e0f51cbcc2491af50a1f47039997c3a8523b8b47afc02365b25559731"
                    "2d5dfa98e38a92ae05df2910676cbac9d300e6cfe19ea82c6316013f58e289a90d38341bab33ffb0bb480c5fb9b1cd2ec5f3db47e5a59c770aa62068fe7fc1ad")


class RC2:
    size = 8

    def __init__(self, key: bytes, bits: int = 0):
        if not 1 <= len(key) <= 128:
            raise ValueError("an RC2 key has 1 to 128 bytes")
        bits = bits or 8 * len(key)
        if not 1 <= bits <= 1024:
            raise ValueError("the effective key length of RC2 is 1 to 1024 bits")
        k, t, t8 = bytearray(key), len(key), (bits + 7) // 8
        while len(k) < 128:
            k.append(_PI[(k[-1] + k[-t]) & 255])
        k[128 - t8] = _PI[k[128 - t8] & (255 >> (8 * t8 - bits))]
        for i in range(127 - t8, -1, -1):
            k[i] = _PI[k[i + 1] ^ k[i + t8]]
        self.k = [k[i] | k[i + 1] << 8 for i in range(0, 128, 2)]

    def encrypt(self, data: bytes) -> bytes:
        if len(data) % 8:
            raise ValueError("the length is not a multiple of 8 bytes")
        out, k = bytearray(), self.k
        for at in range(0, len(data), 8):
            r, j = [data[at + i] | data[at + i + 1] << 8 for i in (0, 2, 4, 6)], 0
            for turn in range(16):
                for i, s in enumerate((1, 2, 3, 5)):
                    v = (r[i] + k[j] + (r[i - 1] & r[i - 2]) + (~r[i - 1] & r[i - 3])) & 0xFFFF
                    r[i] = (v << s | v >> (16 - s)) & 0xFFFF
                    j += 1
                if turn in (4, 10):
                    for i in range(4):
                        r[i] = (r[i] + k[r[i - 1] & 63]) & 0xFFFF
            for v in r:
                out += v.to_bytes(2, "little")
        return bytes(out)

    def decrypt(self, data: bytes) -> bytes:
        if len(data) % 8:
            raise ValueError("the length is not a multiple of 8 bytes")
        out, k = bytearray(), self.k
        for at in range(0, len(data), 8):
            r, j = [data[at + i] | data[at + i + 1] << 8 for i in (0, 2, 4, 6)], 63
            for turn in range(16):
                for i, s in ((3, 5), (2, 3), (1, 2), (0, 1)):
                    v = (r[i] >> s | r[i] << (16 - s)) & 0xFFFF
                    r[i] = (v - k[j] - (r[i - 1] & r[i - 2]) - (~r[i - 1] & r[i - 3])) & 0xFFFF
                    j -= 1
                if turn in (4, 10):
                    for i in (3, 2, 1, 0):
                        r[i] = (r[i] - k[r[i - 1] & 63]) & 0xFFFF
            for v in r:
                out += v.to_bytes(2, "little")
        return bytes(out)


# --- ways to join blocks (SP 800-38A, SP 800-38D). Any object with size, encrypt and decrypt fits.

def _iv(cipher, iv: bytes) -> None:
    if len(iv) != cipher.size:
        raise ValueError(f"the start value has {cipher.size} bytes")


def cbc_decrypt(cipher, iv: bytes, data: bytes) -> bytes:
    _iv(cipher, iv)
    return xor(cipher.decrypt(data), iv + data)


def cbc_encrypt(cipher, iv: bytes, data: bytes) -> bytes:
    _iv(cipher, iv)
    out = []
    for at in range(0, len(data), cipher.size):
        iv = cipher.encrypt(xor(data[at:at + cipher.size], iv) if len(data) - at >= cipher.size else data[at:])
        out.append(iv)
    return b"".join(out)


def ctr(cipher, counter: bytes, data: bytes, order: str = "big", width: int = 0) -> bytes:
    """The counter counts in its last (big) or first (little) `width` bytes; 0 means the whole block."""
    _iv(cipher, counter)
    size, width = cipher.size, width or cipher.size
    fixed, part = (counter[:size - width], counter[size - width:]) if order == "big" else (counter[width:], counter[:width])
    start, mask, out = int.from_bytes(part, order), (1 << 8 * width) - 1, []
    for at in range(0, len(data), size * 65536):
        piece = data[at:at + size * 65536]
        n = -(-len(piece) // size)
        numbers = [((start + at // size + i) & mask).to_bytes(width, order) for i in range(n)]
        blocks = b"".join([fixed + x for x in numbers] if order == "big" else [x + fixed for x in numbers])
        out.append(xor(cipher.encrypt(blocks), piece))
    return b"".join(out)


def cfb_decrypt(cipher, iv: bytes, data: bytes) -> bytes:
    """With full blocks; the last one may be shorter."""
    _iv(cipher, iv)
    blocks = iv + data
    return xor(cipher.encrypt(blocks[:-(-len(data) // cipher.size) * cipher.size]), data)


def cfb_encrypt(cipher, iv: bytes, data: bytes) -> bytes:
    _iv(cipher, iv)
    out = []
    for at in range(0, len(data), cipher.size):
        iv = xor(cipher.encrypt(iv), data[at:at + cipher.size])
        out.append(iv)
    return b"".join(out)


def _shift_cfb(cipher, iv: bytes, data: bytes, decrypt: bool) -> bytes:
    """CFB with 8-bit steps: one block cipher call per byte; the register moves on by the ciphertext byte."""
    _iv(cipher, iv)
    reg, out = bytes(iv), bytearray()
    for b in data:
        c = b ^ cipher.encrypt(reg)[0]
        out.append(c)
        reg = reg[1:] + bytes((b if decrypt else c,))
    return bytes(out)


def cfb8_encrypt(cipher, iv: bytes, data: bytes) -> bytes:
    """CFB-8 (NIST SP 800-38A): slow by design, one block per byte (rx-13)."""
    return _shift_cfb(cipher, iv, data, False)


def cfb8_decrypt(cipher, iv: bytes, data: bytes) -> bytes:
    return _shift_cfb(cipher, iv, data, True)


def cfb1_bits(cipher, iv: bytes, bits: str, decrypt: bool = False) -> str:
    """CFB-1 on a text of 0 and 1 (the form of NIST's files): one block cipher call per bit (rx-13)."""
    _iv(cipher, iv)
    width = 8 * cipher.size
    reg, mask, out = int.from_bytes(iv, "big"), (1 << width) - 1, []
    for ch in bits:
        if ch not in "01":
            raise ValueError("CFB-1 takes only the letters 0 and 1")
        bit = int(ch)
        c = bit ^ (cipher.encrypt(reg.to_bytes(cipher.size, "big"))[0] >> 7)
        out.append("1" if c else "0")
        reg = (reg << 1 | (bit if decrypt else c)) & mask
    return "".join(out)


def cfb1_encrypt(cipher, iv: bytes, data: bytes) -> bytes:
    """CFB-1 on whole bytes, highest bit first."""
    bits = "".join(f"{b:08b}" for b in data)
    out = cfb1_bits(cipher, iv, bits)
    return bytes(int(out[i:i + 8], 2) for i in range(0, len(out), 8))


def cfb1_decrypt(cipher, iv: bytes, data: bytes) -> bytes:
    bits = "".join(f"{b:08b}" for b in data)
    out = cfb1_bits(cipher, iv, bits, decrypt=True)
    return bytes(int(out[i:i + 8], 2) for i in range(0, len(out), 8))


def ofb(cipher, iv: bytes, data: bytes) -> bytes:
    _iv(cipher, iv)
    stream = []
    for _ in range(0, len(data), cipher.size):
        iv = cipher.encrypt(iv)
        stream.append(iv)
    return xor(b"".join(stream), data)


def _ghash(h: bytes, data: bytes) -> int:
    v, powers = int.from_bytes(h, "big"), []
    for _ in range(128):                                     # h times x to the i; bit 0 is the highest one here
        powers.append(v)
        v = v >> 1 ^ (0xE1 << 120 if v & 1 else 0)
    if len(data) <= 1024:                                    # a short text: no tables
        y = 0
        for at in range(0, len(data), 16):
            x, y = y ^ int.from_bytes(data[at:at + 16], "big"), 0
            for i, bit in enumerate(f"{x:0128b}"):
                if bit == "1":
                    y ^= powers[i]
        return y
    tables = []
    for b in range(16):
        row = [0] * 256
        for bit in range(8):
            step = 0x80 >> bit
            for x in range(0, 256, 2 * step):
                for y in range(x, x + step):
                    row[y + step] = row[y] ^ powers[8 * b + bit]
        tables.append(row)
    y = 0
    for at in range(0, len(data), 16):
        z = 0
        for row, x in zip(tables, (y ^ int.from_bytes(data[at:at + 16], "big")).to_bytes(16, "big")):
            z ^= row[x]
        y = z
    return y


def _gcm(cipher, nonce: bytes, data: bytes, aad: bytes, closing: bool) -> tuple:
    if not nonce:
        raise ValueError("GCM needs a nonce")
    h = cipher.encrypt(bytes(16))
    full = lambda x: x + bytes(-len(x) % 16)                # noqa: E731
    if len(nonce) == 12:
        first = nonce + b"\0\0\0\x01"
    else:
        first = _ghash(h, full(nonce) + (8 * len(nonce)).to_bytes(16, "big")).to_bytes(16, "big")
    second = first[:12] + (int.from_bytes(first[12:], "big") + 1 & 0xFFFFFFFF).to_bytes(4, "big")
    out = ctr(cipher, second, data, width=4)
    text = out if closing else data
    lengths = (8 * len(aad)).to_bytes(8, "big") + (8 * len(text)).to_bytes(8, "big")
    return out, xor(_ghash(h, full(aad) + full(text) + lengths).to_bytes(16, "big"), cipher.encrypt(first))


def gcm_decrypt(cipher, nonce: bytes, data: bytes, tag: bytes, aad: bytes = b"") -> bytes | None:
    """None when the tag does not fit: another key, or changed data."""
    out, want = _gcm(cipher, nonce, data, aad, False)
    return out if len(tag) >= 4 and hmac.compare_digest(want[:len(tag)], tag) else None


def gcm_encrypt(cipher, nonce: bytes, data: bytes, aad: bytes = b"") -> tuple:
    return _gcm(cipher, nonce, data, aad, True)


# --- ChaCha20 and Poly1305 (RFC 8439)

def _chacha_block(state: tuple) -> bytes:
    s = list(state)
    for turn in range(20):
        for i in range(4):
            a, b, c, d = (i, 4 + i, 8 + i, 12 + i) if turn % 2 == 0 else (i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4)
            x, y, z, w = s[a], s[b], s[c], s[d]
            x = x + y & 0xFFFFFFFF
            w ^= x
            w = (w << 16 | w >> 16) & 0xFFFFFFFF
            z = z + w & 0xFFFFFFFF
            y ^= z
            y = (y << 12 | y >> 20) & 0xFFFFFFFF
            x = x + y & 0xFFFFFFFF
            w ^= x
            w = (w << 8 | w >> 24) & 0xFFFFFFFF
            z = z + w & 0xFFFFFFFF
            y ^= z
            s[a], s[b], s[c], s[d] = x, (y << 7 | y >> 25) & 0xFFFFFFFF, z, w
    return b"".join((a + b & 0xFFFFFFFF).to_bytes(4, "little") for a, b in zip(s, state))


def chacha20(key: bytes, nonce: bytes, data: bytes, counter: int = 0) -> bytes:
    """12 bytes of nonce with a counter of 4 bytes (RFC 8439), or 8 with a counter of 8 bytes (the first form)."""
    if len(key) != 32 or len(nonce) not in (8, 12):
        raise ValueError("ChaCha20 has a key of 32 bytes and a nonce of 12 or 8")
    words = lambda x: tuple(int.from_bytes(x[i:i + 4], "little") for i in range(0, len(x), 4))     # noqa: E731
    width, out = 16 - len(nonce), []
    for at in range(-(-len(data) // 64)):
        count = (counter + at & (1 << 8 * width) - 1).to_bytes(width, "little")
        out.append(_chacha_block(words(b"expand 32-byte k" + key + count + nonce)))
    return xor(b"".join(out), data)


def _poly1305(key: bytes, data: bytes) -> bytes:
    r, total = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF, 0
    for at in range(0, len(data), 16):
        total = (total + int.from_bytes(data[at:at + 16] + b"\x01", "little")) * r % ((1 << 130) - 5)
    return (total + int.from_bytes(key[16:], "little") & (1 << 128) - 1).to_bytes(16, "little")


def _chacha_tag(key: bytes, nonce: bytes, data: bytes, aad: bytes) -> bytes:
    full = lambda x: x + bytes(-len(x) % 16)                # noqa: E731
    return _poly1305(chacha20(key, nonce, bytes(32)), full(aad) + full(data) + len(aad).to_bytes(8, "little") + len(data).to_bytes(8, "little"))


def chacha20_poly1305_decrypt(key: bytes, nonce: bytes, data: bytes, tag: bytes, aad: bytes = b"") -> bytes | None:
    return chacha20(key, nonce, data, 1) if hmac.compare_digest(_chacha_tag(key, nonce, data, aad), tag) else None


def chacha20_poly1305_encrypt(key: bytes, nonce: bytes, data: bytes, aad: bytes = b"") -> tuple:
    out = chacha20(key, nonce, data, 1)
    return out, _chacha_tag(key, nonce, out, aad)


def unpad(data: bytes, size: int) -> bytes | None:
    """Takes the filling of PKCS#7 away; None when it is not there. A right filling is a weak sign that the key is right (1 in 256 by chance)."""
    n = data[-1] if data else 0
    return data[:-n] if 1 <= n <= size and len(data) % size == 0 and data.endswith(bytes([n]) * n) else None
