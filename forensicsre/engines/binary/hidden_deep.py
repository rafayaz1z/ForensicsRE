"""Hidden text, third part (gap G5, rx-02): behind a cipher whose key stands in the same file, behind several layers, and without any marker word.

Analogy: a locked box with a bunch of keys lying next to it. We do not break the lock: we try the keys that lie there. And a box inside a box is
opened too, up to five deep.

  * ciphers: AES, DES, 3DES (ECB, CBC, CTR, OFB, CFB, for AES also GCM), ChaCha20-Poly1305, RC4 and the openssl file form "Salted__". Keys tried: readable
    texts of a fitting length, keys written in hex or base64, and MD5, SHA-1 and SHA-256 of a readable text. Encrypted pieces: texts in base64 or hex;
    raw bytes only when the program shows a sign of AES (its table, its name, an instruction or a Windows function for it).
  * layers: base64, hex and the rarer ways of hidden.py, gzip, zlib, XOR, written backwards, and the ciphers, each after the other.
  * without marker words: XOR with one byte or a short key and UTF-16 under one byte, judged by letters.py (does it look like English?).

How sure: a tag (GCM, Poly1305) or a right ending of the last block together with readable text throughout hardly happens by chance: confidence high.
Text that only looks like language: confidence low or medium.
"""
from __future__ import annotations

import bz2
import hashlib
import lzma
import json
import re
import time
import zlib
from collections import Counter

from .. import ciphers
from . import hidden, letters, obfuscation, strings
from .hidden_more import MAX_SCAN, _rc4_stream, _regions, _xor_all

TIME_LIMIT = 25.0
MAX_DEPTH = 5
MAX_BLOBS = 600
MAX_BLOB = 1 << 18
MAX_KEYS = 1500
MAX_PASSWORDS = 200                  # texts of which the hash is tried as a key too
NAME_LIKE = -1.0                     # base64 scores under this (99 of 100), ordinary names over it
MAX_TEXTS = 100
CFB1_MAX = 4096                      # CFB-1 needs one block per bit: only so many bytes of a text found that way are read
MAX_SHOWN = 300
RAW_KEYS = 3000
RAW_REACH = 1024
FRONT = "the bytes in front; if the start value is another one, they are the first part of the text, which then stays unknown"
_PRINT = letters.PRINT
_PRINT_BYTES = bytes(sorted(_PRINT))
_XOR = [bytes(b ^ k for b in range(256)) for k in range(256)]
_HEX = re.compile(r"(?:[0-9A-Fa-f]{2}){8,}")
_B64 = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_AES_SIGN = re.compile(rb"AES[-_ ]?(?:128|192|256|CBC|ECB|CTR|GCM|_?[a-z]{3})|A\0E\0S\0|Aes(?:Managed|Crypto|Gcm|128|256|_)|[Rr]ijndael|BCryptDecrypt|CryptDecrypt|aes[-_](?:128|192|256|set|cbc|init|dec|key)|EVP_Decrypt"
                       rb"|\x66\x0f\x38[\xdb-\xdf]|\x66\x0f\x3a\xdf")


def _plain(blob: bytes) -> str | None:
    """Text in ASCII, UTF-8 or UTF-16, or None."""
    if blob and not blob.translate(None, _PRINT_BYTES):
        return blob.decode("ascii")
    return hidden._as_text(blob) if blob else None


def _speaks(text: str | None) -> bool:
    """Does the text look like language, or like an address, command or path?"""
    if not text or len(text) < 6:
        return False
    raw = text.encode("ascii", "replace")
    if letters.readable(raw):
        return True
    return len(text) >= 8 and letters.score(raw) > -1 and any(k in hidden.INTERESTING for k in strings.classify(text[:strings.MAX_TEXT]))


def _words(text: bytes) -> int:
    return len({w for w in re.findall(rb"(?<![A-Za-z])[A-Za-z]?[a-z]{2,14}(?![A-Za-z])", text) if re.search(rb"[aeiouy]", w)})


def _many(text: bytes, n: int) -> bool:
    """Enough different words, and no letter far more often than in a language (tables of numbers give "ehee senef renee")."""
    counts = Counter(text.lower())
    most = max((v for b, v in counts.items() if 97 <= b <= 122), default=0)
    return most <= max(4, 0.21 * len(text)) and (_words(text) >= n or b"://" in text)


def _base64(text: str) -> bytes:
    t = text.strip()
    if not _B64.fullmatch(t) or len(t.rstrip("=")) % 4 == 1:
        return b""
    t = t.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return hidden.base64.b64decode(t + "=" * (-len(t) % 4))
    except ValueError:
        return b""


# --- keys and start values

class _Keys:
    """Every possible key with a word about where it comes from; texts near the encrypted pieces first."""

    def __init__(self, found: list, near: list):
        self.keys, self.starts, self.passwords, seen, rows = {}, {}, [], set(), []
        for s in found:
            if 4 <= s["length"] <= 88 and s["length"] == len(s["text"]):
                rows.append((min((abs(s["offset"] - x) for x in near), default=0), s["offset"], s["text"]))
        rows.sort()
        self.left_out = max(0, len(rows) - MAX_KEYS)
        for rank, (_, at, text) in enumerate(rows[:MAX_KEYS]):
            if text in seen:
                continue
            seen.add(text)
            raw = text.encode("utf-8", "replace")
            self._add(raw, f"the text at offset {at}")
            if _HEX.fullmatch(text):
                self._add(bytes.fromhex(text), f"the hex digits at offset {at}")
            if blob := _base64(text):
                self._add(blob, f"the base64 text at offset {at}")
            if len(raw) <= 64 and rank < MAX_PASSWORDS:
                self.passwords.append((raw, at))
                for name in ("md5", "sha1", "sha256"):
                    digest = hashlib.new(name, raw).digest()
                    self._add(digest[:16] if name == "sha1" else digest, f"{name.upper()} of the text at offset {at}", False)

    def _add(self, key: bytes, where: str, start: bool = True) -> None:
        if len(key) in (8, 16, 24, 32):
            self.keys.setdefault(key, where)
        if start and len(key) in (8, 12, 16):
            self.starts.setdefault(key, where)


# --- one encrypted piece

def _ended(out: bytes, size: int) -> tuple:
    """(text without its filling, was the filling of the PKCS#7 kind) or (None, False)."""
    bare = ciphers.unpad(out, size)
    if bare is not None and len(bare) >= 4 and (text := _plain(bare)):
        return text, True
    bare = out.rstrip(b"\0")
    if len(bare) >= 12 and len(out) - len(bare) < size and (text := _plain(bare)) and _speaks(text):
        return text, False
    return None, False


def _starts(blob: bytes, key: bytes, size: int, starts: dict) -> list:
    """(start value, number of bytes of the blob that belong to it, word about it)"""
    out = [(bytes(size), 0, "zeros"), (key[:size], 0, "the key itself")] + [(iv, 0, where) for iv, where in starts.items() if len(iv) == size][:400]
    # last, because it always seems to fit: with a wrong start value only the first block is wrong
    return out + ([(blob[:size], size, FRONT)] if len(blob) > size else [])


def _hopeful(last: bytes, size: int) -> bool:
    """Can this be the last block of a text?"""
    n = last[-1]
    if 1 <= n <= size and last.endswith(bytes([n]) * n):
        last = last[:-n]
    elif n or not last.strip(b"\0"):
        return not last.translate(None, _PRINT_BYTES)
    last = last.rstrip(b"\0")
    return not last.translate(None, _PRINT_BYTES) or not last.translate(None, _PRINT_BYTES + b"\0") or last[:1] >= b"\x80"


def _whole(cipher, mode: str, blob: bytes, key: bytes, size: int, starts: dict) -> tuple | None:
    """(text, right ending, start value, word about it, bytes lost)"""
    if mode == "ECB":
        text, ending = _ended(cipher.decrypt(blob), size)
        return (text, ending, "", "", 0) if text and (len(text) >= 8 and ending or _speaks(text)) else None
    plain, best = cipher.decrypt(blob), None
    for iv, skip, where in _starts(blob, key, size, starts):
        text, ending = _ended(ciphers.xor(plain, iv + blob)[skip:], size)
        if text and (ending and len(text) >= size or _speaks(text)):
            if skip and best:                                         # the whole text is there already
                break
            points = letters.score(text[:size + 1].encode("ascii", "replace"))      # only the first block depends on the start value
            if best is None or points > best[0]:
                best = points, (text, ending, iv.hex(), where, 0)
    return best and best[1]


def _blocks(blobs: list, keys: _Keys, deadline: float) -> tuple:
    """Block ciphers. The last block of every piece is tried with every key at once; only a right ending is looked at further."""
    out, left = [], 0
    for size, make, lengths, most in ((16, ciphers.AES, (16, 24, 32), 1 << 30), (8, ciphers.DES, (8, 16, 24), 300)):
        fit = [(i, b) for i, b in blobs if b and len(b) % size == 0]
        fit = fit if size == 16 else fit[:60]
        if not fit:
            continue
        ends = b"".join(b[-size:] for _, b in fit)
        before = b"".join(b[-2 * size:-size] if len(b) > size else bytes(size) for _, b in fit)
        rows = [(k, w) for k, w in keys.keys.items() if len(k) in lengths][:most]
        for n, (key, where) in enumerate(rows):
            if time.monotonic() > deadline:
                left += len(rows) - n
                break
            cipher = make(key)
            title = f"AES-{8 * len(key)}" if size == 16 else "DES" if len(key) == 8 else "3DES"
            plain = cipher.decrypt(ends)
            joined = ciphers.xor(plain, before)
            for j, (i, blob) in enumerate(fit):
                for mode, row in (("CBC", joined), ("ECB", plain)):
                    # one block alone under CBC: its start value is not known yet, so nothing can be said from the block
                    if not (mode == "CBC" and len(blob) == size) and not _hopeful(row[j * size:(j + 1) * size], size):
                        continue
                    if got := _whole(cipher, mode, blob, key, size, keys.starts):
                        text, ending, iv, iv_where, lost = got
                        out.append({"blob": i, "way": f"{title}-{mode}", "key": key.hex(), "key_from": where, "iv": iv, "iv_from": iv_where, "text": text,
                                    "sure": ending and len(text) >= 8 or len(text) >= 24, "lost": lost})
                        break
    return out, left


def _streams(blobs: list, keys: _Keys, deadline: float) -> tuple:
    """Ciphers without blocks: AES-GCM and ChaCha20-Poly1305 fit by their tag; AES-CTR and RC4 by readable text."""
    out, left = [], 0
    fit = [(i, b) for i, b in blobs if 24 <= len(b) <= 1 << 14][:80]
    rows = [(k, w) for k, w in keys.keys.items() if len(k) in (16, 24, 32)] if fit else []
    nonces = [iv for iv in keys.starts if len(iv) == 12][:6]
    starts = [iv for iv in keys.starts if len(iv) == 16][:4]             # rx-15: CFB modes with a start value found nearby
    for n, (key, where) in enumerate(rows):
        if time.monotonic() > deadline:
            left = len(rows) - n
            break
        aes, word = ciphers.AES(key), {"key": key.hex(), "key_from": where, "lost": 0}
        blocks = aes.encrypt(b"".join(b[:16] + b[:12] + b"\0\0\0\x02" for _, b in fit) + b"".join(x + b"\0\0\0\x02" for x in nonces)
                             + b"".join(starts))
        near = blocks[32 * len(fit) + 16 * len(nonces):]
        tries = []
        for j, (i, b) in enumerate(fit):
            tries += [(i, b, m, b[:16], 16, blocks[32 * j:32 * j + 16]) for m in ("CTR", "OFB")] if len(b) >= 28 else []
            # rx-13: CFB (128) and CFB-8 begin with the same first block as CTR: E(the start value in front); rx-15: CFB-1 too
            tries += [(i, b, "CFB", b[:16], 16, blocks[32 * j:32 * j + 16]), (i, b, "CFB8", b[:16], 16, blocks[32 * j:32 * j + 1]),
                      (i, b, "CFB1", b[:16], 16, blocks[32 * j:32 * j + 1])] if len(b) >= 28 else []
            tries += [(i, b, "GCM", b[:12], 12, blocks[32 * j + 16:32 * j + 32])] if len(b) >= 34 else []
            tries += [(i, b, "GCM", x, 0, blocks[32 * len(fit) + 16 * m:][:16]) for m, x in enumerate(nonces)]
            tries += [(i, b, mode, x, 0, near[16 * m:16 * m + (16 if mode in ("CFB", "OFB", "CTR") else 1)])
                      for m, x in enumerate(starts) for mode in ("CFB", "OFB", "CTR", "CFB8", "CFB1") if j < 20 or mode == "CFB"]
        for i, b, mode, iv, skip, stream in tries:
            if mode == "CFB1":                                           # bit by bit: printable text starts with a 0 bit
                if (b[skip] ^ stream[0]) & 0x80 or not all(_PRINT.issuperset(ciphers.cfb1_decrypt(aes, iv, b[skip:skip + m]))
                                                           for m in (1, 4, 12)):
                    continue
            elif not _PRINT.issuperset(ciphers.xor(stream, b[skip:] if mode in ("CTR", "OFB", "CFB", "CFB8") else b[skip:-16])):
                continue
            if mode in ("CTR", "OFB", "CFB", "CFB8", "CFB1"):
                if mode == "CFB8" and not _PRINT.issuperset(ciphers.cfb8_decrypt(aes, iv, b[skip:skip + 12])):
                    continue
                body = b[skip:skip + CFB1_MAX] if mode == "CFB1" else b[skip:]
                text = _plain({"CTR": ciphers.ctr, "OFB": ciphers.ofb, "CFB": ciphers.cfb_decrypt, "CFB8": ciphers.cfb8_decrypt,
                               "CFB1": ciphers.cfb1_decrypt}[mode](aes, iv, body))
                sure = bool(text) and len(text) >= 24
                text = text if sure or _speaks(text) else None
                cut = max(0, len(b) - skip - CFB1_MAX) if mode == "CFB1" else 0
            else:
                cut = 0
                done = ciphers.gcm_decrypt(aes, iv, b[skip:-16], b[-16:])
                text, sure = _plain(done) if done else None, True
            if text:
                out.append({"blob": i, "way": f"AES-{8 * len(key)}-{mode}" + (f" (the first {CFB1_MAX} of {len(b) - skip} bytes read)" if cut else ""), "iv": iv.hex(), "iv_from": "the bytes in front" if skip else keys.starts[iv],
                            "text": text, "sure": sure, **word})
        if len(key) == 32 and n < 200:
            for i, b in fit[:20]:
                for iv, skip in [(b[:12], 12)] * (len(b) >= 34) + [(x, 0) for x in nonces[:2]]:
                    if _PRINT.issuperset(ciphers.chacha20(key, iv, b[skip:-16][:64], 1)) and \
                            (done := ciphers.chacha20_poly1305_decrypt(key, iv, b[skip:-16], b[-16:])) and (text := _plain(done)):
                        out.append({"blob": i, "way": "ChaCha20-Poly1305", "iv": iv.hex(), "iv_from": "the bytes in front" if skip else keys.starts[iv],
                                    "text": text, "sure": True, **word})
    short = [(i, b) for i, b in blobs if 8 <= len(b) <= 1 << 14][:200]
    for key, at in keys.passwords[:400] if short else []:
        if time.monotonic() > deadline:
            break
        stream = _rc4_stream(key, 24)
        for i, b in short:
            if _PRINT.issuperset(_xor_all(b[:24], stream)) and (text := _plain(_xor_all(b, _rc4_stream(key, len(b))))) and _speaks(text):
                out.append({"blob": i, "way": "RC4", "key": key.hex(), "key_from": f"the text at offset {at}", "iv": "", "iv_from": "", "text": text,
                            "sure": len(text) >= 24, "lost": 0})
    return out, left


def _old_streams(blobs: list, keys: _Keys, deadline: float) -> tuple:
    """DES and 3DES without whole blocks (reva-final-10): CFB, CFB-8 (the way .NET does it by itself), OFB and CTR, with the start value in front or nearby."""
    out, left = [], 0
    fit = [(i, b) for i, b in blobs if b and 12 <= len(b) <= 1 << 14][:60]
    rows = [(k, w) for k, w in keys.keys.items() if len(k) in (8, 16, 24)][:300] if fit else []
    starts = [iv for iv in keys.starts if len(iv) == 8][:4]
    for n, (key, where) in enumerate(rows):
        if time.monotonic() > deadline:
            left = len(rows) - n
            break
        cipher = ciphers.DES(key)
        first = [cipher.encrypt(x) for x in (b"".join(b[:8] for _, b in fit), b"".join(starts))]
        for j, (i, b) in enumerate(fit):
            tries = [(b[:8], 8, first[0][8 * j:8 * j + 8])] * (len(b) >= 24) + [(x, 0, first[1][8 * m:8 * m + 8]) for m, x in enumerate(starts)]
            for iv, skip, stream in tries:
                if b[skip] ^ stream[0] not in _PRINT:                      # the first letter is the same in all four ways
                    continue
                whole = _PRINT.issuperset(ciphers.xor(stream, b[skip:skip + 8]))
                for mode, make in (("CFB", ciphers.cfb_decrypt), ("OFB", ciphers.ofb), ("CTR", ciphers.ctr), ("CFB8", ciphers.cfb8_decrypt)):
                    if (whole or mode == "CFB8") and _PRINT.issuperset(make(cipher, iv, b[skip:skip + 24])) and (text := _plain(make(cipher, iv, b[skip:]))) \
                            and (len(text) >= 24 or _speaks(text)):
                        out.append({"blob": i, "way": ("DES" if len(key) == 8 else "3DES") + f"-{mode}", "key": key.hex(), "key_from": where, "iv": iv.hex(),
                                    "iv_from": "the bytes in front" if skip else keys.starts[iv], "text": text, "sure": len(text) >= 24, "lost": 0})
                        break
    return out, left


def _salted(blobs: list, keys: _Keys, deadline: float) -> tuple:
    """openssl enc: "Salted__", 8 bytes of salt; key and start value come from a password."""
    out = []
    for i, b in blobs:
        if b[:8] != b"Salted__" or len(b) % 16 or len(b) < 32:
            continue
        salt, body = b[8:16], b[16:]
        for password, at in keys.passwords[:150]:
            if time.monotonic() > deadline:
                return out, 1
            for name in ("md5", "sha256", "PBKDF2"):
                stream = part = b""
                if name == "PBKDF2":
                    stream = hashlib.pbkdf2_hmac("sha256", password, salt, 10000, 48)
                while len(stream) < 48:
                    part = hashlib.new(name, part + password + salt).digest()
                    stream += part
                for size in (32, 16, 24):
                    key, iv = stream[:size], stream[size:size + 16]
                    text, ending = _ended(ciphers.cbc_decrypt(ciphers.AES(key), iv, body), 16)
                    if text and ending:
                        out.append({"blob": i, "way": f"OpenSSL file form, AES-{8 * size}-CBC", "key": key.hex(), "iv": iv.hex(), "iv_from": "the same",
                                    "key_from": f"{name if name == 'PBKDF2' else name.upper()} of the salt and the text at offset {at}",
                                    "text": text, "sure": True, "lost": 0})
    return out, 0


# --- XOR without a marker word

def _one_byte(blob: bytes) -> tuple | None:
    """(key, text) for the one-byte key that gives the most readable text."""
    used, best = set(blob[:4096]), None
    if len(blob) < 10 or len(used) > len(_PRINT):
        return None
    for key in range(1, 256):
        if key != 0x20 and all(b ^ key in _PRINT for b in used):
            text = blob.translate(_XOR[key])
            s = letters.score(text)
            if best is None or s > best[0]:
                best = s, key, text
    return best[1:] if best and best[0] >= (2.0 if len(blob) < 16 else letters.ENOUGH) else None


def _coded(blob: bytes) -> tuple | None:
    """One-byte XOR over base64 or hex digits: no language comes out, but only letters of that alphabet."""
    if len(blob) < 16 or len(set(blob)) > 65:
        return None
    good = []
    for k in range(1, 256):
        text = blob.translate(_XOR[k])
        if k != 0x20 and (len(text) % 4 == 0 and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", text) or re.fullmatch(rb"(?:[0-9a-f]{2})+|(?:[0-9A-F]{2})+", text)):
            good.append((k, text))
    return good[0] if len(good) == 1 else None


_COMMON = dict(zip(b" etaoinshrdlucmfwypvbgk", (18, 10, 7, 6.5, 6, 5.6, 5.5, 5, 4.9, 4.8, 3.4, 3.3, 2.3, 2.2, 1.9, 1.8, 1.9, 1.6, 1.5, .8, 1.2, 1.6, .6)))
_POINTS = [-1000.0 if b not in _PRINT else _COMMON.get(b | 0x20 if 65 <= b <= 90 else b, 0.2) for b in range(256)]


def _short_key(blob: bytes, longest: int = 16, only: bool = False) -> tuple | None:
    """(key, text) for a repeated key of 2 to `longest` bytes: each place of the key is guessed by the frequency of letters."""
    best = None
    for n in range(longest if only else 2, longest + 1):
        if len(blob) < 12 * n:
            break
        key, near = bytearray(), []
        for i in range(n):
            column = Counter(blob[i::n][:400]).items()
            rows = sorted(((sum(times * _POINTS[b ^ k] for b, times in column), k) for k in range(256)), reverse=True)[:4]
            if rows[0][0] < 0:
                break
            key.append(rows[0][1])
            near.append([k for points, k in rows if points > 0])
        if len(key) < n or not any(key) or any(n % p == 0 and key == key[:p] * (n // p) for p in range(1, n)):
            continue
        text = _xor_all(blob, bytes(key) * (len(blob) // n + 1))
        s = letters.score(text)
        if -2.5 < s and len(blob) < 60 * n:                           # few letters for each place: the pairs of letters correct a wrong guess
            for i in [*range(n)] * 2:
                for k in near[i]:
                    other = key[:i] + bytes([k]) + key[i + 1:]
                    changed = _xor_all(blob, bytes(other) * (len(blob) // n + 1))
                    if (t := letters.score(changed)) > s:
                        key, text, s = other, changed, t
        if s >= letters.ENOUGH and (best is None or s > best[0] + 0.1):
            best = s, bytes(key), text
    return best and best[1:]


GAIN = 1.5                           # so much more like language must the text be than the bytes in the file
_CLOSE = re.compile(rb"[\x00-\x1f\x40-\x5f]{17,4096}")
_WIDE = re.compile(rb"(?s).([^\x00\x20\xff])(?:.\1){11,2000}")


def _unmarked(view: bytes, regions: list, deadline: float) -> tuple:
    """XOR text anywhere in the data: two neighbours of a text differ in few bits whatever the key is."""
    out, taken = [], []

    def add(start, size, text, method, key):
        if not any(a < start + size and start < b for a, b in taken) and len(out) < MAX_TEXTS:
            taken.append((start, start + size))
            out.append({"offset": start, "method": method, "key": key, "text": text.decode("latin-1")})
    for lo, hi in regions:
        part = view[lo:hi]
        for m in _WIDE.finditer(part):
            key, text = m[1][0], m[0][::2].translate(_XOR[m[1][0]])
            if len(set(text)) > 7 and letters.readable(text) and _many(text, 2):
                add(lo + m.start(), len(m[0]), text, f"XOR 0x{key:02X}, UTF-16", f"{key:02x}")
            if time.monotonic() > deadline:
                return out, False
        for n in range(1, 17):
            if time.monotonic() > deadline:
                return out, False
            for m in _CLOSE.finditer(_xor_all(part, part[n:])):
                first = max(0, m.start() - 8) if n == 1 else m.start()
                piece = part[first:m.end() + (8 if n == 1 else n)]
                if m.end() - m.start() + n < (18 if n == 1 else max(40, 12 * n)) or len(set(piece)) < 8 or letters.score(piece) >= letters.ENOUGH or piece.count(0) > len(piece) // 3:
                    continue
                if n == 1:
                    if hit := _best_part(piece):
                        add(lo + first + hit[1], len(hit[2]), hit[2], f"XOR 0x{hit[0]:02X}", f"{hit[0]:02x}")
                elif len(piece.translate(None, _PRINT_BYTES)) * 8 > len(piece):     # readable bytes are more likely lists of names than XOR text
                    # the ends of a run often belong to something else: solved in the middle, then grown as far as it stays readable
                    cut = (len(piece) // 5) // n * n if len(piece) >= 15 * n else 0
                    if (hit := _short_key(piece[cut:len(piece) - cut], n, True)) and _words(hit[1]) >= 3:
                        a, b, key = m.start() + cut, m.start() + cut + len(hit[1]), hit[0]
                        zero = a
                        while a > 0 and zero - a < 4096 and part[a - 1] ^ key[(a - 1 - zero) % n] in _PRINT:
                            a -= 1
                        while b < len(part) and b - zero < 8192 and part[b] ^ key[(b - zero) % n] in _PRINT:
                            b += 1
                        text = bytes(part[i] ^ key[(i - zero) % n] for i in range(a, b))
                        if letters.readable(text) and _many(text, 4) and letters.score(text) > letters.score(part[a:b]) + GAIN:
                            add(lo + a, b - a, text, f"XOR with a {n}-byte key", bytes(key[(a - zero + i) % n] for i in range(n)).hex())
                if time.monotonic() > deadline:
                    return out, False
    return out, True


def _best_part(piece: bytes) -> tuple | None:
    """(key, place, text): the most readable part. A few strange bytes at the ends do not matter."""
    best = None
    for part in re.finditer(rb"(?s)(?:[^\0]|\0(?!\0))+", piece):          # two zeros end a text; with the key they would be a row of one letter
        raw, at = part[0].rstrip(b"\0"), part.start()
        if len(raw) < 18:
            continue
        common = {b for i in range(0, len(raw), 24) for b, _ in Counter(raw[i:i + 24]).most_common(3)}
        for key in {b ^ g for b in common for g in b" eta"} - {0, 0x20}:
            for m in re.finditer(rb"[\x20-\x7e\t\r\n]{18,}", raw.translate(_XOR[key])):
                s = letters.score(m[0])
                if s >= letters.ENOUGH + 0.2 and _many(m[0], 3) and (best is None or s > best[0]) and s > letters.score(raw[m.start():m.end()]) + GAIN:
                    best = s, key, at + m.start(), m[0]
    return best and best[1:]


# --- several layers

_UNPACK = (("gzip", b"\x1f\x8b\x08", lambda b: zlib.decompressobj(31).decompress(b, MAX_BLOB)), ("zlib", b"\x78", lambda b: zlib.decompressobj().decompress(b, MAX_BLOB)),
           ("bzip2", b"BZh", lambda b: bz2.BZ2Decompressor().decompress(b, MAX_BLOB)), ("xz", b"\xfd7zXZ", lambda b: lzma.LZMADecompressor().decompress(b, MAX_BLOB)))


def _steps(blob: bytes) -> list:
    """[(name of the step, result)] for everything that needs no key."""
    out, text = [], _plain(blob)
    if text and text.isascii():
        bare = re.sub(r"\s+", "", text)
        if _HEX.fullmatch(bare):
            out.append(("hex digits", bytes.fromhex(bare)))
        elif " " not in text.strip():
            out.append(("base64", _base64(bare)))
            if not bare.endswith("="):
                out.append(("written backwards, then base64", _base64(bare[::-1])))
        if len(text) <= 1 << 14:
            out += [(w, b) for w, b in hidden._rarer(text) if w not in ("base91", "base45", "base85", "Z85", "base58", "ascii85", "uuencode")]
    for name, sign, how in _UNPACK:
        if blob.startswith(sign):
            try:
                out.append((name, how(blob)))
            except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError):
                pass
    return [(n, b) for n, b in out if b]


def _backwards(text: str) -> str | None:
    back = text[::-1]
    a, b = letters.score(back.encode("ascii", "replace")), letters.score(text.encode("ascii", "replace"))
    return back if len(text) >= 16 and a >= letters.ENOUGH and a > b + 0.6 and _words(back.encode("ascii", "replace")) >= 2 else None


def _layers(found: list, data: bytes, deadline: float) -> tuple:
    out, notes, done, wave = [], [], set(), []
    for s in found:
        if not 12 <= s["length"] <= 2 * MAX_BLOB or " " in s["text"][:40] and not _HEX.match(s["text"].replace(" ", "")[:16]):
            continue
        if not _HEX.fullmatch(s["text"]) and letters.score(s["text"].encode("ascii", "replace")) > NAME_LIKE:
            continue
        raw = data[s["offset"]:s["offset"] + s["length"] * (1 if s["encoding"] == "ascii" else 2)]
        wave += [(s["offset"], (name,), blob) for name, blob in _steps(raw) if 6 <= len(blob) <= MAX_BLOB]
    if len(wave) > MAX_BLOBS:
        notes.append(f"only the first {MAX_BLOBS} of {len(wave)} encoded texts were looked into")
        wave = wave[:MAX_BLOBS]
    keys, left = _Keys(found, sorted({at for at, _, _ in wave})) if wave else None, 0
    for depth in range(1, MAX_DEPTH + 1):
        following, locked = [], []
        for at, ways, blob in wave:
            if (at, blob) in done or time.monotonic() > deadline:
                continue
            done.add((at, blob))
            text, more = _plain(blob), _steps(blob)
            if text is not None:
                if (depth > 1 or ", then " in ways[0]) and _speaks(text) and (not more or " " in text):
                    out.append({"offset": at, "ways": ways, "text": text, "sure": False})
                    continue
                if back := _backwards(text):
                    out.append({"offset": at, "ways": ways + ("written backwards",), "text": back, "sure": False})
                    continue
                if _speaks(text):
                    continue
            if not more:
                locked.append((at, ways, blob))
                if len(blob) <= 1 << 16 and depth < MAX_DEPTH:
                    if hit := _one_byte(blob) or _coded(blob):
                        more = [(f"XOR 0x{hit[0]:02X}", hit[1])]
                    elif len(set(blob)) > 8 and (hit := _short_key(blob, min(16, len(blob) // 12))):
                        more = [(f"XOR with the key {hit[0].hex()}", hit[1])]
            following += [(at, ways + (name,), b) for name, b in more if len(b) <= MAX_BLOB]
        pieces = list(enumerate(b for _, _, b in locked))
        for work in (_blocks, _streams, _old_streams, _salted) if pieces else ():
            hits, n = work(pieces, keys, deadline)
            left = max(left, n)
            for h in hits:
                at, ways, _ = locked[h["blob"]]
                inner = _steps(h["text"].encode("utf-8")) if not h["lost"] and " " not in h["text"] else []
                following += [(at, ways + (h["way"], name), b) for name, b in inner]
                out.append({"offset": at, "ways": ways + (h["way"],), **{k: h[k] for k in ("text", "sure", "key", "key_from", "iv", "iv_from", "lost")}})
        wave = following[:MAX_BLOBS]
        if not wave:
            break
    if left:
        notes.append(f"ciphers: {left} possible keys were not tried (time limit)")
    if keys and keys.left_out:
        notes.append(f"ciphers: {keys.left_out} texts far from the encrypted ones were not tried as keys")
    if time.monotonic() > deadline:
        notes.append("the time limit was reached; not every layer was opened")
    return out, notes


# --- raw bytes: keys and encrypted texts as arrays of a program

def _raw(view: bytes, regions: list, deadline: float) -> tuple:
    """(hits, keys tried, stopped early)"""
    out, tried = [], 0
    tables = [at for t in (ciphers.SBOX, ciphers.INVERSE) if (at := view.find(t)) >= 0]
    for lo, hi in regions:
        lo += -lo % 4
        busy = {at for at in range(lo, hi - 15, 4) if len(set(view[at:at + 16])) >= 11 and not _PRINT.issuperset(view[at:at + 16])
                and not any(t - 16 < at < t + 256 for t in tables)}
        # something encrypted must stand near a key: at least three more such blocks
        # where nearly every place of 4 KiB looks like a key, there is packed data (a picture, an archive): left out
        dense = Counter(at >> 11 for at in busy)
        spots = [s for s in sorted(busy) if dense[s >> 11] + max(dense[(s >> 11) - 1], dense[(s >> 11) + 1]) < 900 and (s % 16 == 0 or s - 4 not in busy) and sum(s + d in busy for d in range(-64, 80, 16)) >= 4]
        for spot in spots:
            if tried >= RAW_KEYS or len(out) >= MAX_TEXTS or time.monotonic() > deadline:
                return out, tried, True
            tried += 1
            for length in (32, 16):
                key = view[spot:spot + length]
                if len(key) < length:
                    continue
                start = max(lo, spot - RAW_REACH)
                start += (spot - start) % 16
                near = view[start:min(hi, spot + RAW_REACH)]
                near = near[:len(near) & ~15]
                if len(near) >= 32:
                    plain = ciphers.AES(key).decrypt(near)
                    out += _in_blocks("CBC", plain[:16] + _xor_all(plain[16:], near), plain, view, start, key, spot)
                    out += _in_blocks("ECB", plain, plain, view, start, key, spot)
    return out, tried, False


def _in_blocks(mode: str, text: bytes, plain: bytes, view: bytes, start: int, key: bytes, spot: int, extra: tuple = ()) -> list:
    """Runs of blocks that became readable, with the block after them when it is a text with its filling."""
    out, i, n = [], 0, len(text) // 16
    good = [_PRINT.issuperset(text[16 * k:16 * k + 16]) for k in range(n)]
    while i < n:
        j = i
        while j < n and good[j]:
            j += 1
        if j == i:
            i += 1
            continue
        last = text[16 * j:16 * j + 16]
        end = ciphers.unpad(last, 16) if len(last) == 16 else None
        if end is None and last[-1:] == b"\0":
            end = last.rstrip(b"\0")
        end = end if end is not None and _PRINT.issuperset(end) else None
        whole, lost, iv, where, first = text[16 * i:16 * j] + (end or b""), 0 if i or mode == "ECB" else 16, "", "", i
        if mode == "CBC" and (j - i >= 2 or end is not None):
            at = start + 16 * (i - 1)
            iv, where = (view[at:at + 16].hex(), FRONT) if i else ("", "not found")
            # the block before the readable ones is the first one of the text: try the usual places for its start value, then all near ones
            around = [(view[a:a + 16], f"the bytes at offset {a}") for a in range(max(0, spot - 256), min(spot + 272, len(view) - 15), 4)]
            for value, name in ((view[at - 16:at] if at >= 16 else b"", "the bytes in front"), (view[spot + len(key):][:16], "the bytes after the key"),
                                (view[spot - 16:spot] if spot >= 16 else b"", "the bytes before the key"), (bytes(16), "zeros"), (key[:16], "the key itself"),
                                *extra, *around):
                if i and len(value) == 16 and _PRINT.issuperset(head := ciphers.xor(plain[16 * (i - 1):16 * i], value)):
                    whole, iv, where, first = head + whole, value.hex(), name, i - 1
                    break
        if end is None and (bare := ciphers.unpad(whole, 16)) and len(whole) - len(bare) >= 2:
            whole = bare                                              # fillings of 9, 10 and 13 look like tabs and line ends
        if (j - i >= 2 or end is not None) and len(whole) >= 17 and _speaks(whole.decode("latin-1")):
            out.append({"offset": start + 16 * first, "ways": (f"AES-{8 * len(key)}-{mode}",), "text": whole.decode("latin-1"), "sure": len(whole) >= 24,
                        "key": key.hex(), "key_from": f"the bytes at offset {spot}", "iv": iv, "iv_from": where, "lost": lost})
        i = j + 1
    return out


_WRITES = re.compile(rb"(?s)(?P<c>[\x48\x49][\xb8-\xbf](?P<cv>.{8}))|(?P<s>[\x48\x4c]\x89(?:(?P<r1>[\x45\x4d\x55\x5d\x65\x6d\x75\x7d])(?P<p1>.)|(?P<r2>[\x85\x8d\x95\x9d\xa5\xad\xb5\xbd])(?P<p2>.{4})"
                     rb"|(?P<r3>[\x44\x4c\x54\x5c\x64\x6c\x74\x7c])\x24(?P<p3>.)|(?P<r4>[\x84\x8c\x94\x9c\xa4\xac\xb4\xbc])\x24(?P<p4>.{4})|(?P<r5>[\x04\x0c\x14\x1c\x24\x2c\x34\x3c])\x24))"
                     rb"|(?P<d>\xc7(?:\x45(?P<d1>.)|\x44\x24(?P<d3>.)|\x85(?P<d2>.{4})|\x84\x24(?P<d4>.{4})|\x04\x24)(?P<dv>.{4}))")


def _written(code_parts: list, deadline: float) -> tuple:
    """Arrays that the code writes onto the stack with constants: (all runs of 16 bytes and more behind each other, [(place there, offset of the code)])."""
    return _pack(_stack_runs(code_parts, deadline))


def _pack(runs: list) -> tuple:
    """The runs of 16 bytes and more one after the other, each filled up to 16: (bytes, [(place there, offset of the code)])."""
    out, places = bytearray(), []
    for at, row in runs:
        if len(row) >= 16:
            places.append((len(out), at))
            out.extend(row + bytes(-len(row) % 16))
    return bytes(out), places


def _stack_runs(code_parts: list, deadline: float, shortest: int = 2) -> list:
    """[(offset of the code, bytes)]: every run of `shortest` bytes or more that the code writes onto the stack behind each other (rx-29)."""
    runs, big = [], [0]

    def close(cells, at):
        row, last = bytearray(), None
        for spot in [*sorted(cells), None]:
            if last is not None and spot != last + 1:
                if len(row) >= shortest:
                    runs.append((at, bytes(row)))
                    big[0] += len(row) + -len(row) % 16 if len(row) >= 16 else 0
                row = bytearray()
            if spot is not None:
                row.append(cells[spot])
            last = spot
    for offset, code in code_parts:
        regs, cells, end, first = {}, {"b": {}, "s": {}}, -1000, 0
        for m in _WRITES.finditer(code):
            if m.start() - end > 64:
                close(cells["b"], first), close(cells["s"], first)
                regs, cells, first = {}, {"b": {}, "s": {}}, offset + m.start()
            end = m.end()
            if m["c"]:
                regs[(m[0][0] & 1) << 3 | m[0][1] & 7] = m["cv"]
                continue
            kind = m.lastgroup
            if m["s"]:
                modrm, spot = next((m[f"r{i}"][0], m[f"p{i}"] if i < 5 else b"\0") for i in range(1, 6) if m[f"r{i}"])
                base, value = "b" if m["r1"] or m["r2"] else "s", regs.get((m["s"][0] & 4) << 1 | modrm >> 3 & 7)
            else:
                spot = next((m[f"d{i}"] for i in range(1, 5) if m[f"d{i}"] is not None), b"\0")
                base, value = "b" if m["d1"] or m["d2"] else "s", m["dv"]
            if value:
                at = int.from_bytes(spot, "little", signed=True)
                cells[base].update({at + i: v for i, v in enumerate(value)})
            if big[0] > 1 << 20 or time.monotonic() > deadline:
                break
        close(cells["b"], first), close(cells["s"], first)
    return runs


# --- rx-29: keys that the code builds (read from the code, nothing is run), and short XOR texts

MAX_CODE_KEYS = 16
CODE_AES_SPAN = 1024                 # islands of random-looking bytes up to this size are tried with keys the code writes
SHORT_SCAN = 4 << 20                 # so many bytes of the parts without code are searched for short names whose end was encoded too
KEYED_SCAN = 1 << 20                 # and so many with the keys of the code (ends not encoded, keys of several bytes)
SHORT_TIME = 4.0
MAX_CHECKS = 20000
_XOR_IMM = re.compile(rb"(?s)\x34(.)|\x80[\xf0-\xf7](.)|\x83[\xf0-\xf7](.)|\x35(.)\0\0\0|\x81[\xf0-\xf7](.)\0\0\0"
                      rb"|\x80(?:[\x30-\x33\x36\x37]|\x34.|[\x70-\x73\x75-\x77].|\x74..|[\xb0-\xb3\xb5-\xb7]....)(.)")
_XOR_IMM4 = re.compile(rb"(?s)\x35([^\0]{4})|\x81[\xf0-\xf7]([^\0]{4})")
_RUN = re.compile(rb"(?<![\x20-\x7e])[\x20-\x7e]{5,64}(?=\0)")
_ENDS = re.compile(rb"(?=[\x00-\x7f]{4}[0-9A-Za-z/])")      # four neighbours of text, then its last letter next to its encoded end
_NAME = re.compile(rb"[\w.:/\\ \-]{5,64}\Z")
_KEEP_ZERO = [bytes([0] + [b ^ k for b in range(1, 256)]) for k in range(256)]
_NONZERO = bytes([0] + [255] * 255)
_FLIP = 0x20                         # upper and lower case swapped: ordinary text in capitals, not a hidden text
_FORMS = re.compile(rb"[a-z][a-z0-9_\-]{1,31}\.(?:dll|exe|sys|ps1|bat|vbs|scr)|[A-Z][A-Z0-9_\-]{1,31}\.(?:DLL|EXE|SYS)"
                    rb"|(?=[A-Za-z0-9]{4,}\.)[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)*\.(?:dll|exe)"     # WinHttp.dll; not Lli.dll (mf.dll, rx-29)
                    rb"|https?://[a-z0-9.\-]+\.[a-z0-9\-]+(?::\d{1,5})?(?:/[\x21-\x7e]*)?"
                    rb"|(?i:cmd|powershell|pwsh|rundll32|regsvr32|schtasks|mshta|certutil|bitsadmin|wmic|vssadmin)(?i:\.exe)?"
                    rb" [/\-]?[A-Za-z][\w.:/\\\-]*(?: [/\-]?[\w.:/\\\-\"=,]+)*"
                    rb"|/bin/(?:ba|da|z)?sh|/etc/(?:passwd|shadow|crontab|hosts|sudoers|rc\.local|ld\.so\.preload)|/dev/(?:tcp|udp)/[\w.]+/\d+"
                    rb"|/proc/self/(?:exe|maps|mem|environ|cmdline)|/tmp/[\w.\-]{3,}")
_API = []


def _api_names() -> set:
    if not _API:
        from . import lookups
        raw = json.loads(lookups.NAMES_FILE.read_text(encoding="utf-8"))
        _API.append({n for names in raw["libraries"].values() for n in names if len(n) >= 6})
    return _API[0]


def _known_short(text: bytes) -> bool:
    """Is a short text one that stands for itself: a Windows function name exactly, a file name of a program or library, a web
    address, a known command with its arguments, a well-known path of Linux? Only such texts count when they are short (rx-29)."""
    return bool(_FORMS.fullmatch(text)) or text.isascii() and text.decode() in _api_names()


def _repeats(text: str) -> bool:
    """A short pattern again and again: what a cipher makes of repeated bytes, not a hidden text (rx-29)."""
    t = text.rstrip("\0")
    return len(set(t)) <= 2 or any(len(t) >= 3 * p and t[p:] == t[:-p] for p in range(1, 9))


def _code_keys(code_parts: list, deadline: float) -> tuple:
    """({one-byte key: offset of the code}, [(4-byte key, offset)]): constants of XOR instructions inside a loop (rx-29)."""
    one, four, checks = {}, [], 0
    for offset, code in code_parts:
        for m in _XOR_IMM.finditer(code):
            k = next(g for g in m.groups() if g is not None)[0]
            if k and k != _FLIP and k not in one and checks < MAX_CHECKS:
                checks += 1
                if obfuscation._back_jump(code, m.start(), m.end(), 64, 96):
                    one[k] = offset + m.start()
        for m in _XOR_IMM4.finditer(code):
            k = m[1] or m[2]
            if len(four) < MAX_CODE_KEYS and len(set(k)) > 1 and all(x != k for x, _ in four) and checks < MAX_CHECKS:
                checks += 1
                if obfuscation._back_jump(code, m.start(), m.end(), 64, 96):
                    four.append((k, offset + m.start()))
        if time.monotonic() > deadline:
            break
    return one, four


def _short_names(view: bytes, regions: list, one: dict, many: list, deadline: float) -> list:
    """Short texts under XOR, kept only when they are a known name (_known_short).
    1. The end of the text was encoded too: its neighbours differ as in the text whatever the key is, and the key is the byte after the
       text; one walk finds them for every key. Of low confidence unless the code has an XOR loop with that key.
    2. Keys from the code (one: {key: offset}; many: [(key of several bytes, offset)]): texts whose end was not encoded too (rx-29)."""
    out, seen = [], set()

    def add(at, text, method, key, where, filling=None):
        if filling is not None and not _known_short(text):        # zeros in front of the text became the key byte
            bare = text.lstrip(bytes([filling]))
            at, text = at + len(text) - len(bare), bare
        if at not in seen and _known_short(text):
            seen.add(at)
            out.append({"offset": at, "method": method, "key": key, "key_from": f"the code at offset {where}" if where is not None else "",
                        "iv": "", "iv_from": "", "confidence": "medium" if where is not None else "low", "text": text.decode()})
    room, keyed = SHORT_SCAN, KEYED_SCAN
    for lo, hi in regions:
        part = view[lo:lo + min(hi - lo, room)]
        room -= len(part)
        if len(part) > 5:
            near = _xor_all(part, part[1:])
            for m in _ENDS.finditer(near):
                end = m.start() + 5                                       # where the encoded end stands
                k = part[end]
                if k in (0, _FLIP):
                    continue
                window = part[max(0, end - 64):end].translate(_XOR[k])
                if name := _NAME.search(window):
                    text = name[0]
                    if not _known_short(text.lstrip(bytes([k]))):      # bytes in front that also look like letters: from each capital on
                        text = next((text[i:] for i in range(1, len(text) - 4) if 65 <= text[i] <= 90 or text[i] == 47
                                     if _known_short(text[i:])), text)
                    add(lo + end - len(text), text, f"XOR 0x{k:02X} (a known name)", f"{k:02x}", one.get(k), k)
                if time.monotonic() > deadline:
                    return out
        piece = part[:keyed]
        keyed -= len(piece)
        if piece and (one or many):
            for k in one:
                for m in _RUN.finditer(piece.translate(_KEEP_ZERO[k])):
                    add(lo + m.start(), m[0], f"XOR 0x{k:02X} (a known name)", f"{k:02x}", one[k])
            mask, whole = int.from_bytes(piece.translate(_NONZERO), "big"), int.from_bytes(piece, "big")
            for key, where in many:
                n = len(key)
                for phase in range(n):
                    stream = (key[phase:] + key[:phase]) * (len(piece) // n + 1)
                    plain = whole ^ int.from_bytes(stream[:len(piece)], "big")
                    for done in ((plain & mask).to_bytes(len(piece), "big"), plain.to_bytes(len(piece), "big")):
                        for m in _RUN.finditer(done):
                            first = (phase + m.start()) % n
                            add(lo + m.start(), m[0], f"XOR with a {n}-byte key (a known name)", (key[first:] + key[:first]).hex(), where)
                    if time.monotonic() > deadline:
                        return out
        if room <= 0:
            break
    return out


def _code_aes(view: bytes, regions: list, runs: list, deadline: float) -> list:
    """AES with a key of 16, 24 or 32 bytes that the code writes onto the stack, over islands of random-looking bytes in the parts
    without code; a start value may be written by the code too (rx-29)."""
    # a run of 32 bytes or more may be a key and a start value side by side: its parts of 16 bytes are tried too
    parts = [(r[i:i + 16], at) for at, r in runs if len(r) >= 32 for i in range(0, len(r) - 15, 16)]
    keys = [(r, at) for r, at in dict.fromkeys([(r, at) for at, r in runs if len(r) in (16, 24, 32)] + parts) if len(set(r)) >= 8][:MAX_CODE_KEYS]
    if not keys:
        return []
    ivs = tuple((r, f"the bytes the code at offset {at} writes onto the stack") for r, at in dict.fromkeys(
        [(r, at) for at, r in runs if len(r) == 16] + parts))[:8]
    spans = []
    for lo, hi in regions:
        lo += -lo % 4
        busy = [at for at in range(lo, hi - 15, 4) if len(set(view[at:at + 16])) >= 11 and not _PRINT.issuperset(view[at:at + 16])]
        first = last = None
        for at in [*busy, None]:
            if at is not None and last is not None and at - last <= 16:
                last = at
                continue
            if first is not None and 32 <= last + 16 - first <= CODE_AES_SPAN:
                spans.append((first, last + 16))
            first = last = at
        if time.monotonic() > deadline:
            break
    out = []
    for s, e in spans[:400]:
        for start in dict.fromkeys((s - s % 16, s)):
            near = view[start:e + 16]
            near = near[:len(near) & ~15]
            for key, at in keys:
                if time.monotonic() > deadline:
                    return out
                plain = ciphers.AES(key).decrypt(near)
                for r in (_in_blocks("CBC", plain[:16] + _xor_all(plain[16:], near), plain, view, start, key, start, ivs)
                          + _in_blocks("ECB", plain, plain, view, start, key, start)):
                    out.append({**r, "ways": ("key written onto the stack by the code",) + r["ways"], "key_from": f"the code at offset {at}"})
    return out


# --- all together

def decode(data: bytes, parsed: dict | None, strings_result: dict | None = None) -> dict:
    """{"texts": [{"offset", "method", "key", "iv", "decoded", "confidence", "kinds", ...}], "notes": [...], "raw_keys_tried": n or None}"""
    start = time.monotonic()
    found, view = (strings_result or {}).get("strings", []), data[:MAX_SCAN]
    rows, notes = _layers(found, data, start + TIME_LIMIT * 0.4)
    regions, tried, runs = _regions(data, parsed), None, None
    x86_code = (obfuscation._code(data, parsed) if parsed and parsed.get("ok") and obfuscation.is_x86(data)
                and not (parsed.get("clr") or {}).get("valid") else [])
    if _AES_SIGN.search(view) or ciphers.SBOX[:32] in view or ciphers.INVERSE[:32] in view:
        raw, tried, stopped = _raw(view, regions, start + TIME_LIMIT * 0.7)
        rows += raw
        if stopped:
            notes.append(f"AES: only {tried} places were tried as raw keys")
        if x86_code:
            runs = _stack_runs(x86_code, start + TIME_LIMIT * 0.8)
            stack, places = _pack(runs)
            for r in _raw(stack, [(0, len(stack))], start + TIME_LIMIT * 0.8)[0] if stack else []:
                spot = int(r["key_from"].rsplit(" ", 1)[1])
                at, spot = (max((p, o) for p, o in places if p <= x)[1] for x in (r["offset"], spot))
                rows.append({**r, "offset": at, "ways": ("written onto the stack",) + r["ways"], "key_from": f"the code at offset {spot}"})
            rows += _code_aes(view, regions, runs, start + TIME_LIMIT * 0.8)
    one, many = {}, []
    if x86_code:
        one, many = _code_keys(x86_code, start + TIME_LIMIT * 0.85)
        runs = runs if runs is not None else _stack_runs(x86_code, start + TIME_LIMIT * 0.85)
        many += [(r, at) for at, r in runs if len(r) <= 16 and all(r) and len(set(r)) >= min(len(r), 3)][:8]
    short = _short_names(view, regions, one, many, min(start + TIME_LIMIT, time.monotonic() + SHORT_TIME))
    loose, complete = _unmarked(view, regions, start + TIME_LIMIT)
    if not complete:
        notes.append("XOR without marker words: the time limit was reached; not everything was searched")
    if len(data) > len(view):
        notes.append(f"raw keys and XOR without marker words: only the first {len(view) // 1048576} MiB")
    out, seen = [], []
    rows.sort(key=lambda r: (r["offset"], r.get("lost", 0), len(r["ways"]), not r["sure"], -len(r["text"])))
    for r in rows:
        if _repeats(r["text"]) or any(r["text"] in t and r["offset"] - at < 4096 for at, t in seen):
            continue
        seen.append((r["offset"], r["text"]))
        method = ", then ".join(r["ways"]) + (f" (first {r['lost']} bytes unknown)" if r.get("lost") else "")
        out.append({"offset": r["offset"], "method": method, **{k: r.get(k, "") for k in ("key", "key_from", "iv", "iv_from")},
                    "confidence": "high" if r["sure"] and r.get("key") else "medium", "text": r["text"]})
    out += [x for x in short if not any(x["text"] in t and abs(x["offset"] - at) < 4096 for at, t in seen)]
    out += [{**x, "key_from": "", "iv": "", "iv_from": "", "confidence": "low"} for x in loose if not _repeats(x["text"])]
    if len(out) > MAX_TEXTS:
        notes.append(f"only the first {MAX_TEXTS} texts are kept")
    for x in out[:MAX_TEXTS]:
        text = x.pop("text")
        x["length"], x["kinds"] = len(text), strings.classify(text[:strings.MAX_TEXT])
        x["decoded"] = text if len(text) <= MAX_SHOWN else f"{text[:MAX_SHOWN]} ... [{len(text) - MAX_SHOWN} characters left out]"
    return {"texts": out[:MAX_TEXTS], "raw_keys_tried": tried, "notes": notes}


def indicators(res: dict) -> list:
    return [{"type": kind, "value": v, "source": f"decoded: {x['method']}"} for x in res["texts"] for kind in ("url", "ip", "domain", "email")
            for v in x["kinds"].get(kind, [])]


NOT_CHECKED = [
    "keys that do not stand in the file as text, hex, base64 or (AES only) as raw bytes, and are not written onto the stack by x86 code "
    "with constants nor the constant of an XOR loop: keys calculated by code, taken from the network or typed in; other "
    "ways to make a key from a password than MD5, SHA-1, SHA-256 and the two of openssl",
    "short texts under XOR (under 18 letters): only known names count (Windows function names, file names of programs and libraries, "
    "web addresses, a few commands and paths of Linux); without a key from the code only texts whose end was encoded too, and then of "
    "low confidence; XOR 0x20 (capitals swapped) is not tried; keys of several bytes only from the code, in the first 1 MiB of data",
    "raw encrypted bytes in a program without any sign of AES, or inside more than 4 KiB of packed or encrypted data; raw texts of 16 letters or less; raw bytes under DES and other ciphers (DES only in base64 or hex), or RC4 with a raw key",
    "arrays on the stack that the compiler copies from several places, and arrays in the code of other processors than x86",
    "XOR with a key of several bytes that leaves nearly everything readable (only in base64 or hex such a text is found)",
    "other ciphers (Blowfish, Serpent, Salsa20 ...), and XOR keys over 16 bytes without a marker word",
    "text that is not English, very short text, and whether the program uses any of it; the text was not given to the rules",
]


def findings(res: dict) -> list:
    out = []
    for sure, title in ((True, "Hidden text decoded with a key from the same file or through several layers"), (False, "Possible hidden text, it only looks like language")):
        rows = [x for x in res["texts"] if (x["confidence"] != "low") == sure]
        if not rows:
            continue
        lines = []
        for x in rows[:20]:
            lines.append(f"{x['method']}, at offset {x['offset']}: {x['decoded']}")
            if x["key"] and sure:
                lines.append(f"  key {x['key']} ({x['key_from']})" + (f", start value {x['iv'] or 'unknown'} ({x['iv_from']})" if x["iv_from"] else ""))
            elif x["key"]:
                lines.append(f"  key {x['key']}")
        lines += ["More in the work file."] if len(rows) > 20 else []
        lines += [f"Note: {n}." for n in res["notes"]]
        lines.append("How it was found: keys and texts that stand in the file were tried on each other, also keys that the code writes onto the "
                     "stack or uses in an XOR loop (read from the code); the file was not run. A hit can be chance, the less so "
                     "the longer the text. Ordinary programs hide text too, for example settings and licences.")
        notable = any(set(x["kinds"]) & set(hidden.INTERESTING) for x in rows)
        out.append({"title": f"{title}: {len(rows)}", "detail": "\n".join(lines), "severity": "low" if notable else "info",
                    "confidence": "low" if not sure else "high" if all(x["confidence"] == "high" for x in rows) else "medium",
                    "tags": ["hidden-text", "hidden-text-deep"], "not_checked": NOT_CHECKED + res["notes"]})
    return out
