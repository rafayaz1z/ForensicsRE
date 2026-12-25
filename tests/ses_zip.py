"""Makes ZIP archives with PKWARE's strong encryption (APPNOTE.TXT chapter 7) for the tests: a password, every cipher of the list.
The ciphers can be given from outside (lab/oracle_ses.py gives OpenSSL's), so that the maker does not lean on the code it tests."""
import hashlib
import struct
import zlib

ALGORITHMS = {"DES": (0x6601, 56, 8, 8), "3DES-168": (0x6603, 168, 24, 8), "3DES-112": (0x6609, 112, 16, 8), "RC2-40": (0x6702, 40, 5, 8), "RC2-64": (0x6702, 64, 8, 8), "RC2-128": (0x6702, 128, 16, 8),
              "RC4-40": (0x6801, 40, 5, 1), "RC4-128": (0x6801, 128, 16, 1), "AES-128": (0x660E, 128, 16, 16), "AES-192": (0x660F, 192, 24, 16), "AES-256": (0x6610, 256, 32, 16)}


def derive(digest: bytes) -> bytes:
    return b"".join(hashlib.sha1(bytes(x ^ pad for x in digest.ljust(64, b"\0"))).digest() for pad in (0x36, 0x5C))


def fill(data: bytes, size: int) -> bytes:
    n = size - len(data) % size
    return data if size == 1 else data + bytes([n]) * n


def locked(data: bytes, name: str, password: bytes, encrypt, noise: bytes, triple: bool = False) -> bytes:
    """The encrypted bytes of one file, with the header in front. encrypt(name of the cipher, key, iv, bytes) -> bytes, no filling added."""
    number, bits, length, size = ALGORITHMS[name]
    iv, random = noise[:max(size, 8)] if size > 1 else noise[:8], noise[16:32]
    first = derive(hashlib.sha1(password).digest())
    lock, long, step = ("3DES-168", 24, 8) if triple else (name, length, size)
    hidden = encrypt(lock, first[:long], iv[:step] if step > 1 else b"", fill(random, step))
    key = derive(hashlib.sha1(iv + random).digest())[:length]
    check = noise[32:32 + 16]
    check = check[:len(check) - 4] if size > 1 else check[:12]
    check += struct.pack("<I", zlib.crc32(check))
    both = encrypt(name, key, iv[:size] if size > 1 else b"", check + fill(data, size))              # one chain through the check data and the file
    body = struct.pack("<HHHHH", 3, number, bits, 1 | (0x4000 if triple else 0), len(hidden)) + hidden + struct.pack("<IH", 0, len(check)) + both[:len(check)]
    return struct.pack("<H", len(iv)) + iv + struct.pack("<I", len(body)) + body + both[len(check):]


def archive(files: list, name: str, password: bytes, encrypt, noise: bytes, triple: bool = False) -> bytes:
    """files: (name, bytes, packed?)"""
    out, table = b"", b""
    for title, plain, packed in files:
        data = plain
        if packed:
            c = zlib.compressobj(9, zlib.DEFLATED, -15)
            data = c.compress(plain) + c.flush()
        raw = locked(data, name, password, encrypt, noise, triple)
        n = title.encode()
        note = struct.pack("<HHHHHH", 0x0017, 8, 2, *ALGORITHMS[name][:2], 1)
        head = struct.pack("<HHHHHIIIHH", 51, 0x41, 8 if packed else 0, 0x6000, 0x5A21, zlib.crc32(plain), len(raw), len(plain), len(n), len(note))
        table += b"PK\1\2" + struct.pack("<H", 51) + head + struct.pack("<HHHII", 0, 0, 0, 0, len(out)) + n + note
        out += b"PK\3\4" + head + n + note + raw
    return out + table + b"PK\5\6" + struct.pack("<HHHHIIH", 0, 0, len(files), len(files), len(table), len(out), 0)
