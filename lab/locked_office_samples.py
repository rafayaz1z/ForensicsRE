"""LAB ONLY (reva-final-10, G71, Ubuntu VM): our own locked Office files and the judge msoffcrypto-tool 6.1.2 (python of ~/ole-venv).
   python3 lab/locked_office_samples.py OUT-FOLDER BOOK.xls BOOK.xlsm
New files are locked by msoffcrypto itself (agile) or by our own writer (standard); old books by our own writer. The judge then opens every file; what it reads must be what we read."""
import hashlib
import io
import os
import random
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import msoffcrypto  # noqa: E402
import olefile  # noqa: E402
from forensicsre.engines import ciphers  # noqa: E402
from forensicsre.engines.document import locked_office as lo  # noqa: E402
from forensicsre.engines.document import ole  # noqa: E402

R = random.Random(71)


def book_with(stream: bytes, lock: bytes, plain) -> bytes:
    """Put FILEPASS after the first BOF, move the sheets, and encrypt each record."""
    first = 4 + struct.unpack_from("<H", stream, 2)[0]
    moved = bytearray(stream[:first] + struct.pack("<HH", 0x2F, len(lock)) + lock + stream[first:])
    p = 0
    while p + 4 <= len(moved):
        kind, size = struct.unpack_from("<HH", moved, p)
        if kind == 0x85 and p < len(stream):
            struct.pack_into("<I", moved, p + 4, struct.unpack_from("<I", moved, p + 4)[0] + 4 + len(lock))
        skip = 4 if kind == 0x85 else 0
        if kind not in lo.PLAIN and size > skip:
            a = p + 4 + skip
            moved[a:p + 4 + size] = plain(a, bytes(moved[a:p + 4 + size]), size)
        p += 4 + size
    return bytes(moved)


def stream_cipher(key):
    def plain(at, data, _size):
        return bytes(c ^ lo._rc4(key((at + i) // 1024), 1024)[(at + i) % 1024] for i, c in enumerate(data))
    cache = {}

    def quick(at, data, _size):
        out = bytearray()
        for i, c in enumerate(data):
            b = (at + i) // 1024
            if b not in cache:
                cache[b] = lo._rc4(key(b), 1024)
            out.append(c ^ cache[b][(at + i) % 1024])
        return bytes(out)
    return quick or plain


def old(kind: str, password: str, stream: bytes) -> bytes:
    salt, word = R.randbytes(16), R.randbytes(16)
    if kind == "xor":
        raw = password.encode("cp1252")[:15]
        key, bits = lo._xor_words(raw)
        pad = lo._xor_array(raw, key)
        return book_with(stream, struct.pack("<HHH", 0, key, bits), lambda at, data, size: bytes((c << 5 | c >> 3) & 255 ^ pad[at + size + i & 15] for i, c in enumerate(data)))
    if kind == "rc4":
        key = lo._old_key(password, salt)
        s = lo._rc4(key(0), 32)
        lock = struct.pack("<HHH", 1, 1, 1) + salt + ciphers.xor(word, s) + ciphers.xor(hashlib.md5(word).digest(), s[16:])
    else:
        bits = int(kind[3:])
        key = lo._api_key(password, salt, bits // 8)
        s = lo._rc4(key(0), 36)
        name = "Microsoft Enhanced Cryptographic Provider v1.0\0".encode("utf-16-le")
        head = struct.pack("<IIIIIIII", 4, 0, 0x6801, 0x8004, bits, 1, 0, 0) + name
        lock = struct.pack("<HHHII", 1, 2, 2, 4, len(head)) + head + struct.pack("<I", 16) + salt + ciphers.xor(word, s) + struct.pack("<I", 20) + ciphers.xor(hashlib.sha1(word).digest(), s[16:])
    return book_with(stream, lock, stream_cipher(key))


def standard(password: str, data: bytes, bits: int) -> tuple:
    salt, word = R.randbytes(16), R.randbytes(16)
    h = hashlib.sha1(lo._spun(password, salt, 50000, "SHA1") + bytes(4)).digest()
    key = b"".join(hashlib.sha1(bytes(a ^ b for a, b in zip(h.ljust(64, b"\0"), bytes([c]) * 64))).digest() for c in (0x36, 0x5C))[:bits // 8]
    c = ciphers.AES(key)
    name = "Microsoft Enhanced RSA and AES Cryptographic Provider\0".encode("utf-16-le")
    head = struct.pack("<IIIIIIII", 0x24, 0, {128: 0x660E, 192: 0x660F, 256: 0x6610}[bits], 0x8004, bits, 0x18, 0, 0) + name
    info = struct.pack("<HHII", 4, 2, 0x24, len(head)) + head + struct.pack("<I", 16) + salt + c.encrypt(word) + struct.pack("<I", 20) + c.encrypt(hashlib.sha1(word).digest().ljust(32, b"\0"))
    return info, struct.pack("<Q", len(data)) + c.encrypt(data + bytes(-len(data) % 16))


def main(out, xls, xlsm):
    out.mkdir(exist_ok=True)
    from document_builders import ole as build_ole
    stream = olefile.OleFileIO(str(xls)).openstream("Workbook").read()
    good = bad = 0
    for kind in ("xor", "rc4", "api40", "api128", "standard128", "standard256", "agile"):
        for i, password in enumerate(("VelvetSweatshop", "Lab-Pass 1")):
            f = out / f"{kind}-{i}.{'xls' if kind[0] in 'xr' or kind[:3] == 'api' else 'xlsm'}"
            if kind == "agile":
                buf = io.BytesIO()
                msoffcrypto.OfficeFile(open(xlsm, "rb")).encrypt(password, buf)
                f.write_bytes(buf.getvalue())
            elif kind[:8] == "standard":
                info, raw = standard(password, xlsm.read_bytes(), int(kind[8:]))
                f.write_bytes(build_ole({"EncryptionInfo": info.ljust(4096, b"\0"), "EncryptedPackage": raw}))
            else:
                f.write_bytes(build_ole({"Workbook": old(kind, password, stream)}))
            judge = msoffcrypto.OfficeFile(open(f, "rb"))
            judge.load_key(password=password)
            buf = io.BytesIO()
            try:
                judge.decrypt(buf)
                theirs = buf.getvalue()
            except Exception as exc:  # noqa: BLE001
                theirs = repr(exc)
            doc = ole.Ole(f.read_bytes())
            parts = {e["path"].lower(): doc.stream(e) for e in doc.entries if not e["is_storage"]}
            if "workbook" in parts:
                ours = lo.workbook(parts["workbook"], [password])
                want = stream if isinstance(theirs, str) else olefile.OleFileIO(theirs).openstream("Workbook").read()
                a, b = plain_records(ours["data"]), plain_records(want)
                ok = a == b
            else:
                ours = lo.package(parts["encryptioninfo"], parts["encryptedpackage"], [password])
                ok = ours["data"] == theirs == xlsm.read_bytes()
            good, bad = good + ok, bad + (not ok)
            print("OK " if ok else "BAD", f.name, ours["how"], "|", ours["lock"], "" if ok else str(theirs)[:200])
    print("same as msoffcrypto:", good, "different:", bad)


def plain_records(s: bytes) -> list:
    """All records but the lock (the judge blanks it, we rename it)."""
    out, p = [], 0
    while p + 4 <= len(s):
        kind, size = struct.unpack_from("<HH", s, p)
        if kind not in (0, 0x2F, 0xFFFF):
            out.append((p, kind, s[p + 4:p + 4 + size]))
        p += 4 + size
    return out


if __name__ == "__main__":
    os.umask(0o077)
    main(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))
