"""Small archives written byte by byte for the tests (gap G8, re-09). Real ones: lab/archive_samples.sh, lab/oracle_archives.py."""
import bz2
import lzma
import struct
import zlib

LZMA1 = {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16}
LZMA2 = {"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}


def number(n):
    for i in range(8):
        if n < 1 << (7 * (i + 1)):
            return bytes([(0xFF00 >> i & 0xFF) | n >> (8 * i)]) + (n & (1 << 8 * i) - 1).to_bytes(i, "little")
    return b"\xff" + n.to_bytes(8, "little")


def raw(data, *filters):
    return lzma.compress(data, lzma.FORMAT_RAW, filters=list(filters))


def deflate(data):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


# name: (coder bytes in the folder, packer)
METHODS = {
    "copy": (b"\x01\x01\x00", lambda d: d),
    "lzma": (b"\x01\x23\x03\x01\x01\x05" + bytes([93]) + struct.pack("<I", 1 << 16), lambda d: raw(d, LZMA1)),
    "lzma2": (b"\x01\x21\x21\x01\x08", lambda d: raw(d, LZMA2)),
    "deflate": (b"\x01\x03\x04\x01\x08", deflate),
    "bzip2": (b"\x01\x03\x04\x02\x02", bz2.compress),
    "bcj": (b"\x02\x04\x03\x03\x01\x03\x21\x21\x01\x08\x00\x01", lambda d: raw(d, {"id": lzma.FILTER_X86}, LZMA2)),
    "delta": (b"\x02\x21\x03\x01\x03\x21\x21\x01\x08\x00\x01", lambda d: raw(d, {"id": lzma.FILTER_DELTA, "dist": 4}, LZMA2)),
    "ppmd": (b"\x01\x03\x03\x04\x01", lambda d: d),
    "aes": (b"\x01\x04\x06\xf1\x07\x01", lambda d: d),
}


def signed(body, head):
    start = struct.pack("<QQI", len(body), len(head), zlib.crc32(head))
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start + body + head


def streams(pos, packed, coder, sizes, crc, files=None):
    out = b"\x06" + number(pos) + b"\x01\x09" + number(packed) + b"\x00\x07\x0b\x01\x00" + coder + b"\x0c" + b"".join(map(number, sizes))
    out += b"\x0a\x01" + struct.pack("<I", crc) + b"\x00"
    if files is not None:
        out += b"\x08\x0d" + number(len(files))
        if len(files) > 1:
            out += b"\x09" + b"".join(number(len(f)) for f in files[:-1]) + b"\x0a\x01" + b"".join(struct.pack("<I", zlib.crc32(f)) for f in files)
        out += b"\x00"
    return out + b"\x00"


def seven(files, method="lzma2", packed_head=None):
    """files: {name: bytes}; all in one solid block. packed_head: method of the table of contents, when it is packed too."""
    coder, pack = METHODS[method]
    full = [v for v in files.values() if v]
    data = b"".join(full)
    body = pack(data)
    outs = coder[0]
    head = b"\x01\x04" + streams(0, len(body), coder, [len(data)] * outs, zlib.crc32(data), full)
    names = b"\x00" + b"".join(n.encode("utf-16-le") + b"\0\0" for n in files)
    empty = [not v for v in files.values()]
    head += b"\x05" + number(len(files))
    if any(empty):
        bits = sum(0x80 >> i for i, e in enumerate(empty) if e)                       # at most 8 files
        head += b"\x0e\x01" + bytes([bits]) + b"\x0f\x01\xff"
    head += b"\x11" + number(len(names)) + names + b"\x00\x00"
    if packed_head:
        coder2, pack2 = METHODS[packed_head]
        small = pack2(head)
        head2 = b"\x17" + streams(len(body), len(small), coder2, [len(head)] * coder2[0], zlib.crc32(head))
        return signed(body + small, head2)
    return signed(body, head)


def vint(n):
    out = bytearray()
    while n > 127:
        out.append(n & 127 | 128)
        n >>= 7
    return bytes(out + bytes([n]))


def _block5(kind, flags, body, extra=b"", data=b""):
    fields = vint(kind) + vint(flags) + (vint(len(extra)) if flags & 1 else b"") + (vint(len(data)) if flags & 2 else b"") + body + extra
    sized = vint(len(fields)) + fields
    return struct.pack("<I", zlib.crc32(sized)) + sized + data


def rar5(files, method=0, encrypted=False, head_encrypted=False):
    out = b"Rar!\x1a\x07\x01\x00"
    if head_encrypted:
        return out + _block5(4, 0, vint(0) + vint(0) + b"\x0f" + bytes(16))
    out += _block5(1, 0, vint(0))
    for name, data in files.items():
        raw_name = name.encode()
        body = vint(4) + vint(len(data)) + vint(0x20) + struct.pack("<I", zlib.crc32(data)) + vint(method << 7) + vint(1) + vint(len(raw_name)) + raw_name
        record = vint(1) + vint(0) + vint(2) + bytes(33) if encrypted else b""
        out += _block5(2, 3 if encrypted else 2, body, vint(len(record)) + record if encrypted else b"", data)
    return out + _block5(5, 0, vint(0))
