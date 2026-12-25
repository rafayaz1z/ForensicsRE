"""Hand-built picture files for the Stage 2 tests, written from scratch (no image library).

jpeg(...)   a small JPEG: SOI, APP0 JFIF, optional APP1 Exif / XMP / APP11 JUMBF, COM, DQT, SOF0 or SOF2, DHT, SOS
            with fake entropy-coded bytes (including FF 00 and restart markers), EOI, optional appended bytes.
tiff(...)   a TIFF/EXIF block in either byte order with IFD0, EXIF, GPS, IFD1 and a thumbnail; options for an IFD
            loop, a huge entry count and a value pointing outside the block.
png(...)    a PNG: IHDR, optional text chunks (tEXt, zTXt, iTXt), tIME, eXIf, IDAT, IEND; options for a bad CRC,
            a huge claimed length, chunk order problems and appended bytes.
gif(), bmp(), webp()  small valid files with options for comments, XMP and appended bytes.
No pixel data is meaningful: the parsers never decode pixels.
"""
import struct
import zlib

# The standard IJG luminance table (JPEG Annex K), in zig-zag order as stored in DQT.
IJG_LUMA = [16, 11, 12, 14, 12, 10, 16, 14, 13, 14, 18, 17, 16, 19, 24, 40, 26, 24, 22, 22, 24, 49, 35, 37, 29, 40,
            58, 51, 61, 60, 57, 51, 56, 55, 64, 72, 92, 78, 64, 68, 87, 69, 55, 56, 80, 109, 81, 87, 95, 98, 103, 104,
            103, 62, 77, 113, 121, 112, 100, 120, 92, 101, 103, 99]


def _val(typ, values, e):
    if typ == 2:
        raw = values.encode("utf-8") + b"\x00"
        return raw, len(raw)
    if typ in (1, 7):
        raw = bytes(values)
        return raw, len(raw)
    if typ == 3:
        return struct.pack(f"{e}{len(values)}H", *values), len(values)
    if typ == 4:
        return struct.pack(f"{e}{len(values)}I", *values), len(values)
    if typ == 5:
        flat = [x for pair in values for x in pair]
        return struct.pack(f"{e}{len(flat)}I", *flat), len(values)
    raise ValueError(typ)


def _ifd(entries, start, next_off, e, count_override=None):
    """Bytes of one IFD at offset `start`, values after it."""
    n = len(entries)
    area = start + 2 + 12 * n + 4
    head, tail = struct.pack(f"{e}H", count_override if count_override is not None else n), b""
    for tag, typ, values, *rest in sorted(entries, key=lambda x: x[0]):
        raw, count = _val(typ, values, e)
        if rest:
            count = rest[0]                       # forced count (hostile)
        if len(raw) <= 4 and not rest:
            head += struct.pack(f"{e}HHI", tag, typ, count) + raw.ljust(4, b"\x00")
        else:
            off = area + len(tail) if not (rest and len(rest) > 1) else rest[1]
            head += struct.pack(f"{e}HHII", tag, typ, count, off)
            tail += raw + (b"\x00" if len(raw) % 2 else b"")
    return head + struct.pack(f"{e}I", next_off) + tail


def _size(entries):
    total = 2 + 12 * len(entries) + 4
    for _tag, typ, values, *rest in entries:
        raw, _ = _val(typ, values, "<")
        if len(raw) > 4 or rest:
            total += len(raw) + (len(raw) % 2)
    return total


def tiff(order="II", ifd0=None, exif=None, gps=None, ifd1=None, thumbnail=None, loop=None, huge_count=False,
         outside_value=False):
    """A TIFF/EXIF block. Entries are (tag, type, values). loop: "ifd1_next" (IFD1 points back to IFD0) or
    "interop_to_ifd0" (an Interop pointer in EXIF points to IFD0)."""
    e = "<" if order == "II" else ">"
    ifd0 = list(ifd0 if ifd0 is not None else [(0x010F, 2, "TestMake"), (0x0110, 2, "TestModel 1"),
                                                (0x0132, 2, "2026:12:01 10:00:00")])
    if outside_value:
        ifd0.append((0x010E, 2, "x" * 10, 5000, 0x7FFFFFF0))
    exif = list(exif) if exif is not None else None
    gps = list(gps) if gps is not None else None
    ifd1 = list(ifd1) if (ifd1 is not None or thumbnail is not None) else None
    if ifd1 is not None and thumbnail is not None:
        ifd1 += [(0x0201, 4, [0]), (0x0202, 4, [len(thumbnail)])]
    if exif is not None:
        ifd0.append((0x8769, 4, [0]))
        if loop == "interop_to_ifd0":
            exif.append((0xA005, 4, [8]))
    if gps is not None:
        ifd0.append((0x8825, 4, [0]))
    off0 = 8
    off_exif = off0 + _size(ifd0)
    off_gps = off_exif + (_size(exif) if exif is not None else 0)
    off_ifd1 = off_gps + (_size(gps) if gps is not None else 0)
    off_thumb = off_ifd1 + (_size(ifd1) if ifd1 is not None else 0)

    def fix(entries, tag, value):
        return [(t, ty, [value] if t == tag else v, *r) for t, ty, v, *r in entries]
    if exif is not None:
        ifd0 = fix(ifd0, 0x8769, off_exif)
    if gps is not None:
        ifd0 = fix(ifd0, 0x8825, off_gps)
    if ifd1 is not None and thumbnail is not None:
        ifd1 = fix(ifd1, 0x0201, off_thumb)
    out = (b"II*\x00" if order == "II" else b"MM\x00*") + struct.pack(f"{e}I", off0)
    out += _ifd(ifd0, off0, off_ifd1 if ifd1 is not None else 0, e, 65535 if huge_count else None)
    if exif is not None:
        out += _ifd(exif, off_exif, 0, e)
    if gps is not None:
        out += _ifd(gps, off_gps, 0, e)
    if ifd1 is not None:
        out += _ifd(ifd1, off_ifd1, off0 if loop == "ifd1_next" else 0, e)
    if thumbnail is not None:
        out += thumbnail
    return out


def segment(marker, payload):
    return bytes([0xFF, marker]) + struct.pack(">H", len(payload) + 2) + payload


def jpeg(width=64, height=48, exif=None, xmp=None, comment=b"hand-built test picture", progressive=False,
         appended=b"", dqt=None, jumbf=None, extra_segments=(), second_exif=None):
    """A small JPEG. exif: a TIFF block (from tiff()); xmp: XMP text; jumbf: bytes for APP11."""
    out = b"\xff\xd8"
    out += segment(0xE0, b"JFIF\x00\x01\x01\x00\x00\x48\x00\x48\x00\x00")
    if exif is not None:
        out += segment(0xE1, b"Exif\x00\x00" + exif)
    if second_exif is not None:
        out += segment(0xE1, b"Exif\x00\x00" + second_exif)
    if xmp is not None:
        out += segment(0xE1, b"http://ns.adobe.com/xap/1.0/\x00" + xmp.encode("utf-8"))
    if jumbf is not None:
        out += segment(0xEB, jumbf)
    for m, p in extra_segments:
        out += segment(m, p)
    if comment is not None:
        out += segment(0xFE, comment)
    table = dqt if dqt is not None else IJG_LUMA
    out += segment(0xDB, b"\x00" + bytes(table))
    out += segment(0xC2 if progressive else 0xC0, struct.pack(">BHHB", 8, height, width, 3)
                   + b"\x01\x22\x00\x02\x11\x00\x03\x11\x00")
    out += segment(0xC4, b"\x00" + bytes(16) + b"")
    out += segment(0xDD, struct.pack(">H", 4))
    out += segment(0xDA, b"\x03\x01\x00\x02\x11\x03\x11\x00\x3f\x00")
    out += b"\x12\x34\xff\x00\x56\xff\xd0\x78\x9a\xff\xd1\xbc" * 4
    out += b"\xff\xd9"
    return out + appended


def chunk(ctype, body, bad_crc=False, length=None):
    crc = zlib.crc32(ctype + body) & 0xFFFFFFFF
    if bad_crc:
        crc ^= 0xFFFFFFFF
    return struct.pack(">I", len(body) if length is None else length) + ctype + body + struct.pack(">I", crc)


def png(width=32, height=16, texts=(), ztexts=(), itexts=(), exif=None, time=None, appended=b"", bad_crc=False,
        plte_after_idat=False, extra=()):
    out = b"\x89PNG\r\n\x1a\n"
    out += chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    for k, v in texts:
        out += chunk(b"tEXt", k.encode("latin-1") + b"\x00" + v.encode("latin-1"))
    for k, v in ztexts:
        out += chunk(b"zTXt", k.encode("latin-1") + b"\x00\x00" + zlib.compress(v.encode("latin-1")))
    for k, v in itexts:
        out += chunk(b"iTXt", k.encode("latin-1") + b"\x00\x00\x00en\x00\x00" + v.encode("utf-8"))
    if time is not None:
        out += chunk(b"tIME", struct.pack(">HBBBBB", *time))
    if exif is not None:
        out += chunk(b"eXIf", exif)
    for ctype, body in extra:
        out += chunk(ctype, body)
    out += chunk(b"IDAT", zlib.compress(b"\x00" * (width * 3 + 1) * height), bad_crc=bad_crc)
    if plte_after_idat:
        out += chunk(b"PLTE", b"\x00\x00\x00" * 4)
    out += chunk(b"IEND", b"")
    return out + appended


def gif(comment=None, appended=b"", xmp=None):
    out = b"GIF89a" + struct.pack("<HH", 10, 8) + b"\x80\x00\x00" + b"\x00\x00\x00\xff\xff\xff"
    if comment is not None:
        out += b"\x21\xfe" + bytes([len(comment)]) + comment + b"\x00"
    if xmp is not None:
        body = b"XMP DataXMP" + xmp.encode("utf-8")
        out += b"\x21\xff" + b"".join(bytes([len(body[i:i + 255])]) + body[i:i + 255]
                                      for i in range(0, len(body), 255)) + b"\x00"
    out += b"\x2c" + struct.pack("<HHHH", 0, 0, 10, 8) + b"\x00" + b"\x02\x02\x44\x01\x00"
    return out + b"\x3b" + appended


def bmp(width=4, height=2, appended=b""):
    row = (width * 3 + 3) // 4 * 4
    pixels = b"\x00" * row * height
    size = 14 + 40 + len(pixels)
    out = b"BM" + struct.pack("<IHHI", size, 0, 0, 54)
    out += struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(pixels), 2835, 2835, 0, 0)
    return out + pixels + appended


def webp(width=20, height=10, exif=None, xmp=None, appended=b""):
    vp8x = bytes([0x08 if exif is None else 0x0C]) + b"\x00\x00\x00" + (width - 1).to_bytes(3, "little") \
        + (height - 1).to_bytes(3, "little")
    chunks = [(b"VP8X", vp8x), (b"VP8L", b"\x2f" + (((height - 1) << 14) | (width - 1)).to_bytes(4, "little"))]
    if exif is not None:
        chunks.append((b"EXIF", exif))
    if xmp is not None:
        chunks.append((b"XMP ", xmp.encode("utf-8")))
    body = b"WEBP" + b"".join(c + struct.pack("<I", len(b)) + b + (b"\x00" if len(b) % 2 else b"")
                              for c, b in chunks)
    return b"RIFF" + struct.pack("<I", len(body)) + body + appended


EXIF_FULL = dict(
    ifd0=[(0x010F, 2, "TestMake"), (0x0110, 2, "TestModel 1"), (0x0131, 2, "TestCam Firmware 1.0"),
          (0x0132, 2, "2026:12:01 10:00:00")],
    exif=[(0x9003, 2, "2026:12:01 09:59:58"), (0x9004, 2, "2026:12:01 09:59:58"), (0x9011, 2, "+05:00"),
          (0xA002, 4, [64]), (0xA003, 4, [48])],
    gps=[(0, 1, [2, 3, 0, 0]), (1, 2, "N"), (2, 5, [(31, 1), (30, 1), (0, 1)]), (3, 2, "E"),
         (4, 5, [(74, 1), (21, 1), (0, 1)])],
    ifd1=[])
