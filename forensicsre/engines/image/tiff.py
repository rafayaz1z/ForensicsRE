"""TIFF / EXIF IFD parser (Stage 2a): our own reader for EXIF blocks in JPEG, PNG and WebP, and for TIFF files.

Analogy: a table of contents where every line says "tag, type, how many, and where the value is". We follow only
pointers that stay inside the block, never read an IFD twice (a loop is reported, not followed), and stop at fixed
limits for entries, IFDs and depth. Both byte orders ("II" little-endian, "MM" big-endian). Values are decoded by
type (bytes, text, shorts, longs, rationals, signed values, floats); long values are cut and marked.
Never raises: damaged data becomes warnings and incomplete steps. Standard library only.
"""
from __future__ import annotations

import struct

from .common import Budget, Damaged, need, u16, u32

MAX_ENTRIES = 1000        # entries read from one IFD
MAX_IFDS = 64             # IFDs read from one block
MAX_DEPTH = 4             # sub-IFD depth (IFD0 -> EXIF -> Interop is depth 2)
MAX_TOTAL_ENTRIES = 10_000
MAX_VALUES = 4096         # values decoded from one entry
MAX_STRING = 64 * 1024    # characters kept from one text value

TYPES = {1: (1, "BYTE"), 2: (1, "ASCII"), 3: (2, "SHORT"), 4: (4, "LONG"), 5: (8, "RATIONAL"), 6: (1, "SBYTE"),
         7: (1, "UNDEFINED"), 8: (2, "SSHORT"), 9: (4, "SLONG"), 10: (8, "SRATIONAL"), 11: (4, "FLOAT"),
         12: (8, "DOUBLE"), 13: (4, "IFD")}
TAGS = {0x000B: "ProcessingSoftware", 0x00FE: "NewSubfileType", 0x0100: "ImageWidth", 0x0101: "ImageLength",
        0x0102: "BitsPerSample", 0x0103: "Compression", 0x0106: "PhotometricInterpretation",
        0x010E: "ImageDescription", 0x010F: "Make", 0x0110: "Model", 0x0111: "StripOffsets", 0x0112: "Orientation",
        0x0115: "SamplesPerPixel", 0x0116: "RowsPerStrip", 0x0117: "StripByteCounts", 0x011A: "XResolution",
        0x011B: "YResolution", 0x0128: "ResolutionUnit", 0x0131: "Software", 0x0132: "DateTime", 0x013B: "Artist",
        0x013C: "HostComputer", 0x0201: "JPEGInterchangeFormat", 0x0202: "JPEGInterchangeFormatLength",
        0x0213: "YCbCrPositioning", 0x02BC: "XMLPacket", 0x8298: "Copyright", 0x829A: "ExposureTime",
        0x829D: "FNumber", 0x8769: "ExifIFD", 0x8825: "GPSIFD", 0x8827: "ISOSpeedRatings", 0x9000: "ExifVersion",
        0x9003: "DateTimeOriginal", 0x9004: "DateTimeDigitized", 0x9010: "OffsetTime",
        0x9011: "OffsetTimeOriginal", 0x9012: "OffsetTimeDigitized", 0x9286: "UserComment", 0x927C: "MakerNote",
        0x9290: "SubSecTime", 0x9291: "SubSecTimeOriginal", 0x9292: "SubSecTimeDigitized", 0xA001: "ColorSpace",
        0xA002: "PixelXDimension", 0xA003: "PixelYDimension", 0xA005: "InteropIFD", 0xA420: "ImageUniqueID",
        0xA430: "CameraOwnerName", 0xA431: "BodySerialNumber", 0xA433: "LensMake", 0xA434: "LensModel",
        0x0001: "InteropIndex"}
GPS_TAGS = {0: "GPSVersionID", 1: "GPSLatitudeRef", 2: "GPSLatitude", 3: "GPSLongitudeRef", 4: "GPSLongitude",
            5: "GPSAltitudeRef", 6: "GPSAltitude", 7: "GPSTimeStamp", 8: "GPSSatellites", 18: "GPSMapDatum",
            27: "GPSProcessingMethod", 29: "GPSDateStamp"}
SUB_IFDS = {0x8769: "EXIF", 0x8825: "GPS", 0xA005: "Interop"}


def is_tiff(data: bytes) -> bool:
    return data[:4] in (b"II*\x00", b"MM\x00*")


def _decode(raw: bytes, typ: int, count: int, e: str, tag_name: str):
    """(value, truncated). Text for ASCII, a list for numbers, a short hex view for bytes."""
    if typ == 2:
        s = raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        return s[:MAX_STRING], len(s) > MAX_STRING
    if typ in (1, 7, 6):
        if tag_name == "UserComment" and len(raw) >= 8:
            code, body = raw[:8], raw[8:]
            enc = "utf-16-be" if code.startswith(b"UNICODE") and e == ">" else \
                "utf-16-le" if code.startswith(b"UNICODE") else "latin-1" if code.startswith(b"ASCII") else None
            if enc:
                s = body.decode(enc, errors="replace").rstrip("\x00 ")
                return s[:MAX_STRING], len(s) > MAX_STRING
        if tag_name in ("ExifVersion", "InteropIndex") or (typ == 7 and len(raw) <= 8 and all(32 <= b < 127
                                                                                             for b in raw)):
            return raw.decode("latin-1"), False
        if typ == 6:
            vals = list(struct.unpack(f"{min(count, MAX_VALUES)}b", raw[:min(count, MAX_VALUES)]))
            return vals, count > MAX_VALUES
        if tag_name == "GPSVersionID" or (typ == 1 and count <= 16):
            return list(raw[:MAX_VALUES]), count > MAX_VALUES
        return {"bytes": count, "hex_start": raw[:32].hex()}, False
    n = min(count, MAX_VALUES)
    if typ in (3, 8):
        return list(struct.unpack(f"{e}{n}{'H' if typ == 3 else 'h'}", raw[:2 * n])), count > n
    if typ in (4, 9, 13):
        return list(struct.unpack(f"{e}{n}{'I' if typ in (4, 13) else 'i'}", raw[:4 * n])), count > n
    if typ in (5, 10):
        nums = struct.unpack(f"{e}{2 * n}{'I' if typ == 5 else 'i'}", raw[:8 * n])
        return [[nums[i], nums[i + 1]] for i in range(0, len(nums), 2)], count > n
    if typ == 11:
        return [round(v, 6) for v in struct.unpack(f"{e}{n}f", raw[:4 * n])], count > n
    if typ == 12:
        return list(struct.unpack(f"{e}{n}d", raw[:8 * n])), count > n
    return None, False


def parse(data: bytes, budget: Budget | None = None, origin: str = "EXIF") -> dict:
    """Read a TIFF block (starts with II*\\0 or MM\\0*). Returns {"ok", "byte_order", "ifds", "tags", "thumbnail",
    "warnings", "incomplete_steps", "origin"}; "tags" maps "IFD.TagName" to the decoded value (first copy)."""
    budget = budget or Budget()
    res = {"ok": False, "origin": origin, "byte_order": None, "ifds": {}, "tags": {}, "thumbnail": None,
           "warnings": [], "incomplete_steps": [], "size": len(data)}
    if len(data) < 8:
        res["warnings"].append("TIFF block shorter than its 8-byte header")
        res["incomplete_steps"].append({"step": f"{origin} header", "reason": "damaged data (too short)"})
        return res
    if data[:2] == b"II":
        e = "<"
    elif data[:2] == b"MM":
        e = ">"
    else:
        res["warnings"].append("not a TIFF byte-order mark (II or MM)")
        res["incomplete_steps"].append({"step": f"{origin} header", "reason": "damaged data (no byte order)"})
        return res
    res["byte_order"] = "little-endian (II)" if e == "<" else "big-endian (MM)"
    magic = u16(data, 2, e)
    if magic == 43:
        res["warnings"].append("BigTIFF (64-bit offsets) is not read yet")
        res["incomplete_steps"].append({"step": f"{origin} BigTIFF", "reason": "not supported"})
        return res
    if magic != 42:
        res["warnings"].append(f"TIFF magic number is {magic}, not 42")
        res["incomplete_steps"].append({"step": f"{origin} header", "reason": "damaged data (magic)"})
        return res
    visited = set()
    total = [0]
    queue = [("IFD0", u32(data, 4, e), 0)]
    ifd_count = 0
    while queue:
        name, off, depth = queue.pop(0)
        if budget.expired():
            res["incomplete_steps"].append({"step": f"{origin} {name}", "reason": "time limit"})
            for rest in queue:
                res["incomplete_steps"].append({"step": f"{origin} {rest[0]}", "reason": "time limit"})
            break
        if off == 0:
            continue
        if off in visited:
            res["warnings"].append(f"IFD loop: {name} points to offset {off}, which was already read (not followed)")
            continue
        if ifd_count >= MAX_IFDS:
            res["warnings"].append(f"more than {MAX_IFDS} IFDs; the rest were not read")
            res["incomplete_steps"].append({"step": f"{origin} {name}", "reason": "IFD limit"})
            break
        if depth > MAX_DEPTH:
            res["warnings"].append(f"{name} is nested deeper than {MAX_DEPTH} levels; not read")
            res["incomplete_steps"].append({"step": f"{origin} {name}", "reason": "depth limit"})
            continue
        visited.add(off)
        ifd_count += 1
        try:
            entries, nxt, complete = _read_ifd(data, off, e, name, res, budget, total)
        except Damaged as exc:
            res["warnings"].append(f"{name} at offset {off} could not be read: {exc}")
            res["incomplete_steps"].append({"step": f"{origin} {name}", "reason": "damaged data (outside the block)"})
            continue
        res["ifds"][name] = {"offset": off, "entries": entries, "complete": complete}
        for ent in entries:
            if ent["tag_id"] in SUB_IFDS and isinstance(ent["value"], list) and ent["value"]:
                sub = SUB_IFDS[ent["tag_id"]]
                if sub in res["ifds"] or any(q[0] == sub for q in queue):
                    res["warnings"].append(f"a second pointer to the {sub} IFD was ignored")
                else:
                    queue.append((sub, ent["value"][0], depth + 1))
        if nxt:
            if name == "IFD0":
                queue.append(("IFD1", nxt, depth))
            elif name.startswith("IFD") and name[3:].isdigit():
                queue.append((f"IFD{int(name[3:]) + 1}", nxt, depth))
    res["ok"] = "IFD0" in res["ifds"]
    _thumbnail(data, e, res)
    return res


def _read_ifd(data, off, e, name, res, budget, total):
    count = u16(data, off, e)
    complete = True
    if count > MAX_ENTRIES:
        res["warnings"].append(f"{name} declares {count} entries; only the first {MAX_ENTRIES} were read")
        complete = False
    fits = (len(data) - off - 2) // 12
    n = min(count, MAX_ENTRIES)
    if n > fits:
        res["warnings"].append(f"{name} declares {count} entries but only {max(fits, 0)} fit in the block")
        n, complete = max(fits, 0), False
    names = GPS_TAGS if name == "GPS" else TAGS
    entries = []
    for i in range(n):
        if i % 64 == 0:
            budget.check()
        if total[0] >= MAX_TOTAL_ENTRIES:
            res["warnings"].append(f"more than {MAX_TOTAL_ENTRIES} entries in all; the rest were not read")
            complete = False
            break
        total[0] += 1
        p = off + 2 + 12 * i
        tag, typ, cnt = u16(data, p, e), u16(data, p + 2, e), u32(data, p + 4, e)
        tag_name = names.get(tag, f"0x{tag:04X}")
        ent = {"tag_id": tag, "tag": tag_name, "type": TYPES.get(typ, (0, f"unknown {typ}"))[1], "count": cnt,
               "value": None, "truncated": False}
        entries.append(ent)
        if typ not in TYPES:
            ent["note"] = "unknown type; value not read"
            continue
        size = TYPES[typ][0] * cnt
        if size <= 4:
            raw = data[p + 8:p + 8 + size]
        else:
            voff = u32(data, p + 8, e)
            if voff + size > len(data):
                ent["note"] = f"value of {size} bytes at offset {voff} is outside the block; not read"
                res["warnings"].append(f"{name}.{tag_name}: value outside the block (claims {size} bytes)")
                continue
            keep = min(size, TYPES[typ][0] * MAX_VALUES if typ != 2 else MAX_STRING * 4)
            raw = data[voff:voff + keep]
            ent["truncated"] = keep < size
            if typ != 2:
                cnt = min(cnt, MAX_VALUES)
        ent["value"], cut = _decode(raw, typ, cnt, e, tag_name)
        ent["truncated"] = ent["truncated"] or cut
        key = f"{name}.{tag_name}"
        if key in res["tags"]:
            res["warnings"].append(f"{key} appears more than once; the first value is used")
        else:
            res["tags"][key] = ent["value"]
    try:
        nxt = u32(data, off + 2 + 12 * min(count, MAX_ENTRIES), e) if complete else 0
    except Damaged:
        nxt = 0
    return entries, nxt, complete


def _thumbnail(data, e, res):
    t = res["tags"]
    off, length = t.get("IFD1.JPEGInterchangeFormat"), t.get("IFD1.JPEGInterchangeFormatLength")
    if not (isinstance(off, list) and isinstance(length, list) and off and length):
        return
    o, n = off[0], length[0]
    if n == 0 or o + n > len(data):
        res["warnings"].append(f"thumbnail at offset {o} with {n} bytes is outside the block")
        res["thumbnail"] = {"offset": o, "length": n, "inside": False}
        return
    res["thumbnail"] = {"offset": o, "length": n, "inside": True, "starts_like_jpeg": data[o:o + 2] == b"\xff\xd8"}


def thumbnail_bytes(block: bytes, res: dict):
    t = res.get("thumbnail")
    if not t or not t.get("inside"):
        return None
    return need(block, t["offset"], t["length"])


def rational(v):
    """A rational [num, den] as a float, or None (den 0 or not a rational)."""
    try:
        num, den = v
        return None if den == 0 else num / den
    except (TypeError, ValueError):
        return None


def gps_degrees(values, ref):
    """Degrees from three rationals and N/S/E/W, or None."""
    try:
        d, m, s = (rational(x) for x in values[:3])
        if None in (d, m, s):
            return None
        deg = d + m / 60 + s / 3600
        return round(-deg if str(ref).upper().startswith(("S", "W")) else deg, 6)
    except (TypeError, ValueError):
        return None


__all__ = ["parse", "is_tiff", "rational", "gps_degrees", "thumbnail_bytes", "Damaged"]
