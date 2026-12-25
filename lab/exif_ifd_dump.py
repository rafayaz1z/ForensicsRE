"""Lab only: raw bytes of the IFD0 entries Make (0x010F), Model (0x0110) and DateTime (0x0132) of a JPEG's EXIF
block, and two controlled variants to test why `file` prints no fields for exif-18.jpg.

dump:     for each entry: file offset of the 12-byte entry, tag, type, count, the 4-byte value field as hex, and
          where the value is (inline in the entry when count * type size <= 4, else at the given TIFF offset, with
          those bytes as hex).
variants: (A) exif-18 with Make moved OUT of line: the Make entry is pointed at the Model string (count 7), so Make
          becomes "FC3582" stored out of line; nothing else changes. (B) a working file (default exif-01) with Make
          changed to an INLINE 4-byte value "ABC\\0" (count 4); nothing else changes.
If `file` prints fields for A and none for B, the inline Make is what stops it (shown by changing one thing).
Usage: py -3.14 lab/exif_ifd_dump.py --dir lab/out/exif-oracle --out lab/out/exif-ifd-dump.txt --variants lab/out/exif-variants
"""
import argparse
import struct
from pathlib import Path

TYPES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}
WANT = {0x010F: "Make", 0x0110: "Model", 0x0132: "DateTime"}


def tiff_start(data: bytes) -> int:
    """File offset of the TIFF header inside the first APP1 Exif segment."""
    p = 2
    while p + 4 <= len(data) and data[p] == 0xFF:
        marker, length = data[p + 1], struct.unpack(">H", data[p + 2:p + 4])[0]
        if marker == 0xE1 and data[p + 4:p + 10] == b"Exif\0\0":
            return p + 10
        p += 2 + length
    raise ValueError("no APP1 Exif segment")


def entries(data: bytes):
    t = tiff_start(data)
    e = "<" if data[t:t + 2] == b"II" else ">"
    ifd0 = t + struct.unpack(e + "I", data[t + 4:t + 8])[0]
    n = struct.unpack(e + "H", data[ifd0:ifd0 + 2])[0]
    out = []
    for i in range(n):
        p = ifd0 + 2 + 12 * i
        tag, typ, cnt = struct.unpack(e + "HHI", data[p:p + 8])
        field = data[p + 8:p + 12]
        size = TYPES.get(typ, 0) * cnt
        if size <= 4:
            where, value = "inline (inside the entry)", field[:size]
        else:
            off = struct.unpack(e + "I", field)[0]
            where, value = f"TIFF offset {off} (file offset {t + off})", data[t + off:t + off + size]
        out.append({"pos": p, "tag": tag, "type": typ, "count": cnt, "field": field, "where": where, "value": value,
                    "tiff": t, "e": e, "index": i})
    return out, n


def dump(path: Path) -> list:
    data = path.read_bytes()
    ents, n = entries(data)
    lines = [f"{path.name}: TIFF header at file offset {ents[0]['tiff'] if ents else '?'}, byte order "
             f"{'II (little-endian)' if ents and ents[0]['e'] == '<' else 'MM (big-endian)'}, IFD0 has {n} entries"]
    for x in ents:
        name = WANT.get(x["tag"])
        if name:
            lines.append(f"  entry {x['index']} at file offset {x['pos']}: tag 0x{x['tag']:04X} ({name}), type {x['type']}"
                         f" (ASCII), count {x['count']}, value field {x['field'].hex(' ')}; value {x['where']}: "
                         f"{x['value'].hex(' ')} = {x['value']!r}")
    return lines


def variant_out_of_line(src: Path, dst: Path) -> str:
    data = bytearray(src.read_bytes())
    ents, _ = entries(bytes(data))
    make = next(x for x in ents if x["tag"] == 0x010F)
    model = next(x for x in ents if x["tag"] == 0x0110)
    e = make["e"]
    data[make["pos"] + 4:make["pos"] + 12] = struct.pack(e + "I", model["count"]) + model["field"]
    dst.write_bytes(bytes(data))
    return f"{dst.name}: from {src.name}; Make entry now count {model['count']} pointing to the Model string (out of line)"


def variant_inline(src: Path, dst: Path) -> str:
    data = bytearray(src.read_bytes())
    ents, _ = entries(bytes(data))
    make = next(x for x in ents if x["tag"] == 0x010F)
    e = make["e"]
    data[make["pos"] + 4:make["pos"] + 12] = struct.pack(e + "I", 4) + b"ABC\0"
    dst.write_bytes(bytes(data))
    return f"{dst.name}: from {src.name}; Make entry now count 4, value 'ABC\\0' stored inline"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--variants", required=True)
    ap.add_argument("--working", default="exif-01.jpg")
    a = ap.parse_args()
    d = Path(a.dir)
    lines = ["Raw IFD0 entries (lab/exif_ifd_dump.py)", ""]
    for name in ("exif-18.jpg", a.working):
        lines += dump(d / name)
    vd = Path(a.variants)
    vd.mkdir()
    lines += ["", "Variants (one change each):",
              variant_out_of_line(d / "exif-18.jpg", vd / "exif-18-make-out-of-line.jpg"),
              variant_inline(d / a.working, vd / "exif-01-make-inline.jpg")]
    for v in sorted(vd.iterdir()):
        lines += dump(v)
    Path(a.out).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
