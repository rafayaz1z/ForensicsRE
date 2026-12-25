"""Lab only: print the width tables of forensicsre/report/pdf_fonts.py from Windows' Arial, which has the same advance
widths as Helvetica (it was made to replace it). The test compares some of them with Adobe's published Helvetica widths.

Usage: py -3.14 lab/make_pdf_widths.py C:\\Windows\\Fonts\\arial.ttf C:\\Windows\\Fonts\\arialbd.ttf > forensicsre/report/pdf_fonts.py"""
import struct
import sys


def widths(path) -> list:
    """The advance width (in 1/1000 of the size) of each WinAnsi code 32 to 255; 0 for a code with no character."""
    data = open(path, "rb").read()
    tables = {}
    for i in range(struct.unpack_from(">H", data, 4)[0]):
        tag, _, offset, _length = struct.unpack_from(">4sIII", data, 12 + 16 * i)
        tables[tag] = offset
    em = struct.unpack_from(">H", data, tables[b"head"] + 18)[0]
    count = struct.unpack_from(">H", data, tables[b"hhea"] + 34)[0]
    advance = [struct.unpack_from(">H", data, tables[b"hmtx"] + 4 * i)[0] for i in range(count)]
    cmap = tables[b"cmap"]
    for i in range(struct.unpack_from(">H", data, cmap + 2)[0]):
        platform, encoding, offset = struct.unpack_from(">HHI", data, cmap + 4 + 8 * i)
        if (platform, encoding) == (3, 1):
            sub = cmap + offset
    seg = struct.unpack_from(">H", data, sub + 6)[0] // 2
    ends = struct.unpack_from(f">{seg}H", data, sub + 14)
    starts = struct.unpack_from(f">{seg}H", data, sub + 16 + 2 * seg)
    deltas = struct.unpack_from(f">{seg}H", data, sub + 16 + 4 * seg)
    ranges_at = sub + 16 + 6 * seg
    ranges = struct.unpack_from(f">{seg}H", data, ranges_at)

    def glyph(code):
        for s, e, d, r, i in zip(starts, ends, deltas, ranges, range(seg)):
            if s <= code <= e:
                if not r:
                    return (code + d) & 0xFFFF
                g = struct.unpack_from(">H", data, ranges_at + 2 * i + r + 2 * (code - s))[0]
                return (g + d) & 0xFFFF if g else 0
        return 0

    out = []
    for byte in range(32, 256):
        try:
            code = ord(bytes([byte]).decode("cp1252"))
        except UnicodeDecodeError:
            out.append(0)
            continue
        g = glyph(code)
        out.append(round(advance[min(g, count - 1)] * 1000 / em))
    return out


def main():
    regular, bold = widths(sys.argv[1]), widths(sys.argv[2])
    print('"""Widths of Helvetica and Helvetica-Bold, WinAnsi codes 32 to 255, in 1/1000 of the font size (1.2).\n'
          'Made with lab/make_pdf_widths.py from Arial, which has the same advance widths. Do not edit by hand."""')
    for name, table in (("HELVETICA", regular), ("HELVETICA_BOLD", bold)):
        print(f"{name} = (")
        for i in range(0, len(table), 16):
            print("    " + " ".join(f"{w}," for w in table[i:i + 16]))
        print(")")


if __name__ == "__main__":
    main()
