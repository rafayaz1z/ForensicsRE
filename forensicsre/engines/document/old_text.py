"""The text of old Word (.doc) and PowerPoint (.ppt) files (reva-more-07, gap G71), after their lock was taken off.

Word: the piece table of the table stream says where each run of text lies in the WordDocument stream (MS-DOC 2.4.1 and 2.9.177).
PowerPoint: the text atoms of the PowerPoint Document stream (MS-PPT 2.9.83 TextCharsAtom, 2.9.84 TextBytesAtom, 2.3.10 CString).
Field codes (for example HYPERLINK "address") are kept: they show where a link points. Pictures, tables and layout are not read.
"""
from __future__ import annotations

import struct

MAX_TEXT = 4 << 20
CONTROL = {0x07: "\t", 0x0B: "\n", 0x0C: "\n", 0x0D: "\n", 0x13: " {", 0x14: " | ", 0x15: "} ", 0x1E: "-", 0x1F: ""}


def _clean(text: str) -> str:
    return "".join(CONTROL.get(ord(c), " " if ord(c) < 32 and c not in "\t\n" else c) for c in text)


def word(doc: bytes, table: bytes) -> str:
    """All text runs of the document, in their order; '' when the piece table cannot be found."""
    try:
        csw, = struct.unpack_from("<H", doc, 32)
        p = 34 + 2 * csw
        cslw, = struct.unpack_from("<H", doc, p)
        p += 2 + 4 * cslw
        count, = struct.unpack_from("<H", doc, p)
        if count <= 33:
            return ""
        fc, lcb = struct.unpack_from("<II", doc, p + 2 + 33 * 8)
        clx = table[fc:fc + lcb]
        q = 0
        while q < len(clx) and clx[q] == 1:                                # Prc: formatting, not text
            q += 3 + struct.unpack_from("<H", clx, q + 1)[0]
        if q >= len(clx) or clx[q] != 2:
            return ""
        size, = struct.unpack_from("<I", clx, q + 1)
        plc = clx[q + 5:q + 5 + size]
        n = (len(plc) - 4) // 12
        cps = struct.unpack_from(f"<{n + 1}I", plc)
        out, total = [], 0
        for i in range(n):
            where, = struct.unpack_from("<I", plc, 4 * (n + 1) + 8 * i + 2)
            chars = max(0, cps[i + 1] - cps[i])
            if where & 0x40000000:
                at = (where & 0x3FFFFFFF) // 2
                piece = doc[at:at + chars].decode("cp1252", "replace")
            else:
                at = where & 0x3FFFFFFF
                piece = doc[at:at + 2 * chars].decode("utf-16-le", "replace")
            total += len(piece)
            if total > MAX_TEXT:
                break
            out.append(piece)
        return _clean("".join(out))
    except (struct.error, IndexError):
        return ""


def slides(doc: bytes) -> str:
    """The texts of all text atoms, one on each line."""
    out, p, total = [], 0, 0
    while p + 8 <= len(doc) and total < MAX_TEXT:
        ver_inst, kind, size = struct.unpack_from("<HHI", doc, p)
        if ver_inst & 0xF == 0xF:                                          # a container: its records follow
            p += 8
            continue
        body = doc[p + 8:p + 8 + size]
        if kind in (0x0FA0, 0x0FBA):
            out.append(body.decode("utf-16-le", "replace"))
        elif kind == 0x0FA8:
            out.append(body.decode("cp1252", "replace"))
        total += len(out[-1]) if out and kind in (0x0FA0, 0x0FBA, 0x0FA8) else 0
        p += 8 + size
    return "\n".join(_clean(t).strip() for t in out if t.strip())
