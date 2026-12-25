"""Excel 4 (XLM) macros in old Excel files (.xls, BIFF8): the formulas of macro sheets as text, read, never run (xlm-01).

Analogy: a macro sheet is a list of instructions written into cells, one per cell, read from the top down when the
macro starts. In the file each formula is stored as a short row of tokens in reverse Polish order ("1, 2, +"), and
functions are stored by number. The reader turns the tokens back into the text Excel shows (=SUM(1,2)). The numbers of
the functions come from data/xlm_functions.json, which was measured from Excel itself (lab/make_xlm_table.py).
Nothing is calculated or run: a formula that builds its own text while running is shown as it is written.
"""
from __future__ import annotations

import codecs
import json
import re
import struct
from pathlib import Path

from forensicsre.engines.document import xlm_rebuild

MAX_CELLS = 200_000
MAX_TOKENS = 4096
ERRORS = {0x00: "#NULL!", 0x07: "#DIV/0!", 0x0F: "#VALUE!", 0x17: "#REF!", 0x1D: "#NAME?", 0x24: "#NUM!", 0x2A: "#N/A", 0x2B: "#GETTING_DATA"}
BINARY = {0x03: "+", 0x04: "-", 0x05: "*", 0x06: "/", 0x07: "^", 0x08: "&", 0x09: "<", 0x0A: "<=", 0x0B: "=", 0x0C: ">=",
          0x0D: ">", 0x0E: "<>", 0x0F: " ", 0x10: ",", 0x11: ":"}
BUILTIN_NAMES = {0x00: "Consolidate_Area", 0x01: "Auto_Open", 0x02: "Auto_Close", 0x03: "Extract", 0x04: "Database", 0x05: "Criteria",
                 0x06: "Print_Area", 0x07: "Print_Titles", 0x08: "Recorder", 0x09: "Data_Form", 0x0A: "Auto_Activate",
                 0x0B: "Auto_Deactivate", 0x0C: "Sheet_Title", 0x0D: "_FilterDatabase"}
SHEET_KINDS = {0: "worksheet", 1: "macro sheet", 2: "chart", 6: "VBA module"}
STATES = {0: "visible", 1: "hidden", 2: "very hidden"}
TABLE_FILE = Path(__file__).resolve().parent.parent.parent / "data" / "xlm_functions.json"
_TABLE = None


class NotRead(ValueError):
    pass


def table() -> dict:
    """{"functions": {number: [name, fixed argument count or None]}, "commands": {number: name}}."""
    global _TABLE
    if _TABLE is None:
        raw = json.loads(TABLE_FILE.read_text(encoding="utf-8"))
        _TABLE = {"functions": {int(k): v for k, v in raw["functions"].items()}, "commands": {int(k): v for k, v in raw["commands"].items()}}
    return _TABLE


def column(c: int) -> str:
    out = ""
    c += 1
    while c:
        c, r = divmod(c - 1, 26)
        out = chr(65 + r) + out
    return out


def _cell(row: int, col_word: int, relative_ok: bool = True) -> str:
    col = col_word & 0x3FFF
    return f"{'' if col_word & 0x4000 else '$'}{column(col)}{'' if col_word & 0x8000 else '$'}{row + 1}"


def _rel(row: int, col_word: int) -> str:
    """A reference stored as an offset (ptgRefN, ptgAreaN): shown as R1C1 with brackets."""
    col = col_word & 0xFF
    r = (f"R[{struct.unpack('<h', struct.pack('<H', row))[0]}]" if col_word & 0x8000 else f"R{row + 1}")
    c = (f"C[{struct.unpack('<b', bytes([col]))[0]}]" if col_word & 0x4000 else f"C{col + 1}")
    return r + c


def _number(x: float) -> str:
    if x == int(x) and abs(x) < 1e15:
        return str(int(x))
    return f"{x:.15g}".replace("e+", "E+").replace("e-", "E-")


def _short_string(raw: bytes, p: int) -> tuple:
    """ShortXLUnicodeString: count byte, flags byte, letters."""
    n, flags = raw[p], raw[p + 1]
    size = n * 2 if flags & 1 else n
    text = raw[p + 2:p + 2 + size]
    if len(text) < size:
        raise NotRead("a text in a formula is cut short")
    return text.decode("utf-16-le" if flags & 1 else "latin-1"), p + 2 + size


def _quote_sheet(name: str) -> str:
    return name if re.fullmatch(r"[^\W\d]\w*(\.\w*)*|\\[\w.]*", name) and not re.fullmatch(r"[A-Za-z]{1,3}[0-9]+|R[0-9]*C[0-9]*", name, re.I) \
        else "'" + name.replace("'", "''") + "'"


class Book:
    """Workbook-wide parts that formulas point to: sheet names, defined names, the external sheet list."""

    def __init__(self, part_alone: bool = False):
        self.sheets, self.names, self.xti, self.supbooks, self.sst = [], [], [], [], []
        self.part_alone = part_alone                     # one sheet part of a .xlsb read alone: sheet names are in another part
        self.b5, self.enc = False, "cp1252"              # rx-28: an Excel 5/95 book (BIFF5): byte texts in its code page

    def sheet_ref5(self, ixals: int, first: int, last: int) -> str:
        """BIFF5 3-D reference: a negative ixals points into this workbook, and first/last are sheet numbers (rx-28)."""
        if ixals >= 0 and ixals != 0xFFFF:
            return "[external]"
        def nm(i):
            return self.sheets[i]["name"] if 0 <= i < len(self.sheets) else "#REF"
        if first == 0xFFFF or last == 0xFFFF:
            return "#REF"
        return _quote_sheet(nm(first) if first == last else f"{nm(first)}:{nm(last)}")

    def sheet_ref(self, ixti: int) -> str:
        if self.part_alone:
            return f"[sheet ref {ixti}]"
        if ixti >= len(self.xti):
            return "#REF"
        sup, first, last = self.xti[ixti]
        if sup < len(self.supbooks) and self.supbooks[sup] != "self":
            return "[external]"
        def nm(i):
            return self.sheets[i]["name"] if 0 <= i < len(self.sheets) else "#REF"
        if first < 0:
            return "#REF"
        return _quote_sheet(nm(first) if first == last else f"{nm(first)}:{nm(last)}")


def _row5(rw: int, offset: bool) -> int:
    """The row of an Excel 5/95 reference (14 bits; the top two are the relative flags), as a 16-bit row of Excel 97 (rx-28)."""
    r = rw & 0x3FFF
    if offset and rw & 0x8000 and r & 0x2000:                          # a relative row offset below zero
        r = (r - 0x4000) & 0xFFFF
    return r


def _offset(row: int, col_word: int, at: tuple, b12: bool) -> str:
    """A reference stored as an offset (ptgRefN, ptgAreaN in a shared formula) made into A1 for the cell at (row, col)."""
    if col_word & 0x8000:                                                # the row is relative: a signed offset
        row = at[0] + (struct.unpack("<i", struct.pack("<I", row))[0] if b12 else struct.unpack("<h", struct.pack("<H", row))[0])
    if col_word & 0x4000:                                                # the column is relative
        bits = col_word & 0x3FFF if b12 else col_word & 0xFF
        col = at[1] + (bits - 0x4000 if b12 and bits & 0x2000 else bits - 0x100 if not b12 and bits & 0x80 else bits)
    else:
        col = col_word & 0x3FFF
    if row < 0 or col < 0:
        raise NotRead("a shared formula points outside the sheet")
    return f"{'' if col_word & 0x4000 else '$'}{column(col)}{'' if col_word & 0x8000 else '$'}{row + 1}"


def formula(rgce: bytes, extra: bytes, book: Book, tab: dict | None = None, b12: bool = False,
            at: tuple | None = None, shared: dict | None = None) -> tuple:
    """(text, [(kind, number, argument count)] of the functions, problem or None). Never raises for bad tokens.
    b12: the tokens of a binary workbook (.xlsb, BIFF12): rows have 4 bytes and texts are always UTF-16.
    at: (row, col) of the cell; shared: {(first row, first col): (tokens, extra bytes)} of the sheet's shared formulas (xlm-03)."""
    tab = tab or table()
    stack, calls, p, extra_at, count = [], [], 0, 0, 0
    row, rows = ("I", 4) if b12 else ("H", 2)                          # one row number; the size of a cell or area reference
    ref, area = "<" + row + "H", "<" + row + row + "HH"
    ref_size, area_size = rows + 2, 2 * rows + 4
    b5 = book.b5 and not b12                                          # rx-28: Excel 5/95: rows carry the relative flags, columns are a byte
    if b5:
        ref_size, area_size = 3, 6

    def rd_ref(q, offset=False):
        if not b5:
            return struct.unpack_from(ref, rgce, q)
        rw, c = struct.unpack_from("<HB", rgce, q)
        return _row5(rw, offset), c | rw & 0xC000

    def rd_area(q, offset=False):
        if not b5:
            return struct.unpack_from(area, rgce, q)
        r1, r2, c1, c2 = struct.unpack_from("<HHBB", rgce, q)
        return _row5(r1, offset), _row5(r2, offset), c1 | r1 & 0xC000, c2 | r2 & 0xC000

    def from_shared(r, c):
        if shared is None or (r, c) not in shared or at is None:
            stack.append(f"(shared formula of {column(c)}{r + 1})")
            raise NotRead("a shared or table formula: only its place is shown")
        text, more, problem = formula(*shared[(r, c)], book, tab, b12, at=at)
        calls.extend(more)
        if problem:
            raise NotRead(problem)
        stack.append(text[1:])

    def pop(n=1):
        if len(stack) < n:
            raise NotRead("the formula's tokens do not fit together")
        out = stack[-n:]
        del stack[-n:]
        return out

    try:
        while p < len(rgce):
            count += 1
            if count > MAX_TOKENS:
                raise NotRead("the formula has too many tokens")
            t = rgce[p]
            p += 1
            base = t & 0x1F if t >= 0x20 else t
            if t < 0x20:
                if t in BINARY:
                    a, b = pop(2)
                    stack.append(f"{a}{BINARY[t]}{b}")
                elif t == 0x12:
                    stack.append("+" + pop()[0])
                elif t == 0x13:
                    stack.append("-" + pop()[0])
                elif t == 0x14:
                    stack.append(pop()[0] + "%")
                elif t == 0x15:
                    stack.append("(" + pop()[0] + ")")
                elif t == 0x16:
                    stack.append("")
                elif t == 0x17 and b12:
                    n, = struct.unpack_from("<H", rgce, p)
                    raw = rgce[p + 2:p + 2 + 2 * n]
                    if len(raw) < 2 * n:
                        raise NotRead("a text in a formula is cut short")
                    p += 2 + 2 * n
                    stack.append('"' + raw.decode("utf-16-le", "replace").replace('"', '""') + '"')
                elif t == 0x17 and b5:
                    n = rgce[p]
                    raw = rgce[p + 1:p + 1 + n]
                    if len(raw) < n:
                        raise NotRead("a text in a formula is cut short")
                    p += 1 + n
                    stack.append('"' + raw.decode(book.enc, "replace").replace('"', '""') + '"')
                elif t == 0x17:
                    s, p = _short_string(rgce, p)
                    stack.append('"' + s.replace('"', '""') + '"')
                elif t == 0x19:
                    kind = rgce[p]
                    if kind & 0x04:                                       # tAttrChoose: a jump table follows
                        n, = struct.unpack_from("<H", rgce, p + 1)
                        p += 3 + 2 * (n + 1)
                    else:
                        p += 3
                    if kind & 0x10:                                       # SUM with one argument
                        stack.append(f"SUM({pop()[0]})")
                elif t == 0x1C:
                    stack.append(ERRORS.get(rgce[p], f"#ERROR{rgce[p]}"))
                    p += 1
                elif t == 0x1D:
                    stack.append("TRUE" if rgce[p] else "FALSE")
                    p += 1
                elif t == 0x1E:
                    stack.append(str(struct.unpack_from("<H", rgce, p)[0]))
                    p += 2
                elif t == 0x1F:
                    stack.append(_number(struct.unpack_from("<d", rgce, p)[0]))
                    p += 8
                elif t == 0x01 and b12:                                   # ptgExp: the row here, the column in the extra bytes
                    r, = struct.unpack_from("<I", rgce, p)
                    c, = struct.unpack_from("<I", extra, extra_at)
                    p, extra_at = p + 4, extra_at + 4
                    from_shared(r, c)
                elif t == 0x01:
                    r, c = struct.unpack_from("<HH", rgce, p)
                    p += 4
                    from_shared(r, c)
                else:
                    raise NotRead(f"token 0x{t:02X} is not known to this reader")
            elif base == 0x00 and b12:                                    # ptgArray: 14 unused bytes, the values after the tokens
                p += 14
                text, extra_at = _array12(extra, extra_at)
                stack.append(text)
            elif base == 0x00:                                            # ptgArray: the values are after the tokens
                p += 7
                text, extra_at = _array(extra, extra_at, book.enc if b5 else None)
                stack.append(text)
            elif base == 0x01:                                            # ptgFunc: a fixed number of arguments
                n, = struct.unpack_from("<H", rgce, p)
                p += 2
                name, argc = (tab["functions"].get(n) or [None, None])
                if argc is None:
                    raise NotRead(f"function number {n} is not in the table of fixed functions")
                args = pop(argc) if argc else []
                calls.append(("function", n, argc))
                stack.append(f"{name}({','.join(args)})")
            elif base == 0x02:                                            # ptgFuncVar
                argc, n = rgce[p] & 0x7F, struct.unpack_from("<H", rgce, p + 1)[0]
                p += 3
                command = bool(n & 0x8000)
                n &= 0x7FFF
                args = pop(argc) if argc else []
                calls.append(("command" if command else "function", n, argc))
                if not command and n == 255 and args:                      # a function named by its first argument
                    stack.append(f"{args[0]}({','.join(args[1:])})")
                else:
                    name = tab["commands"].get(n) if command else (tab["functions"].get(n) or [None])[0]
                    stack.append(f"{name or ('COMMAND' if command else 'FUNCTION') + '#' + str(n)}({','.join(args)})")
            elif base == 0x03:                                            # ptgName
                i, = struct.unpack_from("<H" if b5 else "<I", rgce, p)
                p += 14 if b5 else 4
                stack.append(book.names[i - 1]["name"] if 0 < i <= len(book.names) else f"NAME#{i}")
            elif base == 0x04:
                r, c = rd_ref(p)
                p += ref_size
                stack.append(_cell(r, c))
            elif base == 0x05:
                r1, r2, c1, c2 = rd_area(p)
                p += area_size
                stack.append(f"{_cell(r1, c1)}:{_cell(r2, c2)}")
            elif base in (0x06, 0x07, 0x08):                              # ptgMemArea, MemErr, MemNoMem: the inner tokens follow
                p += 6
            elif base == 0x09:                                            # ptgMemFunc
                p += 2
            elif base == 0x0A:
                p += ref_size
                stack.append("#REF!")
            elif base == 0x0B:
                p += area_size
                stack.append("#REF!")
            elif base == 0x0C:
                r, c = rd_ref(p, True)
                p += ref_size
                stack.append(_offset(r, c, at, b12) if at is not None else _rel(r & 0xFFFF if b12 else r, c))
            elif base == 0x0D:
                r1, r2, c1, c2 = rd_area(p, True)
                p += area_size
                stack.append(f"{_offset(r1, c1, at, b12)}:{_offset(r2, c2, at, b12)}" if at is not None
                             else f"{_rel(r1 & 0xFFFF if b12 else r1, c1)}:{_rel(r2 & 0xFFFF if b12 else r2, c2)}")
            elif base == 0x19 and b5:                                     # ptgNameX of Excel 5/95: ixals, 8, ilbl, 12
                ixals, = struct.unpack_from("<h", rgce, p)
                i, = struct.unpack_from("<H", rgce, p + 10)
                p += 24
                stack.append(book.names[i - 1]["name"] if 0 < i <= len(book.names) and ixals < 0 else f"NAMEX#{ixals}.{i}")
            elif base in (0x1A, 0x1B, 0x1C, 0x1D) and b5:                 # 3-D references of Excel 5/95: ixals, 8, first, last, cells
                ixals, = struct.unpack_from("<h", rgce, p)
                first, last = struct.unpack_from("<HH", rgce, p + 10)
                where = book.sheet_ref5(ixals, first, last)
                if base in (0x1C, 0x1D):
                    stack.append("#REF!")
                elif base == 0x1A:
                    r, c = rd_ref(p + 14)
                    stack.append(f"{where}!{_cell(r, c)}")
                else:
                    r1, r2, c1, c2 = rd_area(p + 14)
                    stack.append(f"{where}!{_cell(r1, c1)}:{_cell(r2, c2)}")
                p += 14 + (ref_size if base in (0x1A, 0x1C) else area_size)
            elif base == 0x19:                                            # ptgNameX
                ixti, i = struct.unpack_from("<HI", rgce, p)
                p += 6
                stack.append(book.names[i - 1]["name"] if 0 < i <= len(book.names) and book.sheet_ref(ixti) != "[external]" else f"NAMEX#{ixti}.{i}")
            elif base == 0x1A:
                ixti, = struct.unpack_from("<H", rgce, p)
                r, c = struct.unpack_from(ref, rgce, p + 2)
                p += 2 + ref_size
                stack.append(f"{book.sheet_ref(ixti)}!{_cell(r, c)}")
            elif base == 0x1B:
                ixti, = struct.unpack_from("<H", rgce, p)
                r1, r2, c1, c2 = struct.unpack_from(area, rgce, p + 2)
                p += 2 + area_size
                stack.append(f"{book.sheet_ref(ixti)}!{_cell(r1, c1)}:{_cell(r2, c2)}")
            elif base == 0x1C:
                p += 2 + ref_size
                stack.append("#REF!")
            elif base == 0x1D:
                p += 2 + area_size
                stack.append("#REF!")
            else:
                raise NotRead(f"token 0x{t:02X} is not known to this reader")
        if len(stack) != 1:
            raise NotRead("the formula's tokens do not fit together")
        return "=" + stack[0], calls, None
    except (NotRead, struct.error, IndexError) as exc:
        shown = " ".join(stack[-3:])
        return ("=" + shown + " ..." if shown else ""), calls, (str(exc) if isinstance(exc, NotRead) else "the formula is cut short")


def _array(extra: bytes, p: int, enc: str | None = None) -> tuple:
    """The values of an array constant {1,2;3,4}. enc: an Excel 5/95 book, whose texts are bytes with a count byte (rx-28)."""
    cols, rows = extra[p] + 1, struct.unpack_from("<H", extra, p + 1)[0] + 1
    if enc:                                                               # Excel 5/95 keeps the counts themselves, not count - 1
        cols, rows = (extra[p] or 256), struct.unpack_from("<H", extra, p + 1)[0]
    p += 3
    out = []
    for _ in range(rows):
        row = []
        for _ in range(cols):
            kind = extra[p]
            p += 1
            if kind == 0x01:
                row.append(_number(struct.unpack_from("<d", extra, p)[0]))
                p += 8
            elif kind == 0x02 and enc:
                n = extra[p]
                raw = extra[p + 1:p + 1 + n]
                if len(raw) < n:
                    raise NotRead("a text in an array is cut short")
                row.append('"' + raw.decode(enc, "replace").replace('"', '""') + '"')
                p += 1 + n
            elif kind == 0x02:
                n, flags = struct.unpack_from("<HB", extra, p)
                size = n * 2 if flags & 1 else n
                row.append('"' + extra[p + 3:p + 3 + size].decode("utf-16-le" if flags & 1 else "latin-1").replace('"', '""') + '"')
                p += 3 + size
            elif kind == 0x04:
                row.append("TRUE" if extra[p] else "FALSE")
                p += 8
            elif kind == 0x10:
                row.append(ERRORS.get(extra[p], "#ERROR"))
                p += 8
            else:
                row.append("")
                p += 8
        out.append(",".join(row))
    return "{" + ";".join(out) + "}", p


def _array12(extra: bytes, p: int) -> tuple:
    """The values of an array constant in a binary workbook (.xlsb): rows and columns (4 bytes each), then per value a type
    byte: 0 number (8 bytes), 1 text (2-byte count, UTF-16), 2 TRUE/FALSE (1 byte), 4 error (1 byte and 3 unused)."""
    rows, cols = struct.unpack_from("<II", extra, p)
    if rows * cols > 65536 or rows == 0 or cols == 0:
        raise NotRead("an array constant of a size this reader does not take")
    p += 8
    out = []
    for _ in range(rows):
        row = []
        for _ in range(cols):
            kind = extra[p]
            p += 1
            if kind == 0x00:
                row.append(_number(struct.unpack_from("<d", extra, p)[0]))
                p += 8
            elif kind == 0x01:
                n, = struct.unpack_from("<H", extra, p)
                raw = extra[p + 2:p + 2 + 2 * n]
                if len(raw) < 2 * n:
                    raise NotRead("a text in an array constant is cut short")
                row.append('"' + raw.decode("utf-16-le", "replace").replace('"', '""') + '"')
                p += 2 + 2 * n
            elif kind == 0x02:
                row.append("TRUE" if extra[p] else "FALSE")
                p += 1
            elif kind == 0x04:
                row.append(ERRORS.get(extra[p], "#ERROR"))
                p += 4
            else:
                raise NotRead(f"value type {kind} in an array constant is not known to this reader")
        out.append(",".join(row))
    return "{" + ";".join(out) + "}", p


def records(stream: bytes, start: int = 0):
    """(offset, type, body, [continue bodies]) from start to the end of the stream."""
    p = start
    while p + 4 <= len(stream):
        kind, size = struct.unpack_from("<HH", stream, p)
        body = stream[p + 4:p + 4 + size]
        at, p = p, p + 4 + size
        more = []
        while p + 4 <= len(stream) and struct.unpack_from("<H", stream, p)[0] == 0x3C:
            n, = struct.unpack_from("<H", stream, p + 2)
            more.append(stream[p + 4:p + 4 + n])
            p += 4 + n
        yield at, kind, body, more


def _sst(body: bytes, more: list) -> list:
    """The shared strings: texts may run on in CONTINUE records, each piece with its own flags byte."""
    parts, out = [body] + more, []
    part, p = 0, 8
    total, = struct.unpack_from("<I", body, 4)

    def need(n):
        nonlocal part, p
        if p + n > len(parts[part]) and part + 1 < len(parts) and p >= len(parts[part]):
            part, p = part + 1, 0
    try:
        for _ in range(min(total, 2_000_000)):
            need(3)
            n, flags = struct.unpack_from("<HB", parts[part], p)
            p += 3
            runs = ext = 0
            if flags & 8:
                runs, = struct.unpack_from("<H", parts[part], p)
                p += 2
            if flags & 4:
                ext, = struct.unpack_from("<I", parts[part], p)
                p += 4
            wide, text, left = flags & 1, [], n
            while left:
                chunk = parts[part][p:]
                take = min(left, len(chunk) // 2 if wide else len(chunk))
                text.append(chunk[:take * 2].decode("utf-16-le", "replace") if wide else chunk[:take].decode("latin-1"))
                p += take * (2 if wide else 1)
                left -= take
                if left:
                    if part + 1 >= len(parts):
                        raise IndexError
                    part, p = part + 1, 1
                    wide = parts[part][0] & 1
            skip = runs * 4 + ext
            while skip:
                step = min(skip, len(parts[part]) - p)
                p += step
                skip -= step
                if skip:
                    part, p = part + 1, 0
            out.append("".join(text))
    except (IndexError, struct.error):
        pass
    return out


def _xl_string(body: bytes, p: int) -> str:
    n, flags = struct.unpack_from("<HB", body, p)
    size = n * 2 if flags & 1 else n
    return body[p + 3:p + 3 + size].decode("utf-16-le" if flags & 1 else "latin-1", "replace")


def _rk(v: int) -> str:
    x = (v >> 2) if v & 2 else struct.unpack("<d", struct.pack("<Q", (v & 0xFFFFFFFC) << 32))[0]
    if v & 2 and x & 0x20000000:
        x -= 0x40000000
    if v & 1:
        x = x / 100
    return _number(float(x))


def read(stream: bytes, tab: dict | None = None) -> dict:
    """The macro sheets of a Workbook stream: {"sheets": [...], "names": [...], "notes": [...], "encrypted": bool}."""
    book, notes = Book(), []
    out = {"sheets": book.sheets, "names": book.names, "notes": notes, "encrypted": False, "biff": None}
    first = True
    for at, kind, body, more in records(stream):
        if first:
            if kind != 0x0809 or len(body) < 4:
                raise NotRead("the Workbook stream does not start with a BOF record")
            version, = struct.unpack_from("<H", body)
            out["biff"] = 8 if version == 0x0600 else 5 if version == 0x0500 else version
            if version not in (0x0600, 0x0500):
                notes.append(f"an Excel workbook of version 0x{version:04X}: its formulas are not read by this reader")
                return out
            book.b5 = version == 0x0500                                   # rx-28: Excel 5/95 (BIFF5) is read too
            first = False
            continue
        if kind == 0x0A:
            break
        if kind == 0x2F:
            out["encrypted"] = True
            notes.append("the workbook is encrypted (FILEPASS): its cells were not read")
            return out
        try:
            _global(kind, body, more, book)
        except (struct.error, IndexError, NotRead, UnicodeDecodeError):
            notes.append(f"record 0x{kind:04X} at byte {at} could not be read")
    return _macro_sheets(stream, book, out, tab)


def _global(kind: int, body: bytes, more: list, book: Book) -> None:
    """One record of the workbook part: sheets, shared strings, external sheets, defined names."""
    if book.b5:
        return _global5(kind, body, book)
    if kind == 0x85 and len(body) >= 8:
        pos, state, dt = struct.unpack_from("<IBB", body)
        name, _ = _short_string(body, 6)
        book.sheets.append({"name": name, "offset": pos, "state": STATES.get(state & 3, "visible"), "kind": SHEET_KINDS.get(dt, f"kind {dt}"),
                            "cells": [], "problems": 0})
    elif kind == 0xFC:
        book.sst = _sst(body, more)
    elif kind == 0x1AE and len(body) >= 4:
        book.supbooks.append("self" if body[2:4] == b"\x01\x04" else "addin" if body[2:4] == b"\x01\x3a" else "external")
    elif kind == 0x17 and len(body) >= 2:
        n, = struct.unpack_from("<H", body)
        data = body + b"".join(more)
        book.xti = [struct.unpack_from("<Hhh", data, 2 + 6 * i) for i in range(n) if 2 + 6 * i + 6 <= len(data)]
    elif kind == 0x18 and len(body) >= 14:
        flags, _key, cch, cce, _r, itab = struct.unpack_from("<HBBHHH", body)
        p = 14
        wide = body[p] & 1
        raw = body[p + 1:p + 1 + cch * (2 if wide else 1)]
        text = raw.decode("utf-16-le" if wide else "latin-1", "replace")
        builtin = bool(flags & 0x20)
        name = BUILTIN_NAMES.get(ord(text[0]), f"builtin {ord(text[0])}") if builtin and text else text
        book.names.append({"name": name, "builtin": builtin, "hidden": bool(flags & 1), "sheet": itab,
                           "rgce": body[p + 1 + len(raw):p + 1 + len(raw) + cce], "points_to": None})


def _global5(kind: int, body: bytes, book: Book) -> None:
    """One record of the workbook part of an Excel 5/95 book: texts are bytes with a count byte, in the book's code page (rx-28)."""
    if kind == 0x42 and len(body) >= 2:                                    # CODEPAGE
        cp, = struct.unpack_from("<H", body)
        name = {0x8000: "mac_roman", 0x8001: "cp1252", 1200: "utf-16-le"}.get(cp, f"cp{cp}")
        try:
            codecs.lookup(name)
            if name != "utf-16-le":
                book.enc = name
        except LookupError:
            pass
    elif kind == 0x85 and len(body) >= 7:
        pos, state, dt, n = struct.unpack_from("<IBBB", body)
        book.sheets.append({"name": body[7:7 + n].decode(book.enc, "replace"), "offset": pos, "state": STATES.get(state & 3, "visible"),
                            "kind": SHEET_KINDS.get(dt, f"kind {dt}"), "cells": [], "problems": 0})
    elif kind == 0x18 and len(body) >= 14:
        flags, _key, cch, cce = struct.unpack_from("<HBBH", body)
        raw = body[14:14 + cch]
        text = raw.decode(book.enc, "replace")
        builtin = bool(flags & 0x20)
        name = BUILTIN_NAMES.get(raw[0], f"builtin {raw[0]}") if builtin and raw else text
        book.names.append({"name": name, "builtin": builtin, "hidden": bool(flags & 1), "sheet": struct.unpack_from("<H", body, 8)[0],
                           "rgce": body[14 + cch:14 + cch + cce], "points_to": None})


def _label(body: bytes, p: int, book: Book) -> str:
    """A text cell or a formula's text result: Excel 5/95 keeps bytes with a 2-byte count, Excel 97 a flagged text (rx-28)."""
    if book.b5:
        n, = struct.unpack_from("<H", body, p)
        return body[p + 2:p + 2 + n].decode(book.enc, "replace")
    return _xl_string(body, p)


def _macro_sheets(stream: bytes, book: Book, out: dict, tab: dict | None) -> dict:
    notes = out["notes"]
    for n in book.names:
        n["points_to"], _, problem = formula(n.pop("rgce"), b"", book, tab)
        n["points_to"] = n["points_to"][1:] if n["points_to"] else ""
        if problem:
            n["problem"] = problem
    count = 0
    for sheet in book.sheets:
        if sheet["kind"] != "macro sheet" and not _bof_is_macro(stream, sheet["offset"]):
            if sheet["kind"] == "worksheet":
                sheet["values"] = _sheet_values(stream, sheet["offset"], book)
            continue
        if sheet["kind"] != "macro sheet":
            notes.append(f"sheet {sheet['name']!r} is listed as a {sheet['kind']} but its own header says macro sheet")
            sheet["kind"] = "macro sheet"
        pending, shared = None, {}
        for _at, kind, body, more in records(stream, sheet["offset"] + 4 + struct.unpack_from("<H", stream, sheet["offset"] + 2)[0]
                                             if sheet["offset"] + 4 <= len(stream) else len(stream)):
            if kind == 0x0A:
                break
            count += 1
            if count > MAX_CELLS:
                notes.append(f"only the first {MAX_CELLS} cells were read")
                break
            try:
                if kind == 0x06 and len(body) >= 22:
                    row, col = struct.unpack_from("<HH", body)
                    cce, = struct.unpack_from("<H", body, 20)
                    text, calls, problem = formula(body[22:22 + cce], body[22 + cce:] + b"".join(more), book, tab, at=(row, col), shared=shared)
                    cell = {"cell": f"{column(col)}{row + 1}", "row": row, "col": col, "formula": text, "calls": calls}
                    if problem and body[22:23] == b"\x01":                # a shared formula: its record may come after this cell
                        cell["_raw"] = (body[22:22 + cce], body[22 + cce:] + b"".join(more))
                    if body[12:14] == b"\xff\xff" and body[6] == 0:
                        pending = cell
                    elif body[12:14] == b"\xff\xff":
                        cell["value"] = {1: "TRUE" if body[8] else "FALSE", 2: ERRORS.get(body[8], "#ERROR"), 3: ""}.get(body[6], "")
                    else:
                        cell["value"] = _number(struct.unpack_from("<d", body, 6)[0])
                    if problem:
                        cell["problem"] = problem
                        sheet["problems"] += 1
                    sheet["cells"].append(cell)
                elif kind in (0x4BC, 0xBC) and len(body) >= 10:           # SHRFMLA (Excel 16 writes 0x4BC in Excel 5/95 books too)
                    r1, _r2, c1, _c2, _res, _use, cce = struct.unpack_from("<HHBBBBH", body)
                    shared[(r1, c1)] = (body[10:10 + cce], body[10 + cce:] + b"".join(more))
                elif kind == 0x207 and pending is not None:
                    pending["value"] = _label(body + b"".join(more), 0, book)
                    pending = None
                elif kind == 0xFD and len(body) >= 10:
                    row, col, _xf, i = struct.unpack_from("<HHHI", body)
                    sheet["cells"].append({"cell": f"{column(col)}{row + 1}", "row": row, "col": col,
                                           "value": book.sst[i] if i < len(book.sst) else f"(shared string {i})"})
                elif kind in (0x204, 0xD6) and len(body) >= 8:            # LABEL; RSTRING (Excel 5/95 text with formatting runs)
                    row, col = struct.unpack_from("<HH", body)
                    sheet["cells"].append({"cell": f"{column(col)}{row + 1}", "row": row, "col": col, "value": _label(body, 6, book)})
                elif kind == 0x203 and len(body) >= 14:
                    row, col = struct.unpack_from("<HH", body)
                    sheet["cells"].append({"cell": f"{column(col)}{row + 1}", "row": row, "col": col,
                                           "value": _number(struct.unpack_from("<d", body, 6)[0])})
                elif kind == 0x27E and len(body) >= 10:
                    row, col, _xf, v = struct.unpack_from("<HHHI", body)
                    sheet["cells"].append({"cell": f"{column(col)}{row + 1}", "row": row, "col": col, "value": _rk(v)})
                elif kind == 0xBD and len(body) >= 6:
                    row, first = struct.unpack_from("<HH", body)
                    for i in range((len(body) - 6) // 6):
                        _xf, v = struct.unpack_from("<HI", body, 4 + 6 * i)
                        sheet["cells"].append({"cell": f"{column(first + i)}{row + 1}", "row": row, "col": first + i, "value": _rk(v)})
                elif kind == 0x205 and len(body) >= 8:
                    row, col, _xf, v, err = struct.unpack_from("<HHHBB", body)
                    sheet["cells"].append({"cell": f"{column(col)}{row + 1}", "row": row, "col": col,
                                           "value": ERRORS.get(v, "#ERROR") if err else ("TRUE" if v else "FALSE")})
            except (struct.error, IndexError, NotRead):
                sheet["problems"] += 1
        _join_shared(sheet, shared, lambda raw, at: formula(*raw, book, tab, at=at, shared=shared))
        sheet["cells"].sort(key=lambda c: (c["col"], c["row"]))
    finish(book.sheets)
    return out


def _sheet_values(stream: bytes, offset: int, book: Book) -> dict:
    """{"A1": value} of the constant cells of a worksheet (texts, numbers, TRUE/FALSE): what a macro may read from it (xlm-03)."""
    cells = []
    try:
        start = offset + 4 + struct.unpack_from("<H", stream, offset + 2)[0]
    except struct.error:
        return {}
    for _at, kind, body, more in records(stream, start):
        if kind == 0x0A or len(cells) >= MAX_CELLS:
            break
        try:
            if kind == 0xFD and len(body) >= 10:
                row, col, _xf, i = struct.unpack_from("<HHHI", body)
                cells.append({"cell": f"{column(col)}{row + 1}", "value": book.sst[i] if i < len(book.sst) else ""})
            elif kind in (0x204, 0xD6) and len(body) >= 8:
                row, col = struct.unpack_from("<HH", body)
                cells.append({"cell": f"{column(col)}{row + 1}", "value": _label(body, 6, book)})
            elif kind == 0x203 and len(body) >= 14:
                row, col = struct.unpack_from("<HH", body)
                cells.append({"cell": f"{column(col)}{row + 1}", "value": _number(struct.unpack_from("<d", body, 6)[0])})
            elif kind == 0x27E and len(body) >= 10:
                row, col, _xf, v = struct.unpack_from("<HHHI", body)
                cells.append({"cell": f"{column(col)}{row + 1}", "value": _rk(v)})
            elif kind == 0xBD and len(body) >= 6:
                row, first = struct.unpack_from("<HH", body)
                cells += [{"cell": f"{column(first + i)}{row + 1}", "value": _rk(struct.unpack_from("<HI", body, 4 + 6 * i)[1])}
                          for i in range((len(body) - 6) // 6)]
        except (struct.error, IndexError, NotRead):
            continue
    return xlm_rebuild.values(cells)


def _join_shared(sheet: dict, shared: dict, read) -> None:
    """Cells that use a shared formula whose record came after them: read again now that every shared formula is known."""
    for c in sheet["cells"]:
        raw = c.pop("_raw", None)
        if raw is None or not shared:
            continue
        text, calls, problem = read(raw, (c["row"], c["col"] & 0x3FFF))
        had = bool(c.get("problem"))
        c.update(formula=text, calls=calls)
        c.pop("problem", None)
        if problem:
            c["problem"] = problem
        sheet["problems"] += (1 if problem else 0) - (1 if had else 0)


def _bof_is_macro(stream: bytes, at: int) -> bool:
    try:
        kind, size, _v, dt = struct.unpack_from("<HHHH", stream, at)
        return kind == 0x0809 and dt == 0x40
    except struct.error:
        return False


AUTO = re.compile(r"(?i)^(_xlnm\.)?auto_(open|close|activate|deactivate)")
RISKY = {"EXEC": "runs_program", "RUN": "runs_macro", "CALL": "calls_library", "REGISTER": "calls_library", "REGISTER.ID": "calls_library",
         "FOPEN": "writes_files", "FWRITE": "writes_files", "FWRITELN": "writes_files", "FILE.DELETE": "deletes_files",
         "FORMULA": "builds_code", "FORMULA.FILL": "builds_code", "FORMULA.ARRAY": "builds_code", "SET.VALUE": "builds_code",
         "EVALUATE": "builds_code", "CHAR": "builds_text", "GET.WORKSPACE": "looks_around", "GET.WINDOW": "looks_around",
         "GET.DOCUMENT": "looks_around", "GET.CELL": "looks_around", "APP.MAXIMIZE": None, "WORKBOOK.HIDE": "hides", "HIDE": "hides",
         "ON.TIME": "starts_later", "WAIT": "waits", "URLDOWNLOADTOFILEA": "downloads", "SHELLEXECUTEA": "runs_program"}
SIGN_TITLES = {"runs_program": ("Excel 4 macro can start a program (EXEC or a library call)", "high"),
               "calls_library": ("Excel 4 macro calls functions of Windows libraries (CALL or REGISTER)", "high"),
               "downloads": ("Excel 4 macro names a download function", "high"),
               "runs_macro": ("Excel 4 macro runs another macro (RUN)", "low"),
               "writes_files": ("Excel 4 macro writes files (FOPEN, FWRITE)", "medium"),
               "deletes_files": ("Excel 4 macro deletes files (FILE.DELETE)", "medium"),
               "builds_code": ("Excel 4 macro writes formulas or values into cells while it runs (FORMULA, SET.VALUE, EVALUATE)", "medium"),
               "builds_text": ("Excel 4 macro builds text from character numbers (CHAR)", "low"),
               "looks_around": ("Excel 4 macro asks about the computer or the window (GET.WORKSPACE, GET.WINDOW ...)", "low"),
               "hides": ("Excel 4 macro hides workbooks or windows", "medium"),
               "starts_later": ("Excel 4 macro sets itself to start later (ON.TIME)", "medium"),
               "waits": ("Excel 4 macro waits (WAIT)", "low")}


def _functions(text: str) -> set:
    return {m.upper() for m in re.findall(r"([A-Za-z_][A-Za-z0-9_.]*)\(", text or "")}


def signs(sheets: list, names: list, read_formulas: bool = True) -> list:
    """Signs of the macro sheets: hidden sheets, names that start them, and functions that act on the computer."""
    out, macro = [], [s for s in sheets if s["kind"] == "macro sheet"]
    if not macro:
        return out
    hidden = [s for s in macro if s["state"] != "visible"]
    out.append({"id": "excel4", "severity": "medium" if hidden else "low",
                "title": "Excel 4 macro sheets (an old kind of macro" + ("" if read_formulas else "; their formulas were not read") + ")",
                "where": [s["name"] + ("" if s["state"] == "visible" else f" ({s['state']})") for s in macro]})
    if any(s["state"] == "very hidden" for s in macro):
        out.append({"id": "very_hidden", "severity": "medium", "title": "An Excel 4 macro sheet is very hidden (it cannot be shown from Excel's menus)",
                    "where": [s["name"] for s in macro if s["state"] == "very hidden"]})
    starts = [n for n in names if AUTO.match(n["name"])]
    if starts:
        out.append({"id": "starts_by_itself", "severity": "medium", "title": "A defined name starts an Excel 4 macro when the workbook opens or closes",
                    "where": [f"{n['name']} -> {n.get('points_to') or '?'}" for n in starts]})
    found = {}
    words = {"URLDOWNLOADTOFILEA", "SHELLEXECUTEA"}
    for s in macro:
        for c in s["cells"]:
            for f in _functions(c.get("formula")) | ({w.upper() for w in re.findall(r"[A-Za-z]+", c.get("value") or "")} & words):
                if RISKY.get(f):
                    found.setdefault(RISKY[f], []).append(f"{s['name']}!{c['cell']}: {f}")
        for e in s.get("rebuilt", []):                       # what the joined pieces say, as written (xlm-03)
            place = e.get("target") or e["cell"]
            for f in (_functions(e["text"]) | ({w.upper() for w in re.findall(r"[A-Za-z]+", e["text"])} & words)):
                said = f"{s['name']}!{place} ({xlm_rebuild.LABEL}): {f}"
                if RISKY.get(f) and f"{s['name']}!{place}: {f}" not in found.get(RISKY[f], []) and said not in found.get(RISKY[f], []):
                    found.setdefault(RISKY[f], []).append(said)
    for key, where in found.items():
        title, severity = SIGN_TITLES[key]
        out.append({"id": "xlm_" + key, "severity": severity, "title": title, "where": where[:20]})
    built = [(s["name"], e) for s in macro for e in s.get("rebuilt", []) if e["what"] != "formula" or e.get("planted")]
    if built:
        out.append({"id": "xlm_rebuilt", "severity": "low", "where": [f"{n}!{e.get('target') or e['cell']}: {e['text'][:120]}" for n, e in built[:20]],
                    "title": f"Excel 4 macro text put together from pieces ({xlm_rebuild.LABEL})"})
    return out


def listing(sheets: list, names: list) -> str:
    """Text of every macro sheet: one line per cell, formula and stored value."""
    lines = []
    if names:
        lines.append("Defined names:")
        lines += [f"  {n['name']}{' (hidden)' if n['hidden'] else ''} -> {n.get('points_to') or ''}" for n in names]
        lines.append("")
    for s in sheets:
        if s["kind"] != "macro sheet":
            continue
        lines.append(f"Macro sheet {s['name']} ({s['state']}), {sum(1 for c in s['cells'] if 'formula' in c)} formulas, "
                     f"{sum(1 for c in s['cells'] if 'formula' not in c)} values" + (f", {s['problems']} not read in full" if s["problems"] else ""))
        if s.get("rebuilt"):
            lines.append("  Rebuilt text, not run (the pieces joined as written; conditions, jumps and loops not followed):")
            lines += ["  " + x for x in xlm_rebuild.lines(s["rebuilt"])]
            lines.append("  Formulas as written:")
        for c in s["cells"]:
            if "formula" in c:
                value = f"    [stored value: {c['value']}]" if c.get("value") not in (None, "") else ""
                lines.append(f"  {c['cell']:<7} {c['formula']}{value}" + (f"    (not read in full: {c['problem']})" if c.get("problem") else ""))
            else:
                lines.append(f"  {c['cell']:<7} value: {c['value']}")
        lines.append("")
    return "\n".join(lines)


# --- the new Excel files (.xlsm, .xlsx): the formula text is stored as text -------------------------------------------

def xml_sheet(blob: bytes, sst: list | None = None) -> list:
    """Cells of one xl/macrosheets/sheetN.xml part: [{"cell", "formula" or "value"}], down each column. sst: the shared
    strings (xml_sst); without them a shared text shows as "(shared string N)". A cell that uses a shared formula gets the
    first cell's formula with its relative references moved by the distance between the two cells (xlm-03)."""
    out, masters = [], {}
    text = blob.decode("utf-8", "replace")
    for m in re.finditer(r"<c\b([^>]*?)(?:/>|>(.*?)</c>)", text, re.S):
        attrs, inner = m.group(1), m.group(2) or ""
        ref = re.search(r'\br="([A-Z]+[0-9]+)"', attrs)
        f = re.search(r"<f\b([^>]*?)(?:/>|>(.*?)</f>)", inner, re.S)
        v = re.search(r"<v>(.*?)</v>", inner, re.S)
        cell = {"cell": ref.group(1) if ref else "?"}
        here = xlm_rebuild.cell_place(cell["cell"])
        if f:
            fattrs, body = f.group(1), f.group(2)
            si = re.search(r'\bsi="(\d+)"', fattrs) if 't="shared"' in fattrs else None
            if si and body:
                masters[si.group(1)] = (_unxml(body), here)
            if body:
                cell["formula"] = "=" + _unxml(body)
            elif si and si.group(1) in masters and here and masters[si.group(1)][1]:
                first, at = masters[si.group(1)]
                moved = xlm_rebuild.shift_refs(first, here[0] - at[0], here[1] - at[1])
                cell["formula"] = "=" + (moved if moved is not None else first)
                if moved is None:
                    cell["problem"] = "a shared formula whose references could not be moved: the first cell's formula is shown"
            elif si:
                cell["formula"] = f"=(shared formula {si.group(1)})"
                cell["problem"] = "a shared formula whose first cell was not found: only its number is shown"
        if v:
            if re.search(r'\bt="s"', attrs):
                i = int(v.group(1)) if v.group(1).isdigit() else -1
                cell["value"] = sst[i] if sst is not None and 0 <= i < len(sst) else "(shared string " + v.group(1) + ")"
            else:
                cell["value"] = _unxml(v.group(1))
        elif re.search(r'\bt="inlineStr"', attrs):
            cell["value"] = "".join(_unxml(t) for t in re.findall(r"<t(?:\s[^>]*)?>(.*?)</t>", inner, re.S))
        if len(cell) > 1:
            if here:
                cell["row"], cell["col"] = here
            out.append(cell)
        if len(out) >= MAX_CELLS:
            break
    out.sort(key=lambda c: (c.get("col", 0x3FFF), c.get("row", 0)))
    return out


def xml_workbook(blob: bytes) -> tuple:
    """(sheets [{"name", "state"}], defined names [{"name", "points_to", "hidden"}]) of xl/workbook.xml."""
    text = blob.decode("utf-8", "replace")
    sheets = [{"name": _unxml(re.search(r'\bname="([^"]*)"', s).group(1)), "state": {"hidden": "hidden", "veryHidden": "very hidden"}.get(
                (re.search(r'\bstate="([^"]*)"', s) or [None, "visible"])[1], "visible"),
               "rel": (re.search(r'\br:id="([^"]*)"', s) or [None, ""])[1]}
              for s in re.findall(r"<sheet\b[^>]*>", text) if re.search(r'\bname="', s)]
    names = [{"name": _unxml(n.group(1)), "points_to": _unxml(n.group(3)), "hidden": 'hidden="1"' in n.group(2)}
             for n in re.finditer(r'<definedName\b[^>]*?name="([^"]*)"([^>]*)>(.*?)</definedName>', text, re.S)]
    return sheets, names


# --- the binary new Excel files (.xlsb, BIFF12): records with short numbers, formulas as tokens (xlm-02) --------------

def bin_records(blob: bytes):
    """(type, body) of each BIFF12 record. The type and the size are numbers of 7 bits per byte (high bit: one more byte)."""
    p = 0
    while p < len(blob):
        kind = blob[p]
        p += 1
        if kind & 0x80:
            if p >= len(blob):
                return
            kind = (kind & 0x7F) | ((blob[p] & 0x7F) << 7)
            p += 1
        size = shift = 0
        for _ in range(4):
            if p >= len(blob):
                return
            x = blob[p]
            p += 1
            size |= (x & 0x7F) << shift
            shift += 7
            if not x & 0x80:
                break
        if p + size > len(blob):
            return
        yield kind, blob[p:p + size]
        p += size


def _wide(body: bytes, p: int) -> tuple:
    """XLWideString: a 4-byte count, then UTF-16 letters. (text or None for 0xFFFFFFFF, next position)."""
    n, = struct.unpack_from("<I", body, p)
    if n == 0xFFFFFFFF:
        return None, p + 4
    if n > 0x8000 or p + 4 + 2 * n > len(body):
        raise NotRead("a text is cut short")
    return body[p + 4:p + 4 + 2 * n].decode("utf-16-le", "replace"), p + 4 + 2 * n


def _bin_tokens(body: bytes, p: int) -> tuple:
    """(tokens, extra bytes) of a CellParsedFormula at p."""
    cce, = struct.unpack_from("<I", body, p)
    rgce = body[p + 4:p + 4 + cce]
    if len(rgce) < cce:
        raise NotRead("a formula is cut short")
    rest = p + 4 + cce
    cb = struct.unpack_from("<I", body, rest)[0] if rest + 4 <= len(body) else 0
    return rgce, body[rest + 4:rest + 4 + cb]


BIN_FORMULA = {8: "string", 9: "number", 10: "bool", 11: "error"}             # BrtFmlaString, Num, Bool, Error


def bin_sheet(blob: bytes, tab: dict | None = None, book: Book | None = None) -> list:
    """Cells of one xl/macrosheets/sheetN.bin part: formulas as text, stored values; sorted down each column.
    book: the workbook (bin_book) for sheet names, defined names and shared strings; without it the part is read alone and
    they are shown by number ([sheet ref N], NAME#N, "(shared string N)")."""
    book = book or Book(part_alone=True)
    out, row, shared = [], 0, {}
    for kind, body in bin_records(blob):
        try:
            if kind == 0 and len(body) >= 4:                               # BrtRowHdr: the row of the cells that follow
                row, = struct.unpack_from("<I", body)
            elif kind == 427 and len(body) >= 20:                          # BrtShrFmla: range (4 x 4 bytes), then the formula
                r1, _r2, c1, _c2 = struct.unpack_from("<IIII", body)
                shared[(r1, c1)] = _bin_tokens(body, 16)
            elif kind in BIN_FORMULA and len(body) >= 8:
                col, = struct.unpack_from("<I", body)
                p = 8
                if kind == 8:
                    value, p = _wide(body, p)
                elif kind == 9:
                    value, p = _number(struct.unpack_from("<d", body, p)[0]), p + 8
                elif kind == 10:
                    value, p = ("TRUE" if body[p] else "FALSE"), p + 1
                else:
                    value, p = ERRORS.get(body[p], "#ERROR"), p + 1
                raw = _bin_tokens(body, p + 2)
                text, calls, problem = formula(*raw, book, tab, b12=True, at=(row, col & 0x3FFF), shared=shared)
                cell = {"cell": f"{column(col & 0x3FFF)}{row + 1}", "row": row, "col": col, "formula": text, "calls": calls, "value": value or ""}
                if problem:
                    cell["problem"] = problem
                    if raw[0][:1] == b"\x01":
                        cell["_raw"] = raw
                out.append(cell)
            elif kind in (2, 3, 4, 5, 6, 7) and len(body) >= 9:          # value cells: RK, error, bool, real, text, shared text
                col, = struct.unpack_from("<I", body)
                value = (_rk(struct.unpack_from("<I", body, 8)[0]) if kind == 2 else ERRORS.get(body[8], "#ERROR") if kind == 3
                         else ("TRUE" if body[8] else "FALSE") if kind == 4 else _number(struct.unpack_from("<d", body, 8)[0]) if kind == 5
                         else _wide(body, 8)[0] if kind == 6 else _shared_string(book, struct.unpack_from('<I', body, 8)[0]))
                out.append({"cell": f"{column(col & 0x3FFF)}{row + 1}", "row": row, "col": col, "value": value})
        except (struct.error, IndexError, NotRead):
            out.append({"cell": f"row {row + 1}", "row": row, "col": 0x3FFF, "value": "", "problem": "a cell record could not be read"})
        if len(out) >= MAX_CELLS:
            break
    holder = {"cells": out, "problems": 0}
    _join_shared(holder, shared, lambda raw, at: formula(*raw, book, tab, b12=True, at=at, shared=shared))
    out.sort(key=lambda c: (c["col"], c["row"]))
    return out


def _shared_string(book: Book, i: int) -> str:
    return book.sst[i] if i < len(book.sst) else f"(shared string {i})"


def bin_workbook(blob: bytes, tab: dict | None = None) -> tuple:
    """(sheets [{"name", "state", "rel"}], defined names [{"name", "points_to", "hidden"}]) of xl/workbook.bin."""
    book = bin_book(blob, tab)
    return book.sheets, book.names


def bin_book(blob: bytes, tab: dict | None = None) -> Book:
    """The workbook part of a .xlsb (xl/workbook.bin) as a Book: sheets in tab order with their part id, the external sheet
    list and the defined names, so that formulas of the sheet parts show sheet names and names (xlm-03)."""
    book = Book()
    raw = []
    for kind, body in bin_records(blob):
        try:
            if kind == 156 and len(body) >= 12:                            # BrtBundleSh: state, tab id, part id, name
                state, = struct.unpack_from("<I", body)
                rel, p = _wide(body, 8)
                name, _ = _wide(body, p)
                book.sheets.append({"name": name or "", "state": STATES.get(state & 3, "visible"), "rel": rel or ""})
            elif kind == 357:                                              # BrtSupSelf
                book.supbooks.append("self")
            elif kind in (355, 356, 358):                                  # other workbooks, add-ins, the same workbook
                book.supbooks.append("self" if kind == 358 else "external")
            elif kind == 362 and len(body) >= 4:                           # BrtExternSheet
                n, = struct.unpack_from("<I", body)
                book.xti = [struct.unpack_from("<Iii", body, 4 + 12 * i) for i in range(min(n, 65536)) if 4 + 12 * i + 12 <= len(body)]
            elif kind == 39 and len(body) >= 9:                            # BrtName
                flags, _key, _itab = struct.unpack_from("<IBI", body)
                name, p = _wide(body, 9)
                cce, = struct.unpack_from("<I", body, p)
                raw.append((name or "", bool(flags & 1), body[p + 4:p + 4 + cce]))
        except (struct.error, IndexError, NotRead):
            continue
    book.names = [{"name": name, "points_to": "", "hidden": hidden} for name, hidden, _rgce in raw]
    for entry, (_name, _hidden, rgce) in zip(book.names, raw):
        text, _, problem = formula(rgce, b"", book, tab, b12=True)
        entry["points_to"] = text[1:] if text else ""
        if problem:
            entry["problem"] = problem
    return book


def bin_sst(blob: bytes) -> list:
    """Texts of xl/sharedStrings.bin: BrtSSTItem records (a flags byte, then the text)."""
    out = []
    for kind, body in bin_records(blob):
        if kind == 19 and len(body) >= 5:
            try:
                out.append(_wide(body, 1)[0] or "")
            except (struct.error, NotRead):
                out.append("")
            if len(out) >= MAX_CELLS:
                break
    return out


def xml_sst(blob: bytes) -> list:
    """Texts of xl/sharedStrings.xml: each <si> with its runs joined; the reading aids (<rPh>) left out."""
    text = re.sub(r"<rPh\b.*?</rPh>", "", blob.decode("utf-8", "replace"), flags=re.S)
    out = []
    for si in re.finditer(r"<si>(.*?)</si>|<si/>", text, re.S):
        out.append("".join(_unxml(t) for t in re.findall(r"<t(?:\s[^>]*)?>(.*?)</t>", si.group(1) or "", re.S)))
        if len(out) >= MAX_CELLS:
            break
    return out


def _rels(blob: bytes | None) -> dict:
    """{id: (type word, part path)} of a workbook's .rels part; paths are made full (xl/...)."""
    out = {}
    for tag in re.findall(r"<Relationship\b[^>]*>", (blob or b"").decode("utf-8", "replace")):
        rid, kind, target = (re.search(rf'\b{a}="([^"]*)"', tag) for a in ("Id", "Type", "Target"))
        if rid and target and 'TargetMode="External"' not in tag:
            path = target.group(1).lstrip("/") if target.group(1).startswith("/") else "xl/" + target.group(1)
            parts = []
            for piece in path.split("/"):
                if piece == "..":
                    parts = parts[:-1]
                elif piece not in ("", "."):
                    parts.append(piece)
            out[rid.group(1)] = ((kind.group(1).rsplit("/", 1)[-1] if kind else ""), "/".join(parts).lower())
    return out


def ooxml_book(parts: dict, tab: dict | None = None) -> dict:
    """The macro sheets of a whole .xlsm or .xlsb: parts {name: bytes} holding xl/workbook.*, its .rels, the shared strings
    and the macro sheet parts. Sheets get their real names and hidden state, formulas their sheet and defined names, cells
    their shared strings and shared formulas, and each sheet its rebuilt text (xlm-03). {"sheets", "names", "notes"}."""
    low = {k.lower(): v for k, v in parts.items()}
    binary = "xl/workbook.bin" in low
    notes = []
    rels = _rels(low.get("xl/_rels/workbook.bin.rels" if binary else "xl/_rels/workbook.xml.rels"))
    sst_part = next((p for k, p in rels.values() if k == "sharedStrings"), None)
    if binary:
        book = bin_book(low["xl/workbook.bin"], tab)
        sheets, names = book.sheets, book.names
        book.sst = bin_sst(low[sst_part]) if sst_part in low else []
        sst = book.sst
    else:
        sheets, names = xml_workbook(low.get("xl/workbook.xml", b""))
        sst = xml_sst(low[sst_part]) if sst_part in low else []
    out, used, plain = [], set(), []
    for s in sheets:
        kind, path = rels.get(s.get("rel", ""), ("", ""))
        if kind.lower() == "worksheet" and path in low:                # its constant cells, for formulas that read them
            cells = bin_sheet(low[path], tab, book) if binary else xml_sheet(low[path], sst)
            plain.append({"name": s["name"], "kind": "worksheet", "values": xlm_rebuild.values(cells)})
            continue
        if not (kind.lower() in ("xlmacrosheet", "xlintlmacrosheet") or path.startswith("xl/macrosheets/")):
            continue
        used.add(path)
        blob = low.get(path)
        if blob is None:
            notes.append(f"macro sheet {s['name']!r} is listed in the workbook, its part {path} is missing")
            continue
        cells = bin_sheet(blob, tab, book) if binary else xml_sheet(blob, sst)
        out.append({"name": s["name"], "state": s["state"], "kind": "macro sheet", "cells": cells, "part": path,
                    "problems": sum(1 for c in cells if c.get("problem"))})
    for path in sorted(p for p in low if p.startswith("xl/macrosheets/") and p.endswith((".xml", ".bin"))
                       and not p.rsplit("/", 1)[-1].startswith("binaryindex") and p not in used):
        cells = bin_sheet(low[path], tab, book) if binary else xml_sheet(low[path], sst)
        out.append({"name": path.rsplit("/", 1)[-1], "state": "visible", "kind": "macro sheet", "cells": cells, "part": path,
                    "problems": sum(1 for c in cells if c.get("problem"))})
        notes.append(f"the macro sheet part {path} is not listed in the workbook: its name and hidden state are not known")
    finish(out + plain)
    return {"sheets": out, "names": names, "notes": notes}


def finish(sheets: list) -> None:
    """The rebuilt text of each macro sheet (xlm_rebuild): joined from the formulas as written, nothing run. The constant
    cells of the other sheets (worksheets: "values"; macro sheets: their value cells) may be read by the formulas."""
    others = {}
    for s in sheets:
        if s.get("kind") == "macro sheet":
            others[s["name"].lower()] = xlm_rebuild.values(s.get("cells", []))
        elif s.get("values"):
            others[s["name"].lower()] = s["values"]
    for s in sheets:
        if s.get("kind") == "macro sheet":
            s["rebuilt"] = xlm_rebuild.rebuild(s, others)


def _unxml(s: str) -> str:
    return (s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'")
             .replace("&#10;", "\n").replace("&amp;", "&"))
