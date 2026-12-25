"""P-code of VBA macros: the compiled form that Office keeps next to the source text, listed line by line. Nothing is run.

Microsoft does not describe this form (MS-OVBA 2.3.4.3 calls it implementation-specific). The table below is our own: it was worked out
from 58 freely licensed public documents that hold both forms, by comparing every compiled line with its source line
(lab/pcode_derive.md). Analogy: reading an unknown shorthand with the help of the same letters written out in full.
Only opcodes seen there are named. A line with any other opcode is shown as bytes and counted as not read.

Why it matters: Office may run the compiled form instead of the source, and the two can be made different on purpose.
"""
from __future__ import annotations

import re
import struct

MAX_LINES = 65535
MARK = b"\xfe\xca"
# kinds of operands: n name, a number of arguments, w one word, d whole number of 4 bytes, q of 8 bytes, f decimal number, t date, c currency,
# s text, r comment (position, text), o place of a declaration (4 bytes), l list of line breaks
TABLE = """
02 xor|03 or|04 and|05 equal|06 not-equal|07 less-or-equal|08 greater-or-equal|09 less|0A greater|0B add|0C subtract|0D mod|0E divide-whole|0F multiply
10 divide|11 join-text|12 like|13 power|14 is|15 not|16 negative|17 abs|18 fix|19 int|1A sgn|1B len|1C lenb|1D brackets|1E file-number
20 get n|21 get-member n|23 get-index a|24 get-with-arguments n a|25 get-member-with-arguments n a|27 store n|28 store-member n|2A store-index a
2B store-with-arguments n a|2C store-member-with-arguments n a|2E set n|2F set-member n|31 set-index a|32 set-with-arguments n a|33 set-member-with-arguments n a
35 with-get n|37 with-get-with-arguments n a|39 with-store n|3B with-store-with-arguments n a|3D with-set n
41 call n a|42 call-member n a|43 with-call n a|44 array w a|45 debug-assert|46 colon w|47 then-on-same-line|4A addressof n
4B case-value|4C case-range|4D case-is-greater|4E case-is-less|51 case-is-not-equal|53 case-else|54 case-end|56 close a|58 convert|59 cverr|5B debug|5D dim|5E field
5F do|61 do-until|62 do-while|63 else-on-same-line|64 else|65 elseif|67 end|69 end-function|6A end-if-on-same-line|6B end-if|6D end-property|6E end-select|6F end-sub
70 end-type|71 end-with|72 erase a|74 event o|75 raiseevent n a|78 exit-do|79 exit-for|7A exit-function|7B exit-property|7C exit-sub|84 instr-2|85 instr-3|86 instr-4|88 instrb-3|89 instrb-4|8A lbound w|8E strcomp-3
91 ubound w|92 for|93 for-each|95 for-step|96 procedure o|99 gosub n|9A goto n|9B if-on-same-line|9C if|9D typeof w|9F implements o|A3 label n|A4 let|A6 line-breaks l|A7 line-input
A9 currency c|AA date t|AB no-record-length|AC number w|AD number d|AE number q|AF hex w|B0 hex d|B1 hex q|B2 nothing|B7 decimal f|B9 text s|BA constant
BC loop|BD loop-until|BE loop-while|BF lset|C2 redim-member n a o|C3 with-redim n a o|C6 mid-store|C7 midb-store|C9 new w|CA next|CB next-variable|CC on-error n|CF open w
D0 option|D1 default-lower-bound|D2 byval|D3 left-out|D4 named-argument n|D5 print-to-file|D6 print-call-result|D8 print-comma|D9 print-end|DA print-semicolon|DB print-empty|DC print-start
E3 comment r|E4 redim n a o|E5 redim-as n a o|E6 declare l|E8 resume n|E9 return|EA select-call-result|ED select-case|F0 set-statement|F3 type o|F5 variable o|F6 wend|F7 while|F8 with|FA parameter-default
FB #const n|FC #if|FD #else|FE #elseif|FF #end-if|100 #|101 loop-variable|102 loop-start|104 with-start|106 end-enum
"""
OPS = {int(x.split()[0], 16): (x.split()[1], x.split()[2:]) for x in TABLE.replace("\n", "|").split("|") if x}
WORDS = {"n": 1, "a": 1, "w": 1, "d": 2, "o": 2, "q": 4, "f": 4, "t": 4, "c": 4}
TYPES = {2: "Integer", 3: "Long", 4: "Single", 5: "Double", 6: "Currency", 7: "Date", 8: "String", 9: "Object", 10: "Error", 11: "Boolean", 12: "Variant", 17: "Byte"}
KINDS = {1: "Sub", 2: "Function", 5: "Public Sub", 6: "Public Function or Property"}
SCOPES = {0: "", 1: "Const", 4: "Global", 8: "Public", 9: "Public Const", 16: "Private", 17: "Private Const", 32: "Static"}
CONSTANTS = ("False", "True", "Null", "Empty")
OPEN = {1: "Input", 2: "Output"}
# words with a fixed number (the number in the line; the same in all three number ranges)
FIXED = {0x02: "Abs", 0x03: "Access", 0x08: "Append", 0x09: "Array", 0x0B: "Assert", 0x0C: "B", 0x0D: "Base", 0x16: "CBool", 0x17: "CByte", 0x18: "CCur", 0x19: "CDate", 0x1A: "CDec",
         0x1B: "CDbl", 0x1E: "CInt", 0x20: "CLng", 0x21: "Close", 0x22: "Compare", 0x24: "CSng", 0x25: "CStr", 0x28: "CVar", 0x2A: "CVErr", 0x2D: "Date", 0x3F: "Dir", 0x42: "DoEvents",
         0x48: "End", 0x4D: "Error", 0x52: "F", 0x54: "Fix", 0x56: "Format", 0x58: "FreeFile", 0x5C: "Global", 0x5F: "GoTo", 0x68: "InStr", 0x6A: "Int", 0x6E: "Left", 0x6F: "Len",
         0x74: "Line", 0x76: "Load", 0x7D: "Mid", 0x7F: "MidB", 0x82: "Module", 0x83: "Name", 0x89: "Object", 0x8B: "Open", 0x8C: "Option", 0x8F: "Output", 0x94: "Property",
         0x9A: "Randomize", 0xA0: "RGB", 0xA4: "Select", 0xA6: "Sgn", 0xAE: "String", 0xB2: "Text", 0xB6: "Type", 0xB8: "UBound", 0xC0: "Width", 0xE6: "_"}


class Names:
    """The name table of the project (stream _VBA_PROJECT)."""

    def __init__(self, data: bytes, codec: str = "cp1252"):
        self.version = struct.unpack_from("<H", data, 2)[0] if len(data) > 4 else 0
        for m in re.finditer(rb"\x80\x00\x00\x00\x00", data):
            for at in (m.end() + 1, m.end()):
                try:
                    if self._read(data, at, codec):
                        return
                except (struct.error, IndexError):
                    continue
        raise ValueError("the name table of the project was not found")

    def _read(self, d: bytes, p: int, codec: str) -> bool:
        highest, count, self.base = struct.unpack_from("<HHH", d, p)
        own = highest - self.base
        if not 0xE0 <= self.base < 0x200 or not 0 < own <= count:
            return False
        p, self.fixed, self.own = p + 10, {}, []
        for i in range(count):
            changed = i < count - own                              # fixed words written in another way come first, with their number
            if changed:
                number = struct.unpack_from("<H", d, p + 2)[0]
                p += 4
            start = p + 2 + (6 if d[p + 1] & 0x80 else 0)
            end = start + d[p]
            if end > len(d):                                        # an empty name does occur
                return False
            text = d[start:end].decode(codec, "replace")
            if changed:
                self.fixed[number + 1] = text
                p = end
            else:
                self.own.append(text)
                p = end + 4
        return d[p:p + 4] == b"\x02\xff\xff\x01"

    def name(self, word: int) -> tuple:
        """(text, is it really known)"""
        number = word >> 1
        if word == 0xFFFF:
            return "Me", True
        if number > self.base:
            at = number - self.base - 1
            return (self.own[at], True) if at < len(self.own) else (f"name-{number}", False)
        text = self.fixed.get(number) or FIXED.get(number)
        return (text, True) if text else (f"built-in-word-{number}", False)


def _high(op: int) -> int:
    """32-bit Office has no 8 byte numbers; its numbers after them are lower by 1, 2 or 3."""
    return op if op < 0xAE else op + 1 if op < 0xB0 else op + 2 if op < 0xB3 else op + 3


def _line(code: bytes, names: Names, small: bool, codec: str) -> tuple:
    """(steps, names used, texts in quotes) of one line; ValueError when an opcode is not in the table or the length does not fit."""
    out, used, quoted, p, end = [], [], [], 0, len(code)
    while p < end:
        if p + 2 > end:
            raise ValueError("odd length")
        word, = struct.unpack_from("<H", code, p)
        p += 2
        op, flag = word & 0x3FF, word >> 10
        op = _high(op) if small else op
        if op not in OPS:
            raise ValueError(f"opcode {op:X} is not in the table")
        title, kinds = OPS[op]
        parts = [title]
        for kind in kinds:
            if kind in "srl":
                head = 4 if kind == "r" else 2
                if p + head > end:
                    raise ValueError("cut short")
                size, = struct.unpack_from("<H", code, p + head - 2)
                raw = code[p + head:p + head + size]
                p += head + size + (size & 1)
                if p > end:
                    raise ValueError("cut short")
                if kind == "s":
                    quoted.append(raw.decode(codec, "replace"))
                    parts.append('"' + quoted[-1].replace('"', '""') + '"')
                elif kind == "r":
                    parts.append("'" + raw.decode(codec, "replace"))
                continue
            size = 2 * WORDS[kind]
            raw = code[p:p + size]
            p += size
            if p > end:
                raise ValueError("cut short")
            value = int.from_bytes(raw, "little")
            if kind == "n":
                if title in ("on-error", "resume") and flag:
                    parts.append({("on-error", 1): "Resume Next", ("on-error", 2): "GoTo 0"}.get((title, flag), ""))
                    continue
                text, known = names.name(value)
                if known and text != "Me":
                    used.append(text)
                parts.append((f"[{text}]" if flag & 32 else text) + ("$" if op in (0x24, 0x25) and flag & 8 else ""))
            elif kind == "a":
                parts.append(f"({value})")
            elif kind == "f":
                parts.append(repr(struct.unpack("<d", raw)[0]))
            elif kind == "t":
                parts.append(f"day {struct.unpack('<d', raw)[0]!r}")
            elif kind == "c":
                whole = int.from_bytes(raw, "little", signed=True)
                parts.append(f"{'-' if whole < 0 else ''}{abs(whole) // 10000}.{abs(whole) % 10000:04}")
            elif kind == "o":
                if op == 0xF5 and flag & 16:
                    p += 2                                         # one more word: fixed length, "As New" or WithEvents
                    if p > end:
                        raise ValueError("cut short")
                if op == 0x96:
                    parts.append(KINDS.get(flag, f"kind {flag}"))
            elif op in (0xAF, 0xB0, 0xB1):
                parts.append(f"&H{value:X}")
            elif op in (0xAC, 0xAD, 0xAE):
                parts.append(str(int.from_bytes(raw, "little", signed=True)))
            elif op == 0xCF:
                parts.append(OPEN.get(value, f"mode {value}"))
        if op == 0xBA:
            parts = [CONSTANTS[flag] if flag < 4 else f"constant {flag}"]
        elif op == 0x58:
            parts.append(f"to {TYPES.get(flag, flag)}")
        elif op == 0x5D and flag:
            parts.append(SCOPES.get(flag, f"kind {flag}"))
        elif op in (0xE4, 0xE5, 0xC2, 0xC3) and flag & 16:
            parts.append("Preserve")
        elif op == 0xD0:
            parts.append({4: "Explicit", 5: "Private Module"}.get(flag, f"kind {flag}"))
        out.append(" ".join(x for x in parts if x))
    return out, used, quoted


def module(raw: bytes, names: Names, codec: str = "cp1252") -> dict:
    """{"steps": [[step, ...] for every line], "unread": n, "names": set, "texts": set} of the part of a module stream before its source."""
    at = raw.rfind(MARK)
    if at < 0 or at + 6 > len(raw):
        raise ValueError("no compiled lines found")
    count, = struct.unpack_from("<H", raw, at + 4)
    rows, table = at + 6, []
    if rows + 12 * count + 10 > len(raw):
        raise ValueError("the table of compiled lines is cut short")
    for i in range(count):
        size, _, place = struct.unpack_from("<HHI", raw, rows + 12 * i + 4)
        table.append((size, place))
    start = rows + 12 * count + 10
    total, = struct.unpack_from("<I", raw, start - 4)
    code = raw[start:start + total]
    best = None
    for small in ((False, True) if names.base != 0xFF else (True, False)):           # the numbering is chosen by what can be read
        res = {"steps": [], "unread": 0, "names": set(), "texts": set(), "numbering": "32-bit" if small else "64-bit", "reasons": []}
        for size, place in table:
            if place == 0xFFFFFFFF or not size:
                res["steps"].append([])
                continue
            part = code[place:place + size]
            try:
                if len(part) != size:
                    raise ValueError("the line lies outside the compiled code")
                steps, used, quoted = _line(part, names, small, codec)
                unknown = any(re.search(r" \[?name-\d+", s) for s in steps)
                res["names"].update(used)
                res["texts"].update(quoted)
                res["unread"] += unknown
            except ValueError as exc:
                steps = [f"not read ({exc}): {part[:40].hex(' ', 2)}"]
                res["unread"] += 1
                res["reasons"].append(str(exc))
            res["steps"].append(steps)
        if best is None or res["unread"] < best["unread"]:
            best = res
        if not best["unread"]:
            break
    return best


def words(res: dict) -> str:
    """Names and texts of every line, so that the same word rules as for the source can look at them."""
    out = []
    for steps in res["steps"]:
        row = []
        for s in steps:
            kind, _, rest = s.partition(" ")
            row.append(("." if "member" in kind or kind.startswith("with-") else "") + re.sub(r" \(\d+\)$", " (", rest) if kind != "comment" else "")
        out.append(" ".join(x for x in row if x))
    return "\n".join(out)


def listing(res: dict) -> str:
    return "\n".join("; ".join(x.replace("\n", " ") for x in steps) for steps in res["steps"])


def only_compiled(res: dict, source: str) -> list:
    """Names and texts of the compiled form that are nowhere in the source text."""
    low = source.lower()
    return sorted((x for x in res["names"] | {t.replace('"', '""') for t in res["texts"]} if x.strip() and x.lower() not in low), key=lambda x: (-len(x), x))
