"""Function names hidden as numbers with a recipe that uses a table of the program's own (reva-more-02, gap G66).

Three kinds: a CRC with a polynomial of its own (worked out bit by bit or with a table, in both directions, 32 and 64 bits), an own table of 256 numbers
(turned and joined, multiplied and joined, or used like a CRC), and an own table that swaps the letters before an ordinary recipe.
A table is taken only when the code points at it, or when it has the build of a CRC table; the start value is found by running the recipe backwards (seedhash.py).
"""
from __future__ import annotations

import re
import struct
from collections import Counter

M, W = 0xFFFFFFFF, (1 << 64) - 1
MAX_TABLES, MAX_POLYNOMIALS, MAX_STARTS = 6, 24, 24
KNOWN = {0xEDB88320, 0x04C11DB7}                                          # 0xEDB88320 is searched with the ordinary ways; its other direction is not

_LEA = re.compile(rb"(?s)[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](.{4})")
_INDEX = re.compile(rb"(?s)[\x04\x0c\x14\x1c\x24\x2c\x34\x3c][\x05\x0d\x15\x1d\x25\x2d\x35\x3d\x85\x8d\x95\x9d\xa5\xad\xb5\xbd\xc5\xcd\xd5\xdd\xe5\xed\xf5\xfd](?=(.{4}))")
_FAR = re.compile(rb"(?s)(?:[\x84\x8c\x94\x9c\xa4\xac\xb4\xbc].|[\x80-\x83\x85-\x8b\x8d-\x93\x95-\x9b\x9d-\xa3\xa5-\xab\xad-\xb3\xb5-\xbb\xbd-\xbf])(?=(.{4}))")
_JOIN = re.compile(rb"(?s)(?:[\x35\x25]|\x81[\xf0-\xf7\xe0-\xe7])(.{4})")            # xor and and with a number
_MOVE = re.compile(rb"(?s)[\xb8-\xbf](?=(.{4}))")


def crc_table(poly: int, up: bool, bits: int = 32) -> list:
    full, out = (1 << bits) - 1, []
    for i in range(256):
        v = i << bits - 8 if up else i
        for _ in range(8):
            v = (v << 1 & full) ^ (poly if v >> bits - 1 else 0) if up else v >> 1 ^ (poly if v & 1 else 0)
        out.append(v)
    return out


def _down(table: list, bits: int):
    """v = v >> 8 ^ table[(v ^ c) & 255]"""
    back = {t >> bits - 8: (t, i) for i, t in enumerate(table)}
    full = (1 << bits) - 1

    def forward(text: bytes, v: int) -> int:
        for c in text:
            v = v >> 8 ^ table[(v ^ c) & 255]
        return v

    def backward(text: bytes, v: int) -> int:
        for c in reversed(text):
            t, i = back[v >> bits - 8]
            v = (v ^ t) << 8 & full | i ^ c
        return v
    return forward, backward if len(back) == 256 else None


def _up(table: list, bits: int):
    """v = v << 8 ^ table[v >> 24 ^ c]"""
    back = {t & 255: (t, i) for i, t in enumerate(table)}
    full, top = (1 << bits) - 1, bits - 8

    def forward(text: bytes, v: int) -> int:
        for c in text:
            v = v << 8 & full ^ table[v >> top ^ c]
        return v

    def backward(text: bytes, v: int) -> int:
        for c in reversed(text):
            t, i = back[v & 255]
            v = (v ^ t) >> 8 | (i ^ c) << top
        return v
    return forward, backward if len(back) == 256 else None


def _turned(table: list, right: int, bits: int):
    """v = (v turned) ^ table[c]"""
    full, left = (1 << bits) - 1, bits - right

    def forward(text: bytes, v: int) -> int:
        for c in text:
            v = (v >> right | v << left) & full ^ table[c]
        return v

    def backward(text: bytes, v: int) -> int:
        for c in reversed(text):
            v ^= table[c]
            v = (v << right | v >> left) & full
        return v
    return forward, backward


def _times(table: list, factor: int, plus: bool, bits: int):
    """v = v * factor ^ table[c], or + table[c]"""
    full, back = (1 << bits) - 1, pow(factor, -1, 1 << bits)

    def forward(text: bytes, v: int) -> int:
        for c in text:
            v = v * factor + table[c] & full if plus else v * factor & full ^ table[c]
        return v

    def backward(text: bytes, v: int) -> int:
        for c in reversed(text):
            v = ((v - table[c] if plus else v ^ table[c]) * back) & full
        return v
    return forward, backward


def _fixed(forward, start: int):
    """A recipe that cannot be run backwards: one start value is tried. Numbers that do not fit give answers that never agree with each other."""
    def backward(text: bytes, v: int) -> int:
        return start if forward(text, start) == v else -1 - v - (int.from_bytes(text, "little") << 64)
    return forward, backward


def pointed_at(data: bytes, image, kind: str, halves) -> list:
    """Offsets of the data the code points at (those pointed at most often first)."""
    hits = Counter()

    def add(*addresses):
        for a in addresses:
            at = image.offset(a & W)
            if at is not None:
                hits[at] += 1
                return
    first = min((a for a, _n, _o in image.parts), default=0)
    lowest = first & ~0xFFFF
    for base, _offset, code in image.code:
        if kind == "x86":
            if image.bits == 64:
                for m in _LEA.finditer(code):
                    add(base + m.end() + int.from_bytes(m[1], "little", signed=True))
            for find in (_INDEX, _FAR) + ((_MOVE,) if image.bits == 32 else ()):
                for m in find.finditer(code):
                    v = int.from_bytes(m[1], "little")
                    if v > 0x1000:
                        if v >= first or image.bits == 32:
                            add(v)
                        elif image.bits == 64:
                            add(lowest + v)
        elif kind == "arm64":
            pages = {}
            for i, w in enumerate(struct.unpack(f"<{len(code) // 4}I", code[:len(code) // 4 * 4])):
                if w & 0x9F000000 in (0x90000000, 0x10000000):            # adrp, adr
                    d = (w >> 5 & 0x7FFFF) << 2 | w >> 29 & 3
                    d -= (d & 0x100000) << 1
                    if w >> 31:
                        pages[w & 31] = (base + i * 4 & ~0xFFF) + (d << 12), i
                    else:
                        add(base + i * 4 + d)
                elif w & 0xFFC00000 == 0x91000000 and w >> 5 & 31 in pages and i - pages[w >> 5 & 31][1] < 64:
                    add(pages[w >> 5 & 31][0] + (w >> 10 & 0xFFF))
        elif kind == "arm":
            for at, v in halves(code)[0]:
                add(v)
            for at in range(0, len(code) - 3, 2):                         # a distance from the place where the program is: ldr r3, [pc, ..]; add r3, pc
                a, = struct.unpack_from("<H", code, at)
                if a & 0xF800 == 0x4800:
                    spot, reg, short = (at + 4 & ~3) + (a & 255) * 4, a >> 8 & 7, True
                elif a == 0xF8DF:
                    b, = struct.unpack_from("<H", code, at + 2)
                    spot, reg, short = (at + 4 & ~3) + (b & 0xFFF), b >> 12, True
                elif at % 4 == 0 and struct.unpack_from("<I", code, at)[0] & 0x0F7F0000 == 0x051F0000:
                    w, = struct.unpack_from("<I", code, at)
                    spot, reg, short = at + 8 + ((w & 0xFFF) if w & 0x800000 else -(w & 0xFFF)), w >> 12 & 15, False
                else:
                    continue
                if not 0 <= spot <= len(code) - 4:
                    continue
                v = int.from_bytes(code[spot:spot + 4], "little")
                for x in range(at + (2 if short else 4), min(len(code) - 3, at + 60), 2 if short else 4):
                    if short:
                        h, = struct.unpack_from("<H", code, x)
                        if h & 0xFF78 == 0x4478 and (h & 7 | h >> 4 & 8) == reg:
                            add(base + x + 4 + v & M)
                            break
                    else:
                        w2, = struct.unpack_from("<I", code, x)
                        if w2 & 0x0FFF0FFF in (0x008F0000 | reg, 0x0080000F | reg << 16):
                            add(base + x + 8 + v & M)
                            break
    return [at for at, _ in hits.most_common()]


def _numbers(data: bytes, at: int, bits: int) -> list | None:
    size = bits // 8 * 256
    raw = data[at:at + size]
    if len(raw) < size or raw.count(0) > size // 4 or len(set(raw)) < 100:
        return None
    row = list(struct.unpack("<256I" if bits == 32 else "<256Q", raw))
    return row if len(set(row)) > 249 else None


def _mixed(row: list, bits: int) -> bool:
    """Numbers without an order: a table of a recipe, not addresses, texts or sizes."""
    return all(len({v >> n & 255 for v in row}) > 89 for n in range(0, bits, 8))


def _crc_like(row: list) -> bool:
    return row[0] == 0 and all(row[i ^ 1] == row[i] ^ row[1] and row[i ^ 2] == row[i] ^ row[2] and row[i ^ 64] == row[i] ^ row[64] for i in range(0, 256, 3))


def tables(data: bytes, places: list, wide: bool = True) -> tuple:
    """(polynomials: [(number, up?, bits)], tables of numbers: [(offset, bits, row)], tables of letters: [(offset, 256 bytes)])"""
    crc, own, letters = [], [], []
    for at in places:
        raw = data[at:at + 256]
        if len(raw) == 256 and len(set(raw)) == 256 and sum(x == i for i, x in enumerate(raw)) < 128:
            letters.append((at, raw))
            continue
        rows = [(bits, row) for bits in (32, 64) if (row := _numbers(data, at, bits))]
        found = [(bits, row) for bits, row in rows if _crc_like(row)]
        for bits, row in found:
            crc += [(poly, up, bits) for poly, up in ((row[128], False), (row[1], True)) if crc_table(poly, up, bits) == row]
        if not found:                                                     # a table of 64-bit numbers looks like a longer one of 32-bit numbers, too
            own += [(at, bits, row) for bits, row in rows if _mixed(row, bits) and (bits == 32 or wide)]
    return list(dict.fromkeys(crc)), own[:MAX_TABLES], letters[:MAX_TABLES]


def polynomials(image, kind: str, plain: list) -> tuple:
    """Numbers in the code that may be the polynomial of a CRC worked out bit by bit, those joined with XOR or AND first. In a real one about half of the bits are set."""
    often, joined = Counter(v for _, v in plain), Counter()
    for _base, _offset, code in image.code if kind == "x86" else ():
        for m in _JOIN.finditer(code):
            joined[int.from_bytes(m[1], "little")] += 1
    out, sure = [], 0
    for v in sorted(often | joined, key=lambda x: (-joined[x], -often[x], x)):
        if 8 <= v.bit_count() <= 24 and v > 0xFFFFFF and v not in KNOWN - {0x04C11DB7}:
            if v >> 31:
                out.append((v, False, 32))
            if v & 1:
                out.append((v, True, 32))
            sure = len(out) if v in joined else sure
    return out, sure


def ways(data: bytes, image, kind: str, halves, plain: list, starts: list, factors: list, turned: Counter, ordinary: dict, long: bool) -> tuple:
    """(recipes for 32 bits, for 64 bits, were there too many polynomials?) in the form of seedhash.WAYS, with a fourth part: how the start value goes through the recipe."""
    narrow, wide = {}, {}
    crc, own, letters = tables(data, pointed_at(data, image, kind, halves), long)
    steps, sure = polynomials(image, kind, plain)
    for poly, up, bits in dict.fromkeys(crc[:MAX_POLYNOMIALS] + steps[:MAX_POLYNOMIALS]):
        if (poly, up) == (0xEDB88320, False):
            continue
        name = f"CRC with the polynomial {poly:#x}" + (", highest bit first" if up else "") + (", 64 bits" if bits == 64 else "")
        (wide if bits == 64 else narrow)[name] = (_up if up else _down)(crc_table(poly, up, bits), bits), 0, 0, "xor"
    for at, bits, row in own:
        goal, end = (wide, ", 64 bits") if bits == 64 else (narrow, "")
        where = f"own table at offset {at:#x}"
        for make, name in ((_down, "table step like CRC"), (_up, "table step like CRC, highest bit first")):
            forward, backward = make(row, bits)
            if backward:
                goal[f"{name}, {where}{end}"] = (forward, backward), 0, 0, ""
            else:
                for v in dict.fromkeys([0, (1 << bits) - 1, *starts[:MAX_STARTS]]):
                    goal[f"{name}, {where}, start value {v:#x}{end}"] = _fixed(forward, v), v, 0, "fixed"
        for n in dict.fromkeys([bits - 1, *(n for (b, n), _c in turned.most_common(12) if b == bits), bits - 5, bits - 7, 13, *(range(1, 64) if bits > image.bits else ())]):      # a 32-bit processor turns 64 bits in halves: the number stands nowhere
            goal[f"ROL-{bits - n} with XOR, {where}{end}"] = _turned(row, n, bits), 0, 0, "xor"
        for k in dict.fromkeys([33, 31, 65599, 0x01000193, 37, 65, 129, 257, *factors[:8]]) if bits == 32 else ():
            for plus in (False, True):
                goal[f"times {k if k < 65536 else hex(k)}, then {'add' if plus else 'XOR'}, {where}{end}"] = _times(row, k, plus, bits), 0, 0, "add" if plus else ""
    for at, raw in letters:
        for name, (recipe, start, end) in ordinary.items():
            (wide if "64 bits" in name else narrow)[f"{name}, letters changed by an own table at offset {at:#x}" + (", 64 bits" if "64 bits" in name else "")] = recipe, start, end, "letters", raw
    return narrow, wide, sure > MAX_POLYNOMIALS
