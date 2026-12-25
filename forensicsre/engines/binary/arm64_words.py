"""ARM64 words that arm64.py, neon.py and sve.py do not read themselves: the rest of SVE and SVE2, matrix words (SME), memory tags, bfloat16, 8-bit floating point, memory copy,
128-bit atomics and more (reva-more-04, G68). Nothing is run.

Analogy: a table of moulds. Each row says which bits of the word are fixed, and which bits make which number in the text. The rows were worked out in our lab by experiment
(lab/make_word_table.py: change one bit, look what GNU objdump then says) and judged with LLVM. File: data/arm64_words.txt.
"""
from functools import lru_cache
from pathlib import Path
import re

from .arm64 import Place, Shown, Unknown, _float_text
from .disasm import Target
from .sve import _bitmask

PATTERN = {0: "pow2", **{n: f"vl{n}" for n in range(1, 9)}, 9: "vl16", 10: "vl32", 11: "vl64", 12: "vl128", 13: "vl256", 29: "mul4", 30: "mul3", 31: "all"}
MARK = re.compile(r"(pat|prf|goal|x|w)?([@%])")


@lru_cache(1)
def rows() -> dict:
    """{upper 8 bits: [row, ...]}, the rows with most fixed bits first."""
    out = {}
    for line in (Path(__file__).resolve().parents[2] / "data" / "arm64_words.txt").read_text(encoding="utf-8").splitlines():
        cells = line.split("|") + [""] * 6
        mask, value = int(cells[0], 16), int(cells[1], 16)
        for top in range(256):
            if top & mask >> 24 == value >> 24:
                out.setdefault(top, []).append((mask, value, cells))
    return out


def _prefetch(n: int) -> str:
    return f"#{n}" if n & 7 in (6, 7) else f"{('pld', 'pst')[n >> 3]}l{(n >> 1 & 3) + 1}{('keep', 'strm')[n & 1]}"


def _allowed(w: int, cell: str) -> bool:
    for part in cell.split():
        m, v = map(int, part.split(":"))
        if w & m == v if m >= 0 else w >> (v >> 8) & (1 << -m) - 1 == w >> (v & 255) & (1 << -m) - 1:
            return False
    return True


LOGIC = ("and", "bic", "eor", "sel", "orr", "orn", "nor", "nand")
COPY = ("", "wt", "rt", "t", "wn", "wtwn", "rtwn", "twn", "rn", "wtrn", "rtrn", "trn", "n", "wtn", "rtn", "tn")


def _by_hand(w: int) -> str:
    """Words whose rule is not "these bits are this number"."""
    d, n, m, size = w & 31, w >> 5 & 31, w >> 16 & 31, w >> 22 & 3
    t = "bhsd"[size]
    if w & 0xFFFC0000 == 0x05C00000:                                       # a repeated mask
        width, value = _bitmask(w >> 17 & 1, w >> 11 & 63, w >> 5 & 63)
        whole = value * (0xFFFFFFFFFFFFFFFF // ((1 << width) - 1))
        short = False                                                      # could the plain "mov" with a small number say the same?
        for bits in (8, 16, 32, 64):
            part = whole & (1 << bits) - 1
            if part * (0xFFFFFFFFFFFFFFFF // ((1 << bits) - 1)) == whole:
                signed = part - (part >> bits - 1 << bits)
                short |= bits == 8 or -128 <= signed < 128 or not part & 255 and -32768 <= signed < 32768
        return f"{'dupm' if short else 'mov'} z{d}.{dict(zip((8, 16, 32, 64), 'bhsd'))[width]}, #{value:#x}"
    if w & 0xFF30E000 == 0x0510C000 and size:
        return f"fmov z{d}.{t}, p{m & 15}/m, {_float_text(w >> 5 & 255)}"
    if w & 0xFF3FE000 == 0x2539C000 and size:
        return f"fmov z{d}.{t}, {_float_text(w >> 5 & 255)}"
    if w & 0xFF20FC00 == 0x05202000 and m:                                 # one element everywhere
        low = (m & -m).bit_length() - 1
        spot = (size << 5 | m) >> low + 1
        return f"mov z{d}.{'bhsdq'[low]}, " + (f"z{n}.{'bhsdq'[low]}[{spot}]" if spot else f"{'bhsdq'[low]}{n}")
    if w & 0xFFFFFC10 == 0x05AA3800:
        return f"pmov p{d & 15}.d, z{n}[1]"
    if w & 0xFF30C000 == 0x25004000:                                       # logic on masks
        name, flag, pg, pn, pm, pd = LOGIC[w >> 21 & 4 | w >> 8 & 2 | w >> 4 & 1], "s" * (w >> 22 & 1), w >> 10 & 15, w >> 5 & 15, m & 15, w & 15
        if name == "sel":
            if flag:
                raise Unknown
            return f"mov p{pd}.b, p{pg}/m, p{pn}.b" if pd == pm else f"sel p{pd}.b, p{pg}, p{pn}.b, p{pm}.b"
        if name == "orr" and pg == pn == pm:
            return f"mov{flag} p{pd}.b, p{pn}.b"
        if name == "and" and pn == pm or name == "eor" and pm == pg:
            return f"{'mov' if name == 'and' else 'not'}{flag} p{pd}.b, p{pg}/z, p{pn}.b"
        return f"{name}{flag} p{pd}.b, p{pg}/z, p{pn}.b, p{pm}.b"
    if w & 0xFFBFFE10 == 0x2518F000:
        return f"rdffr{'s' * (w >> 22 & 1)} p{d & 15}.b, p{n & 15}/z"
    if w & 0xFFFFFE1F == 0x25289000:
        return f"wrffr p{n & 15}.b"
    if w & 0xFF20C000 == 0x0420C000 and (w >> 12 & 3 == 3 or w >> 12 & 3 == 0 and size):   # counts: more or fewer by so many elements
        wide, down, plain = w >> 20 & 1, w >> 11 & 1, w >> 10 & 1
        unit, times = t.replace("s", "w"), (w >> 16 & 15) + 1
        if w >> 12 & 3 == 3:
            name = ("sq", "uq")[plain] + ("inc", "dec")[down]
            reg = lambda k: k + ("zr" if d == 31 else str(d))
            first = f"{reg('x')}, {reg('w')}" if not wide and not plain else reg("wx"[wide])
        else:
            if wide and down:
                raise Unknown
            name, first = (("inc", "dec")[plain] if wide else ("sq", "uq")[plain] + ("inc", "dec")[down]), f"z{d}.{t}"
        which = PATTERN.get(n, f"#{n}")
        return f"{name}{unit} {first}" + (f", {which}" if times > 1 or n != 31 else "") + (f", mul #{times}" if times > 1 else "")
    if w & 0xFB200C00 == 0x19000400:                                       # memory copy and memory set, in three steps
        other, step = w >> 26 & 1, size
        if d == n or d == m or m == n or d == 31 or n == 31 or m == 31 and step < 3:
            raise Unknown
        if step < 3:
            return f"cpy{'' if other else 'f'}{'pme'[step]}{COPY[w >> 12 & 15]} [x{d}]!, [x{m}]!, x{n}!"
        if w >> 14 & 3 == 3:
            raise Unknown
        return f"set{'g' * other}{'pme'[w >> 14 & 3]}{('', 't', 'n', 'tn')[w >> 12 & 3]} [x{d}]!, x{n}!, {'xzr' if m == 31 else f'x{m}'}"
    raise Unknown


def read(w: int, pc: int) -> tuple:
    try:
        name, _, rest = _by_hand(w).partition(" ")
        return name, _operands(rest, False)
    except Unknown:
        pass
    for mask, value, cells in rows().get(w >> 24, ()):
        if w & mask == value and _allowed(w, cells[5]):
            return cells[2], _operands(_text(w, pc, cells), "goal" in cells[3])
    raise Unknown


def _operands(text: str, goal: bool) -> list:
    """The text cut at its commas: registers as plain names, a simple place in memory as a Place."""
    if m := re.fullmatch(r"(.*?),? ?(\[(sp|x\d+)(?:, #(-?\d+))?\](!?)(?:, #(-?\d+))?)", text):
        mode = "pre" if m[5] else "post" if m[6] else ""
        return _operands(m[1], False) + [Place(m[3], int(m[6] or m[4] or 0), mode, shown=m[2])]
    if not text:
        return []
    parts = [x.strip() for x in re.split(r",(?![^\[{]*[\]}])", text)]
    out = [x if re.fullmatch(r"[xwvqdshb]\d+(\.\d*[bhsdq])?|sp|wsp|xzr|wzr", x) else Shown(x) for x in parts]
    if goal:
        out[-1] = Target(int(parts[-1], 16))
    return out


def _text(w: int, pc: int, cells: list) -> str:
    numbers = []
    for slot in cells[4].split():
        base, *parts = slot.split(",")
        total = int(base)
        for part in parts:
            weight, _, place = part.partition("*")
            low, _, length = place.partition(":")
            total += int(weight) * (w >> int(low) & (1 << int(length)) - 1)
        numbers.append(total)
    for part in cells[8].split():
        at, more, first = map(int, part.split(":"))
        numbers[at] = (numbers[first] + more) % (16 if "{p@" in cells[3] else 32)
    zero, stack = (set(map(int, c.split(","))) if c else set() for c in cells[6:8])
    at = -1

    def one(m):
        nonlocal at
        at += 1
        n, kind = numbers[at], m[1] or ""
        if kind == "pat":
            return PATTERN.get(n, f"#{n}")
        if kind == "prf":
            return _prefetch(n)
        if kind == "goal":
            return f"{pc + n & 0xFFFFFFFFFFFFFFFF:#x}"
        if n == 31 and at in stack:
            return kind.replace("x", "sp").replace("w", "wsp")
        if n == 31 and at in zero:
            return kind + "zr"
        return kind + (f"{n:#x}" if m[2] == "%" else str(n))
    return MARK.sub(one, cells[3])
