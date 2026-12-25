"""Words of 32-bit MIPS that mips.py does not read itself: DSP (sound and picture words, release 1 and 2), loads and stores of user memory (EVA) and lsa (reva-more-04, gap G68). Nothing is run.
The rows of data/mips_words.txt were worked out in our lab by experiment with GNU objdump as the teacher (lab/make_word_table.py) and judged with LLVM."""
from functools import lru_cache
from pathlib import Path
import re

from .arm64 import Place, Shown, Unknown
from .disasm import Target

MARK = re.compile(r"(\$ac|\$)?([@%])")


@lru_cache(1)
def rows() -> dict:
    out = {}
    for line in (Path(__file__).resolve().parents[2] / "data" / "mips_words.txt").read_text(encoding="utf-8").splitlines():
        cells = line.split("|") + [""] * 6
        mask, value = int(cells[0], 16), int(cells[1], 16)
        for low in range(64):
            if low & mask == value & 63:
                out.setdefault((value >> 26, low), []).append((mask, value, cells))
    return out


def _numbers(w: int, cell: str) -> list:
    out = []
    for slot in cell.split():
        base, *parts = slot.split(",")
        total = int(base)
        for part in parts:
            weight, _, place = part.partition("*")
            low, _, length = place.partition(":")
            total += int(weight) * (w >> int(low) & (1 << int(length)) - 1)
        out.append(total)
    return out


def read(w: int, pc: int, names: list) -> tuple:
    from .mips import Num
    if w & 0xFFFF0000 == 0x041C0000:
        return "bposge32", [Target(pc + 4 + 4 * ((w & 0xFFFF ^ 0x8000) - 0x8000) & 0xFFFFFFFF)]
    if w & 0xFC00E7C0 == 0 and w >> 11 & 3 and w & 62 == 24:               # one of the three further pairs of hi and lo
        return ("multu" if w & 1 else "mult"), [Shown(f"$ac{w >> 11 & 3}"), names[w >> 21 & 31], names[w >> 16 & 31]]
    if w & 0xFC00E7FA == 0x70000000 and w >> 11 & 3:
        return ("msub" if w & 4 else "madd") + "u" * (w & 1), [Shown(f"$ac{w >> 11 & 3}"), names[w >> 21 & 31], names[w >> 16 & 31]]
    if w & 0xFF9F07FD == 16 and w >> 21 & 3:
        return ("mflo" if w & 2 else "mfhi"), [names[w >> 11 & 31], Shown(f"$ac{w >> 21 & 3}")]
    if w & 0xFC1FE7FD == 17 and w >> 11 & 3:
        return ("mtlo" if w & 2 else "mthi"), [names[w >> 21 & 31], Shown(f"$ac{w >> 11 & 3}")]
    for mask, value, cells in rows().get((w >> 26, w & 63), ()):
        if w & mask == value:
            break
    else:
        raise Unknown
    numbers, ops, at = _numbers(w, cells[4]), [], 0
    for part in cells[3].split(","):
        marks = MARK.findall(part)
        got = numbers[at:at + len(marks)]
        at += len(marks)
        if "(" in part:
            base = names[got[1]]
            if marks[0][0]:
                ops.append(Place(base, index=names[got[0]], size=4, shown=f"{names[got[0]]}({base})"))
            else:
                ops.append(Place(base, got[0], size=4, shown=f"{got[0]}({base})"))
        elif marks[0][0] == "$ac":
            ops.append(Shown(f"$ac{got[0]}"))
        else:
            ops.append(names[got[0]] if marks[0][0] else Num(got[0], marks[0][1] == "%"))
    return cells[2], ops
