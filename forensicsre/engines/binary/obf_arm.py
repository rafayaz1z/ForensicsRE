"""Signs of obfuscation in ARM code, 32 bit (ARM and Thumb words) and 64 bit (reva-final-10, gap G65): the same signs as for x86 in obfuscation.py.

Analogy: the same odd handwriting, in another alphabet. A quick look at the raw words finds places worth reading; there our own disassembler reads a few
lines and the pattern must fit. Nothing is run.
"""
from __future__ import annotations

import re
import time
from collections import Counter

from . import arm32, arm64

READ = 16384                       # bytes of code read behind a place that many blocks jump back to
BEFORE = 1024
MANY = 8

# the process block with the list of loaded libraries: ldr xN, [x18, #0x60]   (Windows, 64 bit)
_PEB64 = re.compile(rb"[\x40-\x5f]\x32\x40\xf9|[\xe0-\xff]\x03\x12\xaa(?:....){0,6}?.[\x30-\x33]\x40\xf9", re.S)       # or: mov xM, x18 first
# mrc p15, 0, rN, c13, c0, 2 and soon after ldr rM, [rN, #0x30]                (Windows, 32 bit, Thumb)
_PEB32 = re.compile(rb"\x1d\xee\x50[\x0f\x1f\x2f\x3f\x4f\x5f\x6f\x7f\x8f\x9f\xaf\xbf\xcf\xef](?:..){0,6}?[\x00-\xff]\x6b", re.S)
_EOR_T = re.compile(rb"[\x40-\x7f]\x40|[\x80-\x9f][\xf0\xea]", re.S)
_ROR_T = re.compile(rb"[\xc0-\xff]\x41|\x4f\xea|[\x00-\x0f]\xeb|[\x80-\x8f]\xea", re.S)


def kind(data: bytes) -> str | None:
    """"64", "arm" (32 bit) or None, from the header."""
    if data[:4] == b"\x7fELF":
        return {b"\xb7\0": "64", b"\x28\0": "arm"}.get(data[18:20]) if data[5:6] == b"\x01" else None
    at = int.from_bytes(data[60:64], "little")
    return {b"\x64\xaa": "64", b"\xc4\x01": "arm", b"\xc0\x01": "arm", b"\xc2\x01": "arm"}.get(data[at + 4:at + 6])


class Reader:
    """Reads a few instructions around a place. way: "64", "arm" (words of 4 bytes) or "thumb" (2 or 4 bytes)."""

    def __init__(self, code: bytes, way: str):
        self.code, self.way, self.read = code, way, {}

    def one(self, at: int, ways=()):
        return arm64.decode(self.code, at, at) if self.way == "64" else arm32.decode(self.code, at, at, self.way == "thumb", ways)

    def lines(self, at: int, end: int, most: int = 5000) -> list:
        """[(place, name, operands as text, target or None, numbers)]"""
        out, ways, read = [], (), self.read
        end = min(end, len(self.code) - 1)
        while at < end and len(out) < most:
            if not ways and at in read:
                line, size, ways = read[at]
            else:
                x = self.one(at, ways)
                target = next((o.value for o in x.operands if type(o).__name__ == "Target"), None)
                line, size = (at, x.name, [str(o) for o in x.operands], target, [getattr(o, "value", None) if type(o).__name__ == "Number" else None for o in x.operands]), max(2, x.size)
                after = arm32.following(x, ways) if self.way == "thumb" else ()
                if not ways and len(read) < 400_000:
                    read[at] = line, size, after
                ways = after
            out.append(line)
            at += size
        return out

    def around(self, at: int, before: int, after: int) -> tuple:
        """(lines, index of the one at `at`). Thumb: the start is chosen so that the reading arrives exactly there."""
        starts = [max(0, at - before)] if self.way != "thumb" else range(max(0, at - before), at + 1, 2)
        best = None
        for start in starts:
            got = self.lines(start, at)
            if (not got and start == at) or got and got[-1][0] < at and got[-1][0] + (4 if len(got) and self.one(got[-1][0]).size == 4 else 2) == at or self.way != "thumb":
                bad = sum(x[1] == "(bad)" for x in got)
                if best is None or bad < best[0]:
                    best = bad, got
                if not bad:
                    break
        head = best[1] if best else []
        return head + self.lines(at, at + after), len(head)


def _name(x) -> str:
    return x[1].split(".")[0]


def _equal(x) -> bool:
    return x[1] in ("beq", "b.eq", "bne", "b.ne")


def _back(lines: list, first: int, low: int, high: int) -> bool:
    """Is there a jump at or after line `first` back to low..high?"""
    return any(x[3] is not None and x[1][0] in "bct" and (x[1][:2] != "bl" or x[1] in ("blt", "ble", "bls")) and low <= x[3] <= high for x in lines[first:])


def _flows(lines: list, load: int, j: int, store: int) -> bool:
    """Is the byte that was read the one that is changed, and the changed one the one that is written?"""
    have = {lines[load][2][0]}
    for i in range(load + 1, store + 1):
        name, ops = _name(lines[i]), lines[i][2]
        if i == store:
            return ops[0] in have
        if i == j:
            if not have & set(ops[-2:] if len(ops) > 2 else ops):
                return False
            have = {ops[0]}
        elif (name[:3] in ("mov", "mvn", "uxt") and len(ops) == 2 or name[:3] == "and" and len(ops) == 3) and ops[1] in have:
            have.add(ops[0])
        elif ops and name[:3] not in ("str", "cmp", "cmn", "tst"):
            have.discard(ops[0])
    return False


def _ways(code: bytes) -> tuple:
    """ARM words, Thumb words or both? In ARM code most words end with the sign for "always"."""
    tops = code[3::4]
    share = len(re.findall(rb"[\xe0-\xef]", tops, re.S)) / max(1, len(tops))
    return ("arm",) if share > 0.45 else ("thumb",) if share < 0.25 else ("arm", "thumb")


def _key(x, lines: list, j: int) -> bool:
    """Is one side of this xor a number of one byte that stands in the code? 1 does not count: that is how "not" is written."""
    if any(n is not None and 1 < n & 0xFFFFFFFF < 256 or n is not None and 0xFFFFFF00 <= n & 0xFFFFFFFF < 0xFFFFFFFF for n in x[4]):
        return True
    regs = {o for o in x[2][-2:] if re.fullmatch(r"[rwx]\d+|ip|lr|sl|fp", o)}
    if len(regs) < 2:
        return False
    for y in reversed(lines[max(0, j - 24):j]):
        if _name(y) in ("mov", "movs", "mvn", "mvns", "movw") and y[2] and y[2][0] in regs and y[4][-1] is not None:
            return 1 < y[4][-1] & 0xFFFFFFFF < 255 or 0xFFFFFF00 <= y[4][-1] & 0xFFFFFFFF < 0xFFFFFFFF
    return False


def decoding(code: bytes, way: str) -> list:
    """Loops that read a byte, change it by xor with a key from the code, and write a byte (32 bit; 64 bit: obfuscation.py)."""
    reader, out = Reader(code, way), []
    if way == "arm":
        spots = [4 * i for i in range(len(code) // 4) if code[4 * i + 3] in (0xE2, 0xE0) and code[4 * i + 2] & 0xE0 == 0x20]
    else:
        spots = [m.start() for m in _EOR_T.finditer(code) if not m.start() & 1]
    for at in spots:
        if way == "thumb" and out and at == out[-1]:
            continue
        x = reader.one(at)
        if not x.name.startswith("eor"):
            continue
        near = code[max(0, at - 32):at + 52]
        if way == "arm" and not any(near[i + 3] & 0x0C == 4 and near[i + 2] & 0x50 == 0x40 for i in range(0, len(near) - 3, 4)):
            continue
        after = reader.lines(at, at + 112)
        store = next((i for i, y in enumerate(after[:13]) if i and _name(y).startswith("strb")), None)
        if store is None or not any(y[3] is not None and y[3] <= at for y in after[store + 1:]):
            continue
        lines, j = reader.around(at, 96, 112)
        load = next((i for i in range(j - 1, max(-1, j - 7), -1) if _name(lines[i]).startswith("ldrb")), None)
        if load is not None and _key(lines[j], lines, j) and _flows(lines, load, j, j + store) and _back(lines, j + store + 1, at - 128, lines[load][0]):
            out.append(at)
    return out


def same_byte(code: bytes, at: int) -> bool:
    """64 bit: the xor loop found by obfuscation.py must change the byte it reads and write that one."""
    lines, j = Reader(code, "64").around(at, 96, 64)
    load = next((i for i in range(j - 1, max(-1, j - 7), -1) if _name(lines[i]).startswith(("ldrb", "ldurb"))), None)
    store = next((i for i in range(j + 1, min(len(lines), j + 7)) if _name(lines[i]).startswith(("strb", "sturb"))), None)
    return load is not None and store is not None and _key(lines[j], lines, j) and _flows(lines, load, j, store)


def hash_loops(code: bytes, way: str) -> list:
    """Loops that read a byte, turn a number by a fixed count and add or xor it."""
    reader, out = Reader(code, way), []
    if way == "thumb":
        spots = [m.start() for m in _ROR_T.finditer(code) if not m.start() & 1]
    else:
        tops = ((0x13,), (0x0B, 0x4A)) if way == "64" else ((0xE1, 0xE0),)
        tops = {t for group in tops for t in group}
        spots = [4 * i for i in range(len(code) // 4) if code[4 * i + 3] in tops]
    for at in spots:
        x = reader.one(at)
        text = " ".join(map(str, x.operands))
        if not (x.name in ("ror", "rors") and "#" in text or x.name[:3] in ("add", "eor") and "ror #" in text):
            continue
        lines, j = reader.around(at, 32, 48)
        if any(y[1].startswith(("ldrb", "ldrsb")) for y in lines[max(0, j - 7):j + 7]) and any(_name(y)[:3] in ("add", "eor") for y in lines[max(0, j - 2):j + 5]) \
                and _back(lines[:j + 11], j + 1, at - 48, at):
            out.append(at)
    return out


def opaque(code: bytes, way: str) -> list:
    """Two jumps after each other with opposite conditions to one place: together they always jump."""
    out = []
    if way == "thumb":
        for m in re.finditer(rb"(?=(.)([\xd0-\xdd])(.)([\xd0-\xdd]))", code, re.S):
            if not m.start() & 1 and m[2][0] ^ 1 == m[4][0] and (m[1][0] - m[3][0]) & 0xFF == 1:
                out.append(m.start())
        return out
    tops = code[3::4]
    for m in re.finditer(rb"(?=TT)|(?=[\x34\xb4][\x35\xb5])|(?=[\x35\xb5][\x34\xb4])" if way == "64" else rb"(?=[\x0a-\xda][\x0a-\xda])", tops, re.S):
        at = 4 * m.start()
        a, b = (int.from_bytes(code[at + i:at + i + 4], "little") for i in (0, 4))
        if way == "64":
            step = (a >> 5 & 0x7FFFF) - (b >> 5 & 0x7FFFF)
            if step & 0x7FFFF == 1 and (a >> 24 == 0x54 and a & 31 == b & 31 ^ 1 and a & 15 < 14 or a >> 24 != 0x54 and a & 31 == b & 31 and a >> 31 == b >> 31):
                out.append(at)
        elif a >> 24 & 15 == b >> 24 & 15 == 10 and a >> 28 ^ 1 == b >> 28 and a >> 28 < 14 and (a - b) & 0xFFFFFF == 1:
            out.append(at)
    return out


def _returns(code: bytes, way: str) -> Counter:
    """How many blocks end with a plain jump back to each place. gcc sends the blocks forward to one shared jump that goes back: they count too."""
    into = Counter()
    if way == "thumb":
        for m in re.finditer(rb".[\xe0-\xe7]", code, re.S):
            if not m.start() & 1:
                off = m[0][0] | (m[0][1] & 7) << 8
                into[m.start() + 4 + 2 * (off - (off >> 10 << 11))] += 1
        for m in re.finditer(rb"(?=.[\xf0-\xf7].[\x90-\x9f\xb0-\xbf])", code, re.S):       # b.w
            if not m.start() & 1:
                x = arm32.decode(code, m.start(), m.start(), True, ())
                if x.name == "b":
                    into[x.operands[0].value] += 1
    else:
        for m in re.finditer(rb"[\x14-\x17]" if way == "64" else rb"\xea", code[3::4], re.S):
            at = 4 * m.start()
            w = int.from_bytes(code[at:at + 4], "little")
            into[at + 4 * ((w & 0x3FFFFFF) - ((w & 0x2000000) << 1) if way == "64" else (w & 0xFFFFFF) - ((w & 0x800000) << 1) + 2)] += 1
    reader = Reader(code, way)
    for place, jumps in list(into.items()):
        if jumps >= MANY and 0 <= place < len(code) - 4:
            for x in reader.lines(place, place + 20, 5):
                if x[3] is not None:
                    if x[1] == "b" and x[3] < place:
                        into[x[3]] += jumps
                    break
    return into


def _random(n: int) -> bool:
    """Neither small, nor an error number, nor four letters."""
    b = n.to_bytes(4, "little")
    return 1 << 24 <= n < 0xFF000000 and len(set(b)) >= 3 and not all(0x20 <= c < 0x7F for c in b)


def flattened(code: bytes, way: str, deadline: float) -> list:
    """(place, number of states): a place that many blocks jump back to, where a number is compared with many large random numbers, and
    where the blocks write such numbers for the next round."""
    reader, out, last = Reader(code, way), [], -1
    for target in sorted(t for t, jumps in _returns(code, way).items() if jumps >= MANY and t >= 0):
        if last >= 0 and target - last <= 4096 or time.monotonic() > deadline:
            continue
        head = reader.lines(target, target + 260)
        if not any(_name(x) in ("cmp", "subs") and x[2][-1][:1] != "#" and any(_equal(y) for y in head[i + 1:i + 3]) for i, x in enumerate(head)):
            continue                                                       # the switch stands where the blocks return to
        start = max(0, target - BEFORE)
        lines = (reader.around(target, target - start, READ)[0] if way == "thumb" and start else reader.lines(start, target + READ))
        value, compared, made, moved = {}, set(), Counter(), set()
        here = False
        for i, (at, name, ops, _, numbers) in enumerate(lines):
            name = name.split(".")[0]
            if not ops:
                continue
            first = ops[0].replace("x", "w") if way == "64" else ops[0]
            if value.get(first, 0) is None:
                del value[first]
            if name in ("mov", "movs", "movw", "movz", "mvn", "movn") and len(numbers) > 1 and numbers[1] is not None:
                value[first] = numbers[1] & 0xFFFFFFFF
                if _random(value[first]):
                    made[value[first]] += 1
            elif name in ("movk", "movt") and first in value and (name == "movt" or len(ops) > 2 and "16" in ops[2]):
                value[first] = value[first] & 0xFFFF | (numbers[1] & 0xFFFF) << 16
                made[value[first]] += 1
            elif name == "movk" and first in value and len(ops) == 2:
                value[first] = value[first] & 0xFFFF0000 | numbers[1] & 0xFFFF
                made[value[first]] += 1
            elif name == "ldr" and way != "64" and len(ops) == 2 and (m := re.fullmatch(r"\[pc, #(\d+)\]", ops[1])):
                spot = (at + (4 if way == "thumb" else 8) & ~3) + int(m[1])
                value[first] = int.from_bytes(code[spot:spot + 4], "little")
                made[value[first]] += 1
            elif name in ("str", "ldr") and len(ops) == 2 and re.match(r"\[(sp|fp|r7|x29|r11)[],]", ops[1]):       # kept in the memory of the function
                if name == "str":
                    value[ops[1]] = value.get(first)
                else:
                    value[first] = value.get(ops[1])
            elif name in ("cmp", "subs") and len(ops) > 1 and any(_equal(x) for x in lines[i + 1:i + 3]):
                for o in ops[-2:]:
                    n = value.get(o.replace("x", "w") if way == "64" else o)
                    if n is not None and _random(n):
                        compared.add(n)
                        here |= target <= at <= target + 256
                if name == "subs":
                    value.pop(first, None)
            elif name[:2] not in ("st", "b", "cb", "tb") and name not in ("cmn", "tst"):
                sources = [value[o] for o in ops[1:3] if value.get(o) is not None] if name.startswith(("mov", "csel")) else []
                moved |= set(sources)
                value.pop(first, None)
                if len(sources) == 1 and name != "csel":
                    value[first] = sources[0]
        high = {n >> 16 for n in compared}
        if here and len(high) >= MANY and 2 * sum(made[n] > 1 or n in moved for n in compared) >= len(compared):      # a mathematics library compares too, but does not set such numbers
            out.append((target, len(high)))
            last = target
    return out


def scan(data: bytes, parts: list, limit: float) -> dict:
    """{"xor", "hash", "peb", "opaque", "flat"}: places in the file; "scanned": bytes; "stopped": the time limit was reached."""
    out = {"xor": [], "hash": [], "peb": [], "opaque": [], "flat": [], "scanned": 0, "stopped": False}
    what, deadline = kind(data), time.monotonic() + limit
    for offset, code in parts:
        shift = -offset % 4
        code, offset = code[shift:], offset + shift
        ways = ("64",) if what == "64" else _ways(code) if data[:4] == b"\x7fELF" else ("thumb",)
        for way in ways:
            for name, find in (("xor", decoding if way != "64" else lambda c, w: []), ("opaque", opaque), ("flat", lambda c, w: flattened(c, w, deadline)), ("hash", hash_loops)):
                if time.monotonic() > deadline:
                    out["stopped"] = True
                    break
                if name == "hash" and data[:2] != b"MZ":
                    continue                                               # it counts only beside the list of loaded libraries of Windows
                out[name] += [(offset + x[0], x[1]) if name == "flat" else offset + x for x in find(code, way)]
        out["peb"] += [offset + m.start() for m in (_PEB64 if what == "64" else _PEB32).finditer(code) if not m.start() & (3 if what == "64" else 1)]
        out["scanned"] += len(code)
    return out
