"""Where the functions of a program start, and which of them are known C library functions (gap G23, re-05).

Analogy: a book whose chapter titles were cut out. The page numbers where chapters begin can still be found (the table
for error handling, places the code calls, typical first lines), and a chapter copied word for word from a well-known
book (the C library) is recognised by its fingerprint, so it gets its title back.

x86, x86-64 and, since re-40, 32-bit and 64-bit ARM; since reva-final-05 PowerPC, RISC-V, 64-bit MIPS and microMIPS. Own patterns: data/libc_patterns.json and libc_patterns_arm.json (made by lab/make_libc_patterns.py; only fingerprints, no code).
"""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import struct
import time
from functools import lru_cache
from pathlib import Path

from . import callmap, obfuscation, riscv_shape

PATTERNS_FILE = Path(__file__).resolve().parents[2] / "data" / "libc_patterns.json"
ARM_FILE = PATTERNS_FILE.with_name("libc_patterns_arm.json")
MORE_FILE = PATTERNS_FILE.with_name("libc_patterns_more.json")            # rx-06: musl and Android, for all four groups
EXTRA_FILE = PATTERNS_FILE.with_name("libc_patterns_extra.json")          # rx-19: uClibc-ng (all groups); glibc, musl and uClibc-ng for MIPS32
NEW_FILE = PATTERNS_FILE.with_name("libc_patterns_risc.json")            # reva-final-05: PowerPC, RISC-V, MIPS64 (n32), microMIPS
CROSS_FILE = PATTERNS_FILE.with_name("libc_patterns_cross.json.gz")       # reva-more-05: glibc 2.24 to 2.43 and musl 1.1.19 to 1.2.5 for MIPS32, MIPS64 (n64), PowerPC, RISC-V
NEW = {"ppc": "32-bit PowerPC", "ppc64": "64-bit PowerPC", "ppc64le": "64-bit PowerPC (little-endian)", "riscv32": "32-bit RISC-V", "riscv64": "64-bit RISC-V", "mips64": "64-bit MIPS (big-endian)",
       "mips64el": "64-bit MIPS (little-endian)", "micromips": "microMIPS (big-endian)", "micromipsel": "microMIPS (little-endian)"}
MACHINES = {3: "32", 62: "64", 40: "arm", 183: "arm64"}
MAX_FUNCTIONS = 300_000
TIME_LIMIT = 20.0
KEY = 8
_START = re.compile(rb"\xf3\x0f\x1e[\xfa\xfb]|\x55(?:\x48\x89\xe5|\x89\xe5|\x8b\xec|\x48\x8b\xec)|\x41[\x54-\x57]|\x48\x83\xec|\x48\x81\xec"
                    rb"|[\x53\x55-\x57]|\x83\xec|\x81\xec|\x48\x89\x5c\x24|\x8b\xff\x55")


def machine(data: bytes) -> str | None:
    """Which group of patterns fits: 32, 64, arm, arm64, mips, mipsel (rx-19: 32-bit MIPS of both byte orders), or one of NEW; None for every other processor."""
    if data[:4] != b"\x7fELF" or len(data) < 52:
        return None
    order, wide = "big" if data[5] == 2 else "little", data[4] == 2
    number, flags = int.from_bytes(data[18:20], order), int.from_bytes(data[48:52] if wide else data[36:40], order)
    if number in (20, 21):
        return "ppc64" + ("" if order == "big" else "le") if number == 21 else "ppc" if order == "big" else None
    if number == 243 and order == "little":
        return "riscv64" if wide else "riscv32"
    if number == 8 and (wide or flags & 0x02000020):                      # 0x20: the n32 way of a 64-bit processor; 0x02000000: microMIPS
        return ("micromips" if flags & 0x02000000 else "mips64") + ("" if order == "big" else "el")
    if data[5:6] == b"\x02":
        return "mips" if data[4:5] == b"\x01" and int.from_bytes(data[18:20], "big") == 8 else None
    if data[5:6] != b"\x01":
        return None
    number = int.from_bytes(data[18:20], "little")
    return ("mipsel" if data[4:5] == b"\x01" else None) if number == 8 else MACHINES.get(number)


@lru_cache(maxsize=4)
def patterns(kind: str = "64") -> dict:
    """{kind: {first 8 bytes or None: [(size, holes, digest, names, libraries)]}}, "libraries": [...]}; kind as machine() gives it."""
    out = {"libraries": [], kind: {}}
    files = (NEW_FILE, CROSS_FILE) if kind in NEW else (EXTRA_FILE, CROSS_FILE) if kind.startswith("mips") else (ARM_FILE if kind.startswith("arm") else PATTERNS_FILE, MORE_FILE, EXTRA_FILE)
    for file in files:
        try:
            raw = json.loads(gzip.decompress(file.read_bytes()) if file.suffix == ".gz" else file.read_text(encoding="utf-8"))
        except (OSError, ValueError, EOFError):
            continue
        before, index = len(out["libraries"]), out[kind]
        out["libraries"] += raw["libraries"]
        for line in raw["patterns"].get(kind, ()):
            first, size, holes, digest, names, libs = line.split("|")
            holes = [tuple(map(int, h.split("+"))) for h in holes.split(",")] if holes else []
            if kind == "arm64" and int(size) - sum(h[1] for h in holes) < (40 if holes else 24):
                continue                                                  # too short to tell two C libraries apart (seen in the lab, rx-06)
            if ":" in first:                                              # rx-19 (MIPS): (place, 8 bytes without a hole)
                place, window = first.split(":")                          # RISC-V (reva-final-05): place -1 and a hash of the first numbers of the shape
                key = int(place), bytes.fromhex(window)
            else:
                key = bytes.fromhex(first) if not holes or holes[0][0] >= KEY else bytes.fromhex(first)[:holes[0][0]]
            index.setdefault(key, []).append((int(size), holes, digest, names.split(), [before + int(x) for x in libs.split(",")]))
    return out


def _pointer(data: bytes, at: int, encoding: int, here: int, word: int, base: int = 0, order: str = "little") -> tuple:
    """One value of an error-handling table: (value, next position)."""
    form = encoding & 0x0F
    size, sign = {0: (word, False), 2: (2, False), 3: (4, False), 4: (8, False), 0xA: (2, True), 0xB: (4, True), 0xC: (8, True)}[form]
    value = int.from_bytes(data[at:at + size], order, signed=sign)
    kind = encoding & 0x70
    value += here if kind == 0x10 else base if kind == 0x30 else 0
    return value & (1 << 8 * word) - 1, at + size


def _leb(data: bytes, at: int) -> tuple:
    value = shift = 0
    while at < len(data):
        b = data[at]
        value |= (b & 127) << shift
        at += 1
        shift += 7
        if not b & 128 or shift > 70:
            break
    return value, at


def eh_frame(image: callmap.Image) -> dict:
    """{start address: length} from .eh_frame (also present in stripped programs)."""
    data, parsed, word = image.data, image.parsed, image.bits // 8
    order, way = (">I", "big") if image.big else ("<I", "little")
    place = next(((s["offset"], s["size"], s["addr"]) for s in parsed.get("sections", []) if s["name"] == ".eh_frame"), None)
    if place is None:
        head = next((s for s in parsed.get("segments", []) if s["type"] == 0x6474E550), None)
        if head is None or data[head["offset"]:head["offset"] + 1] != b"\x01":
            return {}
        try:
            address, _ = _pointer(data, head["offset"] + 4, data[head["offset"] + 1], head["vaddr"] + 4, word, 0, way)
        except (KeyError, IndexError):
            return {}
        offset = image.offset(address)
        if offset is None:
            return {}
        place = offset, len(data) - offset, address
    start, size, address = place
    end, at, out, cies = min(start + size, len(data)), start, {}, {}
    while at + 8 <= end and len(out) < MAX_FUNCTIONS:
        length, = struct.unpack_from(order, data, at)
        if length == 0 or length >= 0xFFFFFFF0 or at + 4 + length > end:
            break
        body, after = at + 4, at + 4 + length
        back, = struct.unpack_from(order, data, body)
        try:
            if back == 0:                                                 # common part: how the addresses are written
                p = data.index(b"\0", body + 5)
                letters = data[body + 5:p].decode("ascii", "replace")
                p += 1
                _, p = _leb(data, p)
                _, p = _leb(data, p)
                _, p = _leb(data, p) if data[body + 4] != 1 else (0, p + 1)
                encoding = 0
                if letters.startswith("z"):
                    _, p = _leb(data, p)
                    for c in letters[1:]:
                        if c == "R":
                            encoding = data[p]
                            p += 1
                        elif c == "L":
                            p += 1
                        elif c == "P":
                            form = data[p]
                            _, p = _pointer(data, p + 1, form, 0, word, 0, way)
                cies[at] = encoding
            elif body - back in cies:
                encoding = cies[body - back]
                first, p = _pointer(data, body + 4, encoding, address + body + 4 - start, word, 0, way)
                count, _ = _pointer(data, p, encoding & 0x0F, 0, word, 0, way)
                if count and image.offset(first) is not None:
                    out[first] = count
        except (KeyError, ValueError, IndexError, struct.error):
            pass
        at = after
    return out


def pdata(image: callmap.Image) -> dict:
    """{start address: length} from the .pdata table of a 64-bit Windows program."""
    table = next((d for d in image.parsed.get("data_directories", []) if d["index"] == 3), None)
    if image.parsed["format"] != "pe" or image.bits != 64 or not table or not table["rva"]:
        return {}
    at, out = image.offset(image.base + table["rva"]), {}
    if at is None:
        return {}
    if image.parsed["coff"]["machine"] == 0xAA64:                         # ARM64: rows of 8 bytes, the length is packed or stands elsewhere
        for start, info in struct.iter_unpack("<II", image.data[at:at + min(table["size"], 8 * MAX_FUNCTIONS) // 8 * 8]):
            where = image.offset(image.base + info) if not info & 3 else None
            if start and (info & 3 or where is not None and where + 4 <= len(image.data)):
                out[image.base + start] = 4 * (info >> 2 & 0x7FF) if info & 3 else 4 * (struct.unpack_from("<I", image.data, where)[0] & 0x3FFFF)
        return out
    for start, end, info in struct.iter_unpack("<III", image.data[at:at + min(table["size"], 12 * MAX_FUNCTIONS) // 12 * 12]):
        if not start < end:
            continue
        where = image.offset(image.base + (info & ~3))
        if where is not None and image.data[where] >> 3 & 4:              # chained: a later piece of another function
            continue
        out[image.base + start] = end - start
    return out


def call_targets(image: callmap.Image, deadline: float) -> dict:
    """{address: number of calls} of places inside the code that E8 calls point to and that look like a beginning."""
    out, ranges = {}, [(a, a + len(c), c) for a, _o, c in image.code]
    for base, _offset, code in image.code:
        at, steps = code.find(b"\xe8"), 0
        while 0 <= at <= len(code) - 5:
            target = base + at + 5 + struct.unpack_from("<i", code, at + 1)[0]
            for low, high, other in ranges:
                if low <= target < high:
                    i = target - low
                    if i == 0 or target % 16 == 0 or other[i - 1] in (0xC3, 0xCC, 0x90, 0x00) or other[i - 3:i - 2] == b"\xc2" \
                            or _START.match(other, i):
                        out[target] = out.get(target, 0) + 1
                    break
            steps += 1
            if steps & 0xFFFF == 0 and time.monotonic() > deadline:
                return out
            at = code.find(b"\xe8", at + 1)
    return out


def arm_table(image: callmap.Image) -> dict:
    """{start address: 0} from the table of 32-bit ARM programs (.ARM.exidx): 8 bytes for each entry, the first 31 bits are the distance to the code."""
    place, out = next((s for s in image.parsed.get("segments", []) if s["type"] == 0x70000001), None), {}
    if place is None or place["offset"] + place["filesz"] > len(image.data):
        return {}
    for i, (first, _) in enumerate(struct.iter_unpack("<II", image.data[place["offset"]:place["offset"] + min(place["filesz"], 8 * MAX_FUNCTIONS) // 8 * 8])):
        first -= (first & 1 << 30) << 1
        out[place["vaddr"] + 8 * i + first & 0xFFFFFFFE] = 0
    return {a: n for a, n in out.items() if image.offset(a) is not None}


def arm_calls(image: callmap.Image, wide: bool) -> dict:
    """{address: number of calls} of the places that the call instruction of ARM (bl, blx) leads to."""
    out, ranges = {}, [(a, a + len(c)) for a, _o, c in image.code]
    for base, _offset, code in image.code:
        if wide:                                                          # 64-bit: every instruction has 4 bytes
            for i, (w,) in enumerate(struct.iter_unpack("<I", code[:len(code) // 4 * 4])):
                if w >> 26 == 0x25:
                    target = base + 4 * i + 4 * ((w & 0x3FFFFFF) - ((w & 0x2000000) << 1))
                    out[target] = out.get(target, 0) + 1
            continue
        half = struct.unpack(f"<{len(code) // 2}H", code[:len(code) // 2 * 2])
        for i, (a, b) in enumerate(zip(half, half[1:])):                  # Thumb: two halves of 2 bytes
            if a >> 11 == 0x1E and b >> 14 == 3 and (b & 0x1000 or not b & 1):
                s = a >> 10 & 1
                far = (a & 0x3FF) << 12 | (b & 0x7FF) << 1 | (1 ^ (b >> 13 & 1) ^ s) << 23 | (1 ^ (b >> 11 & 1) ^ s) << 22
                target = (base + 2 * i + 4 & (~0 if b & 0x1000 else ~3)) + far - (s << 24)
                out[target] = out.get(target, 0) + 1
    return {t: n for t, n in out.items() if any(a <= t < b for a, b in ranges)}


def mips_calls(image: callmap.Image) -> dict:
    """{address: number of calls} for MIPS: targets of jal and bal, and places that look like a beginning right after a return."""
    out, ranges, shape, jumps = {}, [(a, a + len(c)) for a, _o, c in image.code], {}, set()
    for base, _offset, code in image.code:
        words = struct.unpack(f"{'>' if image.big else '<'}{len(code) // 4}I", code[:len(code) // 4 * 4])
        for i, w in enumerate(words):
            here = base + 4 * i
            if w >> 26 == 3:
                target = here + 4 & ~0xFFFFFFF | (w & 0x3FFFFFF) << 2
            elif w >> 16 == 0x0411 and w & 0xFFFF != 1:
                target = here + 4 + 4 * ((w & 0xFFFF) - ((w & 0x8000) << 1))
            elif w == 0x03E00008:                                         # jr ra, one more step, perhaps some empty words, then a typical beginning
                at = i + 2
                while at < len(words) and at < i + 6 and not words[at]:
                    at += 1
                first = words[at] if at < len(words) else 0
                if first >> 16 not in (0x3C1C, 0x27BD, 0x67BD) or first >> 16 != 0x3C1C and not first & 0x8000:
                    continue                                              # lui gp, or room on the stack
                shape[base + 4 * at] = 1
                continue
            else:
                if w >> 26 in (1, 4, 5, 6, 7, 20, 21, 22, 23) or w >> 21 == 0x228:
                    jumps.add(here + 4 + 4 * ((w & 0xFFFF) - ((w & 0x8000) << 1)))
                continue
            out[target] = out.get(target, 0) + 1
    out.update({t: 1 for t in shape if t not in out and t not in jumps})  # a branch leads there: the same function goes on
    return {t: n for t, n in out.items() if any(a <= t < b for a, b in ranges)}


def ppc_calls(image: callmap.Image) -> dict:
    """{address: number of calls} for PowerPC: targets of bl, and places behind a return that make room on the stack."""
    out, ranges, shape = {}, [(a, a + len(c)) for a, _o, c in image.code], set()
    for base, _offset, code in image.code:
        words = struct.unpack(f"{'>' if image.big else '<'}{len(code) // 4}I", code[:len(code) // 4 * 4])
        for i, w in enumerate(words):
            if w & 0xFC000003 == 0x48000001 and w != 0x48000005:          # bl; not "to the next one", which only asks for the own address
                target = base + 4 * i + (w & 0x3FFFFFC) - ((w & 0x2000000) << 1)
                out[target] = out.get(target, 0) + 1
            elif w == 0x4E800020:                                         # blr, perhaps empty words, then stwu/stdu r1 or mflr r0
                at = i + 1
                while at < len(words) and at < i + 5 and words[at] in (0, 0x60000000):
                    at += 1
                first = words[at] if at < len(words) else 0
                if first >> 16 in (0x9421, 0xF821) or first == 0x7C0802A6:
                    shape.add(base + 4 * at)
    out.update({t: 1 for t in shape if t not in out})
    out = {t: n for t, n in out.items() if any(a <= t < b for a, b in ranges)}
    if image.bits == 64:                                                  # calls go past the two instructions that work out the own table: the function starts before them
        moved = {}
        for t, n in out.items():
            at = image.offset(t - 8)
            two = image.data[at:at + 8] if at is not None else b""
            if len(two) == 8 and struct.unpack(">HHHH" if image.big else "<HHHH", two)[0 if image.big else 1] in (0x3C4C, 0x3C40) \
                    and struct.unpack(">HHHH" if image.big else "<HHHH", two)[2 if image.big else 3] == 0x3842:
                t -= 8
            moved[t] = max(n, moved.get(t, 0))
        out = moved
    return out


def pointers(image: callmap.Image) -> set:
    """Words outside the code that hold an address inside it: tables of functions, and the table that position-free code reads its targets from."""
    out, size = set(), image.bits // 8
    low, high = min((a for a, _o, _c in image.code), default=0), max((a + len(c) for a, _o, c in image.code), default=0)
    inside = [(o, o + len(c)) for _a, o, c in image.code]
    for _address, length, offset in image.parts:
        at, end, length = offset, offset + length, min(length, 1 << 24)
        for a, b in [*sorted(inside), (end, end)]:                        # the pieces between the code
            if at < min(a, end) and b > offset:
                piece = image.data[at:min(a, end, at + length)]
                piece = piece[:len(piece) // size * size]
                out.update(v for v, in struct.iter_unpack((">" if image.big else "<") + ("Q" if size == 8 else "I"), piece) if low <= v < high)
            at = max(at, b)
    return out


def behind_returns(image: callmap.Image, kind: str) -> set:
    """Addresses right behind a return, empty words left out: a function that nobody calls directly may start there. Kept only when it is recognised."""
    out, order = set(), "big" if image.big else "little"
    word = lambda code, at, n: int.from_bytes(code[at:at + n], order)     # noqa: E731
    for base, _offset, code in image.code:
        if kind.startswith("ppc"):
            ends = [(i.start() + 4) for i in re.finditer(re.escape((0x4E800020).to_bytes(4, order)), code) if i.start() % 4 == 0]
            empty, step = (0, 0x60000000), 4
        elif kind.startswith("riscv"):
            ends = [i.end() for i in re.finditer(rb"(?s)\x82\x80|\x67\x80\x00\x00", code) if i.start() % 2 == 0]
            empty, step = (0, 1), 2
        elif kind.startswith("mips"):
            ends = [i.start() + 8 for i in re.finditer(re.escape((0x03E00008).to_bytes(4, order)), code) if i.start() % 4 == 0]
            empty, step = (0,), 4
        else:
            ends = [i.end() + (0 if i[0] == (0x45BF).to_bytes(2, order) else 2) for i in re.finditer(b"|".join(re.escape(x.to_bytes(2, order)) for x in (0x45BF, 0x459F)), code) if i.start() % 2 == 0]
            empty, step = (0, 0x0C00), 2
        for at in ends:
            for _ in range(8):
                out.add(base + at)
                if at >= len(code) or word(code, at, step) not in empty:
                    break
                at += step
    return out


def micro_calls(image: callmap.Image) -> dict:
    """{address: number of calls} for microMIPS: jal, jals, bal; and what stands behind a return and makes room on the stack."""
    out, ranges, shape, order = {}, [(a, a + len(c)) for a, _o, c in image.code], set(), "big" if image.big else "little"
    for base, _offset, code in image.code:
        at, after = 0, 0
        while at + 2 <= len(code):
            half = int.from_bytes(code[at:at + 2], order)
            size = 2 if half >> 10 & 7 in (1, 2, 3) else 4                # three bits of its main number say how long it is
            low = int.from_bytes(code[at + 2:at + 4], order)
            if after:
                after -= 1
                if after == 0 and half == 0x0C00:                         # an empty step
                    after = 1
                elif not after and (half & 0xFE01 == 0x4E01 or half == 0x33BD and low & 0x8000):           # addiusp, addiu sp,sp,-n
                    shape.add(base + at)
            if half == 0x41BC:                                            # lui gp: position-free code works out where its table is
                shape.add(base + at)
            if size == 4 and half >> 10 in (0x3D, 0x1D):                  # jal, jals: 26 bits, each counts 2
                target = base + at + 4 & ~0x7FFFFFF | ((half & 0x3FF) << 16 | low) << 1
                out[target] = out.get(target, 0) + 1
            elif size == 4 and half in (0x4060, 0x4260):                  # bal
                target = base + at + 4 + (low - ((low & 0x8000) << 1)) * 2
                out[target] = out.get(target, 0) + 1
            elif half == 0x45BF:                                          # jrc ra
                after = 1
            elif half == 0x459F or half == 0x001F and low == 0x0F3C:      # jr ra: one more step belongs to it
                after = 2
            elif half & 0xFFE0 == 0x4700:                                 # jraddiusp
                after = 1
            at += size
    shape.update(v - 1 for v in pointers(image) if v & 1)                 # an odd address says: microMIPS code
    out.update({t: 1 for t in shape if t not in out})
    return {t: n for t, n in out.items() if any(a <= t < b for a, b in ranges)}


def riscv_calls(image: callmap.Image) -> dict:
    out, ranges = {}, [(a, a + len(c)) for a, _o, c in image.code]
    for base, _offset, code in image.code:
        for t, n in riscv_shape.calls(code, base, image.bits == 64).items():
            out[t] = out.get(t, 0) + n
        for t in riscv_shape.begins(code, base):
            out.setdefault(t, 1)
    return {t: n for t, n in out.items() if any(a <= t < b for a, b in ranges)}


def find(data: bytes, parsed: dict) -> dict:
    """{"starts": {address: length or 0}, "from_table": n, "from_calls": n}."""
    image = callmap.Image(data, parsed)
    from . import gocode
    go = gocode.read(image)
    if go and go["functions"]:                                            # rx-06: a Go program brings its own index
        rest = {} if parsed["format"] == "pe" else {a: n for a, n in eh_frame(image).items() if a not in go["functions"]}
        return {"image": image, "starts": {**rest, **{a: n for a, (n, _name) in go["functions"].items()}}, "from_table": len(go["functions"]) + len(rest),
                "from_calls": 0, "from_flow": 0, "go": go}
    kind = machine(data) or ("arm64" if parsed["format"] == "pe" and parsed["coff"]["machine"] == 0xAA64 else None)
    table = arm_table(image) if kind == "arm" else eh_frame(image) if parsed["format"] == "elf" else pdata(image)
    if kind == "arm64" and parsed["format"] == "elf":                     # the mark "a jump may land here" stands before the place the table says
        marks = (0xD503245F, 0xD50324DF, 0xD503233F, 0xD503237F)
        table = {a - 4 if (at := image.offset(a - 4)) is not None and int.from_bytes(data[at:at + 4], "little") in marks else a: n for a, n in table.items()}
    starts = dict(table)
    ends = sorted((a, a + n) for a, n in table.items())
    covered = []
    for a, b in ends:
        if covered and a <= covered[-1][1]:
            covered[-1][1] = max(covered[-1][1], b)
        else:
            covered.append([a, b])
    lows = [c[0] for c in covered]
    from bisect import bisect_right
    added = 0
    mips = parsed["format"] == "elf" and parsed["header"].get("machine") == 8
    new = {"ppc": ppc_calls, "riscv": riscv_calls, "micro": micro_calls}.get(re.match(r"ppc|riscv|micro|", kind or "")[0])
    calls_to = new(image) if new else mips_calls(image) if mips else arm_calls(image, kind == "arm64") if kind in ("arm", "arm64") else call_targets(image, time.monotonic() + TIME_LIMIT)
    for target, calls in calls_to.items():
        i = bisect_right(lows, target) - 1
        if i >= 0 and target < covered[i][1]:
            continue                                                      # the table already says what is here
        # without the table a single chance E8 byte is not enough: two calls, or a typical beginning
        at = image.offset(target)
        if calls >= 2 or mips or new or kind == "arm64" or at is not None and (data[at + 1:at + 2] == b"\xb5" or data[at:at + 2] == b"\x2d\xe9" if kind == "arm" else _START.match(data, at)):
            starts.setdefault(target, 0)
            added += 1
    followed = 0
    if kind == "arm":                                                     # rx-06: from the end of every function to the next one
        from . import armflow
        ranges = [(a, c) for a, _o, c in image.code]
        entry = parsed["header"]["entry_point"]
        known = {entry & ~1: bool(entry & 1)} if image.offset(entry) is not None else {}
        for s in parsed.get("sections", ()):                              # the first function (often main) that nobody may call
            base, code = next(((b, c) for b, c in ranges if b <= s.get("addr", 0) < b + len(c)), (0, b"")) if s.get("name") == ".text" else (0, b"")
            mode = armflow.reading(code, s["addr"] - base) if code else None
            if mode is not None:
                known.setdefault(s["addr"], mode)
        further = armflow.more(ranges, armflow.modes(ranges, starts) | known, time.monotonic() + TIME_LIMIT)
        for a in (*known, *further):
            if a not in starts:
                starts[a], followed = 0, followed + 1
    elif kind and not kind.startswith("mips") and kind not in NEW and parsed["format"] == "elf" and len(table) < 2 * added:   # no table, or one for a few functions only (musl)
        from . import codeflow
        entry = parsed["header"]["entry_point"]
        known = [entry] if image.offset(entry) is not None else []
        for a in (*known, *codeflow.more([(a, c) for a, _o, c in image.code], {*starts, *known}, kind, time.monotonic() + TIME_LIMIT)):
            if a not in starts:
                starts[a], followed = 0, followed + 1
    if new or mips:
        for a in sorted(recognise(image, (behind_returns(image, kind) | {v & ~1 for v in pointers(image)}) - set(starts))):
            i = bisect_right(lows, a) - 1
            if i < 0 or a >= covered[i][1]:
                starts[a], followed = 0, followed + 1
    return {"image": image, "starts": starts, "from_table": len(table), "from_calls": added, "from_flow": followed}


@lru_cache(maxsize=4)
def _grouped(kind: str) -> dict:
    """The same patterns, so that each stretch of code is read only once: {first bytes: [(size, holes, {digest: (names, libraries)})]}."""
    out = {}
    for key, rows in patterns(kind)[kind].items():
        groups = {}
        for size, holes, digest, names, libs in rows:
            same = groups.setdefault((size, tuple(holes)), {})
            if digest in same:                                            # in both files: the names of both
                names, libs = same[digest][0] + [n for n in names if n not in same[digest][0]], same[digest][1] + libs
            same[digest] = names, libs
        out[key] = [(size, holes, digests) for (size, holes), digests in sorted(groups.items(), key=lambda g: -g[0][0])]
    return out


def recognise(image: callmap.Image, starts) -> dict:
    """{address: (names, size, library numbers)} of functions whose bytes fit a known C library function exactly."""
    kind = machine(image.data) or str(image.bits)
    index, data, out = _grouped(kind), image.data, {}
    if kind.startswith("riscv"):
        return _recognise_shape(image, starts, index, kind == "riscv64")
    lengths = sorted({len(k) for k in index if type(k) is bytes}, reverse=True)
    places = sorted({k[0] for k in index if type(k) is tuple})              # rx-19 (MIPS): keys with their place
    for address in starts:
        at = image.offset(address)
        if at is None:
            continue
        best = None
        keys = [data[at:at + n] for n in lengths] + [(p, data[at + p:at + p + KEY]) for p in places]
        for key in keys:
            for size, holes, digests in index.get(key, ()):               # the longest first
                if best and size <= best[1]:
                    break
                if at + size > len(data):
                    continue
                code = bytearray(data[at:at + size])
                for first, count in holes:
                    code[first:first + count] = bytes(count)
                fits = digests.get(hashlib.sha256(code).hexdigest()[:16])
                if fits:
                    best = fits[0], size, fits[1]
        if best:
            out[address] = best
    return out


def _recognise_shape(image: callmap.Image, starts, index: dict, wide: bool) -> dict:
    """RISC-V: the same by the shape of the code (riscv_shape.py); the size of a pattern counts instructions."""
    data, out = image.data, {}
    for address in starts:
        at = image.offset(address)
        if at is None:
            continue
        numbers, _ends = riscv_shape.shape(data[at:at + 200], wide, riscv_shape.KEY)
        rows = index.get((-1, bytes.fromhex(riscv_shape.digest(numbers)))) if len(numbers) == riscv_shape.KEY else None
        if not rows:
            continue
        most = rows[0][0]
        numbers, ends = riscv_shape.shape(data[at:at + 4 * most + 4096], wide, most)
        for size, _holes, digests in rows:                                # the longest first
            fits = digests.get(riscv_shape.digest(numbers[:size])) if len(numbers) >= size else None
            if fits:
                out[address] = fits[0], ends[size - 1], fits[1]
                break
    return out


def scan(data: bytes, parsed: dict) -> dict | None:
    """For static ELF programs on x86, ARM, MIPS, PowerPC and RISC-V: the functions, and the C library functions among them. None when not looked at."""
    if not (parsed and parsed.get("ok") and parsed.get("format") == "elf" and parsed.get("linking") == "static"
            and machine(data)):
        return None
    got = find(data, parsed)
    if got.get("go"):
        return None                                                       # gocode.finding tells more
    known = recognise(got["image"], got["starts"])
    library, votes = patterns(machine(data))["libraries"], {}
    for _names, _size, libs in known.values():
        for n in libs:
            votes[n] = votes.get(n, 0) + 1
    best = sorted(votes.items(), key=lambda v: -v[1])[:3]
    return {"machine": machine(data), "functions": len(got["starts"]), "from_table": got["from_table"], "from_calls": got["from_calls"], "from_flow": got["from_flow"],
            "recognised": [{"address": a, "names": names, "size": size} for a, (names, size, _l) in sorted(known.items())],
            "libraries": [{"name": library[n], "functions": c} for n, c in best]}


def _known_libraries(kind: str) -> str:
    """Short: each library with its versions, without the builds and processors."""
    out = {}
    book = patterns(kind)
    used = {n for rows in book[kind].values() for row in rows for n in row[4]}                          # only the libraries of this processor
    for label in (x for n, x in enumerate(book["libraries"]) if n in used):
        if kind in NEW and not re.match(r"\S+ \d", label):                 # reva-final-05: "musl riscv64-lp64d (Bootlin 2025.08-1)"
            out[label] = [""]
            continue
        m = re.match(r"(\S+)(?: (\d+\.\S*))?.*?(?:\((NDK \S+)\))?$", label)
        versions = out.setdefault(m[1], [])
        if (m[2] or m[3]) not in versions:
            versions.append(m[2] or m[3])
    return "; ".join(name + " " + ", ".join(sorted(v, key=lambda x: [int(n) for n in re.findall(r"\d+", x)])) for name, v in out.items())


def names(res: dict | None) -> set:
    return {n for f in (res or {}).get("recognised", []) for n in f["names"]}


def finding(res: dict | None, stripped) -> dict | None:
    if not res or not res["functions"] or not stripped:
        return None
    n, k = res["functions"], len(res["recognised"])
    listed = sorted({f["names"][0] for f in res["recognised"] if not f["names"][0].startswith("_")})
    lines = [f"Function starts found: {n} ({res['from_table']} in the table for error handling, {res['from_calls']} more from calls in the code, {res['from_flow']} behind the end of another function)."]
    if k:
        fits = ", ".join(f"{x['name']} ({x['functions']})" for x in res["libraries"])
        lines += [f"Recognised as C library functions by their bytes: {k}. Most fit: {fits}.",
                  "Names: " + ", ".join(listed[:80]) + (" ... more in the work file" if len(listed) > 80 else ""),
                  "The recognised names are given to the capability rules."]
    else:
        lines.append("None of them fits our patterns of C library functions.")
    return {"title": f"Functions in a stripped static program: {n} found, {k} recognised", "detail": "\n".join(lines),
            "severity": "info", "confidence": "medium", "tags": ["functions", "static-program"],
            "not_checked": ["C libraries outside our patterns (we have: " + _known_libraries(res.get("machine", "")) + "; for "
                            + {"64": "x86-64", "32": "x86", "arm": "32-bit ARM", "arm64": "64-bit ARM", "mips": "32-bit MIPS (big-endian)", "mipsel": "32-bit MIPS (little-endian)", **NEW}.get(res.get("machine", ""), "this processor") + ")",
                            "functions shorter than 16 fixed bytes, or with the same bytes under many names",
                            "whether a recognised function is ever called: libraries bring functions that are not used",
                            "system calls made directly, without the C library (Go programs do this)"]}
