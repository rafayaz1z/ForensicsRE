"""LAB ONLY (Ubuntu VM): forensicsre/data/libc_patterns.json from the C libraries' archive files (libc.a).

    (re-40: also for ARM, in a file of its own: forensicsre/data/libc_patterns_arm.json)
    (rx-19: also 32-bit MIPS, both byte orders, groups "mips" and "mipsel"; every word a relocation touches is left out whole)
    (reva-more-05: more versions, and MIPS64 in its n64 form: lab/libc_patterns_cross.py; of a MIPS64 relocation only the place is used, its packed kinds do not matter)
    (reva-final-05: PowerPC, MIPS64 n32 and microMIPS from libc.a; RISC-V from a program that holds the whole library, linked: lab/libc_patterns_risc.sh, because its linker shortens code)
    python3 lab/make_libc_patterns.py OUT.json LABEL=path/libc.a[,path/libpthread.a] ...

For every function: its length, the places the linker changes, a fingerprint of all other bytes, and its names. The
library's code itself is not stored.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

MIN_FIXED = 16
KEY = 8
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import riscv_shape  # noqa: E402

STRICT = "--strict" in sys.argv and bool(sys.argv.remove("--strict") or 1)


def members(raw):
    at, names = 8, b""
    while at + 60 <= len(raw):
        name, size = raw[at:at + 16].rstrip(), int(raw[at + 48:at + 58])
        body = raw[at + 60:at + 60 + size]
        at += 60 + size + (size & 1)
        if name == b"//":
            names = body
        elif name not in (b"/", b"/SYM64/"):
            yield (names[int(name[1:]):].split(b"/")[0] if name[1:].isdigit() else name.rstrip(b"/")).decode(), body


KIND = {62: "64", 3: "32", 183: "arm64", 40: "arm", 8: "mips", 20: "ppc", 21: "ppc64", 243: "riscv"}                       # processor number in the header: name of the group of patterns


def spans(bits, kind, at):
    """(first byte, length) of what the linker may change for one relocation."""
    if bits == "arm64":
        return at, 8 if kind in (257, 260) else 4
    if bits == "arm":
        return at, 2 if kind in (102, 103) else 4
    if bits.startswith("micro"):
        return at, 2 if kind in (139, 140) else 4                          # the two short branches of microMIPS
    if bits.startswith("mips"):
        return at, 4
    if bits.startswith("ppc"):                                             # the whole instruction: the linker may make another one of it
        return at & ~3, 8 if bits != "ppc" and kind in (38, *range(132, 152)) else 4
    bits = int(bits)
    if bits == 64:
        before, after = {41: (2, 4), 42: (3, 4), 43: (4, 4), 22: (3, 4), 9: (3, 4), 19: (4, 12), 20: (4, 12), 1: (0, 8), 24: (0, 8)}.get(kind, (0, 4))
    else:
        before, after = {43: (2, 4), 15: (2, 4), 16: (3, 4), 18: (3, 9), 19: (3, 9)}.get(kind, (0, 4))
    return at - before, before + after


def functions(obj):
    if obj[:4] != b"\x7fELF":
        return
    e = "<" if obj[5] == 1 else ">"
    bits, group = 64 if obj[4] == 2 else 32, KIND.get(struct.unpack_from(e + "H", obj, 18)[0])
    if group == "mips":
        flags = struct.unpack_from(e + "I", obj, 36)[0]
        group = ("micromips" if flags & 0x02000000 else "mips64" if flags & 0x20 or bits == 64 else "mips") + ("el" if e == "<" else "")
    if group == "ppc64" and e == "<":
        group = "ppc64le"
    if bits == 64:
        shoff, n = struct.unpack_from(e + "Q", obj, 40)[0], struct.unpack_from(e + "H", obj, 60)[0]
        sec = [struct.unpack_from(e + "IIQQQQIIQQ", obj, shoff + 64 * i) for i in range(n)]
    else:
        shoff, n = struct.unpack_from(e + "I", obj, 32)[0], struct.unpack_from(e + "H", obj, 48)[0]
        sec = [struct.unpack_from(e + "IIIIIIIIII", obj, shoff + 40 * i) for i in range(n)]
    reloc = {}
    for s in sec:
        if s[1] in (4, 9):
            fmt = e + {(64, 4): "QQq", (32, 4): "IIi", (64, 9): "QQ", (32, 9): "II"}[bits, s[1]]
            for r in struct.iter_unpack(fmt, obj[s[4]:s[4] + s[5]]):
                reloc.setdefault(s[7], []).append(spans(group, r[1] & 0xFFFFFFFF if bits == 64 else r[1] & 255, r[0]))
    table = next((s for s in sec if s[1] == 2), None)
    if not table:
        return
    strings, found, book = sec[table[6]], {}, {}
    if group == "ppc64":                                                  # older 64-bit PowerPC: a name points to an entry of .opd, and that entry to the code
        where = [x[3] for x in struct.iter_unpack(e + "IBBHQQ", obj[table[4]:table[4] + table[5]])], [x[4] for x in struct.iter_unpack(e + "IBBHQQ", obj[table[4]:table[4] + table[5]])]
        for s in sec:
            if s[1] == 4 and not sec[s[7]][2] & 4:
                for a, i, plus in struct.iter_unpack(e + "QQq", obj[s[4]:s[4] + s[5]]):
                    book[s[7], a] = where[0][i >> 32], where[1][i >> 32] + plus
    for r in struct.iter_unpack(e + ("IBBHQQ" if bits == 64 else "IIIBBH"), obj[table[4]:table[4] + table[5]]):
        name, info, index, value, size = (r[0], r[1], r[3], r[4], r[5]) if bits == 64 else (r[0], r[3], r[5], r[1], r[2])
        index, value = book.get((index, value), (index, value))
        if info & 15 in (2, 10) and 0 < index < len(sec) and size and sec[index][2] & 4:
            start = strings[4] + name
            value -= value & (group == "arm" or group.startswith("micro"))                              # an odd address marks Thumb code
            found.setdefault((index, value, size), []).append(obj[start:obj.find(b"\0", start)].decode())
    for (index, value, size), names in found.items():
        code = bytearray(obj[sec[index][4] + value:sec[index][4] + value + size])
        holes, places = [], reloc.get(index, [])
        if group.startswith("ppc64"):                                      # the empty word behind a call can become "get my table back"
            nop = struct.pack(e + "I", 0x60000000)
            places = [(a, 8) if n == 4 and code[a - value + 4:a - value + 8] == nop and struct.unpack_from(e + "I", code, a - value)[0] >> 26 == 18 else (a, n) for a, n in places if value <= a < value + size]
        for first, length in sorted(places):
            a, b = max(0, first - value), min(size, first + length - value)
            if a < b:
                if holes and a <= holes[-1][0] + holes[-1][1]:
                    holes[-1][1] = max(holes[-1][1], b - holes[-1][0])
                else:
                    holes.append([a, b - a])
        for a, length in holes:
            code[a:a + length] = bytes(length)
        # a short function with a hole is often only a jump to another function: its name would be a guess
        # rx-06, musl and Android: on 64-bit ARM 6 to 8 instructions around one call have the same shape in many functions
        least = 24 if holes else MIN_FIXED
        if STRICT and group == "arm64":
            least = 40 if holes else 24
        if group.startswith(("mips", "micro", "ppc")):                    # rx-19: a hole hides a whole word; short bodies look alike
            least = 40 if holes else 24
        if group.startswith("ppc") and holes and size == len(code):       # saving registers, moving values and going back look the same in every small function
            words = [w for i, w in enumerate(struct.unpack(f"{e}{size // 4}I", code[:size // 4 * 4])) if not any(a <= 4 * i < a + n for a, n in holes)]
            if sum(not (w >> 16 & 31 == 1 and w >> 26 in (14, 32, 33, 36, 37, 46, 47, 50, 54, 58, 62) or w in (0x7C0802A6, 0x7C0803A6, 0x4E800020, 0x60000000)
                        or w >> 26 == 31 and w & 0x7FF == 0x378 and w >> 21 & 31 == w >> 11 & 31) for w in words) < 6:
                continue
        if size - sum(h[1] for h in holes) >= least and size == len(code):
            yield group, bytes(code), holes, names


def shapes(program):
    """RISC-V: (group, numbers, names) for the functions of a linked program."""
    wide = program[4] == 2
    if wide:
        shoff, n = struct.unpack_from("<Q", program, 40)[0], struct.unpack_from("<H", program, 60)[0]
        sec = [struct.unpack_from("<IIQQQQIIQQ", program, shoff + 64 * i) for i in range(n)]
    else:
        shoff, n = struct.unpack_from("<I", program, 32)[0], struct.unpack_from("<H", program, 48)[0]
        sec = [struct.unpack_from("<IIIIIIIIII", program, shoff + 40 * i) for i in range(n)]
    table = next(s for s in sec if s[1] == 2)
    strings, found = sec[table[6]][4], {}
    for r in struct.iter_unpack("<IBBHQQ" if wide else "<IIIBBH", program[table[4]:table[4] + table[5]]):
        name, info, index, value, size = (r[0], r[1], r[3], r[4], r[5]) if wide else (r[0], r[3], r[5], r[1], r[2])
        if info & 15 in (2, 10) and 0 < index < len(sec) and size:
            found.setdefault((index, value, size), []).append(program[strings + name:program.find(b"\0", strings + name)].decode())
    for (index, value, size), names in found.items():
        start = sec[index][4] + value - sec[index][3]
        numbers, _ends = riscv_shape.shape(program[start:start + size], wide)
        kept = [x for x in numbers if x > 2 and not x >> 32]              # instructions with nothing left out
        if len(numbers) >= 12 and len(kept) >= 8:
            yield "riscv64" if wide else "riscv32", numbers, names


def main():
    out, labels = {}, []
    for number, item in enumerate(sys.argv[2:]):
        label, paths = item.split("=", 1)
        labels.append(label)
        whole = [Path(path).read_bytes() for path in paths.split(",")]
        for group, numbers, names in (x for raw in whole if raw[:4] == b"\x7fELF" for x in shapes(raw)):
            key = group, len(numbers), (), riscv_shape.digest(numbers), f"-1:{riscv_shape.digest(numbers[:riscv_shape.KEY])}"
            row = out.setdefault(key, [set(), int.from_bytes(struct.pack(f"<{len(numbers)}Q", *numbers), "little"), set()])
            row[0].add(frozenset(names))
            row[2].add(number)
        for _member, body in (x for raw in whole if raw[:4] != b"\x7fELF" for x in members(raw)):
            for bits, code, holes, names in functions(body) or ():
                first = code[:KEY].hex()
                if bits.startswith(("mips", "micro", "ppc")):              # rx-19: the first 8 bytes without a hole, with their place: "4:..."
                    at = next((o for o in range(0, len(code) - KEY + 1, 4) if all(o + KEY <= a or a + n <= o for a, n in holes)), None)
                    if at is None:
                        continue
                    first = f"{at}:{code[at:at + KEY].hex()}"
                key = bits, len(code), tuple(map(tuple, holes)), hashlib.sha256(code).hexdigest()[:16], first
                row = out.setdefault(key, [set(), int.from_bytes(code, "little"), set()])
                row[0].add(frozenset(names))
                row[2].add(number)
    # re-31: two patterns of one length that differ only where one of them has a hole fit the same bytes of a program: each gets the names of both
    rows = {}
    for key, row in out.items():
        mask = sum((1 << 8 * n) - 1 << 8 * a for a, n in key[2])
        rows.setdefault(key[:2], []).append((key, row[1], mask, set().union(*row[0])))
    shared = {}
    for same in rows.values():
        for i, (key, code, mask, names) in enumerate(same):
            for other, code2, mask2, names2 in same[i + 1:]:
                if not (code ^ code2) & ~(mask | mask2):
                    shared.setdefault(key, set()).update(names2)
                    shared.setdefault(other, set()).update(names)
    def all_names(key):
        return set().union(*out[key][0], shared.get(key, ()))

    def plain_names(names):
        return {n.split("@")[0].strip("_").replace("libc_", "").replace("GI_", "").replace("nocancel", "").strip("_") for n in names}

    # a body that is only the beginning of one with too many names (err and fprintf in glibc 2.27) says nothing either
    def masked(key):
        return out[key][1], sum((1 << 8 * n) - 1 << 8 * a for a, n in key[2])
    many, starts = [(k, *masked(k)) for k in out if len(plain_names(all_names(k))) > 4], set()
    for key in out:
        code, mask = masked(key)
        whole = (1 << (64 if key[0].startswith("riscv") else 8) * key[1]) - 1
        if any(k[0] == key[0] and k[1] > key[1] and not (code ^ c) & whole & ~(mask | m) for k, c, m in many):
            starts.add(key)
    result, dropped = {group: [] for group in sorted({k[0] for k in out})}, 0
    for (bits, size, holes, digest, first), (groups, _x, libs) in sorted(out.items()):
        names = all_names((bits, size, holes, digest, first))
        if len(plain_names(names)) > 4 or (bits, size, holes, digest, first) in starts:                       # the same bytes carry too many names: no name can be given
            dropped += 1
            continue
        order = sorted(names, key=lambda n: (n.startswith("_"), len(n), n))[:4]
        result[bits].append(f"{first}|{size}|{','.join(f'{a}+{n}' for a, n in holes)}|{digest}|{' '.join(order)}|{','.join(map(str, sorted(libs)))}")
    text = json.dumps({"format": "forensicsre-code-patterns/1", "made_by": "lab/make_libc_patterns.py", "libraries": labels, "patterns": result},
                      indent=0)
    Path(sys.argv[1]).write_text(text + "\n", encoding="utf-8", newline="\n")
    print({k: len(v) for k, v in result.items()}, "left out:", dropped, "bytes:", len(text))


main()
