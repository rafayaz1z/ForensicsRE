"""Signs of obfuscation: code written so that it is hard to read (re-02).

Analogy: a letter in a disguised hand. One can see that the writing is odd; why it was disguised, and what the letter
is for, the writing does not say. Licence checks, games and copy protection use the same tricks.

Native code (x86, x86-64; ARM: obf_arm.py) is searched with byte patterns, without a full disassembler, so every hit is a place
to look at. .NET programs are judged by their names. Each sign has its own confidence; there is no overall verdict.
"""
from __future__ import annotations

import re
import struct
import time
import unicodedata
from bisect import bisect_left
from collections import Counter

from . import obf_arm, obf_other
from .entropy import HIGH

MAX_CODE = 32 * 1024 * 1024
TIME_LIMIT = 10.0
SHOWN = 8

TEXTS = {
    "high_entropy_code": "The code section looks random (high entropy): compressed or encrypted code",
    "api_hashing": "Walks the list of loaded libraries and turns names into numbers (a hash) in a loop: a way to find "
                   "Windows functions without writing their names",
    "decryption_loop": "Short loops that change bytes in place with XOR: used to decode hidden text or data, also in "
                       "ordinary checksum and cipher code",
    "opaque_jumps": "Pairs of opposite conditional jumps to the same place: together they always jump, which confuses "
                    "disassemblers",
    "flattened_flow": "A function whose blocks all return to one switch with large random state numbers (flattened "
                      "control flow)",
}
NOT_CHECKED = [
    "did not run the file; the patterns are places to look at, not a reading of the whole code",
    "signs in code that is packed, encrypted or made while running are not seen",
    "other tricks (virtual machines, changed compiler output, junk instructions without jumps) are not looked for",
    "why the code was written this way: ordinary programs also protect their code",
]

# mov r, fs:[30h] (32 bit) and mov r, gs:[60h] (64 bit): the process block with the list of loaded libraries
_PEB = re.compile(rb"\x64(?:\xa1|\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])\x30\0\0\0"
                  rb"|\x65[\x48\x4c]\x8b[\x04\x0c\x14\x1c\x24\x2c\x34\x3c]\x25\x60\0\0\0"
                  # the same through a register: mov r, 30h ... mov r, fs:[r]   /   mov r, 60h ... mov r, gs:[r]
                  rb"|[\xb8-\xbf]\x30\0\0\0.{0,16}?\x64\x8b[\x00-\x03\x06-\x0b\x0e-\x13\x16-\x1b\x1e-\x23\x26-\x2b\x2e-\x33\x36-\x3b\x3e\x3f]"
                  rb"|[\xb8-\xbf]\x60\0\0\0.{0,16}?\x65\x67?[\x48-\x4f]\x8b[\x00-\x3f]", re.S)
# rotate a register by a fixed number, then add to it
_ROTATE_ADD = re.compile(rb"(?:\xc1[\xc0-\xcf]([\x03-\x1d])|\xc1[\xc8-\xcf]\x0d).{0,8}?[\x01\x03\x31\x33][\xc0-\xff]", re.S)
_BYTE_LOAD = re.compile(rb"\xac|\x0f[\xb6\xbe][\x00-\x7f]|\x8a[\x00-\x7f]", re.S)
# xor byte [memory], constant: the key stands in the code (a key in a register looks like any checksum loop)
_XOR_BYTE = re.compile(rb"\x80(?:[\x30-\x33\x36\x37]|\x34.|[\x70-\x73\x75-\x77].|\x74..|[\xb0-\xb3\xb5-\xb7]....)([^\x00])", re.S)
# one step further in the loop: inc/dec r, add/sub r,1, lea r,[r+1]
_STEP = re.compile(rb"[\x40-\x4f]|\xff[\xc0-\xcf]|\x83[\xc0-\xc7\xe8-\xef]\x01|\x8d[\x40-\x7f]\x01", re.S)
_OPPOSITE = re.compile(rb"([\x70-\x7f])(.)([\x70-\x7f])(.)", re.S)
_CMP_NUMBER = re.compile(rb"(?:\x3d|\x81[\xf8-\xff])(....)", re.S)
_SET_NUMBER = re.compile(rb"(?:[\xb8-\xbf]|\xc7(?:[\x40-\x43\x45-\x47].|\x44\x24.|[\x80-\x83\x85-\x87]....|\x84\x24....))(....)", re.S)
_JMP = re.compile(rb"\xe9(..(?:\x00\x00|\xff\xff))", re.S)

DOTNET_MARKS = {
    b"ConfusedByAttribute": "ConfuserEx", b"ConfuserEx": "ConfuserEx", b"DotfuscatorAttribute": "Dotfuscator",
    b"SmartAssembly.Attributes": "SmartAssembly", b"PoweredByAttribute": "SmartAssembly",
    b"BabelObfuscatorAttribute": "Babel", b"ObfuscatedByGoliath": "Goliath", b"YanoAttribute": "Yano",
    b"NineRays.Obfuscator": "Spices.Net", b"CryptoObfuscator": "Crypto Obfuscator",
    b"EazfuscatorNet": "Eazfuscator.NET", b"AgileDotNetRT": "Agile.NET", b"ZYXDNGuarder": "DNGuard",
    b"Reactor.NecroBit": ".NET Reactor",
}


def _code(data: bytes, parsed: dict) -> list:
    """(offset in the file, bytes) of the executable sections (ELF without sections: executable segments)."""
    parts = [s for s in parsed.get("sections", []) if s.get("executable")]
    if parsed["format"] == "elf" and not parsed.get("sections"):
        parts = [s for s in parsed.get("segments", []) if s.get("executable") and s.get("type_name") == "LOAD"]
    out, room = [], MAX_CODE
    for s in parts:
        offset = s.get("raw_offset", s.get("offset")) or 0
        size = min(s.get("raw_size", s.get("size", s.get("filesz"))) or 0, room)
        if size > 0 and offset < len(data):
            out.append((offset, data[offset:offset + size]))
            room -= size
    return out


_LOOP_JUMPS = {0x72, 0x73, 0x75, 0x7C, 0x7D, 0x7E, 0x7F, 0x76, 0x77, 0xE2}


def _back_jump(code: bytes, start: int, end: int, limit: int, before: int = 24) -> bool:
    """Is there a short jump between end and end+limit that goes back to a place just before start?"""
    for i in range(end, min(end + limit, len(code) - 1)):
        if code[i] in _LOOP_JUMPS and code[i + 1] >= 0x80:
            target = i + 2 + code[i + 1] - 256
            if start - before <= target <= start:
                return True
    return False


def _decoding(code: bytes) -> list:
    out = []
    for m in _XOR_BYTE.finditer(code):
        # the last byte of a number such as 0x80070057, or of an address, is not the start of an instruction: then the
        # loop must begin exactly here
        doubtful = m.start() and code[m.start() - 1] in (0x00, 0x04, 0x07, 0x15, 0x05)
        step = _STEP.search(code, m.end(), m.end() + 10)
        if step and _back_jump(code, m.start(), step.end(), 10, 0 if doubtful else 24):
            out.append(m.start())
    return out


def _hash_loops(code: bytes) -> list:
    return [m.start() for m in _ROTATE_ADD.finditer(code)
            if _BYTE_LOAD.search(code, max(0, m.start() - 24), m.end() + 12) and _back_jump(code, m.start(), m.end(), 20)]


def _near(places: list, spot: int, reach: int) -> bool:
    i = bisect_left(places, spot - reach)
    return i < len(places) and places[i] <= spot + reach


def _opaque(code: bytes) -> list:
    out, at = [], 0
    while m := _OPPOSITE.search(code, at):
        at = m.start() + 1
        a, d1, b, d2 = m[1][0], m[2][0], m[3][0], m[4][0]
        if a ^ 1 == b and d1 == d2 + 2 and 0 < d2 < 0x7E:
            out.append(m.start())
            at = m.end()
    return out


def _flattened(code: bytes) -> list:
    """(place, number of states): a place that many blocks jump back to, with comparisons against many large random
    numbers right there."""
    into = Counter()
    for m in _JMP.finditer(code):
        distance, = struct.unpack("<i", m[1])
        if distance < 0:
            into[m.end() + distance] += 1
    out, last = [], -1
    for target in sorted(t for t, jumps in into.items() if jumps >= 8 and t >= 0):
        if last >= 0 and target - last <= 4096:
            continue
        low, high = max(0, target - 64), target + 16384
        if not _CMP_NUMBER.search(code, target, target + 32):
            continue                                                  # the switch stands where the blocks return to
        # random numbers: different upper halves, not error numbers (0x8007....) and not four letters (media formats)
        compared = {m[1] for m in _CMP_NUMBER.finditer(code, low, high)
                    if 1 << 24 <= int.from_bytes(m[1], "little") < 0xFF000000 and len(set(m[1])) >= 3
                    and not all(0x20 <= c < 0x7F for c in m[1])}
        if len({c[2:] for c in compared}) < 8:
            continue
        # and they are also stored: a block writes the number of the block that comes next
        if compared & {m[1] for m in _SET_NUMBER.finditer(code, low, high)}:
            out.append((target, len({c[2:] for c in compared})))
            last = target
    return out


def _sign(sid: str, confidence: str, places: list, text: str | None = None) -> dict:
    return {"id": sid, "confidence": confidence, "count": len(places), "offsets": places[:SHOWN],
            "text": text or TEXTS[sid]}


def scan(data: bytes, parsed: dict) -> dict:
    """Returns {"signs": [...], "not_checked": [...], "scanned_bytes": n}."""
    res = {"signs": [], "not_checked": list(NOT_CHECKED), "scanned_bytes": 0}
    if not parsed or not parsed.get("ok"):
        return res
    dotnet = bool((parsed.get("clr") or {}).get("valid"))
    if dotnet:
        res["not_checked"].append("native code inside a .NET program")
        _dotnet(data, parsed, res)
        return res
    if obf_arm.kind(data):
        return _arm(data, parsed, res)
    if obf_other.kind(parsed):
        return _other(data, parsed, res)
    if not is_x86(data):
        res["not_checked"].append("the code: patterns are known only for the processor families x86, x86-64, ARM, AArch64, MIPS, RISC-V and PowerPC")
        return res
    parts, deadline = _code(data, parsed), time.monotonic() + TIME_LIMIT
    peb, loops, xors, opaque, flat, big_switch = [], [], [], [], [], 0
    for offset, code in parts:
        if time.monotonic() > deadline:
            res["not_checked"].append("the rest of the code (time limit)")
            break
        res["scanned_bytes"] += len(code)
        peb += [offset + m.start() for m in _PEB.finditer(code)]
        loops += [offset + i for i in _hash_loops(code)]
        xors += [offset + i for i in _decoding(code)]
        opaque += [offset + i for i in _opaque(code)]
        for i, states in _flattened(code):
            flat.append(offset + i)
            big_switch += states >= 16
    total = sum(s.get("raw_size", s.get("size", 0)) or 0 for s in parsed.get("sections", []) if s.get("executable"))
    if total > MAX_CODE:
        res["not_checked"].append(f"code after the first {MAX_CODE // 1048576} MiB")
    if not _random_code(parsed, res):
        _native(res, peb, loops, xors, opaque, flat, big_switch)
    return res


def _random_code(parsed: dict, res: dict) -> bool:
    random_code = [s for s in parsed.get("sections", []) if s.get("executable") and (s.get("entropy") or 0) >= HIGH
                   and (s.get("raw_size", s.get("size", 0)) or 0) >= 4096]
    if random_code:
        res["signs"].append(_sign("high_entropy_code", "medium",
                                  [s.get("raw_offset", s.get("offset")) for s in random_code]))
    return bool(random_code)                             # byte patterns in random data mean nothing


def _native(res: dict, peb: list, loops: list, xors: list, opaque: list, flat: list, big_switch: int) -> None:
    peb.sort()
    near = [i for i in loops if _near(peb, i, 2048)]
    if loops and peb:
        res["signs"].append(_sign("api_hashing", "medium" if near else "low", near or loops))
    if xors:
        res["signs"].append(_sign("decryption_loop", "medium" if len(xors) >= 10 else "low", xors))
    if len(opaque) >= 3 and len(opaque) * 32768 >= res["scanned_bytes"]:      # a few chance hits in much code are no sign
        res["signs"].append(_sign("opaque_jumps", "medium", opaque))
    if flat:
        res["signs"].append(_sign("flattened_flow", "medium" if len(flat) >= 3 or big_switch else "low", flat))


def is_arm64(data: bytes) -> bool:
    """Processor number in the header: AArch64 (ARM, 64 bit), little-endian."""
    if data[:4] == b"\x7fELF":
        return data[5:6] == b"\x01" and data[18:20] == b"\xb7\0"
    at = int.from_bytes(data[60:64], "little")
    return data[at + 4:at + 6] == b"\x64\xaa"


def _a64_branch_back(w: int) -> int | None:
    """The jump of a conditional or plain branch in words (negative: back), or None for other instructions."""
    if w & 0xFF000010 == 0x54000000 or w & 0x7E000000 == 0x34000000:          # B.cond, CBZ/CBNZ
        off = (w >> 5) & 0x7FFFF
        return off - (1 << 19) if off & (1 << 18) else off
    if w & 0x7E000000 == 0x36000000:                                            # TBZ/TBNZ
        off = (w >> 5) & 0x3FFF
        return off - (1 << 14) if off & (1 << 13) else off
    if w & 0xFC000000 == 0x14000000:                                            # B
        off = w & 0x3FFFFFF
        return off - (1 << 26) if off & (1 << 25) else off
    return None


def _a64_byte_load(w: int) -> bool:
    return w & 0xFFC00000 == 0x39400000 or w & 0xFFE00400 == 0x38400400 or w & 0xFFE00C00 == 0x38600800


def _a64_byte_store(w: int) -> bool:
    return w & 0xFFC00000 == 0x39000000 or w & 0xFFE00400 == 0x38000400 or w & 0xFFE00C00 == 0x38200800


def _decoding_arm64(code: bytes) -> list:
    """XOR loops of AArch64 with the key in the code (rx-31): a byte load, EOR with a constant (in the instruction, or in a register
    that MOVZ or MOVN set to a byte key a little before), a byte store, and a branch back to before the load."""
    n = len(code) // 4
    words = struct.unpack_from(f"<{n}I", code) if n else ()
    out = []
    for j, w in enumerate(words):
        if w & 0x7F800000 == 0x52000000:                                        # EOR (immediate): the key is in the instruction
            keyed = True
        elif w & 0x7F200000 == 0x4A000000 and (w >> 16) & 31 != (w >> 5) & 31:  # EOR (register): the other register holds the key?
            rm = (w >> 16) & 31
            # MOVZ #1..255, or MOVN with a small number (a key of 0x80 or more, written as a negative number)
            keyed = any(v & 0xFFE0001F in (0x52800000 | rm, 0x12800000 | rm) and 0 < (v >> 5) & 0xFFFF < 256
                        and (v & 0x40000000 or (v >> 5) & 0xFFFF != 0xFF) for v in words[max(0, j - 24):j])
        else:
            continue
        if not keyed:
            continue
        load = next((i for i in range(j - 1, max(-1, j - 7), -1) if _a64_byte_load(words[i])), None)
        store = next((i for i in range(j + 1, min(n, j + 7)) if _a64_byte_store(words[i])), None)
        if load is None or store is None:
            continue
        for i in range(store + 1, min(n, store + 16)):
            back = _a64_branch_back(words[i])
            if back is not None and back < 0 and j - 32 <= i + back <= load:
                out.append(4 * j)
                break
    return out


def is_x86(data: bytes) -> bool:
    """Processor number in the header: x86 or x86-64."""
    if data[:4] == b"\x7fELF":
        return data[5:6] == b"\x01" and data[18:20] in (b"\x03\0", b"\x3e\0")
    at = int.from_bytes(data[60:64], "little")
    return data[at + 4:at + 6] in (b"\x4c\x01", b"\x64\x86")


def _arm(data: bytes, parsed: dict, res: dict) -> dict:
    """ARM code, 32 and 64 bit: the same signs (obf_arm.py; the xor loop of 64 bit code stands above)."""
    parts, begun = _code(data, parsed), time.monotonic()
    if _random_code(parsed, res):
        res["scanned_bytes"] = sum(len(c) for _, c in parts)
        return res
    xors = []
    if is_arm64(data):
        for offset, code in parts:
            if time.monotonic() - begun > TIME_LIMIT:
                res["not_checked"].append("decoding loops in the rest of the code (time limit)")
                break
            start = -offset % 4                                                 # instructions stand on addresses divisible by 4
            xors += [offset + start + i for i in _decoding_arm64(code[start:]) if obf_arm.same_byte(code[start:], i)]
    got = obf_arm.scan(data, parts, TIME_LIMIT)
    res["scanned_bytes"] = got["scanned"]
    if got["stopped"]:
        res["not_checked"].append("a part of the patterns in the code (time limit)")
    if data[:2] != b"MZ":
        res["not_checked"].append("function names turned into numbers in Linux programs for ARM")
    _native(res, got["peb"], got["hash"], xors + got["xor"], got["opaque"], [x for x, _ in got["flat"]], sum(n >= 16 for _, n in got["flat"]))
    return res


def _other(data: bytes, parsed: dict, res: dict) -> dict:
    """MIPS, RISC-V and PowerPC (reva-more-08): decoding loops only (obf_other.py)."""
    res["not_checked"].append("on MIPS, RISC-V and PowerPC only decoding loops are looked for: not hashed function names, opaque jumps or flattened flow")
    parts = _code(data, parsed)
    if _random_code(parsed, res):
        res["scanned_bytes"] = sum(len(c) for _, c in parts)
        return res
    places = {s.get("offset"): s.get("addr", s.get("vaddr", 0)) for s in parsed.get("sections", []) + parsed.get("segments", []) if s.get("executable")}
    res["scanned_bytes"] = sum(len(c) for _, c in parts)
    xors = obf_other.scan(parsed, [(offset, places.get(offset, offset), code) for offset, code in parts])
    _native(res, [], [], xors, [], [], 0)
    return res


def _dotnet(data: bytes, parsed: dict, res: dict) -> None:
    from . import dotnet
    try:
        program = dotnet.read(data, parsed, time_limit=5.0)
    except dotnet.NotReadable as exc:
        res["not_checked"].append(f"the names in the .NET program: {exc}")
        return
    res["not_checked"] += program.limits
    types = [t["name"] for t in program.types]
    methods = [m["name"] for t in program.types for m in t["methods"]]
    res["signs"] += dotnet_signs(types, methods, data)


def dotnet_signs(types: list, methods: list, data: bytes) -> list:
    out = []
    tools = sorted({name for mark, name in DOTNET_MARKS.items() if re.search(rb"(?<![A-Za-z])" + re.escape(mark), data)})
    if tools:
        out.append(_sign("dotnet_tool_mark", "medium", [], f"Holds the mark of a .NET protection tool: {', '.join(tools)} "
                                                           "(a mark can be copied)"))
        out[-1]["count"] = len(tools)
    names = [n.rsplit(".", 1)[-1].rsplit("/", 1)[-1] for n in types + methods]
    names = [n for n in names if n and not n.startswith((".", "<")) and "<" not in n]
    if len(names) >= 40:
        odd = sum(1 for n in names if any(unicodedata.category(c)[0] == "C" or ord(c) > 0x2000 for c in n))
        short = sum(1 for n in names if len(n) <= 2)
        for count, level, what in ((odd, "medium", "unreadable (invisible or unusual characters)"),
                                   (short, "low", "only one or two letters long")):
            if count * 2 >= len(names):
                out.append(_sign("dotnet_odd_names", level, [], f"{count} of {len(names)} names of classes and methods are "
                                                                f"{what}: usual after renaming by a protection tool"))
                out[-1]["count"] = count
                break
    return out


def finding(res: dict | None) -> dict | None:
    """None without signs, and for one single sign of low confidence: ordinary programs show that too often (it stays in
    the work file)."""
    signs = (res or {}).get("signs") or []
    if len(signs) < 2 and not any(s["confidence"] == "medium" for s in signs):
        return None
    lines = []
    for s in signs:
        where = ", ".join(f"{o:#x}" for o in s["offsets"])
        lines.append(f"- {s['text']} (confidence {s['confidence']}; {s['count']} found"
                     + (f", at file offset {where}{', ...' if s['count'] > len(s['offsets']) else ''}" if where else "") + ")")
    medium = any(s["confidence"] == "medium" for s in signs)
    return {"title": f"Signs of obfuscation: {len(signs)} {'kind' if len(signs) == 1 else 'kinds'}",
            "detail": "\n".join(lines + ["", "Obfuscation makes code hard to read. Copy protection, licence checks and "
                                             "games use it too. Indicators, not proof."]),
            "severity": "low" if medium else "info", "confidence": "medium" if medium else "low",
            "tags": ["obfuscation", *(s["id"] for s in signs)], "not_checked": res["not_checked"]}
