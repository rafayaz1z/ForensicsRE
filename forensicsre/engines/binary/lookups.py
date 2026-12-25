"""Functions looked up while the program runs (re-04): names given to GetProcAddress or dlsym, and names hidden as numbers.

Analogy: the import list is the guest list at the door. A program can also phone a guest later. The number it dials is a
name in the file (GetProcAddress "VirtualAlloc") or only a fingerprint of the name (API hashing). We list both as
"looked up while running (possible)": nothing was run, so it is not known whether the call happens.
"""
from __future__ import annotations

import binascii
import json
import re
import struct
import time
from functools import lru_cache
from pathlib import Path

from . import callmap, obfuscation, seedhash, wordhashes

NAMES_FILE = Path(__file__).resolve().parents[2] / "data" / "api_names.json"
FINDERS = {"GetProcAddress", "LdrGetProcedureAddress", "LdrGetProcedureAddressEx", "LdrGetProcedureAddressForCaller",
           "dlsym", "dlvsym", "__libc_dlsym"}
SENSITIVE = frozenset("""VirtualAllocEx WriteProcessMemory ReadProcessMemory CreateRemoteThread CreateRemoteThreadEx NtCreateThreadEx
RtlCreateUserThread QueueUserAPC NtQueueApcThread SetThreadContext NtSetContextThread NtUnmapViewOfSection ZwUnmapViewOfSection NtMapViewOfSection
NtWriteVirtualMemory NtAllocateVirtualMemory NtProtectVirtualMemory SetWindowsHookExA SetWindowsHookExW GetAsyncKeyState MiniDumpWriteDump
URLDownloadToFileA URLDownloadToFileW InternetOpenUrlA InternetOpenUrlW WinExec ShellExecuteA CreateProcessWithTokenW CryptEncrypt
BCryptEncrypt CryptUnprotectData CredEnumerateA CredEnumerateW NtRaiseHardError RtlAdjustPrivilege
ptrace process_vm_writev memfd_create init_module finit_module""".split())
REACH = 64                        # bytes between the name and the call
MAX_NAMES = 2000
HASH_SCAN = 16 * 1024 * 1024
TIME_LIMIT = 20.0
HASH_WINDOW = 4096
HASH_MIN = 3
_NAME = re.compile(r"[A-Za-z_?@$.][A-Za-z0-9_?@$.]{2,119}")
M = 0xFFFFFFFF


@lru_cache(maxsize=1)
def known_names() -> dict:
    """{function name: library}. Empty when the list is missing (then only names next to a call are found)."""
    try:
        raw = json.loads(NAMES_FILE.read_text(encoding="utf-8"))["libraries"]
    except (OSError, ValueError, KeyError):
        return {}
    return {n: lib for lib, names in raw.items() for n in names}


def _rotating(bits: int):
    def h(text: bytes, value: int = 0) -> int:
        for c in text:
            value = ((value >> bits | value << 32 - bits) + c) & M
        return value
    return h


def _multiply(start: int, factor: int, add: bool):
    def h(text: bytes) -> int:
        value = start
        for c in text:
            value = (value * factor + c) & M if add else (value * factor & M) ^ c
        return value
    return h


def _fnv1a(text: bytes) -> int:
    value = 0x811C9DC5
    for c in text:
        value = (value ^ c) * 0x01000193 & M
    return value


def _one_at_a_time(text: bytes) -> int:
    value = 0
    for c in text:
        value = (value + c) * 1025 & M
        value ^= value >> 6
    value = value * 9 & M
    return (value ^ value >> 11) * 32769 & M


_ror13 = _rotating(13)
HASHES = {
    "ROR-13": _ror13,
    "ROR-13 with the ending zero": lambda t: _ror13(t + b"\0"),
    "ROR-7": _rotating(7), "ROL-5": _rotating(27), "ROL-7": _rotating(25),
    "djb2": _multiply(5381, 33, True), "djb2 with XOR": _multiply(5381, 33, False), "sdbm": _multiply(0, 65599, True),
    "FNV-1": _multiply(0x811C9DC5, 0x01000193, False), "FNV-1a": _fnv1a, "CRC-32": binascii.crc32,
}
# re-24: rarer ways; they need one name more, so that chance does not find more groups than before
_djb2 = _multiply(5381, 33, True)
MORE_HASHES = {
    "one-at-a-time (Jenkins)": _one_at_a_time, "times 31": _multiply(0, 31, True), "times 131": _multiply(0, 131, True),
    "ROR-11": _rotating(11), "ROR-15": _rotating(15), "ROL-13": _rotating(19), "CRC-32 turned over": lambda t: binascii.crc32(t) ^ M,
    "ROR-13 of the name in capitals": lambda t: _ror13(t.upper()), "ROR-13 of the name in small letters": lambda t: _ror13(t.lower()),
    "djb2 of the name in capitals": lambda t: _djb2(t.upper()), "djb2 of the name in small letters": lambda t: _djb2(t.lower()),
    "FNV-1a of the name in small letters": lambda t: _fnv1a(t.lower()), "CRC-32 of the name in small letters": lambda t: binascii.crc32(t.lower()),
    "MurmurHash2": wordhashes.murmur2, "MurmurHash3": wordhashes.murmur3, "xxHash, 32 bits": wordhashes.xx32,
}
HASH_MIN_MORE = 4
W = (1 << 64) - 1


def _rotating64(bits: int):
    def h(text: bytes) -> int:
        value = 0
        for c in text:
            value = ((value >> bits | value << 64 - bits) + c) & W
        return value
    return h


def _multiply64(start: int, factor: int, how: str):
    def h(text: bytes) -> int:
        value = start
        for c in text:
            value = value * factor + c & W if how == "add" else (value * factor & W) ^ c if how == "then xor" else (value ^ c) * factor & W
        return value
    return h


def _crc64(table: tuple, start: int):
    def h(text: bytes) -> int:
        value = start
        for c in text:
            value = table[(value ^ c) & 255] ^ value >> 8
        return value ^ start
    return h


def _crc64_table(polynomial: int) -> tuple:
    out = []
    for i in range(256):
        for _ in range(8):
            i = i >> 1 ^ (polynomial if i & 1 else 0)
        out.append(i)
    return tuple(out)


# re-30: numbers of 64 bits. Chance practically never hits one, so two names are enough
_FNV64 = 0xCBF29CE484222325, 0x100000001B3
_LONG = {"FNV-1a, 64 bits": _multiply64(*_FNV64, "xor first"), "FNV-1, 64 bits": _multiply64(*_FNV64, "then xor"), "djb2, 64 bits": _multiply64(5381, 33, "add"),
         "djb2 with XOR, 64 bits": _multiply64(5381, 33, "then xor"), "sdbm, 64 bits": _multiply64(0, 65599, "add"), "times 31, 64 bits": _multiply64(0, 31, "add"),
         "times 131, 64 bits": _multiply64(0, 131, "add"), "ROR-13, 64 bits": _rotating64(13), "ROL-5, 64 bits": _rotating64(59), "ROL-7, 64 bits": _rotating64(57),
         "CRC-64 (XZ)": _crc64(_crc64_table(0xC96C5795D7870F42), W), "CRC-64 (ISO)": _crc64(_crc64_table(0xD800000000000000), 0),
         "MurmurHash64A": wordhashes.murmur64a, "xxHash, 64 bits": wordhashes.xx64}
HASH_MIN_LONG = 2
WITH_LIBRARY = "ROR-13 of library and function name"


@lru_cache(maxsize=1)
def hash_table() -> dict:
    """{number: [(way, name)]} for all known names."""
    out = {}
    for name, lib in known_names().items():
        text = name.encode()
        for way, function in (HASHES | MORE_HASHES).items():
            out.setdefault(function(text), []).append((way, name))
        library = _ror13((lib + ".dll\0").upper().encode("utf-16-le"))
        out.setdefault(library + _ror13(text + b"\0") & M, []).append((WITH_LIBRARY, name))
    return {k: v for k, v in out.items() if 0xFFFF < k < M - 0xFFFF}


@lru_cache(maxsize=1)
def long_table() -> dict:
    """{lower 32 bits: [(number, way, name)]} of the 64-bit ways, also for the name in capitals and in small letters."""
    out = {}
    for name in known_names():
        for text, how in ((name, ""), (name.lower(), ", name in small letters"), (name.upper(), ", name in capitals")):
            if how and text == name:
                continue
            for way, function in _LONG.items():
                number = function(text.encode())
                if number >> 32:
                    out.setdefault(number & M, []).append((number, way + how, name))
    return out


def _near_calls(image, names: dict, stubs: dict) -> dict:
    """{name text: address of the code} for texts that stand right before a call to a lookup function."""
    slots = {a for a, n in names.items() if n in FINDERS}
    jumps = {a for a, n in stubs.items() if n in FINDERS}
    out = {}
    if not slots:
        return out
    wide = image.bits == 64
    got = None if wide else callmap.got_base(image)
    for base, _offset, code in image.code:
        sites, loads = [], []
        for m in re.finditer(rb"\xff[\x15\xd0-\xd7]|\xe8|(?:[\x48\x4c]\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]|\x8b[\x0d\x15\x1d\x2d\x35\x3d]|\xa1)", code):
            at = m.start()
            if code[at] == 0xE8 or m[0] == b"\xff\x15":
                end = at + (5 if code[at] == 0xE8 else 6)
                if end > len(code):
                    continue
                number, = struct.unpack_from("<i", code, end - 4)
                target = base + end + number if wide or code[at] == 0xE8 else number & M
                if target in (jumps if code[at] == 0xE8 else slots):
                    sites.append(at)
            elif code[at] == 0xFF:
                if loads and at - loads[-1] < 4096:                       # call register, after a load of the slot
                    sites.append(at)
            else:
                end = m.end() + 4
                if end <= len(code):
                    number, = struct.unpack_from("<i", code, end - 4)
                    if (base + end + number if wide else number & M) in slots:
                        loads.append(at)
        for site in sites:
            found = None
            for m in (re.finditer(rb"\x48\x8d[\x15\x35](....)", code[max(0, site - REACH):site], re.S) if wide else
                      re.finditer(rb"(?:\x68|[\xb8-\xbf]|\xc7\x44\x24\x04)(....)", code[max(0, site - REACH):site], re.S)):
                at = max(0, site - REACH) + m.end()
                number, = struct.unpack("<i", m[1])
                text = image.text(base + at + number if wide else number & M)
                if text and _NAME.fullmatch(text) and not text.lower().endswith(".dll"):
                    found = text
            if not found and got:                                        # lea reg, [ebx+number]
                for m in re.finditer(rb"\x8d[\x80-\x83\x85-\x8b\x8d-\x93\x95-\x9b\x9d-\xa3\xa5-\xab\xad-\xb3\xb5-\xbb\xbd-\xbf](....)",
                                     code[max(0, site - REACH):site], re.S):
                    text = image.text(got + struct.unpack("<i", m[1])[0] & M)
                    if text and _NAME.fullmatch(text):
                        found = text
            if found and len(out) < MAX_NAMES:
                out.setdefault(found, base + site)
    return out


def _hashes(data: bytes, parsed: dict, notes: list | None = None) -> list:
    """Groups of numbers that are the fingerprints of known function names, all made the same way."""
    table, view, hits = hash_table(), data[:HASH_SCAN], {}
    wide = long_table()
    keys = table.keys() | wide.keys()
    deadline = time.monotonic() + TIME_LIMIT
    for start in range(0, len(view), 1 << 20):
        if time.monotonic() > deadline:
            if notes is not None:
                notes.append(f"names hidden as numbers: the time limit was reached after {start >> 20} MiB")
            break
        piece = view[start:start + (1 << 20) + 3]
        behind = view[start + len(piece):start + len(piece) + 4]
        for shift in range(4):
            cut = piece[shift:shift + (len(piece) - shift) // 4 * 4]
            for number in keys & set(struct.unpack(f"<{len(cut) // 4}I", cut)):
                raw, at = struct.pack("<I", number), -1
                while (at := piece.find(raw, at + 1)) >= 0:
                    if (at - shift) % 4 == 0:
                        long = [(way, name) for full, way, name in wide.get(number, ()) if (piece + behind)[at:at + 8] == struct.pack("<Q", full)] if number in wide else []
                        for way, name in long or table.get(number, ()):     # the lower half of some ways is the 32-bit way
                            hits.setdefault(way, {})[start + at] = name
    out = []
    for way, places in hits.items():
        row = sorted(places.items())
        group = []
        for place, name in row + [(1 << 62, "")]:
            if group and place - group[-1][0] > HASH_WINDOW:
                if len({n for _p, n in group}) >= (HASH_MIN_LONG if "64" in way else HASH_MIN_MORE if way in MORE_HASHES else HASH_MIN):
                    out.append({"way": way, "names": [{"offset": p, "name": n, "library": known_names()[n]} for p, n in group]})
                group = []
            group.append((place, name))
    return out


def scan(data: bytes, parsed: dict, strings_result: dict | None = None) -> dict:
    res = {"finders": [], "called": [], "in_text": [], "hashed": [], "notes": []}
    if not (parsed and parsed.get("ok") and parsed.get("format") in ("pe", "elf")):
        return res
    if (parsed.get("clr") or {}).get("valid"):
        res["notes"].append(".NET: not looked at")
        return res
    if parsed["format"] == "pe":
        imported = {f["name"] for d in parsed.get("imports", []) + parsed.get("delay_imports", []) for f in d["functions"] if f["name"]}
        own = {f.get("name") for f in (parsed.get("exports") or {}).get("functions", [])}
    else:
        imported = {i["name"].split("@")[0] for i in parsed.get("imports", [])}
        own = {e["name"].split("@")[0] for e in parsed.get("exports", [])}
    res["finders"] = sorted(imported & FINDERS)
    if obfuscation.is_x86(data):
        if res["finders"]:
            image = callmap.Image(data, parsed)
            names = callmap.slots(image)
            near = _near_calls(image, names, callmap.stubs(image, names))
            res["called"] = [{"name": n, "library": known_names().get(n, ""), "address": a} for n, a in sorted(near.items())]
        if parsed["format"] == "pe":
            res["hashed"] = _hashes(data, parsed, res["notes"])
    else:
        res["notes"].append("calls in the code of this processor are not read; texts were compared, and numbers of ARM code")
    known = {x["offset"] for g in res["hashed"] for x in g["names"]}
    res["hashed"] += [g for g in seedhash.scan(data, parsed, known_names(), res["notes"], known) if g["own"] or not obfuscation.is_x86(data)]
    if res["finders"] and parsed["format"] == "pe":
        listed = {c["name"] for c in res["called"]}
        seen = set()
        for s in (strings_result or {}).get("strings", []):
            n = s["text"].strip()
            if n in known_names() and n not in imported and n not in own and n not in listed and n not in seen and len(n) > 5 \
                    and re.search(r"[a-z][A-Z]|_|\d", n[1:]):                 # "connect", "select": ordinary words too
                seen.add(n)
                if len(res["in_text"]) < MAX_NAMES:
                    res["in_text"].append({"name": n, "library": known_names()[n], "offset": s["offset"]})
    return res


def notable(res: dict) -> list:
    """Looked-up names that the capability rules would care about if they were in the import list."""
    return sorted({c["name"] for c in res["called"] + res["in_text"]} & SENSITIVE)


def summary_line(res: dict | None) -> str:
    """One line for the program summary: ordinary programs look functions up too, so this alone is no finding."""
    names = [c["name"] for c in (res or {}).get("called", [])]
    if not names:
        return ""
    return (f"\n\nLooked up while running (possible, not in the import list): {len(names)}: " + ", ".join(names[:25])
            + (" ... more in the work file" if len(names) > 25 else ""))


def findings(res: dict) -> list:
    out = []
    if notable(res):
        n = len(res["called"])
        lines = []
        if n:
            lines.append(f"Name stands right before the call of {' or '.join(res['finders'])} ({n}): "
                         + ", ".join(c["name"] for c in res["called"][:60]) + (" ... more in the work file" if n > 60 else ""))
        if res["in_text"]:
            k = len(res["in_text"])
            lines.append(f"Name of a Windows function in the program's text, not in its import list ({k}): "
                         + ", ".join(c["name"] for c in res["in_text"][:40]) + (" ... more in the work file" if k > 40 else ""))
        lines.insert(0, "Functions that can also be misused, not in the import list: " + ", ".join(notable(res)) + ".")
        lines.append("Ordinary programs do this to work on older Windows or Linux versions too.")
        out.append({"title": f"Functions looked up while running (possible): {n + len(res['in_text'])}", "detail": "\n".join(lines),
                    "severity": "low", "confidence": "medium" if n else "low", "tags": ["runtime-imports"],
                    "not_checked": ["whether the lookup happens: the program was not run",
                                    "names that are built, decoded or received while the program runs",
                                    "names given through the program's own helper function (they are only in the second list, "
                                    "if the name is a known Windows function)"]})
    for group in res["hashed"]:
        names = sorted({x["name"] for x in group["names"]})
        out.append({"title": f"Function names hidden as numbers (possible): {len(names)}, {group['way']}",
                    "detail": f"{len(group['names'])} numbers from offset {group['names'][0]['offset']:#x} on are the fingerprints ({group['way']}) of: "
                              + ", ".join(names[:60]) + (" ... more in the work file" if len(names) > 60 else "")
                              + "\nPrograms use this to find functions without showing their names. Some protected ordinary "
                                "programs do it too. One number alone can fit by chance.",
                    "severity": "medium" if len(names) >= 5 else "low", "confidence": "medium" if len(names) >= 5 else "low",
                    "tags": ["runtime-imports", "api-hashing"],
                    "not_checked": ["other ways to make the numbers; own start values and final XOR numbers were searched only for numbers in the code "
                                    "and for the ways we know",
                                    "functions of libraries that are not in our list (28 Windows libraries)",
                                    "whether the code is ever used"]})
    return out
