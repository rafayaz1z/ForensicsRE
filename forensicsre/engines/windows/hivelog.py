"""Log files of registry hives (.LOG1, .LOG2, .LOG): put the newest changes into a COPY IN MEMORY. No file is written.

Analogy: a shop writes every sale on a notepad first and copies the notepad into the big book later. If somebody takes the
book away in between, the newest sales are only on the notepad. Here both are read together, and the book stays as it was.

Two layouts (description: github.com/msuhanov/regf): numbered change sets "HvLE" (Windows 8.1 and later), each with two
checksums (Marvin32), and one list of changed blocks "DIRT" (before). A change set is used only if its number follows the
last one and its checksums are right. At the first one that does not fit, reading stops: later changes are not guessed.
"""
from __future__ import annotations

import struct

BASE, PAGE = 4096, 512
MASK = 0xFFFFFFFF
SEED = 0x82EF4D887A4E55C5
MAX_BINS = 512 * 1024 * 1024


def marvin(data: bytes) -> int:
    """Marvin32, the checksum Windows uses for change sets."""
    a, b = SEED & MASK, SEED >> 32
    cut = len(data) & ~3
    last = int.from_bytes(data[cut:] + b"\x80", "little")
    for block in (struct.iter_unpack("<I", data[:cut]), ((last,), (0,))):
        for (word,) in block:
            a = (a + word) & MASK
            b ^= a
            a = ((a << 20 | a >> 12) + b) & MASK
            b = (b << 9 | b >> 23) & MASK ^ a
            a = ((a << 27 | a >> 5) + b) & MASK
            b = (b << 19 | b >> 13) & MASK
    return a | b << 32


def _header(data: bytes) -> dict | None:
    """The fields needed here, or None if the first block is damaged or not a registry header."""
    if len(data) < PAGE or data[:4] != b"regf":
        return None
    check = 0
    for (word,) in struct.iter_unpack("<I", data[:508]):
        check ^= word
    if {0: 1, MASK: 0xFFFFFFFE}.get(check, check) != struct.unpack_from("<I", data, 508)[0]:
        return None
    first, second, written = struct.unpack_from("<IIQ", data, 4)
    return {"first": first, "second": second, "written": written, "kind": struct.unpack_from("<I", data, 28)[0], "size": struct.unpack_from("<I", data, 40)[0]}


def dirty(data: bytes) -> bool:
    head = _header(data)
    return bool(head and head["first"] != head["second"])


def _sets(name: str, data: bytes, number: int, notes: list) -> list:
    """The change sets of one log that follow each other, beginning with `number`."""
    out, at = [], PAGE
    while at + 40 <= len(data) and data[at:at + 4] == b"HvLE":
        length, _, found, size, count = struct.unpack_from("<5I", data, at + 4)
        if found != number:
            break                                                          # what follows is older: the log is written in a circle
        whole = data[at:at + length]
        if length < 512 or length % 512 or len(whole) < length or size % 4096 or not size or size > MAX_BINS or 40 + 8 * count > length or (
                marvin(whole[:32]) != int.from_bytes(whole[32:40], "little") or marvin(whole[40:]) != int.from_bytes(whole[24:32], "little")):
            notes.append(f"change set {number} in {name} is damaged; it and the later ones were not used")
            break
        pages, start = [], 40 + 8 * count
        for i in range(count):
            where, long = struct.unpack_from("<II", whole, 40 + 8 * i)
            if start + long > length or where + long > size:
                notes.append(f"change set {number} in {name} points outside; it and the later ones were not used")
                return out
            pages.append((where, whole[start:start + long]))
            start += long
        out.append((number, size, pages))
        at, number = at + length, number + 1
    return out


def _blocks(name: str, data: bytes, size: int, notes: list) -> list | None:
    """The older layout: a bitmap of changed 512-byte blocks and the blocks."""
    bits = size // PAGE
    if data[PAGE:PAGE + 4] != b"DIRT" or not 0 < size <= MAX_BINS or size % 4096:
        return None
    bitmap = data[PAGE + 4:PAGE + 4 + bits // 8]
    at, pages = (PAGE + 4 + bits // 8 + 511) & ~511, []
    if len(bitmap) < bits // 8 or at + PAGE * sum(b.bit_count() for b in bitmap) > len(data):
        notes.append(f"{name} is shorter than its list of changes says; it was not used")
        return None
    for i, byte in enumerate(bitmap):
        for bit in range(8) if byte else ():
            if byte >> bit & 1:
                pages.append(((i * 8 + bit) * PAGE, data[at:at + PAGE]))
                at += PAGE
    return pages


def apply(data: bytes, logs: list) -> tuple:
    """(hive bytes with the changes, report). logs: [(name, bytes)]. The given bytes come back unchanged if nothing fits."""
    report = {"applied": False, "entries": 0, "blocks": 0, "files": [], "notes": []}
    head, notes = _header(data), report["notes"]
    if not head or head["first"] == head["second"]:
        return data, report
    heads = [(name, raw, h) for name, raw in logs if (h := _header(raw)) and h["first"] == h["second"]]
    work, last, size = None, None, head["size"]
    for name, raw, h in sorted((x for x in heads if x[2]["kind"] == 6 and x[2]["first"] >= head["second"]), key=lambda x: x[2]["first"]):
        if last is not None and h["first"] != last + 1:
            continue
        for number, size, pages in _sets(name, raw, h["first"], notes):
            work = work if work is not None else bytearray(data)
            work.extend(bytes(max(0, BASE + size - len(work))))
            for where, page in pages:
                work[BASE + where:BASE + where + len(page)] = page
            last = number
            report["entries"] += 1
            report["blocks"] += len(pages)
            if name not in report["files"]:
                report["files"].append(name)
    if work is None:
        for name, raw, h in heads:
            if h["kind"] in (1, 2) and h["written"] == head["written"] and (pages := _blocks(name, raw, h["size"], notes)):
                work, last, size = bytearray(data), h["first"], h["size"]
                work.extend(bytes(max(0, BASE + size - len(work))))
                for where, page in pages:
                    work[BASE + where:BASE + where + PAGE] = page
                report.update(entries=1, blocks=len(pages), files=[name])
                break
    if work is None:
        return data, report
    struct.pack_into("<II", work, 4, last, last)
    struct.pack_into("<I", work, 40, size)
    check = 0
    for (word,) in struct.iter_unpack("<I", work[:508]):
        check ^= word
    struct.pack_into("<I", work, 508, {0: 1, MASK: 0xFFFFFFFE}.get(check, check))
    report["applied"] = True
    return bytes(work), report
