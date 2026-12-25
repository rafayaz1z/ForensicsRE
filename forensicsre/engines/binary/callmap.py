"""Where things stand in memory, and which imported function a call reaches (x86 and x86-64, PE and ELF).

Analogy: a program calls outside functions through a switchboard (the import slots). This module reads the switchboard's
labels, so a call in the code can be given its name. Used by lookups.py (names looked up while running) and later by the
disassembler. Everything is read from the file; nothing is run.
"""
from __future__ import annotations

import struct

from . import obfuscation

MAX_SLOTS = 200_000


class Image:
    def __init__(self, data: bytes, parsed: dict):
        self.data, self.parsed = data, parsed
        self.bits = parsed.get("bits") or 32
        self.big = parsed.get("endianness") == "big" or "big" in (parsed.get("endian"), (parsed.get("header") or {}).get("endian")) or str((parsed.get("header") or {}).get("data", "")).lower().startswith("big")
        self.parts = []                                                   # (address, size in the file, file offset)
        if parsed["format"] == "pe":
            self.base = parsed["optional"]["image_base"]
            for s in parsed.get("sections", []):
                self.parts.append((self.base + s["virtual_address"], min(s["raw_size"], max(s["virtual_size"], 1) if
                                                                         s["virtual_size"] else s["raw_size"]), s["raw_offset"]))
        else:
            self.base = 0
            for s in parsed.get("segments", []):
                if s["type_name"] == "LOAD":
                    self.parts.append((s["vaddr"], s["filesz"], s["offset"]))
        self.parts = sorted(p for p in self.parts if p[1] > 0)
        self.code = [(self.address(offset), offset, code) for offset, code in obfuscation._code(data, parsed)]
        self.code = [c for c in self.code if c[0] is not None]

    def offset(self, address: int) -> int | None:
        for start, size, offset in self.parts:
            if start <= address < start + size and offset + address - start < len(self.data):
                return offset + address - start
        return None

    def address(self, offset: int) -> int | None:
        for start, size, begin in self.parts:
            if begin <= offset < begin + size:
                return start + offset - begin
        return None

    def text(self, address: int, limit: int = 200) -> str | None:
        """The readable, zero-ended text at an address, or None."""
        at = self.offset(address)
        if at is None:
            return None
        end = self.data.find(b"\0", at, at + limit)
        raw = self.data[at:end] if end > at else b""
        return raw.decode("ascii") if raw and all(0x20 <= c < 0x7F for c in raw) else None


def slots(image: Image) -> dict:
    """{address of an import slot: name of the function}."""
    parsed, out = image.parsed, {}
    if parsed["format"] == "pe":
        step = image.bits // 8
        for entry in parsed.get("imports", []) + parsed.get("delay_imports", []):
            if entry.get("slots_rva"):
                for i, f in enumerate(entry["functions"]):
                    if f["name"]:
                        out[image.base + entry["slots_rva"] + i * step] = f["name"]
        return out
    data, sections, order = image.data, parsed.get("sections", []), ">" if image.big else "<"
    for s in sections:
        if s["type"] not in (4, 9) or not 0 < s["link"] < len(sections):
            continue
        symbols = sections[s["link"]]
        if symbols["type"] != 11 or not 0 < symbols["link"] < len(sections):      # only the table for the loader
            continue
        names = sections[symbols["link"]]
        size = (24 if s["type"] == 4 else 16) if image.bits == 64 else (12 if s["type"] == 4 else 8)
        for at in range(s["offset"], min(s["offset"] + s["size"], len(data)) - size + 1, size):
            if len(out) >= MAX_SLOTS:
                break
            place, info = struct.unpack_from(order + ("QQ" if image.bits == 64 else "II"), data, at)
            index = info >> 32 if image.bits == 64 else info >> 8
            spot = symbols["offset"] + index * (24 if image.bits == 64 else 16)
            if not index or spot + 4 > len(data):
                continue
            start = names["offset"] + struct.unpack_from(order + "I", data, spot)[0]
            end = data.find(b"\0", start, start + 400)
            if names["offset"] < start < end:
                out[place] = data[start:end].decode("utf-8", "replace")
    return out


def got_base(image: Image) -> int | None:
    """32-bit Linux code that can stand anywhere reaches its data from this address (it is in a register, mostly ebx)."""
    if image.parsed["format"] != "elf":
        return None
    return next((s["addr"] for n in (".got.plt", ".got") for s in image.parsed.get("sections", []) if s["name"] == n), None)


def stubs(image: Image, slot_names: dict) -> dict:
    """{address of a small jump (jmp [slot]): name}: mingw import stubs and the ELF procedure linkage table."""
    out = {}
    got = got_base(image)
    for address, _offset, code in image.code:
        at = code.find(b"\xff")
        while at >= 0 and at + 6 <= len(code):
            kind = code[at + 1]
            if kind == 0x25 or (kind == 0xA3 and got and image.bits == 32):       # jmp [address] / jmp [ebx+number]
                number, = struct.unpack_from("<i", code, at + 2)
                slot = address + at + 6 + number if image.bits == 64 else (number & 0xFFFFFFFF) if kind == 0x25 else got + number
                name = slot_names.get(slot)
                if name:
                    start = address + at
                    out[start] = name
                    if code[at - 1:at] in (b"\xf2", b"\x48"):                     # bnd jmp, rex jmp
                        start -= 1
                        out[start] = name
                    if code[max(0, at - 5):at + 1].find(b"\xf3\x0f\x1e") >= 0:    # endbr before it
                        out[start - 4] = name
            at = code.find(b"\xff", at + 1)
    return out
