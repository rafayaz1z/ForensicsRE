"""Shell items: the pieces Windows Explorer builds the address of a folder from. Used by shellbags, shortcuts and jump lists.

Analogy: a postal address, one line per item: "This PC", "E:", "Holiday", "2026". Each line has its own form, and there is a
form for drives, folders, network shares, phones and so on. A line in an unknown form is named as unknown, never guessed.

Layout: libyal/libfwsi (published format description). Names of the numbered folders: data/shell_names.json (libyal/winshl-kb).
"""
from __future__ import annotations

import json
import re
import struct
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from .regf import iso

DELEGATE = uuid.UUID("5e591a74-df96-48d3-8d67-1733bcee28ba").bytes_le
NAME_SET = uuid.UUID("b725f130-47ef-101a-a5f1-02608c9eebac").bytes_le
CATEGORIES = ("All Control Panel Items", "Appearance and Personalization", "Hardware and Sound", "Network and Internet", "Sounds, Speech, and Audio Devices",
              "System and Security", "Clock, Language, and Region", "Ease of Access", "Programs", "User Accounts", "Security Center", "Mobile PC")
FIELDS = ("modified", "created", "accessed", "size", "mft_entry", "mft_sequence", "about")
MAX_ITEMS = 256


@lru_cache(maxsize=1)
def names() -> dict:
    return json.loads((Path(__file__).resolve().parents[2] / "data" / "shell_names.json").read_text(encoding="utf-8"))["names"]


def folder_name(raw: bytes) -> str:
    number = str(uuid.UUID(bytes_le=raw))
    return names().get(number, "{" + number + "}")


def fat_time(raw: bytes) -> str | None:
    """Date and time in the short form of old disks (two-second steps); Windows stores UTC here."""
    day, clock = struct.unpack("<HH", raw)
    try:
        return datetime((day >> 9) + 1980, day >> 5 & 15, day & 31, clock >> 11, clock >> 5 & 63, (clock & 31) * 2, tzinfo=timezone.utc).isoformat()
    except ValueError:
        return None


def _part(raw: bytes, at: int, size: int) -> bytes:
    if at < 0 or size < 0 or at + size > len(raw):
        raise ValueError("a part points outside the item")
    return raw[at:at + size]


def _wide(raw: bytes, at: int) -> str:
    rest = raw[at:]
    return rest[:len(rest) & ~1].decode("utf-16-le", "replace").split("\0")[0]


def _old(raw: bytes, at: int) -> str:
    return raw[at:].split(b"\0")[0].decode("cp1252", "replace")


def _need(text: str) -> str:
    if not text.strip():
        raise ValueError("the item has no name")
    return text


def _entry(raw: bytes, body: int, kind: int) -> dict:
    """A folder or file. raw[body:] starts at the size field (4 bytes), then date, attributes and the short name."""
    size, when, flags = struct.unpack("<I4sH", _part(raw, body, 10))
    name = _wide(raw, body + 10) if kind & 4 else _old(raw, body + 10)
    out = {"kind": "folder" if kind & 1 or flags & 0x10 else "file", "size": size, "modified": fat_time(when)}
    at = raw.find(b"\x04\0\xef\xbe") - 4
    if at >= body and (length := int.from_bytes(raw[at:at + 2], "little")) >= 20 and at + length <= len(raw):
        block = raw[at:at + length]
        version, start = int.from_bytes(block[2:4], "little"), int.from_bytes(block[16:18], "little")
        out["created"], out["accessed"] = fat_time(block[8:12]), fat_time(block[12:16])
        if version >= 7 and length >= 28 and any(block[20:28]):
            out["mft_entry"], out["mft_sequence"] = int.from_bytes(block[20:26], "little"), int.from_bytes(block[26:28], "little")
        if version >= 3 and 20 <= start < length:
            name = _wide(block, start) or name
    return {**out, "name": _need(name)}


def _volume(raw: bytes, at: int) -> dict:
    return {"kind": "drive", "name": _need(_old(_part(raw, at, min(20, len(raw) - at)), 0)).rstrip("\\") or "\\"}


def _delegate(raw: bytes, at: int) -> dict:
    number = _part(raw, at + 16, 16)
    mark = raw[6:10]
    if mark == b"\x10\xb7\xa6\xf5":
        return {**_volume(raw, 13), "removable": True}
    if mark == b"CFSF":
        return _entry(raw, 14, raw[12])
    if mark == b"\x05\x20\x31\x10" or mark == b"\x06\x20\x19\x07":
        return _phone(raw)
    name = names().get(str(uuid.UUID(bytes_le=number)))
    if not name:
        raise ValueError("a delegate folder with an unknown number")
    return {"kind": "root", "name": name}


def _phone(raw: bytes) -> dict:
    if raw[6:10] == b"\x05\x20\x31\x10":
        return {"kind": "phone", "name": _need(_wide(raw, 54))}
    return {"kind": "phone folder", "name": _need(_wide(raw, 74)), "modified": iso(int.from_bytes(_part(raw, 26, 8), "little"))}


def _stored_name(raw: bytes) -> str:
    """The property "display name" (number 10 in the set below) that newer items carry."""
    at = raw.find(NAME_SET)
    if at < 0 or raw[at + 20:at + 29] != b"\x0a\0\0\0\0\x1f\0\0\0":
        raise ValueError("unknown kind")
    return _part(raw, at + 33, int.from_bytes(_part(raw, at + 29, 4), "little") * 2).decode("utf-16-le", "replace").split("\0")[0]


def _zip(raw: bytes) -> dict | None:
    for date, sizes, name in ((36, 84, 92), (24, 60, 68)):
        if len(raw) > name and re.fullmatch(r"N/A|\d\d/\d\d/\d\d(\d\d)?  \d\d:\d\d(:\d\d)?", _wide(raw[:date + 42], date)):
            size = int.from_bytes(raw[sizes:sizes + 4], "little")
            return {"kind": "zip folder", "name": _need(_part(raw, name, size * 2).decode("utf-16-le", "replace"))}
    return None


def _address(raw: bytes) -> dict:
    size, wide = int.from_bytes(_part(raw, 4, 2), "little"), raw[3] & 0x80
    text = (_wide if wide else _old)(raw, 6 + size + (2 if size == 0 and raw[6:8] == b"\0\0" else 0))
    if not text and size > 44:                                             # only the host name is stored
        text = "ftp://" + (_wide if wide else _old)(raw, 46)
    return {"kind": "address", "name": _need(text)}


def _decode(raw: bytes, above: str | None) -> dict:
    kind, sign, late = raw[2], raw[4:8], raw[6:10]
    if (at := raw.find(DELEGATE)) >= 4:
        return _delegate(raw, at)
    if sign == b"\x84\x21\xde\x39":
        number = int.from_bytes(_part(raw, 8, 4), "little")
        return {"kind": "control panel", "name": CATEGORIES[number] if number < len(CATEGORIES) else f"Control Panel category {number}"}
    if late in (b"\x05\x20\x31\x10", b"\x06\x20\x19\x07"):
        return _phone(raw)
    if late == b"\xee\xbb\xfe\x23":
        return {"kind": "root", "name": folder_name(_part(raw, 14, 16))}
    if above in ("address", "server folder") and len(raw) > 40:
        ascii_ = _old(raw, 38)
        return {"kind": "server folder", "name": _need(ascii_), "modified": iso(int.from_bytes(raw[22:30], "little"))}
    if found := _zip(raw):
        return found
    if kind == 0x1F:
        return {"kind": "root", "name": folder_name(_part(raw, 4, 16))}
    if kind & 0x70 == 0x20 and kind < 0x80:
        return _volume(raw, 3) if kind & 1 else {"kind": "root", "name": folder_name(_part(raw, 4, 16))}
    if kind & 0x70 == 0x30:
        return _entry(raw, 4, kind)
    if kind & 0x70 == 0x40:
        name = _need(_old(raw, 5))
        about = _old(raw, 6 + len(name)) if _part(raw, 4, 1)[0] & 0x80 else None
        return {"kind": "network", "name": name, "about": about or None}
    if kind == 0x61:
        return _address(raw)
    if kind == 0x71:
        return {"kind": "control panel", "name": folder_name(_part(raw, 14, 16))}
    return {"kind": "page", "name": _need(_stored_name(raw))}


def decode(raw: bytes, above: str | None = None) -> dict:
    """One item, with its two size bytes. `above` is the kind of the item before it (needed for folders on an FTP server)."""
    out = {"kind": "unknown", "name": f"[unknown item, type 0x{raw[2]:02x}]" if len(raw) > 2 else "[unknown item]", "known": False, "removable": False, **dict.fromkeys(FIELDS)}
    try:
        if len(raw) > 4:
            out.update(_decode(raw, above), known=True)
    except (ValueError, struct.error):
        pass
    return out


def items(data: bytes) -> list:
    """A list of items up to its end mark (size 0). Stops where a size does not fit."""
    out, at = [], 0
    while len(out) < MAX_ITEMS and 3 <= (size := int.from_bytes(data[at:at + 2], "little")) <= len(data) - at:
        out.append(decode(data[at:at + size], out[-1]["kind"] if out else None))
        at += size
    return out


def join(before: str | None, item: dict) -> str:
    """The path with one more item. A drive or a network name starts a new path."""
    name = item["name"]
    if item["kind"] == "drive":
        return name + "\\"
    if not before or name.startswith("\\\\") or item["kind"] == "address":
        return name
    return before + ("" if before.endswith("\\") else "\\") + name


def path(found: list) -> str | None:
    out = None
    for item in found:
        out = join(out, item)
    return out
