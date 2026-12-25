"""Recycle Bin records ($I files): where a deleted file was, its size and when it was put there (branch win-01).
Layout: version 1 (Vista to 8.1, name field of 520 bytes) or 2 (Windows 10 and 11, name with its length)."""
from __future__ import annotations

import struct

from .regf import NotReadable, iso


def looks_like(data: bytes) -> bool:
    if len(data) < 28 or data[:8] not in (b"\x01" + bytes(7), b"\x02" + bytes(7)) or iso(struct.unpack_from("<Q", data, 16)[0]) is None:
        return False
    if data[0] == 1:
        return len(data) == 544
    length = struct.unpack_from("<I", data, 24)[0]
    return 1 < length <= 32768 and len(data) >= 28 + 2 * length


def read(data: bytes) -> dict:
    if not looks_like(data):
        raise NotReadable("this is not a complete Recycle Bin record ($I file)")
    size, when = struct.unpack_from("<QQ", data, 8)
    raw = data[24:544] if data[0] == 1 else data[28:28 + 2 * struct.unpack_from("<I", data, 24)[0]]
    return {"version": data[0], "path": raw.decode("utf-16-le", "replace").split("\0")[0], "size": size, "deleted": iso(when)}
