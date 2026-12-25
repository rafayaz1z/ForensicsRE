"""Compiled help files (.chm, re-34, gap G8): the list of files and their content, in memory. Pages and scripts in them are never opened or run.

Analogy: a small web site packed into one book, with an index at the front.
"""
from __future__ import annotations

import struct

from . import lzx, volumes

MAX_ENTRIES = 50000
MAX_CONTENT = 256 << 20
STORE = "::DataSpace/Storage/MSCompressed/"
RESET = STORE + "Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable"


def _number(d: bytes, p: int) -> tuple:
    value = 0
    for _ in range(10):
        value = value << 7 | d[p] & 127
        p += 1
        if d[p - 1] < 128:
            return value, p
    raise ValueError("a number in the index is too long")


def read(data: bytes) -> dict:
    res = {"ok": False, "error": None, "entries": [], "encrypted": 0, "warnings": [], "info": {}}
    try:
        version, = volumes.number("<I", data, 4)
        if data[:4] != b"ITSF" or version not in (2, 3):
            raise ValueError("not a compiled help file of version 2 or 3")
        index, length = volumes.number("<QQ", data, 0x48)
        base = volumes.number("<Q", data, 0x58)[0] if version == 3 else index + length
        if data[index:index + 4] != b"ITSP":
            raise ValueError("the index of the help file is missing")
        head, = volumes.number("<I", data, index + 8)
        size, = volumes.number("<I", data, index + 16)
        count, = volumes.number("<I", data, index + 44)
        rows = {}
        for n in range(min(count, 100000)):
            at = index + head + n * size
            if size < 24 or at + size > len(data):
                res["warnings"].append("the index is cut short")
                break
            if data[at:at + 4] != b"PMGL":
                continue
            p, end = at + 20, at + size - volumes.number("<I", data, at + 4)[0]
            while p < end and len(rows) < MAX_ENTRIES:
                letters, p = _number(data, p)
                name = bytes(data[p:p + letters]).decode("utf-8", "replace")
                part, p = _number(data, p + letters)
                place, p = _number(data, p)
                long, p = _number(data, p)
                rows[name] = part, place, long
        res["info"] = {"base": base, "rows": rows}
        for name, (part, place, long) in rows.items():
            if name.startswith("/"):
                res["entries"].append({"name": name[1:] or "/", "size": long, "is_folder": name.endswith("/"), "crc32": None, "encrypted": False,
                                       "method": "LZX" if part else "Store", "part": part, "at": place})
        res["ok"] = True
    except (struct.error, ValueError, IndexError) as exc:
        res["error"] = str(exc) if type(exc) is ValueError else f"a header is damaged ({type(exc).__name__})"
    return res


def _content(data: bytes, info: dict) -> bytes:
    def stored(name: str) -> bytes:
        if name not in info["rows"]:
            raise ValueError("the packed part has no description")
        _, place, size = info["rows"][name]
        return data[info["base"] + place:info["base"] + place + size]
    control, table, packed = stored(STORE + "ControlData"), stored(RESET), stored(STORE + "Content")
    if control[4:8] != b"LZXC":
        raise ValueError("a packing method that is not known")
    version, every, window = struct.unpack_from("<III", control, 8)
    unit = 32768 if version >= 2 else 1
    every, window = every * unit, window * unit
    count, _, head = struct.unpack_from("<III", table, 4)
    whole, _, block = struct.unpack_from("<QQQ", table, 16)
    if whole > MAX_CONTENT:
        raise ValueError(f"unpacked it would be larger than the limit of {MAX_CONTENT >> 20} MiB")
    if block != lzx.FRAME or not every or every % block or window & window - 1:
        raise ValueError("the description of the packed part is not understood")
    starts = struct.unpack_from(f"<{min(count, whole // block + 2)}Q", table, head)
    out, step = bytearray(), every // block
    for n in range(0, len(starts), step):                               # at every such place the packing starts afresh
        size = min(every, whole - n * block)
        if size > 0:
            out += lzx.unpack(packed[starts[n]:starts[n + step] if n + step < len(starts) else None], window.bit_length() - 1, size)
    return bytes(out)


def members(data: bytes, res: dict, limit: int):
    blob = why = None
    for e in res["entries"]:
        if e["is_folder"]:
            continue
        if e["size"] > limit:
            yield e, None, f"larger than the limit of {limit} bytes"
            continue
        if e["part"] and blob is None and why is None:
            try:
                blob = _content(data, res["info"])
            except (ValueError, struct.error, IndexError) as exc:
                why = str(exc) if type(exc) is ValueError else "the packed data are damaged"
        source, start = (blob, e["at"]) if e["part"] else (data, res["info"]["base"] + e["at"])
        if source is None:
            yield e, None, why
        elif start + e["size"] > len(source):
            yield e, None, "the packed data are cut short"
        else:
            yield e, bytes(source[start:start + e["size"]]), None
