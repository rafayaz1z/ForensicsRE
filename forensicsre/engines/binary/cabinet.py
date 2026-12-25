"""Cabinet files (.cab, re-27, gap G8): the list of files, and their content when it is stored or packed with MSZIP, LZX or Quantum. Nothing is written or run.

Analogy: a cabinet has drawers (folders); all files of one drawer are packed as one long row of blocks of 32 KiB.
"""
from __future__ import annotations

import struct
import zlib

from . import lzx, quantum, volumes

MAX_FOLDER = 512 << 20


def _sum(data: bytes, seed: int) -> int:
    whole = len(data) // 4
    for (n,) in struct.iter_unpack("<I", data[:whole * 4]):
        seed ^= n
    rest = data[whole * 4:]
    return seed ^ int.from_bytes(rest[::-1], "little") if rest else seed


def _text(d: bytes, p: int) -> tuple:
    end = d.index(b"\0", p)
    return d[p:end], end + 1


def read(data: bytes) -> dict:
    res = {"ok": False, "error": None, "entries": [], "encrypted": 0, "warnings": [], "folders": []}
    try:
        _, size, _, at, _, minor, major, folders, files, flags, _set, number = volumes.number("<IIIIIBBHHHHH", data, 4)
        if data[:4] != b"MSCF" or major != 1:
            raise ValueError("not a cabinet of version 1")
        p, skip = 36, (0, 0, 0)
        if flags & 4:
            skip = volumes.number("<HBB", data, p)
            p += 4 + skip[0]
        for bit in (1, 2):
            if flags & bit:
                (_, p), res["volume"] = _text(data, p), True
                _, p = _text(data, p)
        for _ in range(folders):
            start, blocks, kind = volumes.number("<IHH", data, p)
            p += 8 + skip[1]
            res["folders"].append({"start": start, "blocks": blocks, "kind": kind & 15, "window": kind >> 8 & 31, "extra": skip[2]})
        p = at
        for _ in range(files):
            length, place, folder, day, when, attr = volumes.number("<IIHHHH", data, p)
            raw, p = _text(data, p + 16)
            kind = res["folders"][folder]["kind"] if folder < len(res["folders"]) else -1
            res["entries"].append({
                "name": raw.decode("utf-8" if attr & 0x80 else "cp1252", "replace").replace("\\", "/"), "size": length, "is_folder": False, "crc32": None,
                "encrypted": False, "method": {0: "Store", 1: "MSZIP", 2: "Quantum", 3: "LZX"}.get(kind, "in another cabinet"), "folder": folder, "at": place,
                "modified": f"{(day >> 9) + 1980:04}-{day >> 5 & 15:02}-{day & 31:02}T{when >> 11:02}:{when >> 5 & 63:02}:{(when & 31) * 2:02}"})
        if size > len(data):
            res["warnings"].append("the cabinet is cut short")
        res["ok"] = True
    except (struct.error, ValueError, IndexError) as exc:
        res["error"] = str(exc) if isinstance(exc, ValueError) and "cabinet" in str(exc) else f"a header is damaged ({type(exc).__name__})"
    return res


def _folder(data: bytes, f: dict, limit: int) -> bytes:
    if f["kind"] > 3:
        raise ValueError(f"packing method {f['kind']} is not read")
    out, whole, p = bytearray(), 0, f["start"]
    if f["kind"] == 2:
        rows = quantum.Unpacker(f["window"])
        out = rows.out
    for _ in range(f["blocks"]):
        check, packed, full = volumes.number("<IHH", data, p)
        body = data[p + 8 + f["extra"]:p + 8 + f["extra"] + packed]
        if len(body) != packed:
            raise ValueError("the packed data are cut short")
        if check and _sum(data[p + 4:p + 8 + f["extra"]], _sum(body, 0)) != check:
            raise ValueError("the checksum of a block does not fit")
        if f["kind"] == 1:
            if body[:2] != b"CK":
                raise ValueError("the packed data are damaged")
            try:
                body = zlib.decompressobj(-15, zdict=bytes(out[-32768:])).decompress(body[2:], 32769)
            except zlib.error as exc:
                raise ValueError("the packed data are damaged") from exc
        whole += full
        if whole > limit:
            raise ValueError(f"unpacked it would be larger than the limit of {limit >> 20} MiB")
        if f["kind"] == 2:
            rows.block(body, full)
            body = b""
        elif f["kind"] != 3 and len(body) != full:
            raise ValueError("the packed data are damaged (a block of another length)")
        out += body
        if max(len(out), whole) > limit:
            raise ValueError(f"unpacked it would be larger than the limit of {limit >> 20} MiB")
        p += 8 + f["extra"] + packed
    return lzx.unpack(bytes(out), f["window"], whole) if f["kind"] == 3 else bytes(out)


def members(data: bytes, res: dict, limit: int):
    made = {}
    for e in res["entries"]:
        f = e["folder"]
        if f >= len(res["folders"]):
            yield e, None, "a part of this file is in another cabinet"
            continue
        if f not in made:
            try:
                made[f] = _folder(data, res["folders"][f], MAX_FOLDER), None
            except (ValueError, struct.error) as exc:
                made[f] = None, str(exc)
        blob, why = made[f]
        if blob is None:
            yield e, None, why
        elif e["size"] > limit:
            yield e, None, f"larger than the limit of {limit} bytes"
        elif e["at"] + e["size"] > len(blob):
            yield e, None, "the packed data are cut short"
        else:
            yield e, blob[e["at"]:e["at"] + e["size"]], None
