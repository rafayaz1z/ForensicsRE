"""ZIP archive listing (gap G8, part): names, sizes, method and encryption of every entry, read from the archive's
central directory (its table of contents). Nothing is extracted, decompressed or run.

Analogy: reading the packing list taped to a parcel, without opening the parcel.

Format: PKWARE APPNOTE.TXT (end of central directory record, ZIP64 locator and record, central directory headers,
ZIP64 extra field 0x0001). Standard library only. Damaged or unknown data gives "could not parse", never a guess.
"""
from __future__ import annotations

import struct
import time
import zlib

from . import locked, volumes

MAX_ENTRIES = 100_000
MAX_SHOWN = 30
TIME_LIMIT = 20.0
EOCD = b"PK\x05\x06"
CDH = b"PK\x01\x02"
METHODS = {0: "stored", 1: "shrink", 2: "reduce 1", 3: "reduce 2", 4: "reduce 3", 5: "reduce 4", 6: "implode", 8: "deflate", 9: "deflate64", 10: "dcl implode", 12: "bzip2", 14: "lzma",
           93: "zstd", 95: "xz", 98: "ppmd", 99: "aes"}
# Kinds that Windows or Linux can start directly or with a built-in interpreter.
PROGRAM_EXT = {"exe", "dll", "scr", "com", "pif", "cpl", "sys", "msi", "msp", "bat", "cmd", "ps1", "psm1", "vbs",
               "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "jar", "sh", "elf", "so", "apk", "reg", "inf",
               "iso", "img", "vhd", "vhdx", "chm", "xll", "appx", "msix"}
DOCUMENT_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif", "mp3",
                "mp4", "zip", "csv", "html", "htm"}


def looks_like_zip(data: bytes) -> bool:
    """A ZIP that starts at byte 0 (local file header, or an empty archive)."""
    return data[:4] in (b"PK\x03\x04", EOCD)


def _flags(name: str) -> list:
    out = []
    parts = name.replace("\\", "/").split("/")
    if name.startswith(("/", "\\")) or (len(name) > 1 and name[1] == ":") or ".." in parts:
        out.append("path_escape")
    base = parts[-1].lower()
    ext = base.rsplit(".", 2)
    if len(ext) > 1 and ext[-1] in PROGRAM_EXT:
        out.append("program_or_script")
        if len(ext) == 3 and ext[-2] in DOCUMENT_EXT:
            out.append("double_extension")
    return out


def _dos_time(t: int, d: int) -> str | None:
    year, month, day = 1980 + (d >> 9), (d >> 5) & 15, d & 31
    hour, minute, sec = t >> 11, (t >> 5) & 63, (t & 31) * 2
    if not (1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60 and sec < 60):
        return None
    return f"{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{sec:02d} (local time of the packing PC)"


def _find_eocd(data: bytes) -> int:
    """The last end record whose comment reaches exactly the end of the file; else the last one found."""
    start = max(0, len(data) - 22 - 0xFFFF)
    pos, last = len(data), -1
    while True:
        pos = data.rfind(EOCD, start, pos)
        if pos < 0:
            return last
        if pos + 22 <= len(data):
            (clen,) = volumes.number("<H", data, pos + 20)
            if pos + 22 + clen == len(data):
                return pos
            last = pos if last < 0 else last
        pos += 3   # rfind's end is exclusive: search before this hit next


def read(data: bytes, starts: list | None = None, secrets=None) -> dict:
    """starts: where each part of a split ZIP begins in `data`; offsets in its table count from the part they name."""
    res = {"ok": False, "entries": [], "count": 0, "comment": "", "zip64": False, "prefix": 0, "encrypted": 0,
           "warnings": [], "error": None}
    try:
        return _read(data, res, starts, secrets)
    except (struct.error, IndexError, ValueError) as exc:
        res.update(ok=False, error=f"could not parse: damaged ZIP structure ({exc.__class__.__name__})")
        return res


def _read(data: bytes, res: dict, starts: list | None, secrets=None) -> dict:
    end = _find_eocd(data)
    if end < 0:
        res["error"] = "could not parse: no ZIP end record found"
        return res
    (_d, dcd, _n_disk, total, cd_size, cd_off, clen) = volumes.number("<HHHHIIH", data, end + 4)
    res["comment"] = data[end + 22:end + 22 + clen].decode("cp437")
    cd_end = end
    if 0xFFFF in (total,) or 0xFFFFFFFF in (cd_size, cd_off):
        loc = end - 20
        if loc < 0 or data[loc:loc + 4] != b"PK\x06\x07":
            res["error"] = "could not parse: ZIP64 values without a ZIP64 locator"
            return res
        (_disk, z64_off, _disks) = volumes.number("<IQI", data, loc + 4)
        z64 = data.rfind(b"PK\x06\x06", 0, loc)
        if z64 < 0:
            res["error"] = "could not parse: ZIP64 end record not found"
            return res
        total, cd_size, cd_off = volumes.number("<QQQ", data, z64 + 32)
        dcd, = volumes.number("<I", data, z64 + 20)
        res["zip64"], cd_end = True, z64
    if dcd and (not starts or dcd >= len(starts)):
        res["error"] = f"the last part of a split ZIP: {dcd} other part{'s' if dcd > 1 else ''} needed to read it"
        return res
    if starts:
        cd_off += starts[dcd]
    # Data in front of the archive (a self-extractor stub, or bytes added on purpose) moves every offset.
    shift = cd_end - (cd_off + cd_size)
    if shift < 0:
        res["error"] = "could not parse: central directory points past the end record"
        return res
    res["prefix"] = shift
    pos, deadline, table, hidden = cd_off + shift, time.monotonic() + TIME_LIMIT, data, False
    if res["zip64"] and data[pos:pos + 4] != CDH and volumes.number("<Q", data, z64 + 4)[0] > 44:      # rx-07: the list itself is encrypted
        res["header_encrypted"] = hidden = True
        if not secrets:
            res["error"] = "the table of contents is encrypted: not even the file names can be read without the password"
            return res
        packed, plain_size = volumes.number("<H8xQ", data, z64 + 56)
        try:
            table, _m, _c = next(locked.strong_zip(data[pos:pos + cd_size], packed, 0, plain_size, secrets))
            table = zlib.decompressobj(-15).decompress(table, 1 << 26) if packed == 8 else table
        except (ValueError, StopIteration, zlib.error) as exc:
            res["error"] = f"the table of contents is encrypted: {exc}"
            return res
        pos = 0
    for i in range(total):
        if i >= MAX_ENTRIES:
            res["warnings"].append(f"entry list capped at {MAX_ENTRIES} of {total}")
            break
        if time.monotonic() > deadline:
            res["warnings"].append(f"time limit of {TIME_LIMIT:.0f} s reached after {i} entries")
            break
        if table[pos:pos + 4] != CDH:
            res["error"] = f"could not parse: entry {i + 1} of {total} has no central directory signature"
            return res
        (_made, _need, flag, method, mtime, mdate, crc, csize, usize, nlen, xlen, elen, disk, _ia, _ea,
         local) = volumes.number("<HHHHHHIIIHHHHHII", table, pos + 4)
        raw = table[pos + 46:pos + 46 + nlen]
        if len(raw) != nlen:
            res["error"] = f"could not parse: entry {i + 1} is cut short"
            return res
        name = raw.decode("utf-8", "replace") if flag & 0x800 else raw.decode("cp437")
        extra = table[pos + 46 + nlen:pos + 46 + nlen + xlen]
        usize, csize, local = _zip64_extra(extra, usize, csize, local)
        if starts and disk < len(starts):
            local += starts[disk]
        entry = {"name": name, "size": usize, "compressed_size": csize,
                 "method": METHODS.get(method, f"unknown ({method})"), "encrypted": bool(flag & 1),
                 "crc32": f"{crc:08x}", "offset": local + shift, "modified": _dos_time(mtime, mdate), "is_folder": name.endswith("/"),
                 "flags": [] if name.endswith("/") else _flags(name)}
        if hidden:                                                        # the header in front of the file says nothing then
            entry["method_number"] = method
        if usize > 100 * 2 ** 20 and csize and usize // csize > 1000:
            entry["flags"].append("very_high_compression")
        res["entries"].append(entry)
        res["encrypted"] += entry["encrypted"]
        pos += 46 + nlen + xlen + elen
    res["count"], res["ok"] = total, True
    return res


def _zip64_extra(extra: bytes, usize: int, csize: int, local: int) -> tuple:
    i = 0
    while i + 4 <= len(extra):
        tag, size = struct.unpack_from("<HH", extra, i)
        if tag == 1:
            body, j = extra[i + 4:i + 4 + size], 0
            values = []
            for want in (usize, csize, local):
                if want == 0xFFFFFFFF and j + 8 <= len(body):
                    values.append(struct.unpack_from("<Q", body, j)[0])
                    j += 8
                else:
                    values.append(want)
            return tuple(values)
        i += 4 + size
    return usize, csize, local


def finding(res: dict) -> dict | None:
    """One finding for a ZIP that was read; None when it could not be read (the add-on then says so)."""
    if not res.get("ok"):
        return None
    files = [e for e in res["entries"] if not e["is_folder"]]
    programs = [e for e in files if "program_or_script" in e["flags"]]
    marked = [e for e in files if e["flags"] or e["encrypted"]]
    parts = [f"{res['count']} " + ("entry" if res["count"] == 1 else "entries")]
    if programs:
        parts.append(f"{len(programs)} program or script" + ("s" if len(programs) > 1 else ""))
    if res["encrypted"]:
        parts.append(f"{res['encrypted']} encrypted")
    lines = [f"The archive's table of contents lists {res['count']} entries ({len(files)} files)."]
    if res["prefix"]:
        lines.append(f"The archive starts at byte {res['prefix']}: other data comes first (for example a "
                     "self-extracting program).")
    if res["comment"]:
        lines.append(f"Archive comment: {res['comment'][:200]!r}")
    words = {"program_or_script": "can be started as a program or script", "double_extension":
             "two extensions, the last one a program kind", "path_escape": "path leaves the target folder when "
             "unpacked", "very_high_compression": "very high compression (could fill a disk when unpacked)"}
    for e in (marked or files)[:MAX_SHOWN]:
        notes = [words[f] for f in e["flags"]] + (["encrypted"] if e["encrypted"] else [])
        lines.append(f"- {e['name']!r}: {e['size']} bytes, {e['method']}" + (f"; {'; '.join(notes)}" if notes else ""))
    if len(marked or files) > MAX_SHOWN:
        lines.append(f"... {len(marked or files) - MAX_SHOWN} more in the work file")
    lines += [f"Warning: {w}" for w in res["warnings"]]
    severity = "low" if marked else "info"
    return {
        "title": "ZIP archive: " + ", ".join(parts), "detail": "\n".join(lines), "severity": severity,
        "confidence": "high", "tags": ["archive", "zip"] + (["program-in-archive"] if programs else []),
        "not_checked": [
            "this list is the table of contents only; the files inside were not extracted to the disk (they are opened in "
            "memory for a finding of their own, where the packing method is known)",
            "the local headers inside the archive were not compared with the table of contents",
            "no password was tried on encrypted entries" if not res.get("secrets") else
            f"only the {len(list(res['secrets']))} password(s) that were given were tried on encrypted entries; which one fits is not written down",
            "a file's kind is judged by its name only, not by its content",
            "Office documents (docx, xlsx) are ZIP archives too: their text is not read",
        ],
    }
