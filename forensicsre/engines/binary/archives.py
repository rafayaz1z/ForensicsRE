"""One door for all archive kinds (gap G8, re-09): list the files, and give their content in memory when the method is known.

ZIP, 7z and RAR have their own readers; TAR and single packed files (gzip, bzip2, xz) are short enough to stand here.
Nothing is written to the disk and only given passwords are tried.
"""
from __future__ import annotations

import bz2
import lzma
import struct
import zlib

try:
    from compression.zstd import ZstdDecompressor, ZstdError            # Python 3.14 and newer
except ImportError:
    ZstdDecompressor, ZstdError = None, OSError

from . import cabinet, chm, deflate64, locked, oldzip, ppmd_i, rar, sevenzip, volumes, ziplist

KINDS = ("zip", "7z", "rar", "tar", "gzip", "bzip2", "xz", "cab", "chm")
NAMES = {"zip": "ZIP", "7z": "7z", "rar": "RAR", "tar": "TAR", "gzip": "gzip", "bzip2": "bzip2", "xz": "xz", "cab": "CAB", "chm": "Compiled help (CHM)"}
NO_ZSTD = "its packing method Zstandard needs Python 3.14 or newer"
MAX_ENTRIES = 20000
MAX_SHOWN = 30
WORDS = {"program_or_script": "can be started as a program or script", "double_extension": "two extensions, the last one a program kind",
         "path_escape": "path leaves the target folder when unpacked", "very_high_compression": "very high compression"}


def _zstd():
    if ZstdDecompressor is None:
        raise ImportError
    return ZstdDecompressor()


def zip_member(data: bytes, entry: dict, limit: int, secrets=None) -> bytes:
    """One ZIP member. ValueError with the reason when it is not read. secrets: passwords that were given (locked.py)."""
    at = entry["offset"]
    if entry["encrypted"] and not secrets:
        raise ValueError("encrypted")
    if data[at:at + 4] != b"PK\x03\x04":
        raise ValueError("its own header is missing")
    if entry["size"] > limit:
        raise ValueError(f"larger than the limit of {limit} bytes")
    method = entry.get("method_number", volumes.number("<H", data, at + 8)[0])
    name, extra = volumes.number("<HH", data, at + 26)
    raw = data[at + 30 + name + extra:at + 30 + name + extra + entry["compressed_size"]]
    if entry["encrypted"]:
        flag, _m, mtime = volumes.number("<HHH", data, at + 6)
        why = None
        for plain, inner, check in locked.zip_layers(raw, flag, method, int(entry["crc32"], 16), mtime, data[at + 30 + name:at + 30 + name + extra], secrets, entry["size"]):
            try:
                out = _zip_content(data, at, plain, inner, entry, limit, check)
            except (ValueError, struct.error) as exc:                     # one wrong password in 256 passes the first check of the old cipher
                why = exc
                continue
            secrets.opened += inner == method
            return out
        raise locked.WrongPassword(locked.WRONG) if why is None or method != 99 else why
    return _zip_content(data, at, raw, method, entry, limit)


def _zip_content(data: bytes, at: int, raw: bytes, method: int, entry: dict, limit: int, check: bool = True) -> bytes:
    if method == 0:
        out = raw
    elif method == 8:
        try:
            out = zlib.decompressobj(-15).decompress(raw, limit + 1)
        except zlib.error as exc:
            raise ValueError("its packed data are damaged") from exc
    elif method == 1:
        out = oldzip.shrink(raw, entry["size"])
    elif method in (2, 3, 4, 5):
        out = oldzip.reduce(raw, entry["size"], method - 1)
    elif method == 6:
        out = oldzip.implode(raw, entry["size"], volumes.number("<H", data, at + 6)[0])
    elif method == 10:                                                # PKWARE DCL implode (reva-final-03)
        out = oldzip.dcl(raw, limit)
    elif method in (93, 95):
        out, why = _single(raw, "zstd" if method == 93 else "xz", limit)
        if why:
            raise ValueError(why)
    elif method == 9:
        out = deflate64.unpack(raw, limit)
    elif method == 98:                                                # PPMd var.I (rx-20)
        out = ppmd_i.unpack_zip(raw, entry["size"])
    elif method == 12:
        out, why = _single(raw, "bzip2", limit)
        if why:
            raise ValueError(why)
    elif method == 14:
        try:                                                        # 2 bytes version, 2 bytes length, then 5 bytes settings
            settings, window = struct.unpack_from("<BI", raw, 4)
            if raw[2:4] != b"\x05\0" or settings >= 225:
                raise ValueError("the settings of its packing method are not understood")
            make = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{
                "id": lzma.FILTER_LZMA1, "lc": settings % 9, "lp": settings // 9 % 5, "pb": settings // 45,
                "dict_size": max(4096, min(window, entry["size"] + 4096))}])
            out = make.decompress(raw[9:], entry["size"]) if entry["size"] else b""
        except (lzma.LZMAError, struct.error) as exc:
            raise ValueError("its packed data are damaged") from exc
    else:
        raise ValueError(f"packing method {ziplist.METHODS.get(method, method)} is not read")
    if len(out) > limit:
        raise ValueError(f"larger than the limit of {limit} bytes")
    if not check and len(out) != entry["size"]:
        raise ValueError("its size does not fit")
    if check and f"{zlib.crc32(out):08x}" != entry["crc32"]:
        raise ValueError("its checksum does not fit")
    return out


def _tar(data: bytes) -> dict:
    res = {"ok": False, "error": None, "entries": [], "encrypted": 0, "warnings": []}
    p, long_name, zeros = 0, None, 0
    try:
        while p + 512 <= len(data):
            h = data[p:p + 512]
            if not any(h):
                zeros = 1
                break
            if sum(h[:148]) + 256 + sum(h[156:]) != int(h[148:156].split(b"\0")[0].strip() or b"0", 8):
                raise ValueError(f"the checksum of the header at byte {p} does not fit")
            size = int.from_bytes(h[125:136], "big") if h[124] & 128 else int(h[124:136].strip(b"\0 ") or b"0", 8)
            kind, body = h[156:157], p + 512
            if body + size > len(data):
                raise ValueError("the archive is cut short")
            if kind == b"L":
                long_name = data[body:body + size].rstrip(b"\0").decode("utf-8", "replace")
            elif kind == b"x":
                q = body
                while q < body + size:
                    n = int(data[q:q + 20].split(b" ")[0])
                    if n < 1:
                        raise ValueError("an extended header is damaged")
                    key, _, value = data[q:q + n].split(b" ", 1)[1].rstrip(b"\n").partition(b"=")
                    if key == b"path":
                        long_name = value.decode("utf-8", "replace")
                    q += n
            elif kind not in (b"K", b"g"):
                name = h[:100].split(b"\0")[0].decode("utf-8", "replace")
                prefix = h[345:500].split(b"\0")[0].decode("utf-8", "replace") if h[257:263] == b"ustar\0" else ""
                name, long_name = long_name or (f"{prefix}/{name}" if prefix else name), None
                if len(res["entries"]) >= MAX_ENTRIES:
                    res["warnings"].append(f"only the first {MAX_ENTRIES} entries were listed")
                    break
                res["entries"].append({"name": name, "size": size, "is_folder": kind == b"5", "crc32": None, "encrypted": False,
                                       "method": "Store" if kind in (b"0", b"\0", b"5", b"7") else "link or device", "offset": body})
            p = body + (size + 511) // 512 * 512
        if not zeros and not res["warnings"]:
            res["warnings"].append("the archive has no end mark: it may be cut short")
        res["ok"] = True
    except (ValueError, IndexError) as exc:
        res["error"] = str(exc)
    return res


STEP = 1 << 20                                                           # bytes of a packed file given to the unpacker at a time


def _single(data: bytes, kind: str, limit: int) -> tuple:
    """One packed file: (bytes or None, reason)."""
    make = {"gzip": lambda: zlib.decompressobj(31), "bzip2": bz2.BZ2Decompressor, "xz": lambda: lzma.LZMADecompressor(lzma.FORMAT_XZ), "zstd": _zstd}[kind]
    out, at, mark = bytearray(), 0, data[:3]
    try:
        while data[at:at + 3] == mark:                                   # several packed files can stand one behind the other
            one = make()
            while not one.eof:
                piece = data[at:at + STEP]
                if not piece:
                    return None, "cut short"
                out += one.decompress(piece, limit + 1 - len(out))
                at += len(piece)
                if len(out) > limit:
                    return None, f"larger than the limit of {limit} bytes"
            at -= len(one.unused_data)
            while (piece := data[at:at + STEP]) and not piece.strip(b"\0"):
                at += len(piece)
            at += len(piece) - len(piece.lstrip(b"\0"))
    except ImportError:
        return None, NO_ZSTD
    except (zlib.error, OSError, EOFError, lzma.LZMAError, ZstdError) as exc:
        return None, f"damaged ({exc})"
    return bytes(out), None


def read(data: bytes, kind: str, starts: list | None = None, secrets=None) -> dict:
    """secrets: passwords that were given (locked.Secrets). starts: where the parts of a split RAR or ZIP begin in `data` (a 7z is only cut: its parts are one file again)."""
    if kind == "zip":
        res = ziplist.read(data, starts, secrets)
    elif kind == "7z":
        res = sevenzip.read(data, secrets)
    elif kind == "rar":
        res = rar.read_parts(data, starts, secrets) if starts else rar.read(data, secrets)
    elif kind == "cab":
        res = cabinet.read(data)
    elif kind == "chm":
        res = chm.read(data)
    elif kind == "tar":
        res = _tar(data)
    else:
        name = data[10:10 + 255].split(b"\0")[0].decode("latin-1") if kind == "gzip" and data[3:4] == b"\x08" else "(one packed file)"
        res = {"ok": True, "error": None, "entries": [{"name": name, "size": None, "is_folder": False, "crc32": None,
                                                       "encrypted": False, "method": NAMES[kind]}], "encrypted": 0}
    res.update(kind=NAMES[kind], type=kind, secrets=secrets)
    res.setdefault("warnings", [])
    for e in res["entries"]:
        if "flags" not in e:
            e["flags"] = [] if e["is_folder"] else ziplist._flags(e["name"])
    return res


def members(data: bytes, res: dict, limit: int):
    """Yields (entry, bytes or None, reason) for every file of a listing made by read()."""
    kind = res["type"]
    if kind == "7z":
        yield from sevenzip.members(data, res)
    elif kind == "rar":
        yield from rar.members(data, res, limit)
    elif kind == "cab":
        yield from cabinet.members(data, res, limit)
    elif kind == "chm":
        yield from chm.members(data, res, limit)
    elif kind in ("gzip", "bzip2", "xz"):
        blob, why = _single(data, kind, limit)
        yield res["entries"][0], blob, why
    else:
        for e in res["entries"]:
            if e["is_folder"]:
                continue
            if kind == "tar":
                if e["method"] != "Store":
                    continue
                yield (e, data[e["offset"]:e["offset"] + e["size"]], None) if e["size"] <= limit else \
                    (e, None, f"larger than the limit of {limit} bytes")
                continue
            try:
                yield e, zip_member(data, e, limit, res.get("secrets")), None
            except (ValueError, struct.error) as exc:
                yield e, None, str(exc)


def public(res: dict) -> dict:
    """The listing for the work file, without the reader's own notes."""
    return {k: v for k, v in res.items() if k not in ("info", "secrets")}


def passwords_tried(res: dict) -> str:
    secrets = res.get("secrets")
    return (f"only the {len(list(secrets))} password(s) that were given were tried on encrypted entries; which one fits is not written down" if secrets
            else "no password was tried on encrypted entries")


def finding(res: dict) -> dict:
    """One finding for a listing of any kind but ZIP (ziplist.py has its own)."""
    if not res["ok"]:
        return {"title": f"{res['kind']} archive: could not be listed", "severity": "low" if res.get("header_encrypted") else "info",
                "confidence": "high", "detail": f"Reason: {res['error']}.", "tags": ["archive", res["type"], "could-not-parse"],
                "not_checked": ["what the archive holds"]}
    files = [e for e in res["entries"] if not e["is_folder"]]
    marked = [e for e in files if e["flags"] or e["encrypted"]]
    programs = sum("program_or_script" in e["flags"] for e in files)
    parts = [f"{len(res['entries'])} " + ("entry" if len(res["entries"]) == 1 else "entries")]
    if programs:
        parts.append(f"{programs} " + ("program or script" if programs == 1 else "programs or scripts"))
    if res["encrypted"]:
        parts.append(f"{res['encrypted']} encrypted")
    lines = [f"- {e['name']!r}: " + (f"{e['size']} bytes, " if e["size"] is not None else "") + e["method"]
             + "".join(f"; {WORDS[f]}" for f in e["flags"]) + ("; encrypted" if e["encrypted"] else "") for e in (marked or files)[:MAX_SHOWN]]
    if len(marked or files) > MAX_SHOWN:
        lines.append(f"... {len(marked or files) - MAX_SHOWN} more in the work file")
    if res.get("volume"):
        lines.append("This is a split archive" + ("." if res.get("parts") else "; only one part was given."))
    lines += [f"Warning: {w}" for w in res["warnings"]]
    return {"title": f"{res['kind']} archive: " + ", ".join(parts), "detail": "\n".join(lines), "severity": "low" if marked else "info",
            "confidence": "high", "tags": ["archive", res["type"]] + (["program-in-archive"] if programs else []),
            "not_checked": [passwords_tried(res),
                            "in this list the kind of a file is judged by its name only",
                            "files that could not be unpacked were not analyzed (see the finding about the files inside, when there is one)"]
            + (["the RAR 3 and 4 filters for pictures and Itanium programs were never tried on a real archive (a checksum protects the result)"] if res["type"] == "rar" else [])}
