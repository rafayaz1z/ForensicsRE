"""7z archives: the list of files, and their content in memory (gap G8, re-09). Own reader; the packed data go through
Python's own lzma, bz2 and zlib modules.

Analogy: the table of contents of a 7z archive lies at the end and is usually packed as well, so it is unpacked first.
Several files can share one packed block ("solid"), like pages of one book: to read the last page, all are opened.

Anything that does not fit (checksum, sizes) stops the reader with a reason; nothing is guessed. Encrypted blocks are opened only with a password that was given (locked.py).
"""
from __future__ import annotations

import bz2
import lzma
import struct
import zlib
from datetime import datetime, timedelta, timezone

try:
    from compression import zstd                                         # Python 3.14 and newer
    ZstdError = zstd.ZstdError
except ImportError:
    zstd, ZstdError = None, OSError

from . import deflate64, locked, ppmd, volumes
from .ppmd import NotRead

MAGIC = b"7z\xbc\xaf\x27\x1c"
MAX_ENTRIES = 20000
MAX_HEADER = 64 * 1024 * 1024
MAX_FOLDER = 256 * 1024 * 1024
METHODS = {b"\x00": "Copy", b"\x21": "LZMA2", b"\x03\x01\x01": "LZMA", b"\x03": "Delta", b"\x04": "BCJ x86", b"\x05": "PPC",
           b"\x06": "IA64", b"\x07": "ARM", b"\x08": "ARMT", b"\x09": "SPARC", b"\x0a": "ARM64",
           b"\x03\x03\x01\x03": "BCJ x86", b"\x03\x03\x01\x1b": "BCJ2", b"\x03\x03\x02\x05": "PPC", b"\x03\x03\x04\x01": "IA64",
           b"\x03\x03\x05\x01": "ARM", b"\x03\x03\x07\x01": "ARMT", b"\x03\x03\x08\x05": "SPARC", b"\x03\x04\x01": "PPMD",
           b"\x04\x01\x08": "Deflate", b"\x04\x01\x09": "Deflate64", b"\x04\x02\x02": "BZip2", b"\x06\xf1\x07\x01": "AES-256",
           b"\x04\xf7\x11\x01": "Zstandard", b"\x02\x03\x02": "Swap2", b"\x02\x03\x04": "Swap4"}
FILTERS = {"Delta": lzma.FILTER_DELTA, "BCJ x86": lzma.FILTER_X86, "PPC": lzma.FILTER_POWERPC, "IA64": lzma.FILTER_IA64,
           "ARM": lzma.FILTER_ARM, "ARMT": lzma.FILTER_ARMTHUMB, "SPARC": lzma.FILTER_SPARC}


class _Bytes:
    def __init__(self, data: bytes):
        self.d, self.p = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.p + n > len(self.d):
            raise NotRead("the table of contents is cut short")
        self.p += n
        return self.d[self.p - n:self.p]

    def byte(self) -> int:
        return self.take(1)[0]

    def number(self) -> int:
        first, value = self.byte(), 0
        for i in range(8):
            if not first & (0x80 >> i):
                return value | (first & ((0x80 >> i) - 1)) << (8 * i)
            value |= self.byte() << (8 * i)
        return value

    def count(self, limit: int) -> int:
        n = self.number()
        if n > limit:
            raise NotRead(f"a count of {n} is not believable")
        return n

    def bits(self, n: int) -> list:
        raw = self.take((n + 7) // 8)
        return [bool(raw[i >> 3] & (0x80 >> (i & 7))) for i in range(n)]

    def bits_or_all(self, n: int) -> list:
        return [True] * n if self.byte() else self.bits(n)


def _crcs(r: _Bytes, n: int) -> list:
    have = r.bits_or_all(n)
    return [struct.unpack("<I", r.take(4))[0] if h else None for h in have]


def _folder(r: _Bytes) -> dict:
    coders = []
    for _ in range(r.count(32)):
        flags = r.byte()
        ident = r.take(flags & 15)
        ins, outs = (r.count(8), r.count(8)) if flags & 0x10 else (1, 1)
        props = r.take(r.count(1 << 16)) if flags & 0x20 else b""
        coders.append({"method": METHODS.get(ident, f"unknown ({ident.hex()})"), "in": ins, "out": outs, "props": props})
    ins, outs = sum(c["in"] for c in coders), sum(c["out"] for c in coders)
    if not outs:
        raise NotRead("a packed block without a method")
    bound = {}
    for _ in range(outs - 1):
        a, b = r.number(), r.number()
        bound[a] = b
    packed = ins - (outs - 1)
    if packed < 1:
        raise NotRead("a packed block without data")
    streams = [i for i in range(ins) if i not in bound] if packed == 1 else [r.number() for _ in range(packed)]
    if len(streams) != packed or any(s >= ins for s in streams) or any(a >= ins or b >= outs for a, b in bound.items()):
        raise NotRead("the parts of a packed block do not fit together")
    return {"coders": coders, "bound": bound, "streams": streams, "outs": outs, "sizes": [], "crc": None}


def _streams(r: _Bytes) -> dict:
    """PackInfo, CodersInfo and SubStreamsInfo."""
    res = {"pos": 0, "packed": [], "folders": [], "files": []}
    kind = r.number()
    if kind == 6:
        res["pos"], n = r.number(), r.count(1 << 20)
        while (kind := r.number()) != 0:
            if kind == 9:
                res["packed"] = [r.number() for _ in range(n)]
            elif kind == 10:
                _crcs(r, n)
            else:
                raise NotRead("unknown part in the table of contents")
        kind = r.number()
    if kind == 7:
        if r.number() != 11:
            raise NotRead("unknown part in the table of contents")
        n = r.count(1 << 20)
        if r.byte():
            raise NotRead("the list of packed blocks is stored elsewhere")
        res["folders"] = [_folder(r) for _ in range(n)]
        if r.number() != 12:
            raise NotRead("sizes are missing")
        for f in res["folders"]:
            f["sizes"] = [r.number() for _ in range(f["outs"])]
        kind = r.number()
        if kind == 10:
            for f, crc in zip(res["folders"], _crcs(r, n)):
                f["crc"] = crc
            kind = r.number()
        if kind != 0:
            raise NotRead("unknown part in the table of contents")
        kind = r.number()
    for f in res["folders"]:
        free = [i for i in range(f["outs"]) if i not in f["bound"].values()]
        if len(free) != 1:
            raise NotRead("the parts of a packed block do not fit together")
        f["main"], f["size"] = free[0], f["sizes"][free[0]]
    counts = [1] * len(res["folders"])
    sizes, crcs = [[f["size"]] for f in res["folders"]], [[f["crc"]] for f in res["folders"]]
    if kind == 8:
        kind = r.number()
        if kind == 13:
            counts = [r.count(1 << 20) for _ in counts]
            kind = r.number()
        sizes = []
        for f, n in zip(res["folders"], counts):
            part = [r.number() for _ in range(n - 1)] if kind == 9 else []
            if n and sum(part) > f["size"]:
                raise NotRead("file sizes do not fit the packed block")
            sizes.append(part + [f["size"] - sum(part)] if n else [])
        if kind == 9:
            kind = r.number()
        crcs = [[f["crc"]] if n == 1 and f["crc"] is not None else [None] * n for f, n in zip(res["folders"], counts)]
        if kind == 10:
            missing = [(i, k) for i, c in enumerate(crcs) for k, v in enumerate(c) if v is None]
            for (i, k), v in zip(missing, _crcs(r, len(missing))):
                crcs[i][k] = v
            kind = r.number()
        if kind != 0:
            raise NotRead("unknown part in the table of contents")
        kind = r.number()
    if kind != 0:
        raise NotRead("unknown part in the table of contents")
    for i, (s, c) in enumerate(zip(sizes, crcs)):
        at = 0
        for size, crc in zip(s, c):
            res["files"].append({"folder": i, "at": at, "size": size, "crc": crc})
            at += size
    return res


def _bcj2(main: bytes, calls: bytes, jumps: bytes, rc: bytes, size: int) -> bytes:
    """x86 code whose call (E8), jump (E9) and 0F 8x targets are stored apart; a range coder says which are."""
    out, probs = bytearray(), [1024] * 258
    if len(rc) < 5:
        raise NotRead("a packed block is cut short")
    code, rng, pos = int.from_bytes(rc[1:5], "big"), 0xFFFFFFFF, 5
    m = c = j = prev = 0
    while len(out) < size:
        start = m
        while m < len(main):                                            # copy up to the next branch instruction
            b = main[m]
            m += 1
            if b & 0xFE == 0xE8 or (prev == 0x0F and b & 0xF0 == 0x80):
                break
            prev = b
        else:
            out += main[start:m]
            break
        out += main[start:m]
        if len(out) >= size:
            break
        k = prev if b == 0xE8 else 256 if b == 0xE9 else 257
        bound = (rng >> 11) * probs[k]
        if code < bound:
            rng, bit = bound, 0
            probs[k] += (2048 - probs[k]) >> 5
        else:
            rng, code, bit = rng - bound, code - bound, 1
            probs[k] -= probs[k] >> 5
        if rng < 1 << 24:
            if pos >= len(rc):
                raise NotRead("a packed block is cut short")
            rng, code, pos = rng << 8 & 0xFFFFFFFF, (code << 8 | rc[pos]) & 0xFFFFFFFF, pos + 1
        if bit:
            if b == 0xE8:
                raw, c = calls[c:c + 4], c + 4
            else:
                raw, j = jumps[j:j + 4], j + 4
            if len(raw) != 4:
                raise NotRead("a packed block is cut short")
            target = (int.from_bytes(raw, "big") - (len(out) + 4)) & 0xFFFFFFFF
            out += target.to_bytes(4, "little")
            prev = target >> 24
        else:
            prev = b
    return bytes(out[:size])


def _arm64(data: bytes, start: int) -> bytes:
    """Undoes the filter for 64-bit ARM code: calls (BL) and page addresses (ADRP) are stored as places, programs hold distances."""
    words = list(struct.unpack_from(f"<{len(data) // 4}I", data))
    for i, w in enumerate(words):
        place = start + 4 * i
        if w >> 26 == 0x25:
            words[i] = 0x94000000 | (w - (place >> 2)) & 0x03FFFFFF
        elif w & 0x9F000000 == 0x90000000:
            value = w >> 29 & 3 | w >> 3 & 0x1FFFFC
            if not (value + 0x20000) & 0x1C0000:
                value -= place >> 12
                words[i] = w & 0x9000001F | (value & 3) << 29 | (value & 0x3FFFC) << 3 | (0xE00000 if value & 0x20000 else 0)
    return struct.pack(f"<{len(words)}I", *words) + data[4 * len(words):]


def _decode(method: str, props: bytes, inputs: list, size: int, unlock=None) -> bytes:
    data = inputs[0]
    if method == "AES-256" and unlock:
        data = unlock(data, props)
        if len(data) < size:
            raise NotRead("the packed data are cut short")
        return data[:size]
    if method == "AES-256" or method not in ("Copy", "LZMA", "LZMA2", "Deflate", "Deflate64", "PPMD", "ARM64", "BZip2", "BCJ2", "Zstandard", "Swap2", "Swap4", *FILTERS):
        raise NotRead("encrypted" if method == "AES-256" else f"packing method {method} is not read")
    try:
        if method == "Copy":
            out = data
        elif method == "LZMA" and len(props) == 5 and props[0] < 225:
            spec = {"id": lzma.FILTER_LZMA1, "lc": props[0] % 9, "lp": props[0] // 9 % 5, "pb": props[0] // 45,
                    "dict_size": max(4096, min(struct.unpack("<I", props[1:])[0], size))}
            out = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[spec]).decompress(data, size)
        elif method == "LZMA2":
            spec = {"id": lzma.FILTER_LZMA2, "dict_size": max(4096, size)}
            out = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[spec]).decompress(data, size)
        elif method == "Deflate":
            out = zlib.decompressobj(-15).decompress(data, size)
        elif method == "Deflate64":
            out = deflate64.unpack(data, size)
        elif method == "PPMD":
            out = ppmd.unpack_7z(data, props, size)
        elif method == "ARM64":
            out = _arm64(data, int.from_bytes(props, "little") if len(props) == 4 else 0)
        elif method == "BZip2":
            out, rest = b"", data
            while rest and len(out) < size:                             # 7-Zip writes several bzip2 parts
                one = bz2.BZ2Decompressor()
                out += one.decompress(rest, size - len(out))
                rest = one.unused_data
        elif method == "Zstandard":
            if zstd is None:
                raise NotRead("its packing method Zstandard needs Python 3.14 or newer")
            out = zstd.ZstdDecompressor().decompress(data, size)
        elif method in ("Swap2", "Swap4"):
            n, out = int(method[-1]), bytearray(data)
            whole = len(data) // n * n
            for k in range(n):
                out[k:whole:n] = data[n - 1 - k:whole:n]
            out = bytes(out)
        elif method == "BCJ2" and len(inputs) == 4:
            out = _bcj2(*inputs, size)
        elif method in FILTERS:
            # liblzma only runs such a filter in front of LZMA2, so the bytes take a short trip through it.
            spec = {"id": FILTERS[method]}
            if method == "Delta":
                spec["dist"] = (props[0] if props else 0) + 1
            two = {"id": lzma.FILTER_LZMA2, "preset": 0}
            out = lzma.decompress(lzma.compress(data, lzma.FORMAT_RAW, filters=[two]), lzma.FORMAT_RAW, filters=[spec, two])
        else:
            raise NotRead(f"the settings of packing method {method} are not understood")
    except NotRead:
        raise
    except (lzma.LZMAError, zlib.error, ZstdError, OSError, EOFError, MemoryError, ValueError) as exc:
        raise NotRead(f"the packed data are damaged ({exc})") from exc
    if len(out) < size:
        raise NotRead("the packed data are cut short")
    return out[:size]


def _unpack(data: bytes, info: dict, index: int, limit: int, secrets=None) -> bytes:
    """All bytes of one packed block ("folder"), with the passwords that were given when it is encrypted."""
    f = info["folders"][index]
    if secrets and any(c["method"] == "AES-256" for c in f["coders"]):
        for password in secrets:
            try:
                out = _unpack_one(data, info, index, limit, lambda raw, props: locked.open_7z(raw, props, secrets, password))
            except NotRead as exc:                                        # a wrong password gives noise, which does not unpack
                if "limit" in str(exc) or "is not read" in str(exc):
                    raise
                continue
            except ValueError as exc:
                raise NotRead(str(exc)) from exc
            files = [x for x in info.get("files", []) if x["folder"] == index and x["crc"] is not None]
            if f["crc"] is None and (not files or zlib.crc32(out[files[0]["at"]:files[0]["at"] + files[0]["size"]]) != files[0]["crc"]):
                continue                                                  # the checksum of the first file says whether the password fits
            secrets.opened += 1
            return out
        raise NotRead(locked.WRONG)
    return _unpack_one(data, info, index, limit)


def _unpack_one(data: bytes, info: dict, index: int, limit: int, unlock=None) -> bytes:
    f = info["folders"][index]
    if max(f["sizes"]) > limit:
        raise NotRead(f"unpacked it would be larger than the limit of {limit >> 20} MiB")
    first = sum(len(x["streams"]) for x in info["folders"][:index])
    if first + len(f["streams"]) > len(info["packed"]):
        raise NotRead("the packed data are missing")
    start, inputs = 32 + info["pos"] + sum(info["packed"][:first]), {}
    for stream, size in zip(f["streams"], info["packed"][first:]):
        if start + size > len(data):
            raise NotRead("the packed data are cut short")
        if size > limit + (limit >> 3) + 65536:
            raise NotRead(f"its packed data are larger than the limit of {limit >> 20} MiB")
        inputs[stream] = data[start:start + size]
        start += size
    in_at, out_at, a, b = [], [], 0, 0
    for c in f["coders"]:
        in_at.append(a)
        out_at.append(b)
        a, b = a + c["in"], b + c["out"]

    def produce(out: int, depth: int) -> bytes:
        if depth > 32:
            raise NotRead("the parts of a packed block go in a circle")
        n = next(i for i, c in enumerate(f["coders"]) if out_at[i] <= out < out_at[i] + c["out"])
        c = f["coders"][n]
        if c["out"] != 1:
            raise NotRead("an old packing method with several outputs")
        parts = [produce(f["bound"][k], depth + 1) if k in f["bound"] else inputs[k] for k in range(in_at[n], in_at[n] + c["in"])]
        return _decode(c["method"], c["props"], parts, f["sizes"][out], unlock)

    out = produce(f["main"], 0)
    if f["crc"] is not None and zlib.crc32(out) != f["crc"]:
        raise NotRead("the checksum does not fit")
    return out


def _time(raw: bytes) -> str | None:
    value = struct.unpack("<Q", raw)[0]
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value // 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    except OverflowError:
        return None


def _files(r: _Bytes, info: dict) -> list:
    n = r.count(MAX_ENTRIES)
    entries = [{"name": "", "size": 0, "is_folder": False, "modified": None, "crc32": None, "folder": None, "at": 0,
                "method": "-", "encrypted": False} for _ in range(n)]
    empty, empty_file = [False] * n, []
    while (kind := r.number()) != 0:
        part = _Bytes(r.take(r.number()))
        if kind == 14:
            empty = part.bits(n)
        elif kind == 15:
            empty_file = part.bits(sum(empty))
        elif kind == 17:
            if part.byte():
                raise NotRead("the file names are stored elsewhere")
            names = part.d[1:].decode("utf-16-le", "replace").split("\0")
            for e, name in zip(entries, names):
                e["name"] = name
        elif kind == 20:
            have = part.bits_or_all(n)
            if part.byte():
                continue
            for e, h in zip(entries, have):
                if h:
                    e["modified"] = _time(part.take(8))
    streams, k = iter(info["files"]), 0
    for e, without in zip(entries, empty):
        if without:
            e["is_folder"] = not (k < len(empty_file) and empty_file[k])
            k += 1
            continue
        s = next(streams, None)
        if s is None:
            raise NotRead("more files than packed data")
        coders = [c["method"] for c in info["folders"][s["folder"]]["coders"]]
        e.update(size=s["size"], folder=s["folder"], at=s["at"], crc32=None if s["crc"] is None else f"{s['crc']:08x}",
                 method=" + ".join(coders), encrypted="AES-256" in coders)
    return entries


def read(data: bytes, secrets=None) -> dict:
    """{"ok", "error", "entries", "encrypted", "info"}."""
    res = {"ok": False, "error": None, "kind": "7z", "entries": [], "encrypted": 0, "header_encrypted": False, "info": None}
    try:
        if data[:6] != MAGIC or len(data) < 32:
            raise NotRead("not a 7z archive")
        start_crc, offset, size, crc = volumes.number("<IQQI", data, 8)
        if zlib.crc32(data[12:32]) != start_crc:
            raise NotRead("the checksum of the start header does not fit")
        if not size:
            res["ok"] = True
            return res
        if size > MAX_HEADER or 32 + offset + size > len(data):
            raise NotRead("the table of contents is not inside the file (cut short, or one part of a split archive)")
        head = data[32 + offset:32 + offset + size]
        if zlib.crc32(head) != crc:
            raise NotRead("the checksum of the table of contents does not fit")
        for _ in range(4):
            r = _Bytes(head)
            kind = r.number()
            if kind == 1:
                break
            if kind != 23:
                raise NotRead("unknown start of the table of contents")
            info = _streams(r)
            if not info["folders"]:
                raise NotRead("the packed table of contents is empty")
            if any(c["method"] == "AES-256" for c in info["folders"][0]["coders"]):
                res["header_encrypted"] = True
            if res["header_encrypted"] and not secrets:
                raise NotRead("the table of contents is encrypted: not even the file names can be read without the password")
            head = _unpack(data, info, 0, MAX_HEADER, secrets)
        else:
            raise NotRead("the table of contents is packed too many times")
        info, kind = {"pos": 0, "packed": [], "folders": [], "files": []}, r.number()
        if kind == 2:                                                   # archive properties
            while r.number():
                r.take(r.number())
            kind = r.number()
        if kind == 3:
            raise NotRead("additional data streams are not read")
        if kind == 4:
            info = _streams(r)
            kind = r.number()
        res["info"] = info
        res["entries"] = _files(r, info) if kind == 5 else []
        res["encrypted"] = sum(e["encrypted"] for e in res["entries"])
        res["ok"] = True
    except NotRead as exc:
        res["error"] = str(exc)
    except (struct.error, IndexError, OverflowError, MemoryError, RecursionError) as exc:
        res["error"] = f"the table of contents is damaged ({type(exc).__name__})"
    return res


def members(data: bytes, res: dict, limit: int = MAX_FOLDER):
    """Yields (entry, bytes or None, reason): every file with data, block by block; a block is unpacked once."""
    done, block, reason = None, b"", None
    for e in res["entries"]:
        if e["is_folder"]:
            continue
        if e["folder"] is None:
            yield e, b"", None
            continue
        if e["folder"] != done:
            done, reason = e["folder"], None
            try:
                block = _unpack(data, res["info"], done, limit, res.get("secrets"))
            except NotRead as exc:
                block, reason = b"", str(exc)
            except (struct.error, IndexError, OverflowError, StopIteration) as exc:
                block, reason = b"", f"the packed data are damaged ({type(exc).__name__})"
        if reason:
            yield e, None, reason
            continue
        blob = block[e["at"]:e["at"] + e["size"]]
        if e["crc32"] is not None and f"{zlib.crc32(blob):08x}" != e["crc32"]:
            yield e, None, "its checksum does not fit"
        else:
            yield e, blob, None
