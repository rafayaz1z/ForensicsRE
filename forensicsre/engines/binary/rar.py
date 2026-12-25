"""RAR archives of all versions (1.4 to 7): the list of files (gap G8, re-09). Own reader, standard library only.

Content is read for stored files and, since re-19, for RAR's own packing (unrar.py, our own code). Every file must fit its checksum.
A split archive is read when all its parts are given (read_parts). Encrypted archives only with a password that was given (locked.py).
"""
from __future__ import annotations

import hashlib
import struct
import time
import zlib
from datetime import datetime, timedelta, timezone

from . import locked, unrar, volumes
from .ppmd import NotRead

MAGIC14, MAGIC4, MAGIC5 = b"RE~^", b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00"
MAX_ENTRIES = 20000
LOCKED = "the table of contents is encrypted: not even the file names can be read without the password"
TIME_LIMIT = 60.0          # for unpacking one archive, in seconds (our own code is slow: about 1 to 3 MB of unpacked data a second)
MAX_WINDOW = 256 << 20


def _vint(d: bytes, p: int) -> tuple:
    value = 0
    for i in range(10):
        if p >= len(d):
            raise NotRead("a header is cut short")
        value |= (d[p] & 127) << (7 * i)
        p += 1
        if d[p - 1] < 128:
            return value, p
    raise NotRead("a number in a header is damaged")


def _unix(value: int) -> str | None:
    try:
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _dos(value: int) -> str | None:
    try:                                                                # local time of the computer that packed it
        return datetime(1980 + (value >> 25), value >> 21 & 15, value >> 16 & 31, value >> 11 & 31, value >> 5 & 63,
                        (value & 31) * 2).strftime("%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


def _wide_name(raw: bytes) -> str:
    """RAR 4 keeps a plain name, a zero byte and a short recipe that turns it into Unicode."""
    plain, zero, code = raw.partition(b"\0")
    if not zero:
        return raw.decode("utf-8", "replace")
    if not code:
        return plain.decode("cp437")
    out, high, p, flags, bits = [], code[0], 1, 0, 0
    try:
        while p < len(code):
            if not bits:
                flags, bits, p = code[p], 8, p + 1
            kind, flags, bits = flags >> 6, flags << 2 & 255, bits - 2
            if kind == 0:
                out.append(code[p])
                p += 1
            elif kind == 1:
                out.append(code[p] | high << 8)
                p += 1
            elif kind == 2:
                out.append(code[p] | code[p + 1] << 8)
                p += 2
            else:
                n, p = code[p], p + 1
                fix = None
                if n & 128:
                    fix, p = code[p], p + 1
                for _ in range((n & 127) + 2):
                    c = plain[len(out)]
                    out.append(c if fix is None else (c + fix & 255) | high << 8)
    except IndexError:
        pass                                                            # a last pair of unused flag bits
    return struct.pack(f"<{len(out)}H", *out).decode("utf-16-le", "replace")


def _entry(**kw) -> dict:
    return {"name": "", "size": 0, "packed_size": 0, "is_folder": False, "modified": None, "crc32": None, "method": "-",
            "encrypted": False, "offset": 0, "stored": False, "split": False, **kw}


def _read14(d: bytes, res: dict):
    """The oldest form (RAR 1.4): short headers without a checksum of their own."""
    size, flags = volumes.number("<HB", d, 4)
    res["solid"], res["volume"], p = bool(flags & 8), bool(flags & 1), size
    while p < len(d):
        if p + 21 > len(d):
            raise NotRead("the archive is cut short")
        packed, full, check, size, when, attr, flags, version, nlen, method = volumes.number("<IIHHIBBBBB", d, p)
        raw = d[p + 21:p + 21 + nlen]
        if size < 21 + nlen or len(raw) != nlen:
            raise NotRead(f"the header at byte {p} is damaged")
        folder, at = bool(attr & 16), p + size
        res["entries"].append(_entry(
            name=raw.decode("cp437").replace("\\", "/"), size=0 if folder else full, packed_size=packed, is_folder=folder, modified=_dos(when),
            method="Store" if not method else f"RAR method {method}", encrypted=bool(flags & 4), offset=at, stored=not method, split=bool(flags & 3)))
        res["info"][at] = {"version": 13, "solid": res["solid"] and len(res["entries"]) > 1, "window": 1 << 16, "sum14": check,
                           "before": bool(flags & 1), "after": bool(flags & 2)}
        if len(res["entries"]) >= MAX_ENTRIES:
            res["warnings"].append(f"only the first {MAX_ENTRIES} entries were listed")
            return
        p = at + packed


def _sum14(blob: bytes) -> int:
    total = 0
    for b in blob:
        total = total + b & 0xFFFF
        total = (total << 1 | total >> 15) & 0xFFFF
    return total


def _rar4(raw: bytes, salt: bytes, secrets, password: str) -> bytes:
    try:
        return locked.rar4(raw, salt, secrets, password)
    except ValueError as exc:                                             # the time limit for making keys
        raise NotRead(str(exc)) from exc


def _open4(whole: bytes, start: int, secrets, known: str | None) -> tuple:
    """(one encrypted header, opened; first byte behind it, password)."""
    salt = whole[start:start + 8]
    for password in [known] if known else secrets:
        head = _rar4(whole[start + 8:start + 24], salt, secrets, password)
        if len(head) < 16:
            raise NotRead("the archive is cut short")
        crc, kind, _flags, size = struct.unpack_from("<HBHH", head)
        if 7 <= size and 0x72 <= kind <= 0x7B:
            room = size + 15 & ~15
            head = _rar4(whole[start + 8:start + 8 + room], salt, secrets, password)
            if len(head) >= size and (kind != 0x74 and kind != 0x7B or zlib.crc32(head[2:size]) & 0xFFFF == crc):
                return head[:size], start + 8 + room, password
    raise NotRead("the header is damaged" if known else locked.WRONG)


def _read4(whole: bytes, res: dict, secrets=None):
    d, p, shift, password = whole, 7, 0, None                              # shift: an opened header stands alone in d; shift leads back to the file
    while p + shift < len(whole):
        if res["header_encrypted"]:
            d, behind, password = _open4(whole, p + shift, secrets, password)
            p, shift = 0, behind - len(d)
        if p + 7 > len(d):
            raise NotRead("the archive is cut short")
        crc, kind, flags, size = volumes.number("<HBHH", d, p)
        if size < 7 or p + size > len(d):
            raise NotRead("the archive is cut short or damaged")
        if kind == 0x73 and flags & 0x80:
            res["header_encrypted"] = True
            if not secrets:
                raise NotRead(LOCKED)
        long_crc = kind in (0x73, 0x74, 0x7A, 0x7B)
        covered = p + size
        if flags & 2 and kind == 0x73:                                     # an old comment stands inside the header
            covered = p + 13
        elif flags & 8 and kind == 0x74:
            covered = p + 32 + volumes.number("<H", d, p + 26)[0] + (8 if flags & 0x100 else 0)
        if long_crc and zlib.crc32(d[p + 2:covered]) & 0xFFFF != crc:
            raise NotRead(f"the checksum of the header at byte {p} does not fit")
        extra = volumes.number("<I", d, p + 7)[0] if flags & 0x8000 and size >= 11 else 0
        if kind == 0x73:
            res["solid"], res["volume"] = bool(flags & 8), bool(flags & 1)
        elif kind == 0x74:
            packed, full, _host, crc32, when, _ver, method, nlen, _attr = volumes.number("<IIBIIBBHI", d, p + 7)
            at, salt = p + 32, None
            if flags & 0x100:
                hp, hf = volumes.number("<II", d, at)
                packed, full, at = packed | hp << 32, full | hf << 32, at + 8
            raw = d[at:at + nlen]
            if len(raw) != nlen or at + nlen > p + size:
                raise NotRead("a file name is cut short")
            if flags & 0x400:
                salt = d[at + nlen:at + nlen + 8]
            folder = flags & 0xE0 == 0xE0
            name = (_wide_name(raw) if flags & 0x200 else raw.decode("cp437")).replace("\\", "/")
            res["entries"].append(_entry(
                name=name, size=0 if folder else full, packed_size=packed, is_folder=folder, modified=_dos(when),
                crc32=None if folder else f"{crc32:08x}", method="Store" if method == 0x30 else f"RAR method {method - 0x30}",
                encrypted=bool(flags & 4), offset=p + size + shift, stored=method == 0x30, split=bool(flags & 3)))
            res["info"][p + size + shift] = {
                "version": _ver, "salt4": salt or b"", "solid": bool(flags & 16) if _ver >= 20 else res["solid"] and len(res["entries"]) > 1,
                "window": 0x10000 << (flags >> 5 & 7), "before": bool(flags & 1), "after": bool(flags & 2)}
            extra = packed
        elif kind == 0x7B:
            return
        if len(res["entries"]) >= MAX_ENTRIES:
            res["warnings"].append(f"only the first {MAX_ENTRIES} entries were listed")
            return
        p += size + extra
    res["warnings"].append("the archive has no end record: it may be cut short")


def _read5(whole: bytes, res: dict, secrets=None):
    d, p, shift, key = whole, 8, 0, None
    while p + shift < len(whole):
        if key:                                                           # every header: 16 bytes start value, then the header, filled up to 16 bytes
            start = p + shift
            iv, first = whole[start:start + 16], whole[start + 16:start + 32]
            if len(first) < 16:
                raise NotRead("the archive is cut short")
            size, at = _vint(locked.aes256(first, key, iv), 4)
            room = at + size + 15 & ~15
            d = locked.aes256(whole[start + 16:start + 16 + room], key, iv)[:at + size]
            p, shift = 0, start + 16 + room - len(d)
        if p + 7 > len(d):
            raise NotRead("the archive is cut short")
        size, at = _vint(d, p + 4)
        end = at + size
        if end > len(d):
            raise NotRead("the archive is cut short or damaged")
        if zlib.crc32(d[p + 4:end]) != volumes.number("<I", d, p)[0]:
            raise NotRead(f"the checksum of the header at byte {p} does not fit")
        head = d[:end]
        kind, at = _vint(head, at)
        flags, at = _vint(head, at)
        extra, at = _vint(head, at) if flags & 1 else (0, at)
        data, at = _vint(head, at) if flags & 2 else (0, at)
        if kind == 4:
            res["header_encrypted"] = True
            if not secrets:
                raise NotRead(LOCKED)
            _version, at = _vint(head, at)
            has, at = _vint(head, at)
            key = _keys5(head[at], head[at + 1:at + 17], head[at + 17:at + 29] if has & 1 else None, secrets)[0]
        if kind == 1:
            main, at = _vint(head, at)
            res["solid"], res["volume"] = bool(main & 4), bool(main & 1)
        elif kind == 2:
            fflags, at = _vint(head, at)
            full, at = _vint(head, at)
            _attr, at = _vint(head, at)
            when = crc = None
            if fflags & 2:
                when, at = _unix(struct.unpack_from("<I", head, at)[0]), at + 4
            if fflags & 4:
                crc, at = f"{struct.unpack_from('<I', head, at)[0]:08x}", at + 4
            info, at = _vint(head, at)
            _host, at = _vint(head, at)
            nlen, at = _vint(head, at)
            raw = head[at:at + nlen]
            if len(raw) != nlen:
                raise NotRead("a file name is cut short")
            blake = link = lock = None
            encrypted, q = False, max(at + nlen, end - extra)
            while extra and q < end:
                rsize, q = _vint(head, q)
                stop = q + rsize
                rkind, r = _vint(head, q)
                if rkind == 1:
                    encrypted = True
                    _, r = _vint(head, r)
                    how, r = _vint(head, r)
                    lock = {"rounds": head[r], "salt": head[r + 1:r + 17], "iv": head[r + 17:r + 33], "check": head[r + 33:r + 45] if how & 1 else None, "mixed": None}
                    if how & 2:                                         # this checksum is mixed with the password
                        lock["mixed"], crc = crc or "", None
                if rkind == 2:
                    which, r = _vint(head, r)
                    blake = head[r:r + 32] if which == 0 and r + 32 <= stop else None
                if rkind == 5:
                    link = True
                if rkind == 3 and when is None:
                    tflags, r = _vint(head, r)
                    if tflags & 2 and tflags & 1:
                        when = _unix(struct.unpack_from("<I", head, r)[0])
                    elif tflags & 2:
                        ticks = struct.unpack_from("<Q", head, r)[0]
                        when = (datetime(1601, 1, 1) + timedelta(microseconds=min(ticks // 10, 1 << 57))).strftime("%Y-%m-%dT%H:%M:%SZ")
                q = max(stop, q + 1)
            method = info >> 7 & 7
            res["info"][end + shift] = {"lock": lock, "version": 50 + (info & 63), "solid": bool(info & 64), "window": 0x20000 << (info >> 10 & 15), "blake": blake, "link": link,
                                "before": bool(flags & 8), "after": bool(flags & 16)}
            res["entries"].append(_entry(
                name=raw.decode("utf-8", "replace"), size=0 if fflags & 9 else full, packed_size=data, is_folder=bool(fflags & 1),
                modified=when, crc32=crc, method="Store" if method == 0 else f"RAR method {method}", encrypted=encrypted, offset=end + shift,
                stored=method == 0, split=bool(flags & 0x18)))
        elif kind == 5:
            return
        if len(res["entries"]) >= MAX_ENTRIES:
            res["warnings"].append(f"only the first {MAX_ENTRIES} entries were listed")
            return
        p = end + data
    res["warnings"].append("the archive has no end record: it may be cut short")


def _keys5(rounds: int, salt: bytes, check: bytes | None, secrets) -> tuple:
    try:
        return locked.rar5_password(rounds, salt, check, secrets)
    except ValueError as exc:
        raise NotRead(str(exc)) from exc


def _open(raw: bytes, entry: dict, how: dict, secrets):
    """Yields (the packed data without the encryption, the key for the checksum or None) for every password that can fit."""
    lock = how.get("lock")
    if lock:
        key, mixed, _ = _keys5(lock["rounds"], lock["salt"], lock["check"], secrets)
        yield locked.aes256(raw, key, lock["iv"]), mixed if lock["mixed"] is not None else None
    elif "salt4" in how and how["version"] >= 29:
        for password in secrets:
            yield _rar4(raw, how["salt4"], secrets, password), None
    else:
        raise NotRead("encrypted in the way of RAR 2 and older, which is not read")


def read(data: bytes, secrets=None) -> dict:
    res = {"ok": False, "error": None, "kind": "RAR", "version": None, "entries": [], "encrypted": 0, "header_encrypted": False,
           "solid": False, "volume": False, "warnings": [], "info": {}}
    try:
        if data[:8] == MAGIC5:
            res["version"] = 5
            _read5(data, res, secrets)
        elif data[:7] == MAGIC4:
            res["version"] = 4
            _read4(data, res, secrets)
        elif data[:4] == MAGIC14:
            res["version"] = 1
            _read14(data, res)
        else:
            raise NotRead("not a RAR archive")
        res["ok"] = True
    except NotRead as exc:
        res["error"] = str(exc)
    except (struct.error, IndexError, OverflowError) as exc:
        res["error"] = f"a header is damaged ({type(exc).__name__})"
    res["encrypted"] = sum(e["encrypted"] for e in res["entries"])
    return res


def read_parts(data: bytes, starts: list, secrets=None) -> dict:
    """All parts of a split archive, one behind the other in `data`; starts: where each begins. Pieces of one file are put together."""
    res, going = None, None
    for i, at in enumerate(starts):
        one = read(data.part(i) if type(data) is volumes.Joined else data[at:starts[i + 1] if i + 1 < len(starts) else len(data)], secrets)
        if not one["ok"]:
            raise_at = f"part {i + 1}: {one['error']}"
            if res is None:
                return {**one, "error": raise_at}
            res["warnings"].append(raise_at)
            going = None
            continue
        entries, info = one["entries"], {}
        if res is None:
            res = {**one, "entries": [], "info": info}
        info = res["info"]
        for e in entries:
            how = one["info"][e["offset"]]
            e["offset"] += at
            piece = (e["offset"], e["packed_size"])
            if how.get("before") and going and going["name"] == e["name"]:
                first = info[going["offset"]]
                first["pieces"].append(piece)
                going["packed_size"] += piece[1]
                if not how["after"]:                                       # the last piece has the checksum of the whole file
                    going.update(crc32=e["crc32"], split=False)
                    first.update(blake=how.get("blake"), sum14=how.get("sum14"))
                    if first.get("lock") and how.get("lock"):
                        first["lock"] = {**first["lock"], "mixed": how["lock"]["mixed"]}
                    going = None
                continue
            info[e["offset"]] = {**how, "pieces": [piece]}
            if len(res["entries"]) < MAX_ENTRIES:
                res["entries"].append(e)
            going = e if how.get("after") and not how.get("before") else None
        if i:
            res["warnings"] += [w for w in one["warnings"] if w not in res["warnings"]]
    res["encrypted"] = sum(e["encrypted"] for e in res["entries"])
    return res


def blake2sp(data: bytes) -> bytes:
    """The other checksum RAR 5 can use: BLAKE2s with eight branches side by side."""
    width, view, parts = {"digest_size": 32, "fanout": 8, "depth": 2, "inner_size": 32}, memoryview(data), []
    for i in range(8):
        h = hashlib.blake2s(node_offset=i, node_depth=0, last_node=i == 7, **width)
        for at in range(64 * i, len(data), 512):
            h.update(view[at:at + 64])
        parts.append(h.digest())
    return hashlib.blake2s(b"".join(parts), node_offset=0, node_depth=1, last_node=True, **width).digest()


def _fits(blob: bytes, entry: dict, how: dict, mixed: bytes | None = None) -> bool:
    if mixed is not None:
        return how["blake"] == locked.rar5_mixed(mixed, blake2sp(blob)) if how.get("blake") else f"{locked.rar5_crc(mixed, blob):08x}" == how["lock"]["mixed"]
    if entry["crc32"]:
        return f"{zlib.crc32(blob):08x}" == entry["crc32"]
    if how.get("sum14") is not None:
        return _sum14(blob) == how["sum14"]
    return not how.get("blake") or blake2sp(blob) == how["blake"]


def members(data: bytes, res: dict, limit: int = 1 << 28):
    """Yields (entry, bytes or None, reason)."""
    worker, broken, secrets, good = unrar.Unpacker(time.monotonic() + TIME_LIMIT), None, res.get("secrets"), None
    for e in res["entries"]:
        if e["is_folder"]:
            continue
        reason, blob, how = None, None, res["info"][e["offset"]]
        pieces = how.get("pieces") or [(e["offset"], e["packed_size"])]
        mixed, locks = None, [(None, None)]
        if e["encrypted"] and secrets and not e["split"] and not how.get("link") and e["size"] <= limit and sum(n for _, n in pieces) <= limit + (limit >> 3) + 65536:
            try:
                locks = list(_open(b"".join(data[at:at + n] for at, n in pieces), e, how, secrets))
                locks = locks[good:good + 1] if good is not None and len(locks) > 1 else locks
            except NotRead as exc:
                reason = broken = str(exc)
                yield e, None, reason
                continue
        if e["encrypted"] and not secrets:
            reason = "encrypted"
        elif how.get("link"):
            reason = "a link to another file"
        elif e["split"]:
            reason, broken = "a part of the split archive that holds a piece of this file is missing", "a part is missing"
        elif e["size"] > limit or sum(n for _, n in pieces) > limit + (limit >> 3) + 65536:
            reason = f"larger than the limit of {limit >> 20} MiB"
        elif not e["stored"]:
            if how["version"] not in (13, 15, 20, 26, 29, 36, 50):
                reason = f"the RAR packing method of version {how['version']} is not read"
            elif how["solid"] and broken:
                reason = f"the archive is solid and a file before it could not be unpacked ({broken})"
            elif not e["crc32"] and not how.get("blake") and how.get("sum14") is None and locks[0][1] is None:
                reason = "there is no checksum to compare the result with"
            else:
                window = min(how["window"], MAX_WINDOW)
                for i, (raw, mixed) in enumerate(locks):
                    reason = None
                    before = worker.mark() if len(locks) > 1 else None
                    if raw is None:
                        raw = b"".join(data[at:at + n] for at, n in pieces)
                    try:
                        blob = worker.file_old(raw, e["size"], window, how["solid"], how["version"]) if how["version"] < 29 else \
                            (worker.file5 if how["version"] == 50 else worker.file4)(raw, e["size"], window, how["solid"])
                    except NotRead as exc:
                        blob, reason = None, str(exc)
                    except (IndexError, KeyError, TypeError, AttributeError, OverflowError) as exc:      # only damaged data leads here
                        blob, reason = None, f"the packed data are damaged ({type(exc).__name__})"
                    if blob is not None and not _fits(blob, e, how, mixed):
                        blob, reason = None, "its checksum does not fit"
                    if blob is not None:
                        good = i if len(locks) > 1 else good
                        break
                    if before:
                        worker = before
            broken = reason
        else:
            for i, (raw, mixed) in enumerate(locks):
                blob = (b"".join(data[at:at + n] for at, n in pieces) if raw is None else raw)[:e["size"] if raw is not None else None]
                if len(blob) == e["size"] and _fits(blob, e, how, mixed):
                    reason = None
                    good = i if len(locks) > 1 else good
                    break
                blob, reason = None, "its checksum does not fit"
        if e["encrypted"] and secrets:
            secrets.opened += blob is not None
            if blob is None and reason and not (how.get("lock") or {}).get("check") and "method" not in reason:
                reason = f"{locked.WRONG}, or the data are damaged ({reason})"
        yield e, blob, reason
