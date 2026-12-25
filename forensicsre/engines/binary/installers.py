"""Installers opened by their own structure (re-27, gap G4): NSIS, Inno Setup (header only), WiX bundles, and the tables of MSI files. Nothing is run.

NSIS: a table of commands for the installer, then the files; the commands say under which name a file is written.
Inno Setup: a place table in a resource, then a packed header; its checksums are compared and the target paths in it are listed.
"""
from __future__ import annotations

import bz2
import hashlib
import lzma
import re
import struct
import zlib

MAX_OUT = 256 << 20
MAX_LOCKED = MAX_OUT                                                     # rx-27: was 64 MiB; ARC4 works byte by byte (about 4 MiB a second)
MAX_FILES = 20000
SHELL = {0x26: "$PROGRAMFILES", 0x2B: "$COMMONFILES", 0x1A: "$APPDATA", 0x1C: "$LOCALAPPDATA", 0x02: "$SMPROGRAMS", 0x10: "$DESKTOP", 0x24: "$WINDIR", 0x25: "$SYSDIR",
         0x07: "$SMSTARTUP", 0x0B: "$STARTMENU", 0x05: "$DOCUMENTS", 0x28: "$PROFILE"}
VARIABLES = {20: "$CMDLINE", 21: "$INSTDIR", 22: "$OUTDIR", 23: "$EXEDIR", 24: "$LANGUAGE", 25: "$TEMP", 26: "$PLUGINSDIR", 27: "$EXEPATH", 28: "$EXEFILE", 29: "$HWNDPARENT", 30: "$_CLICK", 31: "$_OUTDIR"}


# --- NSIS ---
class _Bzip:
    """NSIS keeps bzip2 blocks without their usual marks and checksums, so the module of Python cannot read them."""

    def __init__(self, data: bytes):
        self.data, self.pos, self.end = data, 0, len(data) * 8

    def bits(self, n: int) -> int:
        at, stop = self.pos >> 3, self.pos + n
        if stop > self.end + 64:
            raise ValueError("the packed data are cut short")
        last = (stop + 7) >> 3
        self.pos = stop
        return int.from_bytes(self.data[at:last].ljust(last - at, b"\0"), "big") >> (last << 3) - stop & (1 << n) - 1

    def block(self) -> bytes | None:
        head = self.bits(8)
        if head != 0x31:
            if head == 0x17:
                return None
            raise ValueError("the packed data are damaged")
        origin, used = self.bits(24), self.bits(16)
        symbols = [16 * i + j for i in range(16) if used >> 15 - i & 1 for row in (self.bits(16),) for j in range(16) if row >> 15 - j & 1]
        groups, selectors = self.bits(3), self.bits(15)
        if not symbols or not 2 <= groups <= 6 or not selectors:
            raise ValueError("the packed data are damaged")
        order, chosen = list(range(groups)), []
        for _ in range(selectors):
            n = 0
            while self.bits(1):
                n += 1
                if n >= groups:
                    raise ValueError("the packed data are damaged")
            order.insert(0, order.pop(n))
            chosen.append(order[0])
        tables = []
        for _ in range(groups):
            size, lengths = self.bits(5), []
            for _ in range(len(symbols) + 2):
                while self.bits(1):
                    size += -1 if self.bits(1) else 1
                if not 1 <= size <= 20:
                    raise ValueError("the packed data are damaged")
                lengths.append(size)
            table, code = {}, 0
            for n in range(1, 21):
                for s, have in enumerate(lengths):
                    if have == n:
                        table[n, code] = s
                        code += 1
                code <<= 1
            tables.append((min(lengths), table))
        out, run, weight, stop = bytearray(), 0, 1, len(symbols) + 1
        for which in chosen:
            low, table = tables[which]
            for _ in range(50):
                n, code = low, self.bits(low)
                while (s := table.get((n, code))) is None:
                    n, code = n + 1, code << 1 | self.bits(1)
                    if n > 20:
                        raise ValueError("the packed data are damaged")
                if s < 2:
                    run += weight << s
                    weight <<= 1
                    continue
                if run:
                    if run > 900000:
                        raise ValueError("the packed data are damaged")
                    out += bytes([symbols[0]]) * run
                    run, weight = 0, 1
                if s == stop:
                    break
                symbols.insert(0, symbols.pop(s - 1))
                out.append(symbols[0])
                if len(out) > 900000:
                    raise ValueError("the packed data are damaged")
            else:
                continue
            break
        if origin >= len(out):
            raise ValueError("the packed data are damaged")
        first, at = [0] * 256, 0                                    # undo the sorting of the block
        for value in range(256):
            first[value] = at
            at += out.count(value)
        after = [0] * len(out)
        for i, value in enumerate(out):
            after[first[value]] = i
            first[value] += 1
        row, at = bytearray(), after[origin]
        for _ in range(len(out)):
            row.append(out[at])
            at = after[at]
        plain, i = bytearray(), 0                                   # four equal bytes are followed by a count
        while i < len(row):
            plain.append(row[i])
            i += 1
            if len(plain) >= 4 and i < len(row) and self._same(row, i):
                plain += plain[-1:] * row[i]
                i += 1
                self.mark = i
        return bytes(plain)

    mark = 0

    def _same(self, row: bytearray, i: int) -> bool:
        return i - self.mark >= 4 and row[i - 1] == row[i - 2] == row[i - 3] == row[i - 4]

    def all(self, limit: int) -> bytes:
        out = bytearray()
        while len(out) <= limit:
            self.mark = 0
            block = self.block()
            if block is None:
                break
            out += block
        return bytes(out)


def _unpack(raw: bytes, limit: int) -> tuple:
    """(data, method). The method is not written anywhere; it is known by how the data begin."""
    try:
        if raw[:1] == b"\x31" and raw[1:2] < b"\x0e":
            return _Bzip(raw).all(limit), "bzip2"
        skip = 1 if raw[0] < 2 and raw[1] == 0x5D else 0             # 1: the x86 filter was used
        if raw[skip] == 0x5D and raw[skip + 1:skip + 3] == b"\0\0":
            if skip and raw[0]:
                raise ValueError("LZMA with a filter is not read")
            window, = struct.unpack_from("<I", raw, skip + 1)
            make = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": max(4096, min(window, limit, MAX_OUT))}])
            out, p = bytearray(), skip + 5
            try:                                                     # an end mark and a checksum may follow; they end in an error
                while p < len(raw) and len(out) < limit and not make.eof:
                    out += make.decompress(raw[p:p + 4096], limit - len(out))
                    p += 4096
            except lzma.LZMAError:
                if not out:
                    raise
            return bytes(out), "LZMA"
        make = zlib.decompressobj(-15)
        out = make.decompress(raw, limit)
        if not make.eof and len(out) < limit:
            raise ValueError("the packed data are cut short")
        return out, "deflate"
    except (zlib.error, lzma.LZMAError, IndexError) as exc:
        raise ValueError("the packed data are damaged") from exc


def _nsis_text(strings: bytes, at: int, wide: bool) -> str:
    out, unit = [], 2 if wide else 1
    p = at * unit
    for _ in range(2048):
        c = int.from_bytes(strings[p:p + unit], "little")
        p += unit
        if not c:
            break
        if c > 4:
            out.append(chr(c) if wide else bytes([c]).decode("cp1252", "replace"))
            continue
        low, high = (strings[p] if p < len(strings) else 0), (strings[p + 1] if p + 1 < len(strings) else 0)
        p += 2
        if c == 4:
            out.append(chr(low | high << 8) if wide else bytes([low]).decode("cp1252", "replace"))
            p -= 0 if wide else 1
        elif c == 3:
            n = low & 0x7F | (high & 0x7F) << 7
            out.append(VARIABLES.get(n, f"${n}" if n < 10 else f"$R{n - 10}" if n < 20 else f"$_{n}_"))
        elif c == 2:
            place = next((x for x in (low, high) if x in SHELL), None) if not low & 0x80 else None
            out.append(SHELL.get(place, "$PROGRAMFILES" if low & 0x80 else f"$SHELL{low}"))
        else:
            out.append("$(text of the language)")
    return "".join(out)


def nsis(data: bytes, at: int) -> dict:
    """at: where the first header stands."""
    res = {"kind": "NSIS", "opened": False, "entries": [], "members": [], "modules": [], "notes": [], "about": f"its header stands at byte {at}", "library": ""}
    size, total = struct.unpack_from("<II", data, at + 20)
    raw = bytes(data[at + 28:at + total])
    try:
        if size > 64 << 20 or total > MAX_OUT:
            raise ValueError("it is larger than the limit")
        first, = struct.unpack_from("<I", raw, 0)
        solid = raw[:3] == b"\x5d\0\0" or not (first & 0x80000000 and 4 + (first & 0x7FFFFFFF) < len(raw) or first == size)
        if solid:
            body, method = _unpack(raw, MAX_OUT)
            if struct.unpack_from("<I", body, 0)[0] != size:
                raise ValueError("its header does not unpack to the stated size")
            head, rest = body[4:4 + size], body[4 + size:]
        else:
            part = raw[4:4 + (first & 0x7FFFFFFF)]
            head, method = _unpack(part, size) if first & 0x80000000 else (part, "no packing")
            rest = raw[4 + (first & 0x7FFFFFFF):]
        if len(head) != size:
            raise ValueError("its header does not unpack to the stated size")
        blocks = [struct.unpack_from("<II", head, 4 + 8 * i) for i in range(8)]
        if not blocks[0][0] and blocks[1][0] or blocks[0][1] > size:         # 64-bit installers use places of 8 bytes
            blocks = [struct.unpack_from("<QI", head, 4 + 12 * i) for i in range(8)]
        (start, count), strings = blocks[2], head[blocks[3][0]:blocks[4][0]]
        if not 0 < start < size or start + 28 * count > size or not strings:
            raise ValueError("its table of commands is not where it should be")
        wide, folder, where, seen, made = strings[:2] == b"\0\0", "", "$INSTDIR", set(), {}
        for i in range(min(count, 200000)):
            op, *args = struct.unpack_from("<7I", head, start + 28 * i)
            if op == 11 and args[1]:
                where = _nsis_text(strings, args[0], wide)
            elif op == 20 and len(res["entries"]) < MAX_FILES:
                name = _nsis_text(strings, args[1], wide)
                name = name if name.startswith("$") or name[1:2] == ":" else f"{where}\\{name}"
                place = args[2]
                entry = {"name": name.replace("\\", "/"), "kind": "file", "size": 0}
                if (name, place) in seen:
                    continue
                seen.add((name, place))
                length = struct.unpack_from("<I", rest, place)[0] if place + 4 <= len(rest) else 0
                blob, why = rest[place + 4:place + 4 + (length & 0x7FFFFFFF)], None
                if len(blob) != length & 0x7FFFFFFF:
                    why = "the packed data are cut short"
                elif length & 0x80000000:
                    try:
                        blob, _ = made.get(place) or _unpack(blob, 64 << 20)
                        made[place] = blob, ""
                    except ValueError as exc:
                        why = str(exc)
                if why:
                    res["notes"].append(f"not opened: {entry['name']} ({why})")
                else:
                    entry["size"] = len(blob)
                    res["members"].append((entry["name"], blob))
                res["entries"].append(entry)
        res["opened"] = True
        res["about"] += f"; {method}, {'one packed stream' if solid else 'every file packed by itself'}, {'Unicode' if wide else 'ANSI'}, {count} commands"
    except (ValueError, struct.error, IndexError, OverflowError) as exc:
        res["notes"].append(f"not opened: {exc if type(exc) is ValueError else 'its header is damaged'}")
    return res


# --- Inno Setup ---
def _inno_start(data: bytes, at: int) -> tuple | None:
    """Before 5.1.5: the first bytes of the program name the place of the table. (header, packed files, does its checksum fit; None: it has none)"""
    kind = data[at + 6:at + 8]
    fields = {b"02": 6, b"04": 5, b"05": 5, b"06": 5, b"07": 4}.get(kind)
    if data[at:at + 6] != b"rDlPtS" or fields is None or at + 12 + 4 * (fields + 2) > len(data):
        return None
    head, files = struct.unpack_from("<II", data, at + 12 + 4 * fields)
    size = 12 + 4 * (fields + 2)
    return head, files, zlib.crc32(data[at:at + size]) == struct.unpack_from("<I", data, at + size)[0] if kind in (b"06", b"07") else None


def _inno_sized(data: bytes, at: int) -> tuple | None:
    """The start of a header block at this place: (where its content begins, its length in the file, is it packed)."""
    if at < 0 or at + 13 > len(data):
        return None
    check, = struct.unpack_from("<I", data, at)
    for form, n in (("<IB", 5), ("<QB", 9), ("<II", 8)):
        size, packed = struct.unpack_from(form, data, at + 4)
        if n == 8:                                                        # before 4.0.9: the length without checksums, then the unpacked length
            size, packed = (packed, 0) if size == 0xFFFFFFFF else (size, 1)
            size += (size + 4095) // 4096 * 4
        if packed < 2 and 0 < size < 64 << 20 and zlib.crc32(data[at + 4:at + 4 + n]) == check:
            return at + 4 + n, size, packed
    return None


def inno(data: bytes, slices: dict | None = None, secrets=None) -> dict | None:
    """slices: {number of the .bin file, from 0: its bytes}, when the packed files stand in files of their own.
    secrets: passwords that were given (locked.Secrets), for installers with their own password (rx-20, Inno Setup before 6)."""
    old = _inno_start(data, struct.unpack_from("<I", data, 0x34)[0]) if data[0x30:0x34] == b"Inno" and len(data) > 0x38 else None
    at = struct.unpack_from("<I", data, 0x34)[0] if old else data.find(b"rDlPtS")
    if at < 0 or not old and at + 64 > len(data):
        return None
    revision, = struct.unpack_from("<I", data, at + 12)
    if old:
        head, files, good = old
    elif revision == 1:
        _, _, _, _, head, files, check = struct.unpack_from("<7I", data, at + 16)
        good = zlib.crc32(data[at:at + 40]) == check
    elif revision == 2:
        head, files = struct.unpack_from("<QQ", data, at + 40)
        good = zlib.crc32(data[at:at + 60]) == struct.unpack_from("<I", data, at + 60)[0]
    else:
        return None
    label = bytes(data[head:head + 64]).split(b"\0")[0].decode("latin-1")
    res = {"kind": "Inno Setup", "opened": False, "entries": [], "members": [], "modules": [], "library": "", "notes": [],
           "about": f"its place table stands at byte {at}" + ("" if good else " (this version gives it no checksum)" if good is None else " (its checksum does not fit)") + f"; header at byte {head}: {label}"}
    text, after = None, 0
    for skip in range(64, 256):                                       # newer versions put a short encryption header in front
        block = _inno_sized(data, head + skip)
        if block:
            text, after = _inno_block(data, *block, res), block[0] + block[1]
            break
    if text is None:
        res["notes"].append("its header block was not found: the version is not known to this reader, or it is encrypted")
        return res
    res["opened"] = bool(text)
    paths, starts = {}, []
    for mark, unit, codec in ((b"{\0", 2, "utf-16-le"), (b"{", 1, "cp1252")):
        p = text.find(mark, 4)
        while p >= 0:
            size, = struct.unpack_from("<I", text, p - 4)             # every text has its length in front
            if 4 * unit <= size <= 520 * unit and not size % unit and p + size <= len(text):
                if unit == 2 and p + 2 * size <= len(text) and text[p:p + 2 * size].decode(codec, "replace").isprintable():
                    size *= 2                                         # texts of the script count letters, not bytes
                name = text[p:p + size].decode(codec, "replace")
                if re.match(r"\{[a-z0-9]+\}\\", name) and name.isprintable():
                    paths.setdefault(name)
                    starts.append(p - 4)
            p = text.find(mark, p + 1)
        if paths:
            break
    res["entries"] = [{"name": x, "kind": "path in the header", "size": 0} for x in list(paths)[:MAX_FILES]]
    try:
        why = _inno_files(data, files, after, text, starts, res, slices or {}, secrets)
    except (ValueError, struct.error, IndexError, lzma.LZMAError, zlib.error, OSError, EOFError) as exc:
        why = str(exc) if type(exc) is ValueError else "their description is damaged or not understood"
    res["notes"].append((f"the packed files themselves were not opened: {why}; the list" if why else "the other paths of the list are not packed files: the list")
                        + " holds every path in the header, not only files that are written")
    return res


def _inno_places(table: bytes) -> list:
    """The second block: one row of fixed length per packed file. Its length differs between versions, so every length is tried and has to fit for all rows."""
    # the check value: 32 SHA-256, 20 SHA-1, 16 MD5 (before 5.3.9), 4 CRC-32 (before 4.2.0) or Adler-32 (before 4.0.1)
    # rx-27: 6.4 keeps the 32-bit start with SHA-256 and one byte of flags less (85, 84); 6.7.4 (checked) has the 64-bit start (89)
    for size, form, check in ((90, "<iiqqqq", 32), (89, "<iiqqqq", 32), (86, "<iiIqqq", 32), (87, "<iiIqqq", 32), (85, "<iiIqqq", 32), (84, "<iiIqqq", 32),
                              (74, "<iiIqqq", 20), (75, "<iiIqqq", 20),
                              (70, "<iiIqqq", 16), (69, "<iiIqqq", 16), (58, "<iiIqqq", 4), (57, "<iiIqqq", 4), (50, "<iiI0qqq", 4), (49, "<iiI0qqq", 4),
                              (42, "<iiI0qII", 4), (41, "<iiI0qII", 4)):
        if len(table) % size:
            continue
        rows, place, less = [], struct.calcsize(form), size < 43
        for at in range(0, len(table), size):
            first, last, start, *inner, full, packed = struct.unpack_from(form, table, at)
            first, last, inner = first - less, last - less, inner[0] if inner else 0
            if not 0 <= first <= last < 1000 or start < 0 or inner < 0 or not 0 <= full < 1 << 40 or not 0 <= packed < 1 << 40:
                break
            flags = int.from_bytes(table[at + place + check + 16:at + size], "little")
            rows.append({"slices": (first, last), "start": start, "at": inner, "size": full, "packed": packed, "check": table[at + place:at + place + check], "flags": flags})
        if len(rows) * size == len(table):
            return rows
    return []


def _inno_names(text: bytes, starts: list, count: int) -> dict:
    """{number of the packed file: its target path}. Behind the target stand more texts, two versions of Windows, then the number."""
    def number(at: int, texts: int, gap: int):
        for _ in range(texts):
            size, = struct.unpack_from("<I", text, at)
            if size > 1 << 20 or at + 4 + size > len(text):
                return None
            at += 4 + size
        if gap:                                                         # newer versions: names of allowed keys, a SHA-256 value, a kind
            size, = struct.unpack_from("<I", text, at)
            at += 4 + size + gap
            if size > 1 << 20:
                return None
        value, = struct.unpack_from("<i", text, at + 20)
        return value if 0 <= value < count else None
    best = {}
    for texts in range(3, 16):
        for gap in (0, 33):
            found = {}
            for at in starts:
                try:
                    if (n := number(at, texts, gap)) is not None and struct.unpack_from("<I", text, at - 4)[0] == 0:
                        size, = struct.unpack_from("<I", text, at)
                        found.setdefault(n, (at, size))
                except struct.error:
                    continue
            if len(found) > len(best):
                best = found
    return best


def _inno_older(data: bytes) -> bytes:
    """The same before 5.2.0: every E8 or E9, the whole file as one row, all four bytes."""
    out, i = bytearray(data), 0
    while i + 4 < len(out):
        if out[i] & 0xFE == 0xE8:
            out[i + 1:i + 5] = (int.from_bytes(out[i + 1:i + 5], "little") - i - 5 & 0xFFFFFFFF).to_bytes(4, "little")
            i += 4
        i += 1
    return bytes(out)


def _inno_calls(data: bytes, flip: bool = True) -> bytes:
    """Undo the change of call addresses in programs (blocks of 64 KiB). flip: since 5.3.9."""
    out = bytearray(data)
    for block in range(0, len(out), 65536):
        stop, i = min(block + 65536, len(out)) - 4, block
        while i < stop:
            if out[i] & 0xFE != 0xE8:
                i += 1
                continue
            i += 1
            if out[i + 3] in (0, 255):
                value = int.from_bytes(out[i:i + 3], "little") - (i + 4) & 0xFFFFFF
                if flip and value & 0x800000:
                    out[i + 3] ^= 255
                out[i:i + 3] = value.to_bytes(3, "little")
            i += 4
    return bytes(out)


def _arc4(key: bytes, data: bytes, skip: int = 1000) -> bytes:
    """ARC4 after its first `skip` bytes, as Inno Setup's ISCrypt.dll uses it."""
    s, j = list(range(256)), 0
    for i in range(256):
        j = j + s[i] + key[i % len(key)] & 255
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray(len(data))
    for n in range(skip + len(data)):
        i = i + 1 & 255
        j = j + s[i] & 255
        s[i], s[j] = s[j], s[i]
        if n >= skip:
            out[n - skip] = s[s[i] + s[j] & 255]
    step = 1 << 20                                                        # rx-27: in slices, so a large chunk needs no huge number
    return b"".join((int.from_bytes(out[k:k + step], "big") ^ int.from_bytes(data[k:k + step], "big")).to_bytes(len(data[k:k + step]), "big")
                    for k in range(0, len(data), step))


def _inno_begins(head: bytes) -> bool:
    """Does a decrypted chunk begin the way one of Inno Setup's packing methods does?"""
    if len(head) < 5:
        return False
    if head[:3] == b"BZh" or head[0] == 0x78 and not (head[0] << 8 | head[1]) % 31 or head[0] <= 40:
        return True
    window = int.from_bytes(head[1:5], "little")
    return head[0] < 225 and 4096 <= window <= 1 << 30 and (window & window - 1 == 0 or window & window - 1 == window >> 1)


def _inno_keys(secrets):
    """(password, its bytes, hash): Unicode installers take the password as UTF-16, older ones as Windows letters; 5.3.9 and later SHA-1, before MD5."""
    from .locked import _bytes
    for password in secrets:
        for word in dict.fromkeys([password.encode("utf-16-le"), *_bytes(password)]):
            for make in (hashlib.sha1, hashlib.md5):
                yield password, word, make


def _inno_unlock(raw: bytes, secrets, known: list) -> list:
    """An encrypted chunk: 8 bytes of salt, then ARC4 with the key hash(salt + password). [(plain chunk, key)] for every key whose first bytes fit."""
    salt, body = raw[:8], raw[8:]
    if len(body) > MAX_LOCKED:
        raise ValueError(f"encrypted, and larger than the limit of {MAX_LOCKED >> 20} MiB for it")
    keys = list(_inno_keys(secrets))
    keys.sort(key=lambda k: k[1:] != known[0][1:] if known else False)
    out = []
    for key in keys:
        code = key[2](salt + key[1]).digest()
        if _inno_begins(_arc4(code, body[:16])):
            out.append((_inno_chunk(_arc4(code, body), MAX_OUT), key))
            if known and key[1:] == known[0][1:]:
                break
    return out


def _inno_files(data: bytes, base: int, after: int, text: bytes, starts: list, res: dict, slices: dict, secrets=None) -> str | None:
    """Opens the packed files; each one counts only when its own check value fits. Returns why not, or None."""
    block = _inno_sized(data, after)
    table = _inno_block(data, *block, res) if block else None
    rows = _inno_places(table or b"")
    if not rows:
        return "the table of their places is not known to this reader"
    if not base and not slices:
        return "they stand in files of their own next to the program (.bin files); add these to the case as evidence too"
    pieces = {0: data} if base else slices
    names, chunks, made, bad, seen = _inno_names(text, starts, len(rows)), {}, 0, 0, 0
    why, known, locked = "", [], 0
    for n, row in enumerate(rows):
        start, (number, last) = (base or 0) + row["start"], row["slices"]
        missing = [i for i in range(number, last + 1) if i not in pieces]
        if missing:
            why = "they are in .bin files that are not in this case: number " + ", ".join(str(i + 1) for i in missing[:5])
            continue
        if pieces[number][start:start + 4] != b"zlb\x1a":
            why = "their start is not where it should be"
            continue
        start = number, start
        if start not in chunks:
            if seen > MAX_OUT:
                why = "they are larger than the limit"
                continue
            raw = bytes(pieces[number][start[1] + 4:start[1] + 4 + row["packed"] + 8])   # 8 more: the salt of an encrypted chunk is not counted
            for i in range(number + 1, last + 1):                         # it goes on in the next .bin file, behind that file's own start
                raw += pieces[i][12:12 + row["packed"] + 8 - len(raw)]
            chunks = {start: [(_inno_chunk(raw[:row["packed"]], MAX_OUT), None)]}   # one at a time: they can be large
            seen += len(chunks[start][0][0])
            if secrets:                                                   # rx-20: a chunk encrypted with the installer's own password
                try:
                    chunks[start] += _inno_unlock(raw, secrets, known)
                except ValueError as exc:
                    why = str(exc)
        tries = [(chunk[row["at"]:row["at"] + row["size"]], key) for chunk, key in chunks[start]]
        for blob, key, way in ((b, k, w) for b, k in tries for w in
                               ((bytes,) if b"\xe8" not in b and b"\xe9" not in b else (bytes, _inno_calls, lambda b: _inno_calls(b, False), _inno_older))):
            one = way(blob)
            if len(one) == row["size"] and _inno_fits(one, row["check"]):
                if key:
                    known[:] = [key]
                    locked += 1
                at, size = names.get(n, (0, 0))
                raw = text[at + 4:at + 4 + size]
                name = raw.decode("utf-16-le" if b"\0" in raw[1:2] else "cp1252", "replace") if size else f"(packed file {n}, no path found)"
                res["members"].append((name.replace("\\", "/"), one))
                made += 1
                break
        else:
            bad += 1
    if locked:
        secrets.opened += 1
        res["about"] += f"; {locked} packed file(s) were encrypted with the installer's own password and opened with a password that was given"
    elif secrets and not made:
        why = why or "they are encrypted, and no password that was given opens them (or the version is not read)"
    if made:
        res["about"] += f"; {made} of {len(rows)} packed files opened, each with a fitting check value"
        have = {name: len(blob) for name, blob in res["members"]}
        res["entries"] = [{"name": k, "kind": "file", "size": v} for k, v in have.items()] + [e for e in res["entries"] if e["name"].replace("\\", "/") not in have]
    return None if made == len(rows) else f"{len(rows) - made} of {len(rows)} " + (why or ("their check value does not fit" if bad else "unknown"))


def _inno_fits(blob: bytes, check: bytes) -> bool:
    if len(check) == 4:
        return int.from_bytes(check, "little") in (zlib.crc32(blob), zlib.adler32(blob))
    return {16: hashlib.md5, 20: hashlib.sha1, 32: hashlib.sha256}[len(check)](blob).digest() == check


def _inno_chunk(raw: bytes, limit: int) -> bytes:
    """LZMA2, LZMA, zlib, bzip2 or not packed; the check value of every file decides whether the guess was right."""
    if raw[:1] and raw[0] <= 40:
        try:
            window = 0xFFFFFFFF if raw[0] == 40 else (2 | raw[0] & 1) << raw[0] // 2 + 11
            return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": min(window, limit)}]).decompress(raw[1:], limit)
        except lzma.LZMAError:
            pass
    if raw[:3] == b"BZh":
        return bz2.BZ2Decompressor().decompress(raw, limit)
    if raw[:1] == b"\x78" and not (raw[0] << 8 | raw[1]) % 31:
        return zlib.decompressobj().decompress(raw, limit)
    if len(raw) > 5 and raw[0] < 225:
        settings, window = struct.unpack_from("<BI", raw, 0)
        try:
            return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA1, "lc": settings % 9, "lp": settings // 9 % 5, "pb": settings // 45,
                                                                    "dict_size": max(4096, min(window, limit))}]).decompress(raw[5:], limit)
        except (lzma.LZMAError, ValueError):
            pass
    return raw


def _inno_block(data: bytes, p: int, size: int, packed: int, res: dict) -> bytes:
    raw, stop = bytearray(), p + size
    while p < stop:
        part = data[p + 4:min(p + 4100, stop)]
        if len(part) < 1 or zlib.crc32(part) != struct.unpack_from("<I", data, p)[0]:
            res["notes"].append("the checksum of its header does not fit")
            return b""
        raw += part
        p += 4 + len(part)
    if not packed:
        return bytes(raw)
    try:
        settings, window = struct.unpack_from("<BI", raw, 0)
        make = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA1, "lc": settings % 9, "lp": settings // 9 % 5, "pb": settings // 45,
                                                               "dict_size": max(4096, min(window, MAX_OUT))}])
        return make.decompress(bytes(raw[5:]), MAX_OUT)
    except (lzma.LZMAError, struct.error, ValueError):
        try:
            return zlib.decompressobj().decompress(bytes(raw), MAX_OUT)
        except zlib.error:
            res["notes"].append("the packed header is damaged or packed in a way that is not known")
            return b""


# --- WiX bundle ---
def burn(data: bytes, parsed: dict) -> dict | None:
    """The section .wixburn: magic, version, id of the bundle, then the sizes of the attached cabinets."""
    s = next((s for s in parsed.get("sections", []) if s["name"] == ".wixburn"), None)
    if s is None:
        return None
    res = {"kind": "WiX bundle", "opened": False, "entries": [], "members": [], "modules": [], "notes": [], "about": "it has the section .wixburn", "library": ""}
    p = s["raw_offset"]
    magic, version, guid, stub, _, sign_at, sign_size, form, count = struct.unpack_from("<II16sIIIIII", data, p) if p + 48 <= len(data) else (0,) * 9
    if magic != 0x00F14300 or version not in (2, 3):
        res["notes"].append("the content of that section is not the known kind")
        return res
    g = struct.unpack("<IHH", guid[:8])
    res["about"] += f" (version {version}, bundle id {g[0]:08x}-{g[1]:04x}-{g[2]:04x}-{guid[8:10].hex()}-{guid[10:].hex()})"
    at = stub
    for i in range(min(count, 100)):
        if p + 52 + 4 * i > len(data):
            break
        size, = struct.unpack_from("<I", data, p + 48 + 4 * i)
        if i and sign_at and at <= sign_at:                          # the signature of the first part stands between the cabinets
            at = sign_at + sign_size
        name = "cabinet of the installer window" if not i else f"attached cabinet {i}"
        blob = bytes(data[at:at + size]) if size <= MAX_OUT else b""
        res["entries"].append({"name": name, "kind": "cabinet", "size": size})
        if blob[:4] == b"MSCF" and len(blob) == size:
            res["members"].append((name, blob))
        else:
            res["notes"].append(f"not opened: {name} (no cabinet stands at byte {at})")
        at += size
    res["opened"] = bool(res["members"])
    return res


# --- MSI ---
LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"


def msi_name(name: str) -> tuple:
    """Names of streams in an MSI are written with two letters in one sign. (name, is it a table)"""
    out, table = [], False
    for c in map(ord, name):
        if c == 0x4840:
            table = True
        elif 0x3800 <= c < 0x4800:
            out += LETTERS[c - 0x3800 & 63], LETTERS[c - 0x3800 >> 6]
        elif 0x4800 <= c < 0x4840:
            out.append(LETTERS[c - 0x4800])
        else:
            out.append(chr(c))
    return "".join(out), table


class Msi:
    def __init__(self, streams: dict):
        """streams: {decoded table name: bytes}"""
        pool, data = streams["_StringPool"], streams["_StringData"]
        page, flags = struct.unpack_from("<HH", pool, 0)
        codec = {0: "cp1252", 65001: "utf-8"}.get(page, f"cp{page}")
        try:
            "".encode(codec)
        except LookupError:
            codec = "latin-1"
        self.streams, self.wide, self.texts, p, at = streams, bool(flags & 0x8000), [""], 4, 0
        while p + 4 <= len(pool):
            size, uses = struct.unpack_from("<HH", pool, p)
            p += 4
            if not size and uses:                                     # a long text: the real length follows
                size = uses << 16 | struct.unpack_from("<H", pool, p)[0]
                size = (uses << 16) + struct.unpack_from("<I", pool, p)[0] % 65536 if size > len(data) else size
                p += 4
            self.texts.append(data[at:at + size].decode(codec, "replace"))
            at += size
        self.columns = {}
        for table, number, name, kind in self._rows("_Columns", [("Table", 0x800), ("Number", 2), ("Name", 0x800), ("Type", 2)]):
            self.columns.setdefault(table, []).append((number, name, kind))

    def _rows(self, table: str, columns: list) -> list:
        raw = self.streams.get(table, b"")
        widths = [(3 if self.wide else 2) if kind & 0x800 else 4 if kind & 0xFF == 4 else 2 for _, kind in columns]
        count = min(len(raw) // sum(widths), 200000) if widths else 0
        out, at = [], 0
        for (_, kind), width in zip(columns, widths):
            values = [int.from_bytes(raw[at + i * width:at + (i + 1) * width], "little") for i in range(count)]
            at += width * (len(raw) // sum(widths))
            if kind & 0x800:
                out.append([self.texts[v] if v < len(self.texts) else "" for v in values])
            else:
                out.append([v - (1 << 8 * width - 1) if v else None for v in values])
        return list(zip(*out))

    def table(self, name: str) -> list:
        columns = [(n, k & 0xFFFF) for _, n, k in sorted(self.columns.get(name, []), key=lambda c: c[0] or 0)]
        return [dict(zip([n for n, _ in columns], row)) for row in self._rows(name, columns)]


def msi(doc) -> dict | None:
    """Files, commands and cabinets of an MSI; doc: an opened OLE file."""
    streams, others = {}, []
    for e in doc.entries:
        if e["is_storage"] or "/" in e["path"]:
            continue
        name, table = msi_name(e["path"])
        if table:
            streams[name] = doc.stream(e)
        else:
            others.append((name, e))
    if "_StringPool" not in streams or "_StringData" not in streams:
        return None
    book = Msi(streams)
    parents = {d["Directory"]: d for d in book.table("Directory")}

    def folder(key, depth=0):
        d = parents.get(key)
        if d is None or depth > 40 or d["Directory_Parent"] in ("", key):
            return []
        own = (d["DefaultDir"] or "").split(":")[0].split("|")[-1]
        return folder(d["Directory_Parent"], depth + 1) + ([key if key.endswith("Folder") else own] if own != "." or key.endswith("Folder") else [])
    homes = {c["Component"]: c["Directory_"] for c in book.table("Component")}
    files = [{"name": "/".join([*folder(homes.get(f["Component_"])), f["FileName"].split("|")[-1]]), "size": f["FileSize"], "key": f["File"]} for f in book.table("File")]
    actions = [{"name": a["Action"], "type": a["Type"], "source": a["Source"], "target": a["Target"]} for a in book.table("CustomAction")]
    properties = {p["Property"]: p["Value"] for p in book.table("Property")}
    members = []
    for name, e in others:
        if e["size"] <= MAX_OUT:
            blob = doc.stream(e)
            if blob[:4] == b"MSCF" or blob[:2] == b"MZ":
                members.append((name, blob))
    return {"files": files, "actions": actions, "properties": properties, "members": members, "tables": sorted(streams)}
