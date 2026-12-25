"""OLE files ("compound files": old Word, Excel, PowerPoint, Outlook messages, Windows Installer packages).

Analogy: a small disk in one file, with folders ("storages") and files ("streams"), cut into sectors that are chained by a
table. The reader follows every chain only once, so a damaged chain that goes in a circle ends with a reason.
"""
from __future__ import annotations

import struct
from array import array
import sys

MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
END, FREE, MAX_REGULAR = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFA
MAX_STREAMS = 20000


class NotRead(ValueError):
    pass


def _numbers(raw: bytes) -> array:
    a = array("I")
    a.frombytes(raw[:len(raw) // 4 * 4])
    if sys.byteorder == "big":
        a.byteswap()
    return a


class Ole:
    """.entries: [{"path", "size", "is_storage", ...}]; .stream(entry) gives the bytes. Raises NotRead."""

    def __init__(self, data: bytes):
        if data[:8] != MAGIC or len(data) < 512:
            raise NotRead("not an OLE file")
        self.data, self.notes = data, []
        major, order, shift, mini_shift = struct.unpack_from("<HHHH", data, 26)
        if order != 0xFFFE or (major, shift) not in ((3, 9), (4, 12)) or mini_shift != 6:
            raise NotRead("the OLE header is damaged")
        self.sector = 1 << shift
        n_fat, dir_start, _sig, self.cutoff, mini_start, _n_mini, difat, n_difat = struct.unpack_from("<IIIIIIII", data, 44)
        if n_fat * self.sector > len(data) + self.sector:
            raise NotRead("the sector table is larger than the file")
        where = [x for x in struct.unpack_from("<109I", data, 76) if x <= MAX_REGULAR]
        seen = set()
        while difat <= MAX_REGULAR and len(seen) <= n_difat:
            if difat in seen:
                raise NotRead("the sector table goes in a circle")
            seen.add(difat)
            part = _numbers(self._sector(difat))
            where += [x for x in part[:-1] if x <= MAX_REGULAR]
            difat = part[-1]
        self.fat = _numbers(b"".join(self._sector(x) for x in where[:n_fat]))
        self.mini_fat = _numbers(self._chain(mini_start)) if mini_start <= MAX_REGULAR else array("I")
        self._directory(self._chain(dir_start))

    def _sector(self, n: int) -> bytes:
        at = (n + 1) * self.sector
        if at >= len(self.data):
            raise NotRead("a sector lies outside the file (the file is cut short or damaged)")
        return self.data[at:at + self.sector]

    def _chain(self, start: int, size: int | None = None) -> bytes:
        out, n, seen, need = [], start, 0, None if size is None else -(-size // self.sector)
        while n <= MAX_REGULAR and (need is None or len(out) < need):
            if n >= len(self.fat) or seen > len(self.fat):
                raise NotRead("a chain of sectors is damaged")
            out.append(self._sector(n))
            n, seen = self.fat[n], seen + 1
        return b"".join(out)

    def _directory(self, raw: bytes):
        self.entries, rows = [], []
        for at in range(0, len(raw) - 127, 128):
            nlen, kind = struct.unpack_from("<HB", raw, at + 64)
            left, right, child = struct.unpack_from("<III", raw, at + 68)
            start, size = struct.unpack_from("<IQ", raw, at + 116)
            if self.sector == 512:
                size &= 0xFFFFFFFF
            rows.append((raw[at:at + max(0, min(nlen, 64) - 2)].decode("utf-16-le", "replace"), kind, left, right, child, start, size,
                         raw[at + 80:at + 96]))
            if len(rows) > MAX_STREAMS:
                raise NotRead("too many entries")
        if not rows or rows[0][1] != 5:
            raise NotRead("the directory has no root entry")
        self.mini = self._chain(rows[0][5], rows[0][6]) if rows[0][5] <= MAX_REGULAR and rows[0][6] else b""
        self.clsid = rows[0][7]
        todo, seen = [(rows[0][4], "")], set()
        while todo:
            n, folder = todo.pop()
            if n >= len(rows) or n in seen:
                continue
            seen.add(n)
            name, kind, left, right, child, start, size, _ = rows[n]
            todo += [(left, folder), (right, folder)]
            path = f"{folder}/{name}" if folder else name
            if kind in (1, 2):
                self.entries.append({"path": path, "size": size if kind == 2 else 0, "is_storage": kind == 1, "start": start})
            if kind == 1:
                todo.append((child, path))
        hidden = sum(1 for i, r in enumerate(rows) if r[1] in (1, 2) and i not in seen)
        if hidden:
            self.notes.append(f"{hidden} directory entries are not reachable from the root")

    def stream(self, entry: dict) -> bytes:
        size = entry["size"]
        if size > len(self.data):
            raise NotRead("a stream is larger than the file")
        if size >= self.cutoff:
            out = self._chain(entry["start"], size)
        else:
            parts, n, steps = [], entry["start"], 0
            while n <= MAX_REGULAR and len(parts) * 64 < size:
                if n >= len(self.mini_fat) or steps > len(self.mini_fat):
                    raise NotRead("a chain of small sectors is damaged")
                parts.append(self.mini[n * 64:n * 64 + 64])
                n, steps = self.mini_fat[n], steps + 1
            out = b"".join(parts)
        if len(out) < size:
            raise NotRead("a stream is cut short")
        return out[:size]

    def find(self, path: str) -> dict | None:
        low = path.lower()
        return next((e for e in self.entries if e["path"].lower() == low), None)
