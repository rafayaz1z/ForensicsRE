"""Own reader for Windows registry hives (regf). Read only, standard library only.

Analogy: a hive is a filing cabinet in one file. Folders are "keys", papers are "values", and every folder has a stamp
with the time it was last changed. This opens the cabinet and reads; it never writes.

Damaged parts raise NotReadable or are skipped with a note in Hive.notes; nothing is guessed. Not done: transaction logs
(.LOG1, .LOG2) are not applied, and deleted keys in free space are not searched.
"""
from __future__ import annotations

import struct
from datetime import datetime, timedelta, timezone

BASE = 4096
NONE = 0xFFFFFFFF
MAX_KEYS = 2_000_000
MAX_VALUES = 100_000
MAX_DATA = 64 * 1024 * 1024
SEGMENT = 16344
SZ, EXPAND_SZ, BINARY, DWORD, DWORD_BE, LINK, MULTI_SZ, QWORD = 1, 2, 3, 4, 5, 6, 7, 11


class NotReadable(ValueError):
    """The file, or one part of it, cannot be read as a registry hive."""


def iso(filetime: int) -> str | None:
    """A FILETIME (100 ns steps since 1601, UTC) as ISO text in whole seconds; None for 0 or an impossible time."""
    if not filetime:
        return None
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=filetime // 10_000_000)).isoformat()
    except OverflowError:
        return None


class Value:
    def __init__(self, name: str, kind: int, data: bytes):
        self.name, self.kind, self.data = name, kind, data

    def value(self):
        """Text, number or list when the type says so and the data fits; otherwise the raw bytes."""
        if self.kind in (SZ, EXPAND_SZ, LINK):
            return self.data[:len(self.data) & ~1].decode("utf-16-le", "replace").split("\0")[0]
        if self.kind == MULTI_SZ:
            return [s for s in self.data[:len(self.data) & ~1].decode("utf-16-le", "replace").split("\0") if s]
        if self.kind == DWORD and len(self.data) == 4:
            return int.from_bytes(self.data, "little")
        if self.kind == DWORD_BE and len(self.data) == 4:
            return int.from_bytes(self.data, "big")
        if self.kind == QWORD and len(self.data) == 8:
            return int.from_bytes(self.data, "little")
        return self.data


class Key:
    def __init__(self, hive: "Hive", offset: int):
        body = hive.cell(offset)
        if body[:2] != b"nk" or len(body) < 76:
            raise NotReadable(f"no key at {offset:#x}")
        self.hive, self.offset = hive, offset
        flags, self.written = struct.unpack_from("<HQ", body, 2)
        self._count, _, self._list = struct.unpack_from("<III", body, 20)
        self._values, self._value_list = struct.unpack_from("<II", body, 36)
        length = struct.unpack_from("<H", body, 72)[0]
        if 76 + length > len(body):
            raise NotReadable(f"the name of the key at {offset:#x} is cut short")
        self.name = body[76:76 + length].decode("latin-1" if flags & 0x20 else "utf-16-le", "replace")

    def subkeys(self) -> list:
        out = []
        if self._count and self._list != NONE:
            for offset in self.hive.listed(self._list, self._count):
                try:
                    out.append(Key(self.hive, offset))
                except NotReadable as exc:
                    self.hive.note(f"a key under \"{self.name}\" could not be read: {exc}")
        return out

    def subkey(self, name: str) -> "Key | None":
        return next((k for k in self.subkeys() if k.name.lower() == name.lower()), None)

    def values(self) -> list:
        out = []
        if not self._values or self._value_list == NONE:
            return out
        try:
            body = self.hive.cell(self._value_list)
        except NotReadable as exc:
            self.hive.note(f"the values of \"{self.name}\" could not be read: {exc}")
            return out
        count = min(self._values, len(body) // 4, MAX_VALUES)
        if count < self._values:
            self.hive.note(f"the value list of \"{self.name}\" is cut short")
        for offset in struct.unpack_from(f"<{count}I", body):
            try:
                out.append(self.hive.value_at(offset))
            except NotReadable as exc:
                self.hive.note(f"a value of \"{self.name}\" could not be read: {exc}")
        return out

    def value(self, name: str) -> Value | None:
        return next((v for v in self.values() if v.name.lower() == name.lower()), None)


class Hive:
    def __init__(self, data: bytes):
        if len(data) < BASE + 32 or data[:4] != b"regf":
            raise NotReadable("this is not a registry file (no regf header)")
        self.data, self.notes = data, []
        first, second, written, major, self.minor, kind, _, root, size = struct.unpack_from("<IIQIIIIII", data, 4)
        if major != 1:
            raise NotReadable(f"registry format {major}.{self.minor} is not known")
        self.written = written
        self.end = min(len(data), BASE + size)
        check = 0
        for (word,) in struct.iter_unpack("<I", data[:508]):
            check ^= word
        check = {0: 1, NONE: 0xFFFFFFFE}.get(check, check)
        if check != struct.unpack_from("<I", data, 508)[0]:
            self.note("the checksum of the registry header does not match; the header may be damaged")
        if first != second:
            self.note("the registry file was not completely written when it was copied; the newest changes may be in its "
                      "log files (.LOG1, .LOG2), which were not applied")
        if BASE + size > len(data):
            self.note("the registry file is shorter than its header says")
        self.root = Key(self, root)

    def note(self, text: str):
        if text not in self.notes and len(self.notes) < 50:
            self.notes.append(text)

    def cell(self, offset: int) -> bytes:
        at = BASE + offset
        if offset == NONE or at + 4 > self.end:
            raise NotReadable(f"offset {offset:#x} is outside the file")
        size = struct.unpack_from("<i", self.data, at)[0]
        if size >= 0:
            raise NotReadable(f"the cell at {offset:#x} is marked as free")
        if -size < 8 or at - size > self.end:
            raise NotReadable(f"the cell at {offset:#x} has an impossible size")
        return self.data[at + 4:at - size]

    def listed(self, offset: int, limit: int, depth: int = 0) -> list:
        """Offsets in a key list (lf, lh, li, or ri: a list of lists)."""
        try:
            body = self.cell(offset)
            kind, count = body[:2], struct.unpack_from("<H", body, 2)[0]
            step = {b"lf": 8, b"lh": 8, b"li": 4, b"ri": 4}.get(kind)
            if step is None or (kind == b"ri" and depth):
                raise NotReadable("a key list has an unknown kind")
            if 4 + step * count > len(body):
                raise NotReadable("a key list is cut short")
        except (NotReadable, struct.error) as exc:
            self.note(f"a list of keys could not be read: {exc}")
            return []
        found = [struct.unpack_from("<I", body, 4 + step * i)[0] for i in range(count)]
        if kind == b"ri":
            out = []
            for part in found:
                if len(out) >= limit:
                    break
                out += self.listed(part, limit - len(out), depth + 1)
            found = out
        return found[:limit]

    def value_at(self, offset: int) -> Value:
        body = self.cell(offset)
        if body[:2] != b"vk" or len(body) < 20:
            raise NotReadable(f"no value at {offset:#x}")
        length, size, where, kind, flags = struct.unpack_from("<HIIIH", body, 2)
        if 20 + length > len(body):
            raise NotReadable("a value name is cut short")
        name = body[20:20 + length].decode("latin-1" if flags & 1 else "utf-16-le", "replace")
        if size & 0x80000000:
            return Value(name, kind, where.to_bytes(4, "little")[:min(size & 0x7FFFFFFF, 4)])
        if size > MAX_DATA:
            raise NotReadable(f"the data of value \"{name}\" is too large")
        if not size:
            return Value(name, kind, b"")
        data = self.cell(where)
        if size > SEGMENT and data[:2] == b"db":
            if len(data) < 8:
                raise NotReadable("a large value is cut short")
            count, listing = struct.unpack_from("<HI", data, 2)
            parts = self.cell(listing)
            if 4 * count > len(parts) or count > size // SEGMENT + 1:
                raise NotReadable("a large value is cut short")
            data = b"".join(self.cell(p)[:SEGMENT] for p in struct.unpack_from(f"<{count}I", parts))
        if size > len(data):
            raise NotReadable(f"the data of value \"{name}\" is cut short")
        return Value(name, kind, data[:size])

    def key(self, path: str) -> Key | None:
        key = self.root
        for part in path.split("\\"):
            key = key.subkey(part) if key else None
        return key

    def walk(self):
        """Every key once, parents first."""
        seen, todo = {self.root.offset}, [self.root]
        while todo:
            key = todo.pop()
            yield key
            for child in reversed(key.subkeys()):
                if child.offset not in seen and len(seen) < MAX_KEYS:
                    seen.add(child.offset)
                    todo.append(child)
