"""Own reader for Windows Prefetch files (.pf). Read only, standard library only.

Analogy: Windows keeps a small card for each program it starts, so that it can load it faster next time. The card says how
often the program was started, when (up to eight times), from which volumes, and which files it touched at the start.

Versions 23 (Windows 7), 26 (8), 30 (10) and 31 (11); only version 30 was checked with real files (docs/GAPS.md, G62).
"""
from __future__ import annotations

import struct

from . import xpress
from .regf import NotReadable, iso

MAX_SIZE = 32 * 1024 * 1024
MAX_FILES, MAX_VOLUMES = 20_000, 64


def serial_text(number: int) -> str:
    return f"{number >> 16:04X}-{number & 0xFFFF:04X}"


def unpack(data: bytes) -> bytes:
    if data[:3] != b"MAM":
        return data
    if data[3:4] != b"\x04" or len(data) < 8:
        raise NotReadable("this Prefetch file uses a compression that is not supported")
    size = int.from_bytes(data[4:8], "little")
    if not 84 <= size <= MAX_SIZE:
        raise NotReadable("the Prefetch file states an impossible size")
    return xpress.decompress(data[8:], size)


class Prefetch:
    """name, hash, version, run_count, times (as stored), last_run, files, volumes, program, interesting, notes."""

    def __init__(self, data: bytes):
        data = unpack(data)
        if len(data) < 84 or data[4:8] != b"SCCA":
            raise NotReadable("this is not a Prefetch file")
        self.version = int.from_bytes(data[:4], "little")
        if self.version not in (23, 26, 30, 31):
            raise NotReadable(f"Prefetch version {self.version} is not supported")
        if len(data) < 240:
            raise NotReadable("the Prefetch file ends inside its header")
        self.notes = []
        if int.from_bytes(data[12:16], "little") != len(data):
            self.notes.append("the size in the file header does not match: parts can be missing")
        self.name = data[16:76].decode("utf-16-le", "replace").split("\0")[0]
        self.hash = f"{int.from_bytes(data[76:80], 'little'):08X}"
        first, _, _, _, names_at, names_size, vol_at, vol_count, vol_size = struct.unpack_from("<9I", data, 84)
        # version 30 exists in two forms; the first section starts right after the header and so tells which one it is
        count_at = {23: 152, 26: 208}.get(self.version, 208 if first == 304 else 200)
        self.run_count = int.from_bytes(data[count_at:count_at + 4], "little")
        stored = struct.unpack_from("<Q" if self.version == 23 else "<8Q", data, 128)
        self.times = [t for t in map(iso, stored) if t]
        self.last_run = max(self.times, default=None)
        names = data[names_at:names_at + names_size]
        if len(names) != names_size:
            self.notes.append("the list of files is damaged or cut")
        self.files = [n for n in names[:len(names) & ~1].decode("utf-16-le", "replace").split("\0") if n]
        if len(self.files) > MAX_FILES:
            self.files = self.files[:MAX_FILES]
            self.notes.append(f"only the first {MAX_FILES} file names were read")
        self.volumes = self._volumes(data[vol_at:vol_at + vol_size], vol_count)
        self.program = next((f for f in self.files if f.rsplit("\\", 1)[-1][:29].upper() == self.name.upper()), None)
        home = self._volume(self.program) if self.program else None
        self.interesting = [f for f in self.files if not f.upper().endswith("\\DESKTOP.INI") and (
            (home and self._volume(f) not in (None, home))
            or ("\\USERS\\" in f.upper() and "\\APPDATA\\" not in f.upper()))]

    def _volumes(self, part: bytes, count: int) -> list:
        entry, found = 104 if self.version in (23, 26) else 96, []
        for i in range(min(count, MAX_VOLUMES)):
            if (i + 1) * entry > len(part):
                break
            at, chars, created, serial = struct.unpack_from("<IIQI", part, i * entry)
            raw = part[at:at + 2 * chars] if chars < 1000 else b""
            if not raw or len(raw) != 2 * chars:
                break
            found.append({"device": raw.decode("utf-16-le", "replace"), "serial": serial_text(serial), "created": iso(created)})
        if len(found) != count:
            self.notes.append(f"{count} volumes are stated, {len(found)} could be read")
        return found

    def _volume(self, path: str) -> str | None:
        return next((v["device"] for v in self.volumes if path.upper().startswith(v["device"].upper() + "\\")), None)

    def as_dict(self) -> dict:
        return dict(vars(self))


def read(data: bytes) -> Prefetch:
    return Prefetch(data)
