"""Own reader for Windows shortcuts (.lnk; layout: MS-SHLLINK). Read only, standard library only.

Analogy: a shortcut is a signpost. It names the place it points to, and it also noted what the place looked like when the
sign was last painted: size, dates, and the name and serial number of the drive. The sign stays when the stick is gone.

The "shell items" (a second description of the target) are used when the shortcut has no plain path (shellitem.py).
Not decoded: icons and other data blocks.
"""
from __future__ import annotations

import struct

from . import shellitem
from .prefetch import serial_text
from .regf import NotReadable, iso

LNK_ID = bytes.fromhex("0114020000000000c000000000000046")
MAGIC = b"L\0\0\0" + LNK_ID
DRIVES = {0: "unknown", 1: "no root folder", 2: "removable", 3: "fixed", 4: "network", 5: "CD or DVD", 6: "RAM disk"}


class Shortcut:
    def __init__(self, data: bytes):
        if data[:20] != MAGIC or len(data) < 76:
            raise NotReadable("this is not a complete shortcut file")
        flags, attributes, created, accessed, modified, self.size = struct.unpack_from("<II3QI", data, 20)
        self.created, self.accessed, self.modified = iso(created), iso(accessed), iso(modified)
        self.folder = bool(attributes & 0x10)
        self.target = self.drive_type = self.serial = self.label = self.share = self.machine = None
        self.description = self.relative = self.working_dir = self.arguments = self.icon = None
        self.notes, self.unicode, self.end = [], bool(flags & 0x80), None     # end: where the shortcut stops (jump lists hold several)
        address = None
        try:
            at = 76
            if flags & 1:
                size = self._number(data, at, 2)
                address = self._address(self._part(data, at + 2, size))
                at += 2 + size
            if flags & 2:
                size = self._number(data, at, 4)
                if not flags & 0x100:                                    # 0x100: Windows itself ignores this part
                    self._link_info(self._part(data, at, size))
                at += max(size, 4)
            for bit, name in ((4, "description"), (8, "relative"), (16, "working_dir"), (32, "arguments"), (64, "icon")):
                if flags & bit:
                    size = self._number(data, at, 2) * (2 if self.unicode else 1)
                    raw = self._part(data, at + 2, size)
                    setattr(self, name, raw.decode("utf-16-le", "replace") if self.unicode else self._old(raw))
                    at += 2 + size
            while at + 8 <= len(data) and (size := self._number(data, at, 4)) >= 8:
                block = self._part(data, at, size)
                if block[4:8] == b"\x03\0\0\xa0" and size >= 0x60:
                    self.machine = self._old(block[16:32].split(b"\0")[0]) or None
                at += size
            self.end = min(at + 4, len(data))
        except ValueError as exc:
            self.notes.append(f"the shortcut is damaged, the rest was not read: {exc}")
        self.target = self.target or address

    @staticmethod
    def _part(data: bytes, at: int, size: int) -> bytes:
        if at < 0 or at + size > len(data):
            raise ValueError("a part points outside the file")
        return data[at:at + size]

    def _number(self, data: bytes, at: int, size: int) -> int:
        return int.from_bytes(self._part(data, at, size), "little")

    def _old(self, raw: bytes) -> str:
        note = "some letters are stored in the old one-byte form and can be shown wrongly (the code page is not stored)"
        if not raw.isascii() and note not in self.notes:
            self.notes.append(note)
        return raw.decode("cp1252", "replace")

    def _text(self, part: bytes, at: int, wide: bool = False) -> str:
        if not 0 < at < len(part):
            raise ValueError("a text points outside its part")
        if wide:
            return part[at:at + (len(part) - at & ~1)].decode("utf-16-le", "replace").split("\0")[0]
        return self._old(part[at:].split(b"\0")[0])

    @staticmethod
    def _address(items: bytes) -> str | None:
        """The text of an address item (type 0x61, for example "ms-settings:"), or the path from the items if it has a drive or a server."""
        at = 0
        while (size := int.from_bytes(items[at:at + 2], "little")) >= 3 and at + size <= len(items):
            item = items[at:at + size]
            if item[2] == 0x61 and size > 10 and item[3] & 0x80 and item[4:8] == bytes(4):
                text = item[8:8 + (size - 8 & ~1)].decode("utf-16-le", "replace").split("\0")[0]
                return text or None
            at += size
        path = shellitem.path(shellitem.items(items)) or ""
        return path if path[1:3] == ":\\" or path.startswith("\\\\") else None

    def _link_info(self, part: bytes) -> None:
        head, kind, volume, local, network, suffix = struct.unpack_from("<6I", self._part(part, 4, 24))
        wide_local, wide_suffix = struct.unpack_from("<2I", self._part(part, 28, 8)) if head >= 0x24 else (0, 0)
        end = self._text(part, wide_suffix, True) if wide_suffix else self._text(part, suffix) if suffix else ""
        if kind & 1:
            size, drive, serial, label = struct.unpack("<4I", self._part(part, volume, 16))
            block = self._part(part, volume, size)
            self.drive_type, self.serial = DRIVES.get(drive, "unknown"), serial_text(serial)
            self.label = (self._text(block, self._number(block, 16, 4), True) if label == 0x14 else self._text(block, label)) or None
            self.target = (self._text(part, wide_local, True) if wide_local else self._text(part, local)) + end
        if kind & 2:
            size, _, name = struct.unpack("<3I", self._part(part, network, 12))
            block = self._part(part, network, size)
            wide = self._number(block, 20, 4) if name > 0x14 else 0
            self.share = self._text(block, wide, True) if wide else self._text(block, name)
            if not self.target:
                self.target = self.share.rstrip("\\") + ("\\" + end if end else "")

    def as_dict(self) -> dict:
        return {k: v for k, v in vars(self).items() if k != "end"}


def read(data: bytes) -> Shortcut:
    return Shortcut(data)
