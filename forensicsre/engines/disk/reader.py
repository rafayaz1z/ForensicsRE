"""Read-only disk image reader (Stage 4a).

Analogy: a librarian who lets you read pages of a book through glass. You may ask for any sector inside the book;
a request for a page past the end is refused, the book is never written in, and the librarian stops after a set
number of pages or minutes.

Rules:
  * the image is opened with mode "rb" only; there is no write, truncate or flush call in this module;
  * live devices (/dev/..., \\\\.\\PhysicalDrive..., \\\\?\\..., \\\\.\\C:) are refused: live devices belong to Stage 5
    (Live Response) and the read-only guard of Stage 8; make a copy of the image and analyze the copy;
  * every read is bounds-checked against the image size (a read past the end raises Damaged, never pads);
  * a read budget (bytes) and a time budget (seconds) stop the work; the caller reports the step as incomplete;
  * the image is never loaded into memory: only the requested sectors are read, so any size works.
Standard library only.
"""
from __future__ import annotations

import os
import re
import stat
import time
from pathlib import Path

SECTOR = 512
READ_BUDGET = 64 * 1024 * 1024      # bytes read from one image per analysis
TIME_LIMIT = 10.0                   # seconds per image

DEVICE_MESSAGE = ("live devices are not opened by this module: they belong to Stage 5 (Live Response) and the "
                  "read-only guard of Stage 8. Make a copy of the disk as an image file (raw/dd) and analyze the "
                  "copy")

# Device paths, checked on the text as given (before any resolving) and again on the resolved path.
_DEVICE_RE = re.compile(r"""^(?:
      [\\/]{2}[.?][\\/]          # \\.\PhysicalDrive0, \\?\Volume{...}, //./C:, \\?\C:\x
    | /dev(?:/|$)                # /dev/sda, /dev/disk/by-id/..., /dev
    | /proc(?:/|$) | /sys(?:/|$) # kernel views that can expose devices or memory
    )""", re.IGNORECASE | re.VERBOSE)


class DeviceRefused(ValueError):
    """The path names a live device, not an image file."""


class Damaged(ValueError):
    """A read or a value is outside the image or impossible."""


class TimeUp(Exception):
    """The time budget ran out."""


class ReadLimit(Exception):
    """The read budget ran out."""


def device_problem(path) -> str | None:
    """Why a path is refused as a device, or None. Looks at the text first (so nothing is opened), then at the file
    type of the resolved path (block and character devices, FIFOs and sockets are refused)."""
    text = str(path)
    if _DEVICE_RE.match(text.replace("\\", "/") if text.startswith("/") else text):
        return f"{DEVICE_MESSAGE} (the path looks like a device)"
    try:
        resolved = str(Path(text).resolve())
    except (OSError, RuntimeError, ValueError):
        resolved = text
    if _DEVICE_RE.match(resolved):
        return f"{DEVICE_MESSAGE} (the path resolves to a device)"
    try:
        mode = os.stat(text).st_mode
    except OSError:
        return None
    if stat.S_ISBLK(mode) or stat.S_ISCHR(mode) or stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode):
        return f"{DEVICE_MESSAGE} (the path is not a regular file)"
    return None


class ImageReader:
    """Sector reads from a raw image file, read only, with bounds, a read budget and a time budget.
    Use as a context manager. `data=` gives the same interface over bytes (tests and small work); `source=` reads
    the disk inside a container (ewf.EwfSource: size and read()), which stays open for its owner to close."""

    def __init__(self, path=None, *, data: bytes | None = None, source=None, sector_size: int = SECTOR,
                 read_budget: int = READ_BUDGET, seconds: float = TIME_LIMIT):
        self.path = None if path is None else str(path)
        self._data = data
        self._source = source
        self._handle = None
        self.sector_size = sector_size
        self.read_budget = read_budget
        self.bytes_read = 0
        self.deadline = time.monotonic() + seconds
        if source is not None:
            self.size = source.size
        elif data is None:
            problem = device_problem(self.path)
            if problem:
                raise DeviceRefused(problem)
            if not os.path.isfile(self.path):
                raise FileNotFoundError(f"not a regular file: {self.path}")
            self._handle = open(self.path, "rb")          # read only: the one and only open call
            self._handle.seek(0, os.SEEK_END)
            self.size = self._handle.tell()
        else:
            self.size = len(data)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        if self._handle is not None:
            self._handle.close()
            self._handle = None

    @property
    def sectors(self) -> int:
        return self.size // self.sector_size

    def check_time(self) -> None:
        if time.monotonic() > self.deadline:
            raise TimeUp()

    def read(self, offset: int, length: int) -> bytes:
        """Exactly length bytes at offset, or Damaged (outside the image), ReadLimit or TimeUp."""
        self.check_time()
        if offset < 0 or length < 0 or offset + length > self.size:
            raise Damaged(f"read of {length} bytes at offset {offset} is outside the image ({self.size} bytes)")
        if self.bytes_read + length > self.read_budget:
            raise ReadLimit()
        self.bytes_read += length
        if self._data is not None:
            return self._data[offset:offset + length]
        if self._source is not None:
            return self._source.read(offset, length)
        self._handle.seek(offset)
        out = self._handle.read(length)
        if len(out) != length:                       # the file shrank while we read: never pad
            raise Damaged(f"short read at offset {offset}: {len(out)} of {length} bytes")
        return out

    def sector(self, lba: int, count: int = 1) -> bytes:
        return self.read(lba * self.sector_size, count * self.sector_size)
