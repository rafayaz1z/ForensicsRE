"""Own reader for E01 disk images (EWF version 1, branch img-01). Read only, standard library only.

Analogy: an E01 set is a book printed in several volumes, with every page folded (compressed) and carrying its own
check number. We unfold a page only when somebody asks for it and compare its check number. A page that is missing or
does not match is reported as "not readable"; it is never replaced by a blank one.

Rules:
  * every segment file is opened "rb"; there is no write call in this module;
  * a chunk is handed out only when its checksum (Adler-32) fits; otherwise the read raises Damaged with the reason;
  * chunks have no number of their own: their place follows from counting. After a missing or damaged part of the
    list the count is lost, so nothing after it is placed (and that is said), never guessed;
  * the stored MD5 and SHA-1 are compared with the data in verify(); with unreadable chunks nothing is compared;
  * Ex01, Lx01, L01 and encrypted (ADCRYPT) files are recognised by content and refused with a reason.
Layout facts come from the published description of the format; the oracle is libewf (docs/parallel/img-01.md).
"""
from __future__ import annotations

import hashlib
import os
import re
import struct
import sys
import zlib
from array import array
from bisect import bisect_right
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

from .reader import Damaged, DeviceRefused, device_problem

SIGNATURE = b"EVF\x09\x0d\x0a\xff\x00"
OTHER = {b"LVF\x09\x0d\x0a\xff\x00": ("L01", "L01 holds copied files (logical evidence), not a disk; only E01 disk "
                                             "images are read"),
         b"EVF2\r\n\x81\x00": ("Ex01", "Ex01 (EWF version 2) has another structure and can be encrypted; only E01 "
                                       "(version 1) is read"),
         b"LEF2\r\n\x81\x00": ("Lx01", "Lx01 (logical evidence, EWF version 2) is not a disk image; only E01 disk "
                                       "images are read"),
         b"ADCRYPT\x00": ("encrypted (ADCRYPT)", "the file is encrypted (AccessData encryption); nothing in it can be "
                                                 "read without the key, and this tool does not decrypt it")}
HINT = "Export it as E01 or raw/dd with the program that made it, then add that file as evidence."

MAX_CHUNK = 32 * 1024 * 1024
MAX_CHUNKS = 1 << 26                # 2 TiB with the usual 32 KiB chunks (256 MiB of table entries)
MAX_SEGMENTS = 14_971               # E01 to ZZZ
MAX_SECTIONS = 1_000_000
MAX_HEADER = 1024 * 1024
MAX_ERRORS = 1000
CACHE_BYTES = 8 * 1024 * 1024
OPEN_FILES = 16
MAX_PROBLEMS = 50
MAX_RANGES = 1000
FIELDS = {"a": "description", "c": "case_number", "n": "evidence_number", "e": "examiner", "t": "notes",
          "av": "program_version", "ov": "system", "m": "acquired", "u": "system_date", "md": "model",
          "sn": "serial_number", "l": "label"}
MEDIA = {0x00: "removable disk", 0x01: "fixed disk", 0x03: "optical disc", 0x0E: "logical evidence", 0x10: "memory"}


class NotReadable(ValueError):
    """The file is not an E01 set this module can read; the text says why."""


def kind(head: bytes) -> str | None:
    """"E01", or the name of a relative that is refused, or None. By content, never by name."""
    if head[:8] == SIGNATURE:
        return "E01"
    return OTHER[head[:8]][0] if head[:8] in OTHER else None


def file_kind(path) -> str | None:
    if device_problem(path) or not os.path.isfile(path):
        return None
    with open(path, "rb") as handle:
        return kind(handle.read(8))


def segment_extension(first: str, number: int) -> str | None:
    """E01 to E99, then EAA to EZZ, FAA ... ZZZ; the first letter and upper or lower case come from `first`."""
    letter = first[0]
    if 1 <= number <= 99:
        return f"{letter}{number:02d}"
    n = number - 100
    a, z = (ord("a"), ord("z")) if letter.islower() else (ord("A"), ord("Z"))
    lead = ord(letter) + n // 676
    if number < 1 or lead > z:
        return None
    return chr(lead) + chr(a + n % 676 // 26) + chr(a + n % 26)


def _adler(data: bytes) -> int:
    return zlib.adler32(data) & 0xFFFFFFFF


def _u32(data: bytes, at: int) -> int:
    return struct.unpack_from("<I", data, at)[0]


class _Table:
    """The chunk places of one table: chunk numbers first .. first + len(offsets) - 1 in one segment."""
    __slots__ = ("first", "segment", "base", "offsets", "limit")

    def __init__(self, first, segment, base, offsets, limit):
        self.first, self.segment, self.base, self.offsets, self.limit = first, segment, base, offsets, limit


class EwfSource:
    """The disk inside an E01 set: size, read(offset, length), verify(), info, segments, problems.
    Give the first segment; the others are found next to it by their names. Use close() when done."""

    def __init__(self, path):
        self.path = str(path)
        self.problems: list = []
        self.segments: list = []
        self.info: dict = {}
        self._handles: OrderedDict = OrderedDict()
        self._cache: OrderedDict = OrderedDict()
        self._tables: list = []
        self._firsts: list = []
        self._placed = 0                       # chunks whose place is known
        self._stop: str | None = None          # why no later chunk can be placed
        self._stored: dict = {}
        self._volume = None
        self._cached = 0
        try:
            self._open_set()
        except BaseException:
            self.close()
            raise

    # --- files ---------------------------------------------------------------------------------------------------
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        while self._handles:
            self._handles.popitem()[1].close()

    def _raw(self, seg: int, offset: int, length: int) -> bytes:
        """Bytes of a segment file (seg counts from 0); fewer than asked at its end."""
        handle = self._handles.get(seg)
        if handle is None:
            while len(self._handles) >= OPEN_FILES:
                self._handles.popitem(last=False)[1].close()
            handle = open(self.segments[seg]["path"], "rb")
            self._handles[seg] = handle
        else:
            self._handles.move_to_end(seg)
        handle.seek(offset)
        return handle.read(length)

    def _problem(self, text: str) -> None:
        if len(self.problems) < MAX_PROBLEMS:
            self.problems.append(text)

    def _lose(self, text: str) -> None:
        """A part of the chunk list is gone: say so, and place nothing after it."""
        self._problem(text)
        if self._stop is None:
            self._stop = text

    def _add_segment(self, path: Path) -> None:
        problem = device_problem(path)
        if problem:
            raise DeviceRefused(problem)
        if not path.is_file():
            raise FileNotFoundError(f"not a regular file: {path}")
        self.segments.append({"number": len(self.segments) + 1, "name": path.name, "path": str(path),
                              "size": path.stat().st_size})

    def _open_set(self) -> None:
        first = Path(self.path)
        self._add_segment(first)
        head = self._raw(0, 0, 13)
        k = kind(head)
        if k is None:
            raise NotReadable("the file does not start with an E01 signature")
        if k != "E01":
            raise NotReadable(f"{k}: {OTHER[head[:8]][1]}. {HINT}")
        if len(head) < 13:
            raise NotReadable("E01: the file ends inside its first 13 bytes")
        number = struct.unpack_from("<H", head, 9)[0]
        if number != 1:
            raise NotReadable(f"E01: this is segment {number} of a set, not the first one. Give the first segment "
                              "(usually .E01)")
        ended = self._walk(0)
        if self._volume is None:
            raise NotReadable("E01: no usable volume section (disk size and chunk size) was found"
                              + (f" ({self.problems[0]})" if self.problems else ""))
        if not ended:
            self._open_rest(first)
        self._finish()

    def _open_rest(self, first: Path) -> None:
        ext = first.suffix[1:]
        if not re.fullmatch(r"[A-Za-z]01", ext):
            self._lose(f"the set goes on after {first.name}, but this name does not end in .E01, so the next segments "
                       "cannot be found")
            return
        try:
            names = os.listdir(first.parent)
        except OSError as exc:
            self._lose(f"the folder of {first.name} could not be listed ({exc.strerror})")
            return
        exact, folded = set(names), {}
        for n in sorted(names):
            folded.setdefault(n.lower(), n)
        number, ended = 1, False
        while not ended and number < MAX_SEGMENTS:
            number += 1
            e = segment_extension(ext, number)
            if e is None:
                break
            want = f"{first.stem}.{e}"
            name = want if want in exact else folded.get(want.lower())
            if name is None:
                self._lose(f"segment {number} ({want}) is missing: it is not in the folder of the first segment")
                self._later(first, ext, number, folded)
                return
            self._add_segment(first.parent / name)
            seg = len(self.segments) - 1
            head = self._raw(seg, 0, 13)
            if len(head) < 13 or head[:8] != SIGNATURE:
                self._lose(f"segment {number} ({name}) does not start with an E01 signature")
                return
            got = struct.unpack_from("<H", head, 9)[0]
            if got != number:
                self._lose(f"{name} says it is segment {got}, expected {number}")
                return
            ended = self._walk(seg)
            if self._stop and not ended:
                self._later(first, ext, number + 1, folded)
                return

    def _later(self, first: Path, ext: str, start: int, folded: dict) -> None:
        """Segments that are there but cannot be used, because the count of chunks before them is lost."""
        there = []
        for n in range(start, MAX_SEGMENTS + 1):
            e = segment_extension(ext, n)
            if e is None:
                break
            name = folded.get(f"{first.stem}.{e}".lower())
            if name:
                there.append(name)
        if there:
            shown = ", ".join(there[:5]) + (f" and {len(there) - 5} more" if len(there) > 5 else "")
            self._problem(f"not used: {shown} (the place of their data on the disk cannot be known without the part "
                          "before them)")

    # --- sections ------------------------------------------------------------------------------------------------
    def _walk(self, seg: int) -> bool:
        """Read the section list of one segment. True when it ends the set ("done")."""
        size, name = self.segments[seg]["size"], self.segments[seg]["name"]
        at, sectors_end, waiting = 13, None, None      # waiting: a "table" whose checksum was wrong

        def settle():
            nonlocal waiting
            if waiting:
                self._lose(f"{name}: a chunk table is damaged and has no usable second copy ({waiting})")
                waiting = None

        for _ in range(MAX_SECTIONS):
            d = self._raw(seg, at, 76)
            if len(d) < 76:
                settle()
                self._lose(f"{name}: the section list ends early at byte {at} (the file is cut off or damaged)")
                return False
            if _adler(d[:72]) != _u32(d, 72):
                settle()
                self._lose(f"{name}: the section descriptor at byte {at} does not fit its checksum, so the rest of this "
                           "segment was not read")
                return False
            typ = d[:16].split(b"\x00")[0].decode("latin-1")
            nxt, length = struct.unpack_from("<QQ", d, 16)
            if typ in ("done", "next"):
                settle()
                return typ == "done"
            if nxt <= at or nxt < at + 76:
                settle()
                self._lose(f"{name}: the section list points back at byte {at}, so the rest was not read")
                return False
            end = min(nxt, size)
            body, room = at + 76, max(0, end - at - 76)
            if typ != "table2":
                settle()
            if nxt > size:
                self._problem(f"{name}: section '{typ}' at byte {at} runs past the end of the file (the file is cut "
                              "off)")
            if typ in ("header", "header2"):
                self._header(seg, name, typ, body, room)
            elif typ in ("volume", "disk"):
                self._read_volume(seg, name, body, room)
            elif typ == "data":
                self._same_set(seg, name, body, room)
                if self._stop:
                    return False
            elif typ == "sectors":
                sectors_end = end
            elif typ in ("table", "table2"):
                if typ == "table":
                    before, problem = self._placed, self._table(seg, body, room, sectors_end, at)
                    self._last = (before, self._placed) if problem is None else None
                    waiting = problem
                elif waiting:
                    problem = self._table(seg, body, room, sectors_end, at)
                    if problem is None:
                        self._problem(f"{name}: a chunk table is damaged ({waiting}); its second copy (table2) was used")
                        waiting = None
                    else:
                        settle()
                else:
                    problem = self._entries(seg, body, room)[1]
                    if problem:
                        self._problem(f"{name}: the second copy of a chunk table (table2) is damaged ({problem}); the "
                                      "first copy was used")
            elif typ == "error2":
                self._errors(seg, name, body, room)
            elif typ in ("digest", "hash"):
                self._hashes(seg, name, typ, body, room)
            elif typ == "ltree":
                raise NotReadable(f"L01: {OTHER[b'LVF' + SIGNATURE[3:]][1]}. {HINT}")
            at = nxt
        self._lose(f"{name}: more than {MAX_SECTIONS:,} sections")
        return False

    def _header(self, seg, name, typ, body, room) -> None:
        if typ == "header" and self.info.get("header_from") == "header2":
            return                                    # header2 holds the same facts with exact times
        raw = self._raw(seg, body, min(room, MAX_HEADER))
        try:
            z = zlib.decompressobj()
            data = z.decompress(raw, MAX_HEADER)
            if not z.eof:
                raise zlib.error("not complete")
            text = data.decode("utf-16") if typ == "header2" else data.decode("utf-8", "replace")
        except (zlib.error, UnicodeDecodeError):
            self._problem(f"{name}: the case details ({typ}) could not be unpacked")
            return
        lines = text.replace("\r", "").split("\n")
        for i, line in enumerate(lines[:-2]):
            if line == "main":
                keys, values = lines[i + 1].split("\t"), lines[i + 2].split("\t")
                break
        else:
            self._problem(f"{name}: the case details ({typ}) have no main part")
            return
        row, out = dict(zip(keys, values)), {}
        for key, label in FIELDS.items():
            v = row.get(key, "").strip()
            if v:
                out[label] = _date(v) if key in ("m", "u") else v[:2000]
        self.info["details"], self.info["header_from"] = out, typ
        self.info["password_hash_stored"] = row.get("p", "").strip() not in ("", "0")

    def _read_volume(self, seg, name, body, room) -> None:
        if self._volume is not None:
            self._same_set(seg, name, body, room)
            return
        b = self._raw(seg, body, min(room, 1052))
        if len(b) not in (94, 1052):
            self._problem(f"{name}: the volume section has an unknown size ({len(b)} bytes)")
            return
        if _adler(b[:-4]) != _u32(b, len(b) - 4):
            self._problem(f"{name}: the volume section does not fit its checksum")
            return
        if len(b) == 1052:
            media, chunks, spc, bps, sectors = struct.unpack_from("<B3xIIIQ", b)
            guid, flags = b[64:80], b[36]
        else:
            chunks, spc, bps, sectors = struct.unpack_from("<4xIIII", b)
            media, guid, flags = None, b"", None
        if media == 0x0E:
            raise NotReadable(f"L01: {OTHER[b'LVF' + SIGNATURE[3:]][1]}. {HINT}")
        size, chunk = sectors * bps, spc * bps
        if bps < 1 or not 0 < chunk <= MAX_CHUNK:
            raise NotReadable(f"E01: impossible chunk size ({spc} sectors of {bps} bytes)")
        if not sectors:
            raise NotReadable("E01: the set records no disk size (0 sectors)")
        need = -(-size // chunk)
        if need > MAX_CHUNKS:
            raise NotReadable(f"E01: {need:,} chunks are more than this module reads ({MAX_CHUNKS:,})")
        if chunks != need:
            self._problem(f"{name}: the volume section counts {chunks:,} chunks, but {sectors:,} sectors need {need:,}")
        self._volume = {"size": size, "chunk": chunk, "need": need, "guid": guid}
        self.info.update({"sectors": sectors, "bytes_per_sector": bps, "chunk_size": chunk, "chunks": need,
                          "media": "not recorded" if media is None else MEDIA.get(media, f"unknown (0x{media:02X})"),
                          "whole_disk": None if flags is None else bool(flags & 2),
                          "set_id": guid.hex() if any(guid) else None})

    def _same_set(self, seg, name, body, room) -> None:
        """A later copy of the volume facts: a segment of another set is not used."""
        b = self._raw(seg, body, min(room, 1052))
        if len(b) != 1052 or _adler(b[:-4]) != _u32(b, 1048):
            self._problem(f"{name}: the copy of the volume facts (data section) is damaged")
            return
        have = self._volume
        if have and any(have["guid"]) and any(b[64:80]) and b[64:80] != have["guid"]:
            self._lose(f"{name} belongs to another E01 set (its set identifier differs); it was not used")

    def _entries(self, seg, body, room):
        """(base, entries) and None, or (None, reason)."""
        h = self._raw(seg, body, 24)
        if len(h) < 24 or room < 24:
            return None, "it is cut off"
        if _adler(h[:20]) != _u32(h, 20):
            return None, "its header does not fit its checksum"
        n, base = struct.unpack_from("<I4xQ", h)
        if n > MAX_CHUNKS or n * 4 > room - 24:
            return None, f"it claims {n:,} entries, more than fit"
        raw = self._raw(seg, body + 24, n * 4)
        if len(raw) < n * 4:
            return None, "it is cut off"
        # SMART and the oldest EnCase sets keep the chunks right behind the entries, with no checksum of the entries
        old = n and base + (_u32(raw, 0) & 0x7FFFFFFF) == body + 24 + n * 4
        if room >= 28 + n * 4 and not old:
            if _adler(raw) != _u32(self._raw(seg, body + 24 + n * 4, 4).ljust(4, b"\x00"), 0):
                return None, "its entries do not fit their checksum"
        entries = array("I")
        entries.frombytes(raw)
        if sys.byteorder == "big":
            entries.byteswap()
        return (base, entries), None

    def _table(self, seg, body, room, sectors_end, at) -> str | None:
        got, problem = self._entries(seg, body, room)
        if problem:
            return problem
        base, entries = got
        if entries and self._stop is None:
            first = base + (entries[0] & 0x7FFFFFFF)
            limit = sectors_end if sectors_end is not None and first < sectors_end else body + room
            self._tables.append(_Table(self._placed, seg, base, entries, limit))
            self._firsts.append(self._placed)
            self._placed += len(entries)
            if self._placed > MAX_CHUNKS:
                raise NotReadable(f"E01: the tables list more than {MAX_CHUNKS:,} chunks")
        return None

    def _errors(self, seg, name, body, room) -> None:
        h = self._raw(seg, body, 520)
        if len(h) < 520 or _adler(h[:516]) != _u32(h, 516):
            self._problem(f"{name}: the list of read errors of the acquisition is damaged")
            return
        n = _u32(h, 0)
        rows = self._raw(seg, body + 520, min(n, MAX_ERRORS) * 8)
        if n * 8 > room - 520:
            self._problem(f"{name}: the list of read errors of the acquisition is cut off")
        self.info["read_errors_count"] = n
        self.info["read_errors"] = [list(struct.unpack_from("<II", rows, i)) for i in range(0, len(rows) - 7, 8)]

    def _hashes(self, seg, name, typ, body, room) -> None:
        want = 80 if typ == "digest" else 36
        b = self._raw(seg, body, want)
        if len(b) < want or room < want or _adler(b[:-4]) != _u32(b, want - 4):
            self._problem(f"{name}: the stored hash section ({typ}) is damaged and was not used")
            return
        found = {"md5": b[:16]} if typ == "hash" else {"md5": b[:16], "sha1": b[16:36]}
        for k, v in found.items():
            if not any(v):
                continue                              # not filled in by the program that made the set
            if self._stored.setdefault(k, v.hex()) != v.hex():
                self._problem(f"{name}: two different stored {k.upper()} values are in the set; the first was used")

    def _finish(self) -> None:
        v = self._volume
        self.size, self._chunk, self._need = v["size"], v["chunk"], v["need"]
        self.info.setdefault("details", {})
        self.info.setdefault("password_hash_stored", False)
        self.info.setdefault("read_errors", [])
        self.info["stored_hashes"] = dict(self._stored)
        if self._placed > self._need:
            self._problem(f"the tables list {self._placed:,} chunks, the disk size needs {self._need:,}; the extra ones "
                          "were not used")
        elif self._placed < self._need and self._stop is None:
            self._lose(f"the tables list only {self._placed:,} of {self._need:,} chunks")

    # --- data ----------------------------------------------------------------------------------------------------
    def _load(self, n: int) -> bytes:
        """Chunk n (from 0), checked; Damaged when it is not there or does not fit its checksum."""
        if n >= self._placed:
            raise Damaged(f"this part of the disk is not in the usable segments: {self._stop}")
        t = self._tables[bisect_right(self._firsts, n) - 1]
        i = n - t.first
        entry = t.offsets[i]
        where = f"chunk {n + 1} in {self.segments[t.segment]['name']}"
        start = t.base + (entry & 0x7FFFFFFF)
        end = t.base + (t.offsets[i + 1] & 0x7FFFFFFF) if i + 1 < len(t.offsets) else t.limit
        full, want = self._chunk, min(self._chunk, self.size - n * self._chunk)
        if end <= start:
            raise Damaged(f"{where}: its place in the table is impossible")
        raw = self._raw(t.segment, start, min(end - start, 2 * full + 1024))
        if entry & 0x80000000:
            z = zlib.decompressobj()
            try:
                data = z.decompress(raw, full + 1)
                if not z.eof and len(data) <= full:
                    data += z.decompress(z.unconsumed_tail, 1)
            except zlib.error as exc:
                raise Damaged(f"{where}: damaged compressed data ({exc})") from None
            if not z.eof or len(data) not in (want, full):
                raise Damaged(f"{where}: the compressed data is cut off or has the wrong size")
            return data[:want]
        for size in (want, full):
            if len(raw) >= size + 4 and _adler(raw[:size]) == _u32(raw, size):
                return raw[:want]
        raise Damaged(f"{where}: the data is cut off or does not fit its checksum")

    def _get(self, n: int) -> bytes:
        data = self._cache.get(n)
        if data is not None:
            self._cache.move_to_end(n)
            return data
        data = self._load(n)
        self._cache[n] = data
        self._cached += len(data)
        while self._cached > CACHE_BYTES and len(self._cache) > 1:
            self._cached -= len(self._cache.popitem(last=False)[1])
        return data

    def read(self, offset: int, length: int) -> bytes:
        """Exactly length bytes of the disk, or Damaged. Never fewer, never filled in."""
        if offset < 0 or length < 0 or offset + length > self.size:
            raise Damaged(f"read of {length} bytes at offset {offset} is outside the image ({self.size} bytes)")
        if not length:
            return b""
        c = self._chunk
        first, last = offset // c, (offset + length - 1) // c
        if first == last:
            a = offset - first * c
            return self._get(first)[a:a + length]
        data = b"".join(self._get(n) for n in range(first, last + 1))
        a = offset - first * c
        return data[a:a + length]

    def verify(self) -> dict:
        """Read every chunk once: its checksum, and the MD5/SHA-1 of the whole disk against the stored ones."""
        hashes = [hashlib.md5(), hashlib.sha1(), hashlib.sha256()]
        bad, bad_chunks, bps = [], 0, self.info["bytes_per_sector"]
        for n in range(min(self._placed, self._need)):
            try:
                data = self._load(n)
            except Damaged as exc:
                bad_chunks += 1
                self._range(bad, n, n, bps, str(exc))
                continue
            if not bad_chunks:
                for h in hashes:
                    h.update(data)
        if self._placed < self._need:
            bad_chunks += self._need - self._placed
            self._range(bad, self._placed, self._need - 1, bps, f"not in the usable segments: {self._stop}")
        ok = not bad_chunks
        md5, sha1, sha256 = (h.hexdigest() if ok else None for h in hashes)
        now = {"md5": md5, "sha1": sha1}
        stored = {k: "not compared" if not ok else "match" if now[k] == v else "DIFFERENT"
                  for k, v in self._stored.items()}
        return {"md5": md5, "sha1": sha1, "sha256": sha256, "stored": stored, "chunks_read": self._need - bad_chunks,
                "chunks": self._need, "chunks_unreadable": bad_chunks, "unreadable": bad}

    def _range(self, bad: list, a: int, b: int, bps: int, reason: str) -> None:
        first, last = a * self._chunk // bps, min((b + 1) * self._chunk, self.size) // bps - 1
        if bad and bad[-1]["last_sector"] + 1 == first and bad[-1]["reasons"] < 3 and a == b:
            bad[-1].update(last_sector=last, reasons=bad[-1]["reasons"] + 1, reason=bad[-1]["reason"] + "; " + reason)
        elif bad and bad[-1]["last_sector"] + 1 == first and a == b:
            bad[-1]["last_sector"] = last
        elif len(bad) < MAX_RANGES:
            bad.append({"first_sector": first, "last_sector": last, "reason": reason, "reasons": 1})


def _date(v: str) -> str:
    if re.fullmatch(r"\d{6,11}", v):
        return datetime.fromtimestamp(int(v), timezone.utc).isoformat()
    parts = v.split()
    if len(parts) == 6 and all(p.isdigit() for p in parts):
        try:
            return f"{datetime(*map(int, parts))} (no time zone recorded)"
        except ValueError:
            pass
    return f"{v[:60]} (not understood)"
