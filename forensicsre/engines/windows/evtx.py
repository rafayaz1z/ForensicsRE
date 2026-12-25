"""Own reader for Windows event logs (.evtx). Read only, standard library only.

Analogy: the log is a diary whose pages (64 KiB "chunks") hold numbered entries. To save room an entry is written as "form
number 5, with these words in the blanks"; the form (template) is printed once on the page. This puts the words back into
the form. The text Windows shows for an event ("The audit log was cleared") lives in program files, not in the log, so
it is not shown here.

Damaged entries are counted and said; nothing is guessed. Not done: entries in the unused space of a page or the file.
"""
from __future__ import annotations

import struct
import time
import zlib
from datetime import datetime, timedelta, timezone

from .regf import NotReadable, iso

HEADER, CHUNK = 4096, 65536
MAX_EVENTS = 200_000
MAX_DEPTH = 24
MAX_NODES = 20_000          # per record: a small damaged record must not unfold into a huge one
NUMBERS = {3: "<b", 4: "<B", 5: "<h", 6: "<H", 7: "<i", 8: "<I", 9: "<q", 10: "<Q", 11: "<f", 12: "<d"}
SIZES = {3: 1, 4: 1, 5: 2, 6: 2, 7: 4, 8: 4, 9: 8, 10: 8, 11: 4, 12: 8, 13: 4, 15: 16, 0x11: 8, 0x12: 16, 0x14: 4, 0x15: 8}
BINXML = 0x21


def value_text(kind: int, data: bytes) -> str:
    """One value as text. Data that does not fit its type is shown as hex, never interpreted."""
    if kind & 0x80:
        return ", ".join(value_list(kind, data))
    if kind == 0 or not data:
        return ""
    if kind == 1:
        return data[:len(data) & ~1].decode("utf-16-le", "replace").rstrip("\0")
    if kind == 2:
        return data.decode("cp1252", "replace").rstrip("\0")
    if kind in SIZES and len(data) != SIZES[kind]:
        return data.hex().upper()
    if kind in NUMBERS:
        return str(struct.unpack(NUMBERS[kind], data)[0])
    if kind == 13:
        return "true" if any(data) else "false"
    if kind == 15:
        a, b, c = struct.unpack("<IHH", data[:8])
        return f"{{{a:08x}-{b:04x}-{c:04x}-{data[8:10].hex()}-{data[10:].hex()}}}"
    if kind == 0x10 and len(data) in (4, 8):
        return str(int.from_bytes(data, "little"))
    if kind == 0x11:
        ticks = int.from_bytes(data, "little")
        try:
            moment = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=ticks // 10_000_000)
        except OverflowError:
            return data.hex().upper()
        return f"{moment:%Y-%m-%dT%H:%M:%S}.{ticks % 10_000_000:07d}Z"
    if kind == 0x12:
        y, mo, _, d, h, mi, s, ms = struct.unpack("<8H", data)
        return f"{y:04d}-{mo:02d}-{d:02d}T{h:02d}:{mi:02d}:{s:02d}.{ms:03d}Z"
    if kind == 0x13 and len(data) >= 8 and len(data) == 8 + 4 * data[1]:
        subs = struct.unpack(f"<{data[1]}I", data[8:])
        return "-".join(["S", str(data[0]), str(int.from_bytes(data[2:8], "big")), *map(str, subs)])
    if kind in (0x14, 0x15):
        return hex(int.from_bytes(data, "little"))
    return data.hex().upper()


def value_list(kind: int, data: bytes) -> list:
    """The items of a list value (type with 0x80 set), each as text."""
    base, size = kind & 0x7F, SIZES.get(kind & 0x7F)
    if base == 1:
        return data[:len(data) & ~1].decode("utf-16-le", "replace").removesuffix("\0").split("\0")
    if not size or len(data) % size:
        return [data.hex().upper()]
    return [value_text(base, data[i:i + size]) for i in range(0, len(data), size)]


class _Many(list):
    """The items of a list value. Windows writes the element around such a blank once per item."""


class Element:
    """A finished element: name, attributes (text) and children (elements and text)."""
    __slots__ = ("name", "attrs", "children")

    def __init__(self, name, attrs, children):
        self.name, self.attrs, self.children = name, attrs, children

    def text(self) -> str:
        return "".join(c for c in self.children if isinstance(c, str))

    def elements(self) -> list:
        return [c for c in self.children if isinstance(c, Element)]

    def find(self, name: str) -> "Element | None":
        return next((c for c in self.elements() if c.name == name), None)


class _Blank:
    """A blank in a form: which value goes here."""
    __slots__ = ("index",)

    def __init__(self, index):
        self.index = index


class _Page:
    """The BinXML of one chunk. All offsets count from the start of the chunk."""

    def __init__(self, data: bytes):
        self.data, self.forms, self.open, self.nodes = data, {}, set(), 0

    def u8(self, at):
        return self.data[at]

    def u16(self, at):
        return struct.unpack_from("<H", self.data, at)[0]

    def u32(self, at):
        return struct.unpack_from("<I", self.data, at)[0]

    def count(self):
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise NotReadable("the record unfolds into too many parts")

    def name(self, at: int) -> tuple:
        """(name, position after the reference and, at its first use, after the name itself)."""
        where, after = self.u32(at), at + 4
        length = self.u16(where + 6)
        if where < 512 or where > after or where + 8 + 2 * length > CHUNK:
            raise NotReadable("a name is outside the chunk")
        if where == after:
            after += 10 + 2 * length
        return self.data[where + 8:where + 8 + 2 * length].decode("utf-16-le", "replace"), after

    def _name_fits(self, at: int) -> bool:
        where = self.u32(at)
        return 512 <= where <= at + 4 and (where == at + 4 or where + 8 + 2 * self.u16(where + 6) <= at)

    def parts(self, at: int, depth: int, inside: bool) -> tuple:
        """Content (text, blanks, elements) until a token that ends it; (list, position of that token)."""
        out = []
        while True:
            token = self.u8(at) & ~0x40
            self.count()
            if token == 1:
                part, at = self.element(at, depth + 1, inside)
                out.append(part)
            elif token in (5, 7):                                    # text, CDATA
                at += 2 if token == 5 else 1
                length = self.u16(at)
                out.append(self.data[at + 2:at + 2 + 2 * length].decode("utf-16-le", "replace"))
                at += 2 + 2 * length
            elif token == 8:                                         # character by number
                out.append(chr(self.u16(at + 1)))
                at += 3
            elif token == 9:                                         # &lt; and so on
                name, at = self.name(at + 1)
                out.append({"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'"}.get(name, f"&{name};"))
            elif token in (0x0D, 0x0E):
                out.append(_Blank(self.u16(at + 1)))
                at += 4
            elif token == 0x0C:
                part, at = self.instance(at, depth + 1)
                out += part
            elif token == 0x0F:
                at += 4
            else:
                return out, at

    def element(self, at: int, depth: int, inside: bool) -> tuple:
        if depth > MAX_DEPTH:
            raise NotReadable("elements are nested too deeply")
        more = self.u8(at) & 0x40
        # inside a value the two bytes "dependency" are normally missing; the name offset shows which form it is
        at += 1 + (0 if inside else 2)
        if not self._name_fits(at + 4):
            at += 2 if inside else -2
        name, at = self.name(at + 4)
        attrs = []
        if more:
            at += 4
            while self.u8(at) & ~0x40 == 6:
                self.count()
                key, at = self.name(at + 1)
                value, at = self.parts(at, depth, inside)
                attrs.append((key, value))
        token = self.u8(at)
        if token == 3:
            return Element(name, attrs, []), at + 1
        if token != 2:
            raise NotReadable(f"unexpected token {token:#x} in element {name[:40]}")
        children, at = self.parts(at + 1, depth, inside)
        if self.u8(at) != 4:
            raise NotReadable(f"element {name[:40]} has no end")
        return Element(name, attrs, children), at + 1

    def instance(self, at: int, depth: int) -> tuple:
        """A form with its values filled in; (list of finished parts, position after it)."""
        if depth > MAX_DEPTH:
            raise NotReadable("templates are nested too deeply")
        where, after = self.u32(at + 6), at + 10
        if where < 512 or where > after:
            raise NotReadable("a template is outside the chunk")
        if where == after:
            after += 24 + self.u32(where + 20)
        if where not in self.forms:
            if where in self.open:
                raise NotReadable("a template contains itself")
            self.open.add(where)
            try:
                self.forms[where] = self.parts(where + 24, depth, False)[0]
            finally:
                self.open.discard(where)
        count = self.u32(after)
        at = after + 4 + 4 * count
        if at > CHUNK:
            raise NotReadable("the value list is cut short")
        values = []
        for i in range(count):
            size, kind = struct.unpack_from("<HB", self.data, after + 4 + 4 * i)
            if at + size > CHUNK:
                raise NotReadable("a value is cut short")
            if kind == BINXML:
                values.append(self.fill(self.parts(at, depth, True)[0], []) if size else [])
            elif kind & 0x80:
                values.append(_Many(value_list(kind, self.data[at:at + size])))
            else:
                values.append([value_text(kind, self.data[at:at + size])])
            at += size
        return self.fill(self.forms[where], values), at

    def fill(self, parts: list, values: list) -> list:
        out = []
        for part in parts:
            self.count()
            if isinstance(part, _Blank):
                value = values[part.index] if part.index < len(values) else []
                out += [", ".join(value)] if isinstance(value, _Many) else value
            elif isinstance(part, Element) and not isinstance(part.attrs, dict):
                attrs = {k: "".join(x for x in self.fill(v, values) if isinstance(x, str)) for k, v in part.attrs}
                only = part.children[0] if len(part.children) == 1 else None
                value = values[only.index] if isinstance(only, _Blank) and only.index < len(values) else None
                if isinstance(value, _Many):
                    for item in value:
                        self.count()
                        out.append(Element(part.name, attrs, [item]))
                else:
                    out.append(Element(part.name, attrs, self.fill(part.children, values)))
            else:
                out.append(part)
        return out

    def record(self, at: int) -> Element:
        self.nodes = 0
        parts = self.fill(self.parts(at, 0, False)[0], [])
        root = next((p for p in parts if isinstance(p, Element)), None)
        if root is None:
            raise NotReadable("the record holds no event")
        return root


class Event:
    """record: the number inside the event, or the one of the file entry when the event could not be read. An export
    (wevtutil epl) gives the file entries new numbers; the number inside stays the original one."""
    __slots__ = ("record", "entry", "sid", "time", "provider", "event_id", "level", "channel", "computer", "data", "tree")

    def __init__(self, record: int, when: int, root: Element | None):
        self.record, self.entry, self.time, self.tree, self.sid = record, record, iso(when), root, None
        self.provider = self.event_id = self.level = self.channel = self.computer = None
        self.data = {}
        system = root.find("System") if root else None
        if system:
            def get(name):
                found = system.find(name)
                return found.text() if found else None
            provider = system.find("Provider")
            self.provider = (provider.attrs.get("Name") or provider.attrs.get("EventSourceName")) if provider else None
            number, self.level = get("EventID"), get("Level")
            self.event_id = int(number) if number and number.isascii() and number.isdigit() else None
            self.channel, self.computer = get("Channel"), get("Computer")
            number, security = get("EventRecordID"), system.find("Security")
            if number and number.isascii() and number.isdigit() and len(number) <= 20:
                self.record = int(number)
            self.sid = (security.attrs.get("UserID") or None) if security else None
        for part in root.elements() if root else []:
            if part is not system:
                self._collect(part)

    def _collect(self, element: Element):
        below = element.elements()
        for child in below:
            self._collect(child)
        if not below and (element.children or element.name == "Data"):
            name = base = (element.attrs.get("Name") if element.name == "Data" else None) or element.name
            number = 2
            while name in self.data:
                name, number = f"{base} {number}", number + 1
            self.data[name] = element.text()

    def as_dict(self) -> dict:
        return {"record": self.record, "time": self.time, "provider": self.provider, "event_id": self.event_id,
                "level": self.level, "sid": self.sid, "channel": self.channel, "computer": self.computer, "data": self.data}


class Log:
    def __init__(self):
        self.events, self.notes, self.unreadable, self.missing = [], [], 0, []

    def note(self, text: str):
        if text not in self.notes and len(self.notes) < 50:
            self.notes.append(text)


def read(data: bytes, max_events: int = MAX_EVENTS, time_limit: float = 60.0, keep_tree: bool = False) -> Log:
    if len(data) < HEADER or data[:8] != b"ElfFile\0":
        raise NotReadable("this is not a Windows event log (no ElfFile header, or the header is cut short)")
    log, stop = Log(), time.monotonic() + time_limit
    major, chunks = struct.unpack_from("<H", data, 38)[0], struct.unpack_from("<H", data, 42)[0]
    if major != 3:
        raise NotReadable(f"event log format {major} is not known")
    if zlib.crc32(data[:120]) != struct.unpack_from("<I", data, 124)[0]:
        log.note("the checksum of the log header does not match; the header may be damaged")
    if struct.unpack_from("<I", data, 120)[0] & 1:
        log.note("the log was not closed properly when it was copied; the newest events may be missing")
    if len(data) < HEADER + chunks * CHUNK:
        log.note("the log file is shorter than its header says")
    for number, start in enumerate(range(HEADER, len(data), CHUNK), 1):
        chunk = data[start:start + CHUNK].ljust(CHUNK, b"\0")
        if chunk[:8] != b"ElfChnk\0":
            if any(chunk):
                log.note(f"chunk {number} has no valid header and was not read")
            continue
        if not _chunk(chunk, number, log, max_events, stop, keep_tree):
            break
    log.events.sort(key=lambda e: e.record)
    if log.unreadable:
        log.note(f"{log.unreadable} event{'' if log.unreadable == 1 else 's'} could not be read completely")
    renumbered = any(e.record != e.entry for e in log.events)
    before = None
    for event in log.events:
        if renumbered and event.event_id is None:
            continue                                                 # its original number is not known
        if before is not None and event.record > before + 1:
            log.missing.append((before + 1, event.record - 1))
        before = event.record
    return log


def _chunk(chunk: bytes, number: int, log: Log, max_events: int, stop: float, keep_tree: bool) -> bool:
    free, check = struct.unpack_from("<II", chunk, 48)
    if zlib.crc32(chunk[:120] + chunk[128:512]) != struct.unpack_from("<I", chunk, 124)[0]:
        log.note(f"the checksum of the header of chunk {number} does not match; it may be damaged")
    if not 512 <= free <= CHUNK:
        free = CHUNK
        log.note(f"the size of chunk {number} is not valid; it was read up to its end")
    elif zlib.crc32(chunk[512:free]) != check:
        log.note(f"the checksum of the events in chunk {number} does not match; they may be damaged")
    page, at = _Page(chunk), 512
    while at + 28 <= free:
        if chunk[at:at + 4] != b"**\0\0":
            if free != CHUNK or any(chunk[at:at + 28]):
                log.note(f"chunk {number} could only be read in part")
            return True
        if len(log.events) >= max_events:
            log.note(f"only the first {max_events} events were read")
            return False
        if time.monotonic() > stop:
            log.note(f"reading stopped at the time limit after {len(log.events)} events")
            return False
        size, record, when = struct.unpack_from("<IQQ", chunk, at + 4)
        if size < 28 or at + size > CHUNK:
            log.note(f"chunk {number} could only be read in part")
            return True
        try:
            event = Event(record, when, page.record(at + 24))
        except (NotReadable, struct.error, IndexError, RecursionError):
            event = Event(record, when, None)
            log.unreadable += 1
        if not keep_tree:
            event.tree = None
        log.events.append(event)
        at += size
    return True


def cleared(log: Log) -> list:
    """Events that say a log was cleared: 1102 (Security) and 104 (any other log, written to System)."""
    out = []
    for e in log.events:
        if (e.provider or "").lower() == "microsoft-windows-eventlog" and e.event_id in (1102, 104):
            out.append({"log": e.data.get("Channel") or e.channel or "not named", "user": e.data.get("SubjectUserName") or None,
                        "domain": e.data.get("SubjectDomainName") or None, "sid": e.data.get("SubjectUserSid") or e.sid,
                        "backup": e.data.get("BackupPath") or None, "event_id": e.event_id, "record": e.record, "time": e.time,
                        "computer": e.computer})
    return out
