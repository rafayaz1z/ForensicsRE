"""Build a small Windows event log (.evtx) byte by byte for tests. Nothing here comes from a real computer.

An element is (name, {attribute: part}, [parts]); a part is text, Sub(index, type) or, inside a list, an element."""
import struct
import zlib

CHUNK = 65536


class Sub:
    def __init__(self, index, kind, optional=True):
        self.index, self.kind, self.optional = index, kind, optional


def filetime(seconds):
    return int((seconds + 11644473600) * 10_000_000)


def wide(text):
    return text.encode("utf-16-le")


class Chunk:
    def __init__(self):
        self.buf, self.names, self.templates, self.ids, self.last = bytearray(512), {}, {}, [], 0

    def name(self, text):
        """The 4-byte offset of a name; the name itself follows at its first use."""
        if text in self.names:
            self.buf += struct.pack("<I", self.names[text])
            return
        at = self.names[text] = len(self.buf) + 4
        self.buf += struct.pack("<IIHH", at, 0, 0, len(text)) + wide(text) + b"\0\0"

    def part(self, part, dependency):
        if isinstance(part, Sub):
            self.buf += struct.pack("<BHB", 0x0E if part.optional else 0x0D, part.index, part.kind)
        elif isinstance(part, str):
            self.buf += struct.pack("<BBH", 5, 1, len(part)) + wide(part)
        else:
            self.element(part, dependency)

    def element(self, element, dependency=True):
        name, attrs, children = element
        self.buf += bytes([0x41 if attrs else 1]) + (b"\xff\xff" if dependency else b"")
        size_at = len(self.buf)
        self.buf += bytes(4)
        self.name(name)
        if attrs:
            list_at = len(self.buf)
            self.buf += bytes(4)
            for i, (key, value) in enumerate(attrs.items()):
                self.buf += bytes([6 if i == len(attrs) - 1 else 0x46])
                self.name(key)
                self.part(value, dependency)
            struct.pack_into("<I", self.buf, list_at, len(self.buf) - list_at - 4)
        if children:
            self.buf += b"\x02"
            for child in children:
                self.part(child, dependency)
            self.buf += b"\x04"
        else:
            self.buf += b"\x03"
        struct.pack_into("<I", self.buf, size_at, len(self.buf) - size_at - 4)

    def instance(self, key, template, values):
        """Fragment with a template instance; the definition is written at its first use. A value is (type, bytes) or
        (0x21, (key, template, values)) for a nested template, or (0x21, element) for a plain nested element."""
        self.buf += b"\x0f\x01\x01\x00\x0c\x01" + struct.pack("<I", key)
        if key in self.templates:
            self.buf += struct.pack("<I", self.templates[key])
        else:
            at = self.templates[key] = len(self.buf) + 4
            self.buf += struct.pack("<II", at, 0) + struct.pack("<I", key) + bytes(12)
            size_at = len(self.buf)
            self.buf += bytes(4) + b"\x0f\x01\x01\x00"
            self.element(template)
            self.buf += b"\x00"
            struct.pack_into("<I", self.buf, size_at, len(self.buf) - size_at - 4)
        self.buf += struct.pack("<I", len(values))
        table = len(self.buf)
        self.buf += bytes(4 * len(values))
        for i, (kind, data) in enumerate(values):
            start = len(self.buf)
            if kind == 0x21 and isinstance(data[0], int):
                self.instance(*data)
                self.buf += b"\x00"
            elif kind == 0x21:
                self.buf += b"\x0f\x01\x01\x00"
                self.element(data, dependency=False)
                self.buf += b"\x00"
            else:
                self.buf += data
            struct.pack_into("<HBB", self.buf, table + 4 * i, len(self.buf) - start, kind, 0)

    def record(self, number, when, key, template, values):
        at = self.last = len(self.buf)
        self.ids.append(number)
        self.buf += struct.pack("<IIQQ", 0x2A2A, 0, number, filetime(when))
        self.instance(key, template, values)
        self.buf += b"\x00"
        size = len(self.buf) - at + 4
        self.buf += struct.pack("<I", size)
        struct.pack_into("<I", self.buf, at + 4, size)

    def finish(self):
        free = len(self.buf)
        assert free <= CHUNK
        first, last = (min(self.ids), max(self.ids)) if self.ids else (0, 0)
        struct.pack_into("<8sQQQQIIII", self.buf, 0, b"ElfChnk\0", first, last, first, last, 128, self.last, free,
                         zlib.crc32(bytes(self.buf[512:free])))
        struct.pack_into("<I", self.buf, 124, zlib.crc32(bytes(self.buf[:120]) + bytes(self.buf[128:512])))
        return bytes(self.buf) + bytes(CHUNK - free)


def build_evtx(chunks, flags=0):
    ids = [i for c in chunks for i in c.ids]
    head = bytearray(4096)
    struct.pack_into("<8sQQQIHHHH", head, 0, b"ElfFile\0", 0, max(len(chunks) - 1, 0), max(ids, default=0) + 1, 128, 2, 3, 4096, len(chunks))
    struct.pack_into("<I", head, 120, flags)
    struct.pack_into("<I", head, 124, zlib.crc32(bytes(head[:120])))
    return bytes(head) + b"".join(c.finish() for c in chunks)


def system_part(extra):
    """The usual Event template: provider 0, id 1, time 2, record 3, channel 4, computer 5, body 6."""
    return ("Event", {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}, [
        ("System", {}, [
            ("Provider", {"Name": Sub(0, 1)}, []), ("EventID", {}, [Sub(1, 6)]), ("Level", {}, [Sub(7, 4)]),
            ("TimeCreated", {"SystemTime": Sub(2, 0x11)}, []), ("EventRecordID", {}, [Sub(3, 10)]),
            ("Channel", {}, [Sub(4, 1)]), ("Computer", {}, [Sub(5, 1)]),
            ("Security", {"UserID": Sub(8, 0x13)}, [])]),
        (extra, {}, [Sub(6, 0x21)])])


def event(chunk, number, when, provider, event_id, channel, body, extra="UserData", computer="LAB-PC", original=None, sid=None):
    """original: the number the event had in its log, when an export gave it a new one."""
    chunk.record(number, when, 100 if extra == "UserData" else 101, system_part(extra), [
        (1, wide(provider)), (6, struct.pack("<H", event_id)), (0x11, struct.pack("<Q", filetime(when))),
        (10, struct.pack("<Q", original or number)), (1, wide(channel)), (1, wide(computer)), (0x21, body), (4, b"\x04"),
        (0x13, sid) if sid else (0, b"")])


CLEARED_NS = "http://manifests.microsoft.com/win/2004/08/windows/eventlog"


def cleared_security(sid, user, domain):
    return (200, ("LogFileCleared", {"xmlns": CLEARED_NS}, [
        ("SubjectUserSid", {}, [Sub(0, 0x13)]), ("SubjectUserName", {}, [Sub(1, 1)]),
        ("SubjectDomainName", {}, [Sub(2, 1)]), ("SubjectLogonId", {}, [Sub(3, 0x15)])]),
        [(0x13, sid), (1, wide(user)), (1, wide(domain)), (0x15, struct.pack("<Q", 0x3E7))])


def cleared_system(user, domain, channel, backup=""):
    return (201, ("LogFileCleared", {"xmlns": CLEARED_NS}, [
        ("SubjectUserName", {}, [Sub(0, 1)]), ("SubjectDomainName", {}, [Sub(1, 1)]),
        ("Channel", {}, [Sub(2, 1)]), ("BackupPath", {}, [Sub(3, 1)])]),
        [(1, wide(user)), (1, wide(domain)), (1, wide(channel)), (1, wide(backup))])
