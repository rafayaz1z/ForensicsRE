"""Shell items and BagMRU trees, built byte by byte for tests (layout: libyal/libfwsi). Nothing comes from a real computer."""
import struct
import uuid

from hive_builder import filetime
from prefetch_builder import wide

THIS_PC, NETWORK = "20d04fe0-3aea-1069-a2d8-08002b30309d", "f02c1a0d-be21-4350-88b0-7367fc96ef3c"
DOWNLOADS, REMOVABLE, PHONES = "374de290-123f-4565-9164-39c4925e467b", "f5fb2c77-0e2f-4a16-a381-3e560c68bc83", "35786d3c-b075-49b9-88dd-029876e11c01"
DELEGATE = uuid.UUID("5e591a74-df96-48d3-8d67-1733bcee28ba").bytes_le


def guid(text):
    return uuid.UUID(text).bytes_le


def fat(y, mo, d, h, mi, s):
    return struct.pack("<HH", (y - 1980) << 9 | mo << 5 | d, h << 11 | mi << 5 | s // 2)


WHEN = fat(2026, 9, 21, 14, 13, 20)
WHEN_TEXT = "2026-09-21T14:13:20+00:00"


def item(body):
    return struct.pack("<H", len(body) + 2) + body


def root(number=THIS_PC):
    return item(b"\x1f\x50" + guid(number))


def volume(name="E:\\", kind=0x2F):
    return item(bytes([kind]) + name.encode().ljust(22, b"\0"))


def entry(name, version=9, folder=True, short=None, when=WHEN, mft=(1234, 5), lead=None):
    short = (short or name[:8]).encode("cp1252", "replace") + b"\0"
    short += b"\0" * (len(short) % 2)
    front = bytes([0x31 if folder else 0x32, 0]) + struct.pack("<I", 0 if folder else 99) + when + struct.pack("<H", 0x10 if folder else 0x20) + short
    mid = b""
    if version >= 7:
        mid += b"\0\0" + mft[0].to_bytes(6, "little") + mft[1].to_bytes(2, "little") + bytes(8)
    if version >= 3:
        mid += b"\0\0"
    if version >= 9:
        mid += bytes(4)
    if version >= 8:
        mid += bytes(4)
    text = wide(name) + b"\0\0"
    size = 18 + len(mid) + len(text) + 2
    block = struct.pack("<HHI", size, version, 0xBEEF0004) + when + when + struct.pack("<H", 18 + len(mid)) + mid + text + struct.pack("<H", 2 + len(front))
    return item(front + block)


def network(name, kind=0xC3, about=None):
    return item(bytes([kind, 1, 0x80 if about else 0]) + name.encode("cp1252") + b"\0" + (about.encode() + b"\0" if about else b"") + b"\0\0")


def known_folder(number=DOWNLOADS):
    body = struct.pack("<IHH", 0x23FEBBEE, 0, 16) + guid(number)
    return item(b"\0\0" + struct.pack("<H", len(body)) + body + b"\0\0")


def removable(name="E:\\"):
    inner = volume(name)[2:]
    body = struct.pack("<IH", 0xF5A6B710, len(inner)) + inner + b"\0\0"
    return item(b"\x1f\0" + struct.pack("<H", len(body)) + body + DELEGATE + guid(REMOVABLE))


def own_folder(name="AppData"):
    """A folder of the user's profile: a small folder entry inside a delegate item."""
    whole = entry(name)
    cut = whole.index(b"\x04\0\xef\xbe") - 4
    inner = whole[2:cut]
    body = b"CFSF" + struct.pack("<H", len(inner)) + inner + b"\0\0"
    return item(b"\x74\0" + struct.pack("<H", len(body)) + body + DELEGATE + guid("dffacdc5-679f-4156-8947-c5c76bc0b67f") + whole[cut:])


def page(name="Desktop Background"):
    value = struct.pack("<IBII", 10, 0, 0x1F, len(name) + 1) + wide(name) + b"\0\0"
    value = struct.pack("<I", len(value) + 4) + value
    store = b"1SPS" + guid("b725f130-47ef-101a-a5f1-02608c9eebac") + value + bytes(4)
    store = struct.pack("<I", len(store) + 4) + store + bytes(4)
    body = struct.pack("<IHH", 0xBEEBEE00, len(store), 0) + store
    return item(b"\0\0" + struct.pack("<H", len(body)) + body + b"\0\0")


def phone(name="Galaxy", storage="SID-{1}"):
    texts = [name, storage, "Generic"]
    body = struct.pack("<IIHHHHI", 0x10312005, 3, 0, 0, 0, 0, 0) + bytes(8) + struct.pack("<IIIII", 0, *(len(t) + 1 for t in texts), 0)
    body += b"".join(wide(t) + b"\0\0" for t in texts)
    return item(b"\0\0" + struct.pack("<H", len(body)) + body)


def phone_folder(name="DCIM"):
    body = struct.pack("<IIHHHHI", 0x07192006, 0, 0, 0, 0, 0, 0) + struct.pack("<QQ", filetime(1_790_000_000), 0) + bytes(16) + struct.pack("<IIII", 0, len(name) + 1, len(name) + 1, 3)
    body += wide(name) + b"\0\0" + wide(name) + b"\0\0" + wide("o1") + b"\0\0"
    return item(b"\0\0" + struct.pack("<H", len(body)) + body)


def zip_folder(name="inner"):
    head = bytearray(92 - 2)
    head[36 - 2:44 - 2] = wide("N/A") + b"\0\0"
    struct.pack_into("<II", head, 84 - 2, len(name), 0)
    return item(bytes(head) + wide(name) + b"\0\0" + b"\0\0" + bytes(4))


def address(text="ftp://10.0.0.7/"):
    return item(b"\x61\x80\0\0" + wide(text) + b"\0\0\0\0")


def bag(node, time):
    """node: {(number, item bytes): node}; the first one is the newest."""
    order = [n for n, _ in node]
    return {"values": [(str(n), 3, raw + b"\0\0") for n, raw in node] + [("MRUListEx", 3, struct.pack(f"<{len(order) + 1}I", *order, 0xFFFFFFFF)), ("NodeSlot", 4, struct.pack("<I", 1))],
            "keys": {str(n): bag(below, time - 100) for (n, _), below in node.items()}, "time": filetime(time)}
