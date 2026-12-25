"""Build a small Windows registry hive (regf 1.5) byte by byte for tests. Nothing here comes from a real computer.

A key is a dict: {"values": [(name, type, bytes)], "keys": {name: key}, "time": FILETIME, "list": "lh"|"lf"|"li"|"ri"}."""
import struct

NONE = 0xFFFFFFFF


def filetime(seconds: int) -> int:
    """FILETIME of a Unix time in seconds."""
    return (seconds + 11644473600) * 10_000_000


def sz(text: str) -> bytes:
    return text.encode("utf-16-le") + b"\0\0"


class _Bin:
    def __init__(self):
        self.data = bytearray(32)

    def cell(self, body: bytes) -> int:
        at = len(self.data)
        size = (len(body) + 4 + 7) & ~7
        self.data += struct.pack("<i", -size) + body + bytes(size - 4 - len(body))
        return at


def _name(text: str) -> tuple:
    try:
        return text.encode("latin-1"), True
    except UnicodeEncodeError:
        return text.encode("utf-16-le"), False


def _value(b: _Bin, name: str, kind: int, data: bytes) -> int:
    raw, plain = _name(name)
    if len(data) <= 4:
        size, where = 0x80000000 | len(data), int.from_bytes(data.ljust(4, b"\0"), "little")
    elif len(data) > 16344:
        parts = [b.cell(data[i:i + 16344]) for i in range(0, len(data), 16344)]
        listing = b.cell(struct.pack(f"<{len(parts)}I", *parts))
        size, where = len(data), b.cell(struct.pack("<2sHI", b"db", len(parts), listing))
    else:
        size, where = len(data), b.cell(data)
    return b.cell(struct.pack("<2sHIIIHH", b"vk", len(raw), size, where, kind, 1 if plain else 0, 0) + raw)


def _key(b: _Bin, name: str, key: dict, parent: int, root: bool = False) -> int:
    raw, plain = _name(name)
    at = b.cell(bytes(76) + raw)
    children = [_key(b, n, k, at) for n, k in key.get("keys", {}).items()]
    values = [_value(b, *v) for v in key.get("values", [])]
    kind, listing = key.get("list", "lh"), NONE
    if children and kind in ("lf", "lh"):
        listing = b.cell(struct.pack("<2sH", kind.encode(), len(children)) + b"".join(struct.pack("<II", c, 0) for c in children))
    elif children:
        half = len(children) // 2 or 1
        groups = [children] if kind == "li" else [children[:half], children[half:]]
        lists = [b.cell(struct.pack(f"<2sH{len(g)}I", b"li", len(g), *g)) for g in groups if g]
        listing = lists[0] if kind == "li" else b.cell(struct.pack(f"<2sH{len(lists)}I", b"ri", len(lists), *lists))
    vlist = b.cell(struct.pack(f"<{len(values)}I", *values)) if values else NONE
    head = struct.pack("<2sHQIIIIIIIIII", b"nk", (0x20 if plain else 0) | (0x0C if root else 0), key.get("time", 0), 0, parent,
                       len(children), 0, listing, NONE, len(values), vlist, NONE, NONE) + bytes(20) + struct.pack("<HH", len(raw), 0)
    b.data[at + 4:at + 4 + 76] = head
    return at


def build_hive(tree: dict, dirty: bool = False, name: str = "SYSTEM") -> bytes:
    b = _Bin()
    root = _key(b, "ROOT", tree, NONE, root=True)
    size = (len(b.data) + 4095) & ~4095
    left = size - len(b.data)
    if left:
        b.data += struct.pack("<i", left) + bytes(left - 4)
    b.data[:32] = struct.pack("<4sIIQQI", b"hbin", 0, size, 0, 0, 0)
    head = bytearray(4096)
    struct.pack_into("<4sIIQIIIIIII", head, 0, b"regf", 5, 4 if dirty else 5, filetime(1_790_000_000), 1, 5, 0, 1, root, size, 1)
    head[48:48 + 2 * len(name)] = name.encode("utf-16-le")
    check = 0
    for (word,) in struct.iter_unpack("<I", head[:508]):
        check ^= word
    struct.pack_into("<I", head, 508, check or 1)
    return bytes(head + b.data)
