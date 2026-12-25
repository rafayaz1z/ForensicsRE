"""Small OLE files with a VBA project and small PDFs, written byte by byte (gap G8, re-09). Harmless texts only."""
import struct
import zlib


def pack_vba(data):
    """MS-OVBA container with literal bytes only, except one copy token at the start of long runs."""
    out = bytearray(b"\x01")
    for at in range(0, len(data), 4096):
        part, body, i = data[at:at + 4096], bytearray(), 0
        while i < len(part):
            flags, items = 0, bytearray()
            for bit in range(8):
                if i >= len(part):
                    break
                run = 0
                while i and i + run < len(part) and run < 18 and part[i + run] == part[i - 1]:
                    run += 1
                if run >= 3:
                    bits = max(4, (i - 1).bit_length())
                    run = min(run, (0xFFFF >> bits) + 3)
                    items += struct.pack("<H", run - 3)
                    flags |= 1 << bit
                    i += run
                else:
                    items.append(part[i])
                    i += 1
            body.append(flags)
            body += items
        out += struct.pack("<H", 0xB000 | (len(body) - 1)) + body
    return bytes(out)


def ole(streams):
    """{path with "/": bytes}; no small sectors: the header says that every stream uses whole ones."""
    names = ["Root Entry"]
    for path in streams:
        parts = path.split("/")
        for i in range(1, len(parts) + 1):
            if "/".join(parts[:i]) not in names:
                names.append("/".join(parts[:i]))
    data, fat, start, size = bytearray(), [], {}, {}
    for path, blob in streams.items():
        start[path], size[path] = len(fat), len(blob)
        n = max(1, -(-len(blob) // 512))
        fat += list(range(len(fat) + 1, len(fat) + n)) + [0xFFFFFFFE]
        data += blob.ljust(n * 512, b"\0")

    def children(p):
        return [i for i, n in enumerate(names) if i and (n.rpartition("/")[0] or "Root Entry") == p]
    rows = []
    for i, n in enumerate(names):
        short = n.rpartition("/")[2].encode("utf-16-le")
        kids = children(n)
        same = children(n.rpartition("/")[0] or "Root Entry") if i else []
        right = same[same.index(i) + 1] if i and same.index(i) + 1 < len(same) else 0xFFFFFFFF
        kind = 5 if not i else 2 if n in streams else 1
        rows.append(short.ljust(64, b"\0") + struct.pack("<HBBIII", len(short) + 2, kind, 1, 0xFFFFFFFF, right, kids[0] if kids else 0xFFFFFFFF)
                    + bytes(36) + struct.pack("<IQ", start.get(n, 0xFFFFFFFE if not i else 0), size.get(n, 0)))
    directory = b"".join(rows)
    directory = directory.ljust(-(-len(directory) // 512) * 512, b"\0")
    dir_start, n = len(fat), len(directory) // 512
    fat += list(range(len(fat) + 1, len(fat) + n)) + [0xFFFFFFFE]
    data += directory
    n_fat = 1
    while n_fat * 128 < len(fat) + n_fat:
        n_fat += 1
    at = len(fat)
    fat += [0xFFFFFFFD] * n_fat
    data += struct.pack(f"<{n_fat * 128}I", *fat, *[0xFFFFFFFF] * (n_fat * 128 - len(fat)))
    head = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16) + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + bytes(10)
            + struct.pack("<IIIIIIII", n_fat, dir_start, 0, 0, 0xFFFFFFFE, 0, 0xFFFFFFFE, 0)
            + struct.pack("<109I", *range(at, at + n_fat), *[0xFFFFFFFF] * (109 - n_fat)))
    return head + bytes(data)


def record(kind, data):
    return struct.pack("<HI", kind, len(data)) + data


def project(modules, folder="", compiled=b"P-CODE" * 9, missing=()):
    """Streams of a VBA project. modules: {name: source}"""
    rows = record(3, struct.pack("<H", 1252)) + struct.pack("<HI", 9, 4) + bytes(6)
    streams = {}
    for name, code in modules.items():
        raw = name.encode("cp1252")
        rows += record(0x19, raw) + record(0x1A, raw) + record(0x32, name.encode("utf-16-le")) + record(0x31, struct.pack("<I", len(compiled) if name not in missing else 99999))
        rows += record(0x21, b"") + record(0x2B, b"")
        streams[f"{folder}VBA/{name}"] = compiled + pack_vba(f'Attribute VB_Name = "{name}"\r\n{code}'.encode("cp1252"))
    streams[f"{folder}VBA/dir"] = pack_vba(rows)
    return streams


def pdf(objects, trailer=b"/Root 1 0 R"):
    """objects: {number: bytes, or (dictionary bytes, stream bytes)}"""
    out = b"%PDF-1.7\n"
    for n, body in objects.items():
        if isinstance(body, tuple):
            body = b"<<" + body[0] + b"/Length %d>>\nstream\n" % len(body[1]) + body[1] + b"\nendstream"
        out += b"%d 0 obj\n" % n + body + b"\nendobj\n"
    return out + b"trailer<<" + trailer + b">>\n%%EOF\n"


def packed(objects):
    """An object stream (objects inside an object)."""
    index, body = b"", b""
    for n, blob in objects.items():
        index += b"%d %d " % (n, len(body))
        body += blob + b" "
    return b"/Type/ObjStm/N %d/First %d/Filter/FlateDecode" % (len(objects), len(index)), zlib.compress(index + body)
