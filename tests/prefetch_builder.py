"""Small Prefetch files and shortcuts for the tests, built from the published layouts. No data of a real computer."""
import struct
from datetime import datetime, timezone

LNK_ID = bytes.fromhex("0114020000000000c000000000000046")


def ft(text):
    """'2026-12-18 10:03:10' (UTC) as FILETIME."""
    return int((datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp() + 11644473600) * 10_000_000)


def wide(s):
    return s.encode("utf-16-le")


def pack_literals(data):
    """LZXPRESS Huffman that uses no matches: every byte value gets an 8-bit code that equals the byte."""
    out = b""
    for at in range(0, len(data), 65536):
        part = data[at:at + 65536]
        part += b"\0" * (len(part) % 2)
        swapped = bytearray(len(part))
        swapped[0::2], swapped[1::2] = part[1::2], part[0::2]
        out += b"\x88" * 128 + bytes(128) + bytes(swapped) + b"\0\0"
    return out


def build_pf(name="NOTEPAD.EXE", runs=5, times=("2026-12-18 10:03:10", "2026-12-18 10:00:35"), files=(), volumes=(),
             version=30, packed=True, old30=False):
    """volumes: (device path, created text or None, serial)."""
    info = {23: 240, 26: 304, 30: 304 if old30 else 296, 31: 296}[version]
    count_at = {23: 152, 26: 208, 30: 208 if old30 else 200, 31: 200}[version]
    entry = 104 if version in (23, 26) else 96
    names = b"".join(wide(f) + b"\0\0" for f in files)
    table, paths = b"", b""
    for device, created, serial in volumes:
        table += struct.pack("<IIQI", len(volumes) * entry + len(paths), len(device), ft(created) if created else 0,
                             serial).ljust(entry, b"\0")
        paths += wide(device) + b"\0\0"
    head = bytearray(info)
    struct.pack_into("<I4sII", head, 0, version, b"SCCA", 0x11, info + len(names) + len(table) + len(paths))
    head[16:16 + 2 * len(name)] = wide(name)
    struct.pack_into("<I", head, 76, 0xC5670914)
    struct.pack_into("<9I", head, 84, info, 0, info, 0, info, len(names), info + len(names), len(volumes),
                     len(table) + len(paths))
    for i, t in enumerate(times):
        struct.pack_into("<Q", head, 128 + 8 * i, ft(t))
    struct.pack_into("<I", head, count_at, runs)
    data = bytes(head) + names + table + paths
    return b"MAM\x04" + struct.pack("<I", len(data)) + pack_literals(data) if packed else data


def build_lnk(path=None, drive=3, serial=0x0FEDCBA9, label="", unicode_path=False, network=None, uri=None, size=5,
              attributes=0x20, times=("2026-12-18 09:59:56",) * 3, relative=None, workdir=None, machine=None, extra=b""):
    flags, body = 0x80, b""
    if uri is not None:
        item = b"\x61\x80\0\0\0\0" + wide(uri) + b"\0\0"
        ids = struct.pack("<H", len(item) + 2) + item + b"\0\0"
        flags, body = flags | 1, body + struct.pack("<H", len(ids)) + ids
    if path is not None or network is not None:
        flags |= 2
        head = 0x24 if unicode_path else 0x1C
        offsets, data, kind = [0] * 6, b"", 0
        if path is not None:
            kind |= 1
            offsets[0] = head
            tag = label.encode("cp1252") + b"\0"
            data += struct.pack("<IIII", 16 + len(tag), drive, serial, 16) + tag
            offsets[1] = head + len(data)
            data += path.encode("cp1252", "replace") + b"\0"
        if network is not None:
            kind |= 2
            offsets[2] = head + len(data)
            share = network[0].encode("cp1252") + b"\0"
            data += struct.pack("<IIIII", 20 + len(share), 2, 20, 0, 0x20000) + share
        offsets[3] = head + len(data)
        data += (network[1].encode("cp1252") if network else b"") + b"\0"
        if unicode_path:
            data += b"\0" * (len(data) % 2)
            offsets[4] = head + len(data)
            data += wide(path) + b"\0\0"
            offsets[5] = head + len(data)
            data += b"\0\0"
        fixed = struct.pack("<II", head, kind) + struct.pack("<4I", *offsets[:4])
        if unicode_path:
            fixed += struct.pack("<2I", *offsets[4:])
        body += struct.pack("<I", 4 + len(fixed) + len(data)) + fixed + data
    for bit, text in ((8, relative), (16, workdir)):
        if text is not None:
            flags |= bit
            body += struct.pack("<H", len(text)) + wide(text)
    if machine:
        body += struct.pack("<IIII", 0x60, 0xA0000003, 0x58, 0) + machine.encode().ljust(16, b"\0") + bytes(64)
    head = struct.pack("<I16sII3QIIIHHII", 0x4C, LNK_ID, flags, attributes, *(ft(t) if t else 0 for t in times), size,
                       0, 1, 0, 0, 0, 0)
    return head + body + extra + b"\0\0\0\0"
