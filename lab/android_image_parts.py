"""LAB ONLY (reva-more-03, Ubuntu VM): real .vdex and .odex files for the check of our reader. A system image of the Android emulator (AOSP, not in our repository) is read
while it is downloaded; only the .vdex and .odex files found in it are kept. Nothing of it is run.
    python3 -I lab/android_image_parts.py URL NEWFOLDER [MOST MIB]     URL: https://dl.google.com/android/repository/sys-img/android/x86-28_r04.zip and so on"""
import os
import struct
import sys
import time
import urllib.request
import zlib

PIECE, KEEP = 1 << 20, 10 << 20
url, out, most = sys.argv[1], sys.argv[2], int((sys.argv + [100])[3]) << 20
os.makedirs(out)
place, web, counts, saved, large, begun = 0, None, {}, 0, 0, time.time()


def raw(n):
    """n bytes of the download; a broken connection is taken up again at the same place."""
    global place, web
    got, tries = [], 0
    while n:
        try:
            web = web or urllib.request.urlopen(urllib.request.Request(url, headers={"Range": f"bytes={place}-"}), timeout=20)
            d = web.read(n)
        except OSError as exc:
            tries, web = tries + 1, None
            print("again at", place, exc, flush=True)
            if tries > 8:
                raise
            time.sleep(2)
            continue
        if not d:
            raise EOFError
        place, n = place + len(d), n - len(d)
        got.append(d)
    return b"".join(got)


def listed():
    """{name: (method, packed size, place)} from the list at the end of the archive."""
    out, total = {}, int(urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=20).headers["Content-Length"])
    end = urllib.request.urlopen(urllib.request.Request(url, headers={"Range": f"bytes={total - 65536}-"}), timeout=20).read()
    p = end.find(b"PK\1\2")
    while p >= 0 and end[p:p + 4] == b"PK\1\2":
        method, _, _, size, whole, a, b, c, _, _, _, begin = struct.unpack_from("<HIIIIHHHHHII", end, p + 10)
        more = end[p + 46 + a:p + 46 + a + b]
        wide = [x for x in (whole, size, begin) if x == 0xFFFFFFFF]
        if wide:
            at = more.find(b"\1\0") + 4
            values = list(struct.unpack_from(f"<{len(wide)}Q", more, at))
            whole, size, begin = (values.pop(0) if x == 0xFFFFFFFF else x for x in (whole, size, begin))
        out[end[p + 46:p + 46 + a].decode()] = method, size, begin
        p += 46 + a + b + c
    return out


def content(method, size):
    """The bytes of one ZIP member, piece by piece."""
    z = zlib.decompressobj(-15)
    while size:
        d = raw(min(size, PIECE))
        size -= len(d)
        yield z.decompress(d) if method == 8 else d


def look(pieces):
    """Files begin at whole 4,096-byte blocks and nearly always lie in one piece."""
    buf, base = bytearray(), 0
    for d in pieces:
        buf += d
        if len(buf) >= 4 * KEEP:
            end = (len(buf) - KEEP) & -4096
            scan(buf, end, base)
            del buf[:end]
            base += end
        if saved > most:
            return
    scan(buf, len(buf), base)


def size_of(b, at):
    """(kind, size) of the file that begins here, from its own header."""
    if b[at:at + 4] == b"vdex":
        version, w = bytes(b[at + 4:at + 7]).decode("latin-1"), struct.unpack_from("<8I", b, at + 8)
        if version >= "027":
            return "vdex", max([12 + 12 * w[0]] + [sum(struct.unpack_from("<II", b, at + 16 + 12 * i)) for i in range(min(w[0], 8))])
        if version < "011":
            return "vdex", 24 + 4 * w[0] + w[1] + w[2] + w[3]
        head = 28 if version >= "020" else 20
        size = head + 4 * w[1] + w[2] + (w[3] + w[4] if head == 28 else 0)
        if w[0] != 0x303030:
            size += 12 + sum(struct.unpack_from("<3I", b, at + head + 4 * w[1]))
        return "vdex", size
    if b[at:at + 4] == b"dey\n":
        w = struct.unpack_from("<6I", b, at + 8)
        return "odex", max(w[4] + w[5], w[2] + w[3], w[0] + w[1])
    if b[at:at + 4] == b"\x7fELF" and b[at + 4096:at + 4100] == b"oat\n":
        wide = b[at + 4] == 2
        table, = struct.unpack_from("<Q" if wide else "<I", b, at + (40 if wide else 32))
        each, number = struct.unpack_from("<HH", b, at + (58 if wide else 46))
        return "odex", table + each * number
    return "", 0


def scan(buf, end, base):
    global saved, large
    for at in range(0, end - 4200, 4096):
        kind, size = size_of(buf, at) if buf[at] in b"vd\x7f" else ("", 0)
        if not kind or saved > most:
            continue
        if size > KEEP or at + size > len(buf):
            large += 1
            continue
        counts[kind] = counts.get(kind, 0) + 1
        saved += size
        with open(f"{out}/{base + at:010x}.{kind}", "wb") as f:
            f.write(buf[at:at + size])


name, (method, size, place) = next((n, r) for n, r in listed().items() if n.endswith("system.img"))
a, b = struct.unpack("<HH", raw(30)[26:])
raw(a + b)
look(content(method, size))
print(url.rsplit("/", 1)[1], counts, "saved", saved >> 20, "MiB, too large to keep", large, "read", place >> 20, "MiB in", round(time.time() - begun), "s", flush=True)
