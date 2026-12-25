#!/usr/bin/env python3
"""Put an NTFS test image into a state that a Linux-made image never has (for make_menu_disks.sh; lab images only).

    ntfs_test_state.py IMAGE used      volume marked dirty; $LogFile starts with a restart page, log closed
    ntfs_test_state.py IMAGE pending   volume marked dirty; the restart page says the log is still in use by NTFS

Why: the kernel driver ntfs3 acts on both when it may write. "used": a read-write mount overwrites $LogFile with FF
bytes. "pending": the journal would have to be replayed (a read-write mount is refused). A read-only mount must leave
every byte alone in both states. The pages are made up here; no Windows wrote them, and no real pending change is in
the log (not checked: a log with real pending changes from Windows).
"""
import struct
import sys

SECTOR = 512


def attributes(rec):
    o = struct.unpack_from("<H", rec, 20)[0]
    while True:
        kind, size = struct.unpack_from("<II", rec, o)
        if kind == 0xFFFFFFFF:
            return
        yield kind, o, size
        o += size


def restart_page(log_size, pending):
    page = bytearray(4096)
    struct.pack_into("<4sHHQIIHHH", page, 0, b"RSTR", 0x1E, 9, 0, 4096, 4096, 0x30, 1, 1)
    free, used = (0xFFFF, 0) if pending else (0, 0xFFFF)
    lsn = 0x400000
    struct.pack_into("<QHHHHIHHQIHHI", page, 0x30, lsn, 1, free, used, 2, 67 - log_size.bit_length(), 0xA0, 0x40,
                     log_size, 0, 0x30, 0x40, 1)
    struct.pack_into("<QQHHH6xI", page, 0x70, lsn, lsn if pending else 0, 0xFFFF, 0xFFFF, 0, 8)
    page[0x90:0x98] = "NTFS".encode("utf-16-le")
    page[0x1E:0x20] = b"\x01\x00"                          # update sequence: last two bytes of every sector
    for i in range(8):
        end = (i + 1) * SECTOR - 2
        page[0x20 + 2 * i:0x22 + 2 * i] = page[end:end + 2]
        page[end:end + 2] = b"\x01\x00"
    return bytes(page)


def change(path, state):
    with open(path, "r+b") as f:
        boot = f.read(SECTOR)
        if boot[3:7] != b"NTFS":
            raise SystemExit(f"{path}: not an NTFS volume")
        cluster = struct.unpack_from("<H", boot, 11)[0] * boot[13]
        mft, mirror = (c * cluster for c in struct.unpack_from("<QQ", boot, 48))
        f.seek(mft + 2 * 1024)                             # record 2: $LogFile
        rec = f.read(1024)
        kind, o, _ = next(a for a in attributes(rec) if a[0] == 0x80)
        size = struct.unpack_from("<Q", rec, o + 48)[0]
        runs = rec[o + struct.unpack_from("<H", rec, o + 32)[0]:]
        ln, lo = runs[0] & 15, runs[0] >> 4
        first = int.from_bytes(runs[1 + ln:1 + ln + lo], "little") * cluster
        page = restart_page(size, state == "pending")
        f.seek(first)
        f.write(page + page)                               # both copies of the restart page
        for base in (mft, mirror):                         # record 3: $Volume, VOLUME_INFORMATION flags, bit 0 = dirty
            f.seek(base + 3 * 1024)
            rec = f.read(1024)
            o = next(a[1] for a in attributes(rec) if a[0] == 0x70)
            f.seek(base + 3 * 1024 + o + struct.unpack_from("<H", rec, o + 20)[0] + 10)
            f.write(b"\x01")
    return first


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[2] not in ("used", "pending"):
        raise SystemExit(__doc__)
    print(f"{sys.argv[1]}: {sys.argv[2]} log page at byte {change(sys.argv[1], sys.argv[2])}, volume marked dirty")
