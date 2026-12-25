"""Hand-built disk images for the Stage 4a tests, written from scratch (no outside tool).

mbr_image(parts, size_sectors, ...)  -> bytes   parts: (type, start_lba, sectors[, status])
gpt_image(parts, size_sectors, ...)  -> bytes   parts: (type_guid, first_lba, last_lba, name)
Options allow damage: broken CRCs, a missing or different backup, loops in the extended chain, huge entry counts.
"""
from __future__ import annotations

import struct
import uuid
import zlib

SS = 512
LINUX = "0fc63daf-8483-4772-8e79-3d69d8477de4"
BASIC = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
ESP = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
DISK_GUID = "12345678-1234-5678-9abc-def012345678"


def mbr_entry(ptype, start, sectors, status=0x00):
    return struct.pack("<B3sB3sII", status, b"\xfe\xff\xff", ptype, b"\xfe\xff\xff", start, sectors)


def mbr_sector(entries, signature=b"\x55\xaa", boot=b""):
    s = bytearray(SS)
    s[:len(boot)] = boot
    s[440:444] = b"\x78\x56\x34\x12"
    for i, e in enumerate(entries[:4]):
        s[446 + 16 * i: 462 + 16 * i] = mbr_entry(*e) if isinstance(e, tuple) else e
    s[510:512] = signature
    return bytes(s)


def mbr_image(parts, size_sectors=4096, signature=b"\x55\xaa", ebrs=None, boot=b""):
    """ebrs: {lba: [(type, rel_start, sectors), (5, next_rel, sectors)]} written as extended boot records."""
    img = bytearray(size_sectors * SS)
    img[0:SS] = mbr_sector(parts, signature, boot)
    for lba, entries in (ebrs or {}).items():
        img[lba * SS:(lba + 1) * SS] = mbr_sector(entries)
    return bytes(img)


def logical_chain(ext_start, logicals):
    """EBRs for logical partitions laid one after another inside an extended partition at ext_start.
    logicals: list of sectors per logical partition. Each EBR sits right before its partition (1 sector + data)."""
    ebrs = {}
    rel = 0
    for i, n in enumerate(logicals):
        lba = ext_start + rel
        nxt = rel + 1 + n
        entries = [(0x83, 1, n)]
        if i + 1 < len(logicals):
            entries.append((0x05, nxt, 1 + logicals[i + 1]))
        ebrs[lba] = entries
        rel = nxt
    return ebrs


def gpt_entry(type_guid, first, last, name="", unique=None, attrs=0):
    e = bytearray(128)
    e[0:16] = uuid.UUID(type_guid).bytes_le
    e[16:32] = uuid.UUID(unique or str(uuid.uuid5(uuid.NAMESPACE_OID, f"{first}-{last}-{name}"))).bytes_le
    struct.pack_into("<QQQ", e, 32, first, last, attrs)
    nm = name.encode("utf-16-le")[:72]
    e[56:56 + len(nm)] = nm
    return bytes(e)


def gpt_header(current, backup, first_usable, last_usable, entries_lba, count, esize, entries_crc,
               disk_guid=DISK_GUID, header_size=92, break_crc=False):
    h = bytearray(SS)
    h[0:8] = b"EFI PART"
    struct.pack_into("<III", h, 8, 0x00010000, header_size, 0)
    struct.pack_into("<QQQQ", h, 24, current, backup, first_usable, last_usable)
    h[56:72] = uuid.UUID(disk_guid).bytes_le
    struct.pack_into("<QIII", h, 72, entries_lba, count, esize, entries_crc)
    crc = zlib.crc32(bytes(h[:min(max(header_size, 92), SS)])) & 0xFFFFFFFF
    struct.pack_into("<I", h, 16, crc ^ (1 if break_crc else 0))
    return bytes(h)


def gpt_image(parts, size_sectors=8192, count=128, protective=True, extra_mbr=(), break_header_crc=False,
              break_entries_crc=False, backup="same", backup_guid=None, claim_count=None, write_backup_at=None,
              backup_entries_change=False, header_size=92):
    """A GPT disk. backup: "same", "none" (no backup header), "differs" (other disk GUID). claim_count: the header
    claims this many entries (the array written stays `count`)."""
    img = bytearray(size_sectors * SS)
    last = size_sectors - 1
    arr_sectors = (count * 128 + SS - 1) // SS
    first_usable, last_usable = 2 + arr_sectors, last - 1 - arr_sectors
    arr = bytearray(count * 128)
    for i, p in enumerate(parts):
        arr[i * 128:(i + 1) * 128] = gpt_entry(*p)
    arr = bytes(arr)
    ecrc = zlib.crc32(arr) & 0xFFFFFFFF
    n = claim_count if claim_count is not None else count
    if protective:
        img[0:SS] = mbr_sector([(0xEE, 1, min(size_sectors - 1, 0xFFFFFFFF))] + list(extra_mbr))
    elif extra_mbr:
        img[0:SS] = mbr_sector(list(extra_mbr))
    img[SS:2 * SS] = gpt_header(1, last, first_usable, last_usable, 2, n, 128, ecrc ^ (1 if break_entries_crc else 0),
                                break_crc=break_header_crc, header_size=header_size)
    img[2 * SS:2 * SS + len(arr)] = arr
    if backup != "none":
        barr = bytearray(arr)
        if backup_entries_change:
            barr[32] ^= 0xFF
        barr = bytes(barr)
        bcrc = zlib.crc32(barr) & 0xFFFFFFFF
        blba = write_backup_at if write_backup_at is not None else last
        bent = blba - arr_sectors
        img[bent * SS:bent * SS + len(barr)] = barr
        img[blba * SS:(blba + 1) * SS] = gpt_header(blba, 1, first_usable, last_usable, bent, n, 128, bcrc,
                                                    disk_guid=(backup_guid or DISK_GUID) if backup == "differs"
                                                    else DISK_GUID)
    return bytes(img)


def fat_boot_sector(with_entries=()):
    """A FAT16-looking boot sector (jump, OEM, BPB, 'FAT16') with optional partition-like entries."""
    s = bytearray(mbr_sector(list(with_entries)) if with_entries else bytes(SS))
    s[0:3] = b"\xeb\x3c\x90"
    s[3:11] = b"MSDOS5.0"
    struct.pack_into("<HBH", s, 11, 512, 4, 1)
    s[54:62] = b"FAT16   "
    s[510:512] = b"\x55\xaa"
    return bytes(s)
