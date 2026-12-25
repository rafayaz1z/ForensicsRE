"""GPT partition table parser (Stage 4a), our own code, standard library only.

Analogy: a modern table of contents with a check digit on every page and a second copy at the back of the book.
We read the front copy (header at sector 1), check both check digits (CRC32 of the header and of the entry list),
read the back copy and compare the two. A difference is reported; neither copy is trusted blindly.

Limits (stated, never exceeded): at most MAX_ENTRIES entries and MAX_ARRAY bytes of entry list are read; a header
claiming more is reported and its entry CRC is "not evaluated" (never guessed).
"""
from __future__ import annotations

import struct
import uuid
import zlib

from .reader import Damaged

SIGNATURE = b"EFI PART"
MAX_ENTRIES = 4096
MAX_ARRAY = 1024 * 1024
MIN_HEADER = 92

TYPE_GUIDS = {
    "00000000-0000-0000-0000-000000000000": "unused",
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI system partition",
    "024dee41-33e7-11d3-9d69-0008c781f39f": "MBR partition scheme",
    "21686148-6449-6e6f-744e-656564454649": "BIOS boot partition",
    "e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft reserved",
    "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Microsoft basic data",
    "de94bba4-06d1-4d40-a16a-bfd50179d6ac": "Windows recovery environment",
    "5808c8aa-7e8f-42e0-85d2-e1e90434cfb3": "Windows LDM metadata",
    "af9b60a0-1431-4f62-bc68-3311714a69ad": "Windows LDM data",
    "e75caf8f-f680-4cee-afa3-b001e56efc2d": "Windows Storage Spaces",
    "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux filesystem data",
    "4f68bce3-e8cd-4db1-96e7-fbcaf984b709": "Linux root (x86-64)",
    "44479540-f297-41b2-9af7-d131d5f0458a": "Linux root (x86)",
    "b921b045-1df0-41c3-af44-4c6f280d3fae": "Linux root (ARM64)",
    "933ac7e1-2eb4-4f13-b844-0e14e2aef915": "Linux home",
    "bc13c2ff-59e6-4262-a352-b275fd6f7172": "Linux extended boot (/boot)",
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux swap",
    "e6d6d379-f507-44c2-a23c-238f2a3df928": "Linux LVM",
    "a19d880f-05fc-4d3b-a006-743f0f84911e": "Linux RAID",
    "ca7d7ccb-63ed-4c53-861c-1742536059cc": "Linux LUKS",
    "7ffec5c9-2d00-49b7-8941-3ea10a5586b7": "Linux dm-crypt",
    "48465300-0000-11aa-aa11-00306543ecac": "Apple HFS+",
    "7c3457ef-0000-11aa-aa11-00306543ecac": "Apple APFS",
    "516e7cb4-6ecf-11d6-8ff8-00022d09712b": "FreeBSD data",
    "83bd6b9d-7f41-11dc-be0b-001560b84f0f": "FreeBSD boot",
    "516e7cba-6ecf-11d6-8ff8-00022d09712b": "FreeBSD ZFS",
    "6a898cc3-1dd2-11b2-99a6-080020736631": "ZFS (Solaris / macOS)",
    "aa31e02a-400f-11db-9590-000c2911d1b8": "VMware VMFS",
    "9d275380-40ad-11db-bf97-000c2911d1b8": "VMware reserved",
}


def guid(raw: bytes) -> str:
    return str(uuid.UUID(bytes_le=bytes(raw)))


def type_name(type_guid: str) -> str:
    return TYPE_GUIDS.get(type_guid, "unknown type")


def parse_header(sector: bytes, sector_size: int) -> dict | None:
    """The fields of a GPT header sector, or None when the signature is missing. CRC checked here."""
    if sector[:8] != SIGNATURE:
        return None
    revision, hsize, hcrc = struct.unpack("<III", sector[8:20])
    current, backup, first_usable, last_usable = struct.unpack("<QQQQ", sector[24:56])
    disk_guid = guid(sector[56:72])
    entries_lba, count, esize, ecrc = struct.unpack("<QIII", sector[72:92])
    h = {"revision": f"{revision >> 16}.{revision & 0xFFFF}", "header_size": hsize, "header_crc": hcrc,
         "current_lba": current, "backup_lba": backup, "first_usable": first_usable, "last_usable": last_usable,
         "disk_guid": disk_guid, "entries_lba": entries_lba, "entry_count": count, "entry_size": esize,
         "entries_crc": ecrc, "problems": []}
    if not MIN_HEADER <= hsize <= sector_size:
        h["header_crc_ok"] = None
        h["problems"].append(f"header size {hsize} is outside {MIN_HEADER}..{sector_size}; header CRC not evaluated")
    else:
        body = bytearray(sector[:hsize])
        body[16:20] = b"\0\0\0\0"
        h["header_crc_ok"] = (zlib.crc32(bytes(body)) & 0xFFFFFFFF) == hcrc
    if esize < 128 or esize % 8 or esize > 65536:
        h["problems"].append(f"entry size {esize} is not a valid size (128 or a larger multiple of 8 expected)")
    if first_usable > last_usable:
        h["problems"].append(f"first usable sector {first_usable} is after the last usable sector {last_usable}")
    return h


def read_entries(reader, h: dict) -> dict:
    """Read and check the entry list of a header. Returns {"entries", "crc_ok", "raw_sha", "problems",
    "complete"}. Raises Damaged / ReadLimit / TimeUp to the caller."""
    out = {"entries": [], "crc_ok": None, "problems": [], "complete": False, "array_crc": None}
    count, esize = h["entry_count"], h["entry_size"]
    if esize < 128 or esize % 8 or esize > 65536:
        out["problems"].append("entries not read: invalid entry size")
        return out
    total = count * esize
    if count > MAX_ENTRIES or total > MAX_ARRAY:
        out["problems"].append(f"the header claims {count} entries of {esize} bytes ({total} bytes); more than this "
                               f"module reads ({MAX_ENTRIES} entries, {MAX_ARRAY} bytes): entries and the entry "
                               "CRC were not evaluated")
        return out
    raw = reader.read(h["entries_lba"] * reader.sector_size, total)
    crc = zlib.crc32(raw) & 0xFFFFFFFF
    out["array_crc"] = crc
    out["crc_ok"] = crc == h["entries_crc"]
    out["raw"] = raw
    for i in range(count):
        if i % 256 == 0:
            reader.check_time()
        e = raw[i * esize:(i + 1) * esize]
        tguid = guid(e[0:16])
        if tguid == "00000000-0000-0000-0000-000000000000":
            continue
        first, last, attrs = struct.unpack("<QQQ", e[32:56])
        name_raw = e[56:128]
        name = name_raw.decode("utf-16-le", errors="replace").split("\0", 1)[0]
        out["entries"].append({"index": i + 1, "type_guid": tguid, "type_name": type_name(tguid),
                               "unique_guid": guid(e[16:32]), "first_lba": first, "last_lba": last,
                               "sectors": (last - first + 1) if last >= first else 0, "attributes": attrs,
                               "name": name})
    out["complete"] = True
    return out


def parse_gpt(reader, result: dict, steps: list) -> dict | None:
    """Primary header and entries, then the backup header and entries, compared. Fills result["gpt"] (None when no
    GPT signature is at sector 1). Each part that cannot finish is added to steps."""
    try:
        sector1 = reader.sector(1)
    except Damaged:
        result["gpt"] = None
        return None
    primary = parse_header(sector1, reader.sector_size)
    if primary is None:
        result["gpt"] = None
        return None
    gpt = {"primary": primary, "entries": [], "entries_crc_ok": None, "backup": None, "backup_entries_crc_ok": None,
           "backup_differs": [], "problems": list(primary["problems"])}
    result["gpt"] = gpt
    if primary["current_lba"] != 1:
        gpt["problems"].append(f"the primary header says it is at sector {primary['current_lba']}, not 1")
    try:
        ent = read_entries(reader, primary)
        gpt["entries"] = ent["entries"]
        gpt["entries_crc_ok"] = ent["crc_ok"]
        gpt["problems"] += ent["problems"]
        if not ent["complete"]:
            steps.append({"step": "GPT entries (primary)", "reason": "; ".join(ent["problems"]) or "not read"})
    except Damaged as exc:
        gpt["problems"].append(f"the primary entry list is outside the image: {exc}")
        steps.append({"step": "GPT entries (primary)", "reason": "outside the image"})
        ent = {"raw": None}

    # Backup header: where the primary says, which should be the last sector of the disk.
    blba = primary["backup_lba"]
    last = reader.sectors - 1
    if blba != last:
        gpt["problems"].append(f"the primary header puts the backup header at sector {blba}; the last sector of the "
                               f"image is {last} (the image may be cut off or the disk was resized)")
    try:
        backup = parse_header(reader.sector(blba), reader.sector_size)
    except Damaged:
        backup = None
        gpt["backup_missing_reason"] = f"sector {blba} is outside the image"
    if backup is None and blba != last and last > 1:
        try:
            backup = parse_header(reader.sector(last), reader.sector_size)
            if backup is not None:
                gpt["problems"].append(f"a backup header was found at the last sector {last} instead")
        except Damaged:
            backup = None
    if backup is None:
        gpt.setdefault("backup_missing_reason", f"no GPT signature at sector {blba}")
        steps.append({"step": "GPT backup header", "reason": gpt["backup_missing_reason"]})
        return gpt
    gpt["backup"] = backup
    for key in ("disk_guid", "first_usable", "last_usable", "entry_count", "entry_size", "entries_crc"):
        if backup[key] != primary[key]:
            gpt["backup_differs"].append({"field": key, "primary": primary[key], "backup": backup[key]})
    if backup["current_lba"] != blba and backup["current_lba"] != last:
        gpt["backup_differs"].append({"field": "current_lba", "primary": blba, "backup": backup["current_lba"]})
    if backup["backup_lba"] != 1:
        gpt["backup_differs"].append({"field": "backup_lba (points to the primary)", "primary": 1,
                                      "backup": backup["backup_lba"]})
    try:
        bent = read_entries(reader, backup)
        gpt["backup_entries_crc_ok"] = bent["crc_ok"]
        if not bent["complete"]:
            steps.append({"step": "GPT entries (backup)", "reason": "; ".join(bent["problems"]) or "not read"})
        elif ent.get("raw") is not None and bent.get("raw") != ent.get("raw"):
            gpt["backup_differs"].append({"field": "entry list bytes", "primary": "differs", "backup": "differs"})
    except Damaged as exc:
        steps.append({"step": "GPT entries (backup)", "reason": f"outside the image: {exc}"})
    return gpt
