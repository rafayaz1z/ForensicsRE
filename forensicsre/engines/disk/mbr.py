"""MBR partition table parser (Stage 4a), our own code, standard library only.

Analogy: the table of contents on the first page of a book: four lines, each saying where a chapter starts and how
long it is. One line can point to a further page with more lines (the extended partition chain); that chain is
followed with a visited list (a loop is reported, never followed twice) and a depth limit.

Reads only through ImageReader (bounds, read budget, time budget). Nothing is guessed: an impossible value is
reported as it is.
"""
from __future__ import annotations

import struct

from .reader import Damaged

SIGNATURE = b"\x55\xaa"
EXTENDED_TYPES = {0x05, 0x0F, 0x85}
MAX_LOGICAL = 128                  # extended-chain depth limit

TYPE_NAMES = {
    0x00: "empty", 0x01: "FAT12", 0x04: "FAT16 (< 32 MiB)", 0x05: "extended (CHS)", 0x06: "FAT16",
    0x07: "NTFS / exFAT / HPFS", 0x0B: "FAT32 (CHS)", 0x0C: "FAT32 (LBA)", 0x0E: "FAT16 (LBA)",
    0x0F: "extended (LBA)", 0x11: "hidden FAT12", 0x14: "hidden FAT16 (< 32 MiB)", 0x16: "hidden FAT16",
    0x17: "hidden NTFS / exFAT", 0x1B: "hidden FAT32", 0x1C: "hidden FAT32 (LBA)", 0x1E: "hidden FAT16 (LBA)",
    0x27: "Windows recovery (hidden NTFS)", 0x42: "Windows dynamic disk", 0x82: "Linux swap", 0x83: "Linux",
    0x85: "Linux extended", 0x8E: "Linux LVM", 0xA5: "FreeBSD", 0xA6: "OpenBSD", 0xA8: "macOS UFS",
    0xAB: "macOS boot", 0xAF: "macOS HFS / HFS+", 0xEE: "GPT protective", 0xEF: "EFI system (MBR)",
    0xFB: "VMware VMFS", 0xFD: "Linux RAID",
}


def type_name(code: int) -> str:
    return TYPE_NAMES.get(code, "unknown type")


def parse_entry(raw: bytes, index: int) -> dict:
    status, ptype = raw[0], raw[4]
    lba, count = struct.unpack("<II", raw[8:16])
    return {"index": index, "status": status, "bootable": status == 0x80, "status_valid": status in (0x00, 0x80),
            "type": ptype, "type_hex": f"0x{ptype:02X}", "type_name": type_name(ptype),
            "start_lba": lba, "sectors": count, "empty": ptype == 0 and lba == 0 and count == 0}


def plausible(entry: dict) -> bool:
    """A used entry that a partitioning tool could have written: status 0x00/0x80, a type, a start and a size."""
    return entry["status_valid"] and entry["type"] != 0 and entry["start_lba"] > 0 and entry["sectors"] > 0


def read_table(sector: bytes) -> dict:
    """The four entries and the boot signature of one 512-byte MBR or EBR sector (no reads here)."""
    entries = [parse_entry(sector[446 + 16 * i: 462 + 16 * i], i + 1) for i in range(4)]
    return {"signature_ok": sector[510:512] == SIGNATURE, "signature_hex": sector[510:512].hex(),
            "entries": entries}


def parse_mbr(reader, result: dict) -> dict | None:
    """Parse sector 0 and the extended chain. Fills result["mbr"]; steps that do not finish go to
    result["incomplete_steps"] by the caller (TimeUp/ReadLimit/Damaged are raised to it)."""
    sector0 = reader.sector(0)
    table = read_table(sector0)
    mbr = {"signature_ok": table["signature_ok"], "signature_hex": table["signature_hex"],
           "entries": table["entries"], "logical": [], "chain": {"complete": None, "loop_at": None,
                                                                 "depth_limit_hit": False, "problems": []},
           "disk_signature": sector0[440:444][::-1].hex()}
    result["mbr"] = mbr
    if not table["signature_ok"]:
        return mbr
    ext = [e for e in table["entries"] if e["type"] in EXTENDED_TYPES and not e["empty"]]
    if not ext:
        mbr["chain"]["complete"] = True
        return mbr
    if len(ext) > 1:
        mbr["chain"]["problems"].append(f"{len(ext)} extended partitions in the MBR (one expected); "
                                        "only the first is followed")
    mbr["chain"]["complete"] = False
    base = ext[0]["start_lba"]
    seen = set()
    rel = 0
    for depth in range(MAX_LOGICAL + 1):
        reader.check_time()
        ebr_lba = base + rel
        if ebr_lba in seen:
            mbr["chain"]["loop_at"] = ebr_lba
            mbr["chain"]["problems"].append(f"the extended partition chain points back to sector {ebr_lba} "
                                            "(a loop); not followed again")
            mbr["chain"]["complete"] = True
            return mbr
        if depth == MAX_LOGICAL:
            mbr["chain"]["depth_limit_hit"] = True
            mbr["chain"]["problems"].append(f"more than {MAX_LOGICAL} logical partitions; the rest of the chain "
                                            "was not read")
            return mbr
        seen.add(ebr_lba)
        try:
            ebr = read_table(reader.sector(ebr_lba))
        except Damaged:
            mbr["chain"]["problems"].append(f"the extended boot record at sector {ebr_lba} is outside the image")
            mbr["chain"]["complete"] = True
            return mbr
        if not ebr["signature_ok"]:
            mbr["chain"]["problems"].append(f"the extended boot record at sector {ebr_lba} has no 55 AA signature; "
                                            "the chain stops here")
            mbr["chain"]["complete"] = True
            return mbr
        first, second = ebr["entries"][0], ebr["entries"][1]
        if not first["empty"]:
            logical = dict(first)
            logical["index"] = 5 + len(mbr["logical"])
            logical["ebr_lba"] = ebr_lba
            logical["start_lba"] = ebr_lba + first["start_lba"]
            mbr["logical"].append(logical)
        if second["empty"] or second["type"] not in EXTENDED_TYPES:
            mbr["chain"]["complete"] = True
            return mbr
        rel = second["start_lba"]
    return mbr
