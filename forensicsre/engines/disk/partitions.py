"""Partition table analysis of a disk image (Stage 4a): MBR, extended chain, GPT, one partition list, gaps.

Analogy: we read both tables of contents (MBR and GPT), write one list of chapters, and mark pages that belong to
no chapter (gaps), chapters that share pages (overlaps) and chapters that run past the last page (beyond the end).

Honest steps (like G17 for programs): a step that does not finish (time limit, read limit, outside the image) is
listed in incomplete_steps, and every check that needs it says "not evaluated". Nothing is guessed after a stop.
"""
from __future__ import annotations

import struct

from . import gpt as gpt_mod
from . import mbr as mbr_mod
from .ewf import kind as container_kind
from .reader import Damaged, ReadLimit, TimeUp

MIB = 1024 * 1024
GAP_REPORT = MIB                   # gaps of at least this many bytes are listed
MAX_OVERLAPS = 1000                # overlapping pairs listed
FS_OEM = {b"NTFS    ": "NTFS", b"EXFAT   ": "exFAT"}


def filesystem_boot_sector(sector0: bytes) -> dict | None:
    """What a filesystem boot sector at sector 0 looks like, or None. Read from the bytes only, nothing guessed:
    a jump instruction, a sane bytes-per-sector value and a filesystem name where the format puts it."""
    if len(sector0) < 512 or sector0[510:512] != b"\x55\xaa":
        return None
    if not (sector0[0] == 0xEB and sector0[2] == 0x90) and sector0[0] != 0xE9:
        return None
    bps = struct.unpack("<H", sector0[11:13])[0]
    oem = sector0[3:11]
    if oem in FS_OEM:
        return {"kind": FS_OEM[oem], "oem": oem.decode("latin-1"), "bytes_per_sector": bps}
    if bps not in (512, 1024, 2048, 4096):
        return None
    if sector0[82:87] == b"FAT32":
        return {"kind": "FAT32", "oem": oem.decode("latin-1"), "bytes_per_sector": bps}
    if sector0[54:57] == b"FAT":
        return {"kind": sector0[54:62].decode("latin-1").strip() or "FAT", "oem": oem.decode("latin-1"),
                "bytes_per_sector": bps}
    return None


def disk_kind(head: bytes) -> str | None:
    """Evidence type by content from the first 1,024 bytes: "disk_image" (MBR or GPT), "volume_image" (a filesystem
    boot sector without a partition table) or None. Used by the chat helper's rule table. With 2,048 bytes or more, an
    ext2/3/4 superblock at byte 1,024 (and no MBR signature) is a "volume_image" too (session 2026-12-14b). An
    E01 file and its relatives (ewf.kind) are a "disk_image": the disk add-on reads or refuses them (img-01)."""
    if container_kind(head[:8]):
        return "disk_image"
    if len(head) >= 2048 and head[510:512] != b"\x55\xaa" and struct.unpack_from("<H", head, 1024 + 0x38)[0] == 0xEF53 \
            and struct.unpack_from("<I", head, 1024 + 0x18)[0] <= 6:
        return "volume_image"
    if len(head) < 512 or head[510:512] != b"\x55\xaa":
        return None
    if head[512:520] == gpt_mod.SIGNATURE:
        return "disk_image"
    entries = mbr_mod.read_table(head[:512])["entries"]
    if filesystem_boot_sector(head[:512]):
        return "volume_image"
    if any(mbr_mod.plausible(e) for e in entries):
        return "disk_image"
    return None


def _step(result, name, exc) -> None:
    reason = {TimeUp: "time limit", ReadLimit: "read limit"}.get(type(exc), f"outside the image or damaged: {exc}")
    result["incomplete_steps"].append({"step": name, "reason": reason})


def analyze_image(reader) -> dict:
    """Read the partition tables of an image through `reader` (an ImageReader). Never raises for image content."""
    ss = reader.sector_size
    result = {"size": reader.size, "sector_size": ss, "sectors": reader.sectors, "scheme": "none", "mbr": None,
              "gpt": None, "partitions": [], "gaps": [], "overlaps": [], "beyond_end": [], "outside_usable": [],
              "filesystem": None, "incomplete_steps": [], "warnings": [], "ok": False, "error": None,
              "protective_mbr": False, "hybrid_mbr": False, "sector_4096_gpt": False}
    if reader.size < ss:
        result["error"] = f"the image is smaller than one sector ({reader.size} bytes)"
        return result
    try:
        sector0 = reader.sector(0)
    except (Damaged, ReadLimit, TimeUp) as exc:
        _step(result, "sector 0", exc)
        result["error"] = "sector 0 could not be read"
        return result
    result["filesystem"] = filesystem_boot_sector(sector0)

    try:
        mbr_mod.parse_mbr(reader, result)
    except (Damaged, ReadLimit, TimeUp) as exc:
        _step(result, "MBR extended partition chain", exc)
    mbr = result["mbr"]
    if mbr and mbr["chain"]["complete"] is False and not any(s["step"].startswith("MBR") for s in
                                                             result["incomplete_steps"]):
        result["incomplete_steps"].append({"step": "MBR extended partition chain",
                                           "reason": "; ".join(mbr["chain"]["problems"]) or "not finished"})
    gpt_steps: list = []
    try:
        gpt_mod.parse_gpt(reader, result, gpt_steps)
    except (Damaged, ReadLimit, TimeUp) as exc:
        _step(result, "GPT", exc)
    result["incomplete_steps"] += gpt_steps
    if result.get("gpt") is None and reader.size >= 4096 + 8:
        try:
            if reader.read(4096, 8) == gpt_mod.SIGNATURE:
                result["sector_4096_gpt"] = True
                result["warnings"].append("a GPT signature is at byte 4096 (a disk with 4,096-byte sectors); this "
                                          "module reads 512-byte sectors only, so that table was not read")
        except (Damaged, ReadLimit, TimeUp):
            pass

    mbr_used = [e for e in (mbr or {}).get("entries", []) if not e["empty"]] if mbr and mbr["signature_ok"] else []
    result["protective_mbr"] = any(e["type"] == 0xEE for e in mbr_used)
    result["hybrid_mbr"] = result["protective_mbr"] and any(e["type"] != 0xEE for e in mbr_used)
    gpt = result.get("gpt")

    parts = []
    if gpt is not None:
        result["scheme"] = "GPT (hybrid MBR)" if result["hybrid_mbr"] else "GPT"
        for e in gpt["entries"]:
            parts.append({"table": "GPT", "index": e["index"], "start": e["first_lba"], "end": e["last_lba"],
                          "sectors": e["sectors"], "type": e["type_guid"], "type_name": e["type_name"],
                          "name": e["name"]})
            if e["last_lba"] < e["first_lba"]:
                result["warnings"].append(f"GPT entry {e['index']} ends (sector {e['last_lba']}) before it starts "
                                          f"(sector {e['first_lba']})")
            elif e["first_lba"] < gpt["primary"]["first_usable"] or e["last_lba"] > gpt["primary"]["last_usable"]:
                result["outside_usable"].append({"table": "GPT", "index": e["index"]})
    elif mbr_used:
        result["scheme"] = "MBR"
        for e in mbr_used + (mbr.get("logical") or []):
            if e["type"] in mbr_mod.EXTENDED_TYPES:
                continue                                   # the container, listed in the MBR, not a volume
            if e["empty"] or e["sectors"] == 0:
                continue
            parts.append({"table": "MBR" if e["index"] <= 4 else "MBR logical", "index": e["index"],
                          "start": e["start_lba"], "end": e["start_lba"] + e["sectors"] - 1,
                          "sectors": e["sectors"], "type": e["type_hex"], "type_name": e["type_name"],
                          "bootable": e["bootable"], "status_valid": e["status_valid"]})
    if result["filesystem"] and result["scheme"] == "MBR" and not any(mbr_mod.plausible(e) for e in mbr_used):
        result["scheme"] = "none (filesystem boot sector)"
        parts = []
    elif result["filesystem"] and result["scheme"] == "none":
        result["scheme"] = "none (filesystem boot sector)"

    parts.sort(key=lambda p: (p["start"], p["end"]))
    result["partitions"] = parts
    total = reader.sectors
    for p in parts:
        if p["end"] >= total:
            result["beyond_end"].append({"table": p["table"], "index": p["index"], "end": p["end"],
                                         "image_sectors": total})
    for i, a in enumerate(parts):
        if len(result["overlaps"]) >= MAX_OVERLAPS:
            result["warnings"].append(f"more than {MAX_OVERLAPS} overlapping pairs; the rest were not listed")
            break
        for b in parts[i + 1:]:
            if b["start"] > a["end"] or len(result["overlaps"]) >= MAX_OVERLAPS:
                break
            if a["end"] >= a["start"] and b["end"] >= b["start"]:
                result["overlaps"].append({"a": f"{a['table']} {a['index']}", "b": f"{b['table']} {b['index']}",
                                           "from": b["start"], "to": min(a["end"], b["end"])})
    if parts or result["scheme"] in ("MBR", "GPT", "GPT (hybrid MBR)"):
        start = (gpt["primary"]["first_usable"] if gpt else 1)
        stop = (min(gpt["primary"]["last_usable"], total - 1) if gpt else total - 1)
        cursor = start
        for p in parts:
            if p["start"] > cursor:
                result["gaps"].append({"start": cursor, "end": p["start"] - 1})
            cursor = max(cursor, p["end"] + 1)
        if cursor <= stop:
            result["gaps"].append({"start": cursor, "end": stop})
        for g in result["gaps"]:
            g["sectors"] = g["end"] - g["start"] + 1
            g["bytes"] = g["sectors"] * ss
        result["gaps"] = [g for g in result["gaps"] if g["bytes"] >= GAP_REPORT]
    result["ok"] = not result["incomplete_steps"]
    if not result["ok"] and not result["error"]:
        result["error"] = "not every step finished: " + "; ".join(
            f"{s['step']} ({s['reason']})" for s in result["incomplete_steps"])
    return result
