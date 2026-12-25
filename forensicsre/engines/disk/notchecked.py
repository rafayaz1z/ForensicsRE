"""The "Not checked" lines of a disk analysis, written from what the run did (2026-12-17, owner report on DEMO-P1).

Analogy: a visit report. "I looked in the garage; I did not open the attic" must be written after the visit, not
printed on the form beforehand. The lines used to be fixed texts, so a run with --carve still said that unused space
was not searched, and findings of an image whose volumes were read said that no filesystem was read.
Rules:
  * every line is built from the results in hand (volumes read, records read, regions carved to the end);
  * when a step stopped early, the line says so; a region counts as searched only when it was read to its end;
  * "searched" always names what was looked for (five file types), so it is never taken for a full search.
"""
from __future__ import annotations

CARVE_TYPES = "JPEG, PNG, GIF, PDF and ZIP"
CARVE_NOT_RUN = ("carving not run: unused space was not searched for possible files (it is off by default; "
                 "run.py analyze --addon disk --carve turns it on)")
SECTOR_NOTES = ["only 512-byte sectors are read; 4,096-byte-sector tables are only noticed",
                "the image was not compared with the original disk (only the image file was read)"]
EXTENDED = {0x05, 0x0F, 0x85}                 # containers of logical partitions, not volumes
MAX_NAMED = 10
WHOLE, GAP, FREE = "the whole image", "unpartitioned space", "free clusters of the FAT volume"     # region names


def fat_read(v: dict) -> bool:
    return bool(v.get("read") and v.get("type"))


def ntfs_read(v: dict) -> bool:
    return bool((v.get("bpb") or {}).get("usable") and v.get("records_read"))


def ext_read(v: dict) -> bool:
    sb = v.get("sb") or {}
    return bool(sb.get("usable") and not sb.get("stop_reason"))


def mft_listed(v: dict):
    """How many MFT records the data runs in MFT record 0 describe (up to the first hole), or None."""
    b, runs = v.get("bpb") or {}, v.get("mft_runs")
    if not runs or not b.get("cluster_size") or not b.get("record_size"):
        return None
    total = 0
    for r in runs:
        if r.get("lcn") is None:
            break
        total += r["clusters"] * b["cluster_size"] // b["record_size"]
    return total


def records_text(v: dict) -> str:
    """"all 64 MFT records that ... list" or "only the first 30 of 64 MFT records" (never more than was read)."""
    n, total, limit = v.get("records_read", 0), mft_listed(v), v.get("max_records")
    if total is None:
        return (f"only {n:,} MFT records, one after another from the MFT start (the $MFT data runs could not be "
                "read),")
    if n >= total:
        return f"all {n:,} MFT records that the data runs in MFT record 0 list"
    why = f"record limit {limit:,}" if limit and n >= limit else "reading stopped early"
    return f"only the first {n:,} of {total:,} MFT records ({why})"


def _stopped(v: dict) -> str:
    return " (not completely)" if v.get("incomplete_steps") else ""


def filesystems(result: dict, fat=(), ntfs=(), ext=(), not_reached=()) -> str:
    """One line: which volumes were read and which partitions were not. not_reached: volume names over the limit."""
    read, done = [], set()
    for v in fat:
        if fat_read(v):
            read.append(f"{v['type']} in {v['where']}{_stopped(v)}")
            done.add(v["where"])
    for v in ntfs:
        if ntfs_read(v):
            total, n = mft_listed(v), v["records_read"]
            part = f" (first {n:,} of {total:,} MFT records)" if total is not None and n < total else ""
            read.append(f"NTFS in {v['where']}{part}{_stopped(v)}")
            done.add(v["where"])
    for v in ext:
        if ext_read(v):
            read.append(f"{v['sb'].get('kind') or 'ext'} in {v['where']}{_stopped(v)}")
            done.add(v["where"])
    read.sort(key=lambda t: t.split(" in ", 1)[1])            # by place: MBR 1 before MBR 2
    missed = []
    for p in result.get("partitions") or []:
        name = f"partition {p['table']} {p['index']}"
        if name in done or (p["table"].startswith("MBR") and int(p["type"], 16) in EXTENDED):
            continue
        missed.append(f"{name} (type {p['type_name']}"
                      + (", over the limit of volumes per run" if name in not_reached else "") + ")")
    if not read and not missed and str(result.get("scheme", "")).startswith("none (filesystem"):
        missed.append(WHOLE)
    more = f" and {len(missed) - MAX_NAMED} more" if len(missed) > MAX_NAMED else ""
    return ("filesystems: " + ("read: " + ", ".join(read) if read else "none was read")
            + ("; not read: " + ", ".join(missed[:MAX_NAMED]) + more if missed else "")
            + "; only FAT12/16/32, NTFS and ext2/3/4 can be read (exFAT and others cannot)")


class Carved:
    """Which regions carving was given (all_regions, before the region limit) and which it read to the end."""

    def __init__(self, ran: bool, all_regions=(), result=None):
        self.ran, self.all = ran, list(all_regions)
        self.done = {r["start"] for r in (result or {}).get("regions", []) if r.get("complete")}
        self.files = (result or {}).get("files", []) if ran else []

    def share(self, name: str):
        """(regions read to the end, regions known) for regions whose name starts with name."""
        rows = [r for r in self.all if r[0].startswith(name)]
        return (sum(1 for r in rows if r[1] in self.done) if self.ran else 0), len(rows)


def _regions(done: int, total: int, one: str, many: str) -> str:
    if done == total:
        return f"the one {one}" if total == 1 else f"all {total:,} {many}"
    return (f"{done:,} of {total:,} {one if total == 1 else many} to the end (the other {total - done:,} only in part "
            "or not at all: a read, time or count limit was reached)")


def unpartitioned(result: dict, c: Carved) -> list:
    """The line for space that no partition covers; nothing for the image of one volume."""
    done, total = c.share(GAP)
    if str(result.get("scheme", "")).startswith("none") and not total:
        done, total = c.share(WHOLE)
        if not total:
            return []
        if not c.ran:
            return [f"{WHOLE}: not searched for possible files (carving was not run), and no known structure was found "
                    "to read"]
        how = "it" if done == total else "it only in part (a limit was reached)"
        return [f"{WHOLE}: carving searched {how} for possible {CARVE_TYPES} files only; other data was not looked for"]
    small = "gaps under 1 MiB are not listed and were not searched"
    if not total:
        return [f"{GAP}: no gap of 1 MiB or more was listed; {small}"]
    if not c.ran:
        return [f"{GAP}: not searched for deleted partitions or files (carving was not run); {small}"]
    return [f"{GAP}: carving searched {_regions(done, total, 'listed gap', 'listed gaps')} for possible {CARVE_TYPES} "
            f"files only; deleted partitions and other data were not looked for; {small}"]


def gap(g: dict, sector_size: int, c: Carved):
    """(sentence for the gap finding's detail, its own not-checked line)."""
    start, end = g["start"] * sector_size, (g["end"] + 1) * sector_size
    if not c.ran:
        return "It was not searched in this run (carving was not run).", "the contents of this space"
    n = sum(1 for f in c.files if start <= f["offset"] < end)
    found = f"{n} possible file{'' if n == 1 else 's'} found there (see the carving finding)"
    rest = (f"the contents of this space other than possible {CARVE_TYPES} files (deleted partitions, other file types "
            "and fragmented files were not looked for)")
    if start in c.done:
        return f"Carving searched it for possible {CARVE_TYPES} files: {found}.", rest
    return (f"Carving was run but stopped before the end of this space (a limit was reached): {found}.",
            rest + "; the part after the stop was not searched at all")


def fat_lines(fat, c: Carved) -> list:
    vols = [v for v in fat if fat_read(v)]
    if not vols:
        return []
    done, total = c.share(FREE)
    cut = any(v.get("free_runs") is None or not v.get("free_runs_complete", True)
              or any(s["step"].startswith("FAT (first copy)") for s in v.get("incomplete_steps", [])) for v in vols)
    tail = "; the list of free clusters is not complete, so some were not searched" if cut else ""
    if not c.ran:
        line = "FAT free clusters: not searched for deleted data beyond the directory entries (carving was not run)"
    elif not total:
        line = "FAT free clusters: none were listed, so there were none to search" + tail
    else:
        line = (f"FAT free clusters: carving searched {_regions(done, total, 'free area', 'free areas')} for possible "
                f"{CARVE_TYPES} files only; other deleted data in them was not looked for" + tail)
    return [line, "FAT times are local times without a time zone; they were not compared with any other source"]


def ntfs_records(v: dict, name_volume: bool = False) -> str:
    bad = len(v.get("fixup_errors") or [])
    return ("NTFS records" + (f" ({v['where']})" if name_volume else "") + f": {records_text(v)} were read"
            + (f"; {bad:,} of them failed their fixup check and were not parsed" if bad else "")
            + "; folder indexes (paths come from the $FILE_NAME parent references), $LogFile, $UsnJrnl and $Bitmap "
              "were not read")


def ntfs_lines(ntfs) -> list:
    vols = [v for v in ntfs if ntfs_read(v)]
    if not vols:
        return []
    out = [ntfs_records(v, len(vols) > 1) for v in vols]
    n = {k: sum((v.get("content") or {}).get(k, 0) for v in vols)
         for k in ("compressed", "encrypted", "named_streams", "not_read", "deleted_read")}
    out.append(f"NTFS file contents: compressed ({n['compressed']:,}) and encrypted ({n['encrypted']:,}) $DATA and "
               f"alternate data streams ({n['named_streams']:,}) were counted, not read; other files not read: "
               f"{n['not_read']:,}; a file whose $DATA continues in an MFT record that was not read has no hash")
    if n["deleted_read"]:
        out.append(f"NTFS deleted files: {n['deleted_read']:,} hashed from the clusters their record still names; those "
                   "clusters may have been reused ($Bitmap was not read)")
    return out + ["NTFS free space: not searched (carving does not cover it: $Bitmap is not read)",
                  "NTFS times are UTC; they were not compared with any other source"]


EXT_JOURNAL = "the ext journal was not replayed: changes still waiting in the journal are not in what was read"


def ext_lines(ext) -> list:
    if not any(ext_read(v) for v in ext):
        return []
    return [EXT_JOURNAL,
            "ext extended attributes (other than inline data), ACLs and encrypted names or contents were not read",
            "ext block and inode bitmaps were not read or compared with the files found",
            "ext extent tree and folder block checksums were not checked (only the superblock, group descriptor and "
            "inode checksums)",
            "ext free space: not searched (carving does not cover it: the block bitmaps are not read); ext4 clears the "
            "block map of a deleted file, so the content of deleted files was not read",
            "ext times are UTC as stored; they were not compared with any other source"]


def contents(files) -> str:
    """files: the in-use files of every volume read; "stored" is set when the content was extracted."""
    files = list(files)
    got = sum(1 for f in files if f.get("stored"))
    if not got:
        return "file contents: not analyzed (no file was extracted)"
    return (f"file contents: only the first 64 KiB of {got:,} of {len(files):,} files in use (the extracted ones) was "
            "looked at, for signs of encryption, archives and upload lines; nothing else in them was analyzed "
            "(extracted files can be given to other add-ons)")


def unused_archives(c: Carved) -> str:
    """The line of the exfiltration-traces finding about archives in unused space."""
    if not c.ran:
        return "unused space was not searched for archives (carving was not run)"
    if not c.all:
        return "unused space was not searched for archives (there was no space that carving can search)"
    cut = "" if all(r[1] in c.done for r in c.all) else "; a limit stopped it before all of that space was searched"
    return ("unused space: only ZIP archives were looked for (not 7z, RAR or tar), and only in the space that carving "
            f"can search{cut}")


def summary(result: dict, fs_line: str, c: Carved, fat=(), ntfs=(), ext=(), files=()) -> list:
    """The whole list of the summary finding."""
    out = [fs_line, *unpartitioned(result, c), *SECTOR_NOTES]
    if any(map(fat_read, fat)) or any(map(ntfs_read, ntfs)) or any(map(ext_read, ext)):
        out.append(contents(files))
    out += fat_lines(fat, c) + ntfs_lines(ntfs) + ext_lines(ext)
    out += [f"checks that need the step '{s['step']}' (not finished: {s['reason']})"
            for s in result.get("incomplete_steps", [])]
    if not c.ran:
        out.append(CARVE_NOT_RUN)
    elif not c.all:
        out.append("carving was asked for, but this image has no space that carving can search, so nothing was carved")
    return out


def carving(ntfs=(), ext=()) -> list:
    """The list of the carving finding."""
    kinds = [k for k, vols, ok in (("NTFS", ntfs, ntfs_read), ("ext", ext, ext_read)) if any(map(ok, vols))]
    out = ["fragmented files are not handled: a file stored in pieces that are not next to each other is not joined",
           f"only {CARVE_TYPES} are looked for; other file types were not searched"]
    if kinds:
        out.append(f"the free space of {' and '.join(kinds)} volumes was not carved (their allocation bitmaps are not "
                   "read)")
    return out + ["slack space at the end of files was not carved",
                  "this run gave no carved file to another add-on (they can be added as evidence and analyzed)"]
