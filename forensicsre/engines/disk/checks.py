"""Disk image checks (Stage 4a): partition-table facts turned into indicators, a summary and an attention level.

Every indicator says what was seen in the table, with severity, confidence and what was not checked. Wording rule:
the module states what the table says; it never says why (a cut-off copy, a resized disk, a tool's mistake or a
deliberate change all look the same here) and never uses verdict words.
"""
from __future__ import annotations

from .notchecked import CARVE_NOT_RUN  # noqa: F401  (kept name)
from .partitions import MIB

ORDER = {"none found": 0, "low": 1, "medium": 2, "high": 3}


def _mib(n_bytes: int) -> str:
    return f"{n_bytes / MIB:,.1f} MiB"


def _part_line(p: dict, ss: int) -> str:
    name = f", name \"{p['name']}\"" if p.get("name") else ""
    boot = ", bootable" if p.get("bootable") else ""
    return (f"  {p['table']} {p['index']}: sectors {p['start']} to {p['end']} ({_mib(p['sectors'] * ss)}), "
            f"type {p['type']} ({p['type_name']}){name}{boot}")


def checks(r: dict) -> dict:
    """Indicators, summary lines, headline and attention for one analyze_image result."""
    ss = r["sector_size"]
    ind = []
    steps = {s["step"] for s in r["incomplete_steps"]}

    def add(iid, title, severity, confidence, detail, tags, not_checked=()):
        ind.append({"id": iid, "title": title, "severity": severity, "confidence": confidence, "detail": detail,
                    "tags": ["disk", *tags], "not_checked": list(not_checked)})

    gpt, mbr = r.get("gpt"), r.get("mbr")
    for o in r["overlaps"]:
        add("partition_overlap", f"Partitions overlap: {o['a']} and {o['b']}", "medium", "high",
            f"{o['a']} and {o['b']} both claim sectors {o['from']} to {o['to']}. Two volumes normally never share "
            "sectors. The table alone does not say how this came about.", ["partition_overlap"],
            ["which of the two partitions holds the data in the shared sectors"])
    for b in r["beyond_end"]:
        add("partition_beyond_end", f"Partition {b['table']} {b['index']} ends beyond the end of the image",
            "medium", "high", f"The table says the partition ends at sector {b['end']}; the image has "
            f"{b['image_sectors']} sectors (0 to {b['image_sectors'] - 1}). The image may be a partial copy, or the "
            "table may describe a larger disk.", ["partition_beyond_end"],
            ["the data of the part beyond the end (it is not in the image)"])
    if gpt is not None:
        p = gpt["primary"]
        if p.get("header_crc_ok") is False:
            add("gpt_crc_mismatch", "GPT header checksum (CRC32) does not match", "medium", "high",
                "The CRC32 stored in the primary GPT header differs from the CRC32 of the header bytes. The header was "
                "changed after the checksum was written, or it is damaged.", ["gpt_crc_mismatch"])
        if gpt.get("entries_crc_ok") is False:
            add("gpt_crc_mismatch", "GPT partition entries checksum (CRC32) does not match", "medium", "high",
                "The entry-list CRC32 in the primary header differs from the CRC32 of the entry list read from the "
                "image. The list was changed after the checksum was written, or it is damaged.",
                ["gpt_crc_mismatch", "gpt_entries_crc"])
        if gpt.get("backup") is None:
            add("gpt_backup_missing", "No backup GPT header found", "low", "medium",
                f"{gpt.get('backup_missing_reason', 'not found')}. A GPT disk keeps a second copy of the header at "
                "its last sector; a partial image or a resized disk has none there.", ["gpt_backup_missing"],
                ["the backup entry list"])
        elif gpt["backup_differs"]:
            lines = "\n".join(f"  {d['field']}: primary {d['primary']}, backup {d['backup']}"
                              for d in gpt["backup_differs"])
            add("gpt_backup_differs", "Backup GPT differs from the primary GPT", "medium", "high",
                "The two copies of the partition table should hold the same values. Differences:\n" + lines,
                ["gpt_backup_differs"], ["which copy was written last"])
        if gpt.get("backup") is not None and gpt.get("backup_entries_crc_ok") is False:
            add("gpt_crc_mismatch", "Backup GPT entries checksum (CRC32) does not match", "medium", "high",
                "The entry-list CRC32 in the backup header differs from the CRC32 of the backup entry list.",
                ["gpt_crc_mismatch", "gpt_backup_entries_crc"])
        if not r["protective_mbr"]:
            add("gpt_without_protective_mbr", "GPT found but the MBR has no protective entry (type 0xEE)", "medium",
                "high", "A GPT disk normally starts with a protective MBR so that older tools see the disk as in "
                "use. Without it, an older tool may treat the disk as empty.", ["gpt_without_protective_mbr"])
        elif r["hybrid_mbr"]:
            add("hybrid_mbr", "Hybrid MBR: the protective MBR also lists other partitions", "low", "high",
                "Besides the 0xEE entry the MBR lists ordinary partitions. Some dual-boot setups do this; the MBR "
                "and GPT lists can then disagree.", ["hybrid_mbr"])
        for o in r["outside_usable"]:
            add("partition_outside_usable", f"GPT entry {o['index']} lies outside the usable area", "medium", "high",
                f"The header's usable area is sectors {p['first_usable']} to {p['last_usable']}; entry {o['index']} "
                "starts or ends outside it.", ["partition_outside_usable"])
    elif r["protective_mbr"] and not any(s.startswith("GPT") for s in steps):
        add("protective_mbr_without_gpt", "Protective MBR (type 0xEE) but no GPT header at sector 1", "medium",
            "high", "The MBR says the disk uses GPT, but sector 1 has no 'EFI PART' signature" +
            (" (a GPT for 4,096-byte sectors was noticed at byte 4096 and not read)" if r["sector_4096_gpt"] else
             "") + ". The partitions of this disk are not listed.", ["protective_mbr_without_gpt"],
            ["the backup GPT at the end of the image was not searched without a primary header"])
    if mbr is not None and mbr["signature_ok"]:
        bad = [e for e in mbr["entries"] if not e["empty"] and not e["status_valid"]]
        if bad and not r["filesystem"]:
            add("mbr_status_invalid", "MBR entry with an invalid status byte", "low", "high",
                "The status byte must be 0x00 or 0x80. Entries: " +
                ", ".join(f"{e['index']} (0x{e['status']:02X})" for e in bad) + ".", ["mbr_status_invalid"])
        ch = mbr["chain"]
        if ch["loop_at"] is not None:
            add("mbr_chain_loop", "The extended partition chain loops", "medium", "high",
                f"The chain of extended boot records points back to sector {ch['loop_at']}. The loop was detected and "
                "not followed again; the logical partitions found before it are listed.", ["mbr_chain_loop"])
        if ch["depth_limit_hit"]:
            add("mbr_chain_limit", "More logical partitions than this module reads", "info", "high",
                "; ".join(ch["problems"]), ["mbr_chain_limit"], ["logical partitions after the limit"])
        other = [p for p in ch["problems"] if "loop" not in p and "more than" not in p]
        if other:
            add("mbr_chain_problem", "The extended partition chain stops early", "low", "high",
                "\n".join(other), ["mbr_chain_problem"], ["logical partitions after the stop"])
    if r["filesystem"] and r["partitions"] and not gpt:
        add("table_in_filesystem_boot_sector",
            f"Partition entries in a sector that looks like {article(r['filesystem']['kind'])} {r['filesystem']['kind']} boot sector", "low", "low",
            "Sector 0 has a filesystem boot sector (jump code, bytes per sector, filesystem name) and also plausible "
            "partition entries. Boot code can look like entries by chance; it can also be a table written over a "
            "volume.", ["table_in_filesystem_boot_sector"])
    for g in r["gaps"]:
        add("unallocated_gap", f"Unpartitioned space: {_mib(g['bytes'])} at sectors {g['start']} to {g['end']}",
            "info", "high", "No partition in the table covers this space. It can be empty, left over from a deleted "
            "or resized partition, or used outside any partition.", ["unallocated_gap"])
        ind[-1]["gap"] = g              # the add-on adds what was searched, after carving (notchecked.gap)
    if r["sector_4096_gpt"]:
        add("gpt_4096", "GPT for 4,096-byte sectors noticed, not read", "info", "high",
            "A GPT signature is at byte 4096. This module reads 512-byte sectors only (gap G39).", ["gpt_4096"],
            ["the partitions of this table"])

    ranked = [i["severity"] for i in ind if i["severity"] in ("low", "medium", "high")]
    attention = max(ranked, key=lambda s: ORDER[s]) if ranked else "none found"
    n = len(r["partitions"])
    if r["scheme"].startswith("none (filesystem"):
        headline = f"no partition table; sector 0 is {article(r['filesystem']['kind'])} {r['filesystem']['kind']} boot sector (a volume image)"
    elif r["scheme"] == "none":
        headline = "no partition table found"
    else:
        headline = f"{r['scheme']}, {n} partition{'s' if n != 1 else ''}"
    lines = [f"Disk image: {headline}.",
             f"Size: {r['size']:,} bytes ({r['sectors']:,} sectors of {ss} bytes)."]
    if mbr is not None and r["scheme"].startswith("none (filesystem"):
        lines.append(f"Boot sector signature (55 AA): {'present' if mbr['signature_ok'] else 'missing'} (sector 0 is "
                     "a filesystem boot sector, not a partition table)")
    elif mbr is not None:
        lines.append(f"MBR boot signature: {'present' if mbr['signature_ok'] else 'missing (' + mbr['signature_hex'] + ')'}"
                     + (f"; disk signature {mbr['disk_signature']}" if mbr["signature_ok"] else ""))
    if gpt is not None:
        p = gpt["primary"]
        lines.append(f"GPT: disk GUID {p['disk_guid']}, usable sectors {p['first_usable']} to {p['last_usable']}, "
                     f"{p['entry_count']} entry slots; header CRC "
                     f"{ {True: 'matches', False: 'does NOT match', None: 'not evaluated'}[p.get('header_crc_ok')] }"
                     f"; entries CRC { {True: 'matches', False: 'does NOT match', None: 'not evaluated'}[gpt.get('entries_crc_ok')] }"
                     f"; backup {'found' if gpt.get('backup') else 'not found'}"
                     + (f", {len(gpt['backup_differs'])} difference(s)" if gpt.get("backup") else ""))
    if r["partitions"]:
        lines.append("Partitions:")
        lines += [_part_line(p, ss) for p in r["partitions"][:200]]
        if n > 200:
            lines.append(f"  ... {n - 200} more in the work file")
    if r["gaps"]:
        lines.append("Unpartitioned space of 1 MiB or more:")
        lines += [f"  sectors {g['start']} to {g['end']} ({_mib(g['bytes'])})" for g in r["gaps"][:50]]
    for s in r["incomplete_steps"]:
        lines.append(f"Not finished: {s['step']} ({s['reason']}); checks that need it were not evaluated.")
    for w in r["warnings"][:20]:
        lines.append(f"Note: {w}")
    lines.append(f"Attention: {attention}" + (" (none found does not mean the disk holds nothing of interest; the "
                                               "filesystems were not read)" if attention == "none found" else ""))
    return {"indicators": ind, "attention": attention, "headline": headline, "summary_lines": lines}


# ----- FAT volumes (Stage 4b) -------------------------------------------------------------------------------------

def count(n, singular: str, plural: str) -> str:
    """"1 entry", "2 entries" (session 2026-12-13c: a count of one takes the singular)."""
    return f"{n} {singular if n == 1 else plural}"


ARTICLES = {"NTFS": "an", "exFAT": "an", "ext4": "an", "FAT12": "a", "FAT16": "a", "FAT32": "a"}


def article(word: str) -> str:
    """The article before a filesystem name, from a fixed table (session 2026-12-13d); any other name gets "a"."""
    return ARTICLES.get(str(word), "a")


def _q(text) -> str:
    """A name from the volume, in double quotes (the report and the terminal code any hidden character)."""
    return '"' + str(text).replace('"', "'") + '"'


def fat_checks(v: dict, where: str, free_carved: bool = False) -> dict:
    """Indicators and summary lines for one read_volume() result. `where` names the volume (for example
    "partition MBR 1" or "the whole image"); free_carved: carving was given free clusters of this volume."""
    ind = []

    def add(iid, title, severity, confidence, detail, tags, not_checked=()):
        ind.append({"id": iid, "title": f"{title} ({where})", "severity": severity, "confidence": confidence,
                    "detail": detail, "tags": ["disk", "fat", *tags], "not_checked": list(not_checked)})

    b = v.get("bpb") or {}
    if v.get("type") is None:
        return {"indicators": [], "summary_lines": [f"FAT volume in {where}: not read ({v.get('error')})."],
                "attention": "none found"}
    if b.get("problems"):
        add("fat_boot_problem", "FAT boot sector values out of the usual range", "low", "high",
            "\n".join(f"  {p}" for p in b["problems"]), ["fat_boot_problem"])
    for w in v.get("warnings", []):
        add("fat_size_note", "FAT volume larger than the image", "low", "high", w, ["fat_partial_image"],
            ["clusters beyond the end of the image"])
    fc = v.get("fat_compare") or {}
    if fc.get("state") == "differ":
        ex = "\n".join(f"  cluster {d['cluster']}: FAT1 {d['fat1']}, FAT2 {d['fat2']}" for d in fc["examples"])
        add("fat_copies_differ", f"FAT1 and FAT2 differ in {count(fc['entries'], 'entry', 'entries')}", "medium", "high",
            "The two copies of the file allocation table should be the same. Entries that differ (first 20):\n" + ex +
            "\nThe structure does not show which copy was written last.", ["fat_copies_differ"],
            ["which copy matches the files on the volume"])
    if v.get("cross_links"):
        lines = "\n".join(f"  cluster {c['cluster']}: {_q(c['first'])} and {_q(c['second'])}" for c in
                          v["cross_links"][:50])
        add("fat_cross_link", f"Cross-linked clusters: {len(v['cross_links'])}", "medium", "high",
            "Two chains use the same cluster, so the content read for at least one of these files may not be that file's "
            "own data:\n" + lines,
            ["fat_cross_link"], ["which file the shared clusters belonged to first"])
    loops = [c for c in v.get("chain_problems", []) if c["problem"].startswith("loop")]
    other = [c for c in v.get("chain_problems", []) if not c["problem"].startswith("loop")]
    if loops:
        add("fat_chain_loop", f"Cluster chains that loop: {len(loops)}", "medium", "high",
            "Each loop was detected and not followed again:\n" + "\n".join(f"  {_q(c['path'])}: {c['problem']}"
                                                                         for c in loops[:50]), ["fat_chain_loop"])
    if other:
        add("fat_chain_problem", f"Cluster chains that do not fit their files: {len(other)}", "low", "high",
            "\n".join(f"  {_q(c['path'])}: {c['problem']}" for c in other[:50]), ["fat_chain_problem"],
            ["the content of files with a damaged chain (not extracted)"])
    if v.get("dir_loops"):
        add("fat_dir_loop", "Folders that point to a folder already read", "medium", "high",
            "\n".join(f"  {_q(d['path'])} -> cluster {d['cluster']}" for d in v["dir_loops"][:50]) +
            "\nNot followed again.", ["fat_dir_loop"])
    if v.get("lfn_problems"):
        add("fat_lfn_checksum", f"Long file names that do not fit their short names: {len(v['lfn_problems'])}",
            "low", "high", "The short name is used for these entries:\n" + "\n".join(
                f"  in {_q(p['path'] or '/')}: {_q(p['short_name'])}: {p['problem']}" for p in v["lfn_problems"][:50]),
            ["fat_lfn_checksum"])
    dels = v.get("deleted", [])
    if dels:
        rows = []
        for d in dels[:MAX_DELETED_LISTED]:
            rec = d["recovery"]
            conf = f", recovery {rec['state']}" + (f" (confidence {rec['confidence']})" if rec.get("confidence")
                                                   else "")
            rows.append(f"  {_q(d['path'])}: {count(d['size'], 'byte', 'bytes')}, first cluster {d['first_cluster']}, modified "
                        f"{d['times']['modified']}{conf}")
        possible = sum(1 for d in dels if d["recovery"]["state"] == "possible")
        add("fat_deleted_entries", f"Deleted directory entries: {len(dels)} ({possible} with a recovery guess)", "info",
            "high", "Entries whose first byte is 0xE5 (marked deleted). The first character of a deleted short name "
            "is lost and shown as '?'. A recovery guess assumes the file's clusters were one after another from its "
            "first cluster and are still unallocated; its confidence is low: the data may be overwritten or the file "
            "may have been fragmented. Recovery guesses were not extracted.\n" + "\n".join(rows) +
            (f"\n  ... {len(dels) - MAX_DELETED_LISTED} more in the work file" if len(dels) > MAX_DELETED_LISTED
             else ""), ["fat_deleted", "deleted_files"],
            ["the content of deleted files (only the entries and the guess were read)"
             + ("; carving searched free clusters of this volume, but a carved file is not tied to an entry listed here"
                if free_carved else "")])
    tas = v.get("time_anomalies", [])
    if tas:
        add("fat_time_anomaly", f"Unusual time stamps: {count(len(tas), 'entry', 'entries')}", "low", "medium",
            "Each line states what the time fields show. A modification time before the creation time also happens "
            "when Windows copies a file (the copy keeps the modification time and gets a new creation time); a time "
            "after the analysis can come from a wrong clock. FAT cannot store a date before 1980.\n" + "\n".join(
                f"  {_q(a['path'])}{' (deleted)' if a['deleted'] else ''}: " + "; ".join(a["problems"])
                for a in tas[:50]), ["fat_time_anomaly", "timestamps"], ["the clock of the computer that wrote them"])
    ex = v.get("extracted", [])
    if ex:
        add("fat_extracted", f"Files extracted to the case work folder: {len(ex)}", "info", "high",
            "Each file was copied from the image (read only) into the case's work folder under a generated name, with "
            "its SHA-256. Files whose cluster chain does not fit their size were not extracted:\n" + "\n".join(f"  {_q(x['path'])} -> {x['stored_as']} ({count(x['size'], 'byte', 'bytes')}, SHA-256 "
                                         f"{x['sha256']})" + (f"; {x['note']}" if x.get("note") else "") for x in ex[:MAX_LIST]) +
            (f"\n  ... {len(ex) - MAX_LIST} more in the work file" if len(ex) > MAX_LIST else ""),
            ["fat_extracted"], ["this run gave the extracted files to no other add-on (programs, pictures)"])
    ranked = [i["severity"] for i in ind if i["severity"] in ("low", "medium", "high")]
    attention = max(ranked, key=lambda s: ORDER[s]) if ranked else "none found"
    files = [f for f in v.get("files", []) if not f["is_dir"]]
    lines = [f"FAT volume in {where}: {v['type']}, label {_q(b.get('label') or v.get('volume_label_entry') or '')}, "
             f"serial {b.get('serial') or 'not recorded'}; {b.get('bytes_per_sector')} bytes per sector, "
             f"{count(b.get('sectors_per_cluster'), 'sector', 'sectors')} per cluster, "
             f"{count(b.get('clusters'), 'cluster', 'clusters')} "
             f"({v.get('free_clusters')} free in the FAT that was read).",
             f"  Files {len(files)}, folders {v.get('dirs', 0)}, deleted entries {len(dels)}, extracted "
             f"{len(ex)}; FAT copies: {fc.get('state', 'not evaluated')}."]
    if v.get("volume_label_entry") is not None and b.get("label") and v["volume_label_entry"] != b.get("label"):
        lines.append(f"  The label in the root folder ({_q(v['volume_label_entry'])}) differs from the boot sector "
                     f"label ({_q(b.get('label'))}); both are kept as written.")
    for n in b.get("notes", []):
        lines.append(f"  Note: {n}.")
    for s in v.get("incomplete_steps", []):
        lines.append(f"  Not finished: {s['step']} ({s['reason']}); checks that need it were not evaluated.")
    return {"indicators": ind, "summary_lines": lines, "attention": attention}


MAX_DELETED_LISTED = 100
MAX_LIST = 200


# ----- NTFS volumes (optional task of session 2026-12-13b) --------------------------------------------------------
from forensicsre.engines.disk.encrypted import NOT_CHECKED as ENCRYPTED_NOT_CHECKED  # noqa: E402


def _where(item: dict) -> str:
    """A record's full path in quotes when known, otherwise its names and why the path is not known."""
    if item.get("path"):
        return _q(item["path"])
    names = _q(", ".join(item.get("names") or []) or "(no name)")
    return f"{names} (path not known: {item['path_problem']})" if item.get("path_problem") else names


def ntfs_checks(v: dict, where: str) -> dict:
    """Indicators and summary lines for one ntfs.read_volume() result."""
    ind = []

    def add(iid, title, severity, confidence, detail, tags, not_checked=()):
        ind.append({"id": iid, "title": f"{title} ({where})", "severity": severity, "confidence": confidence,
                    "detail": detail, "tags": ["disk", "ntfs", *tags], "not_checked": list(not_checked)})

    b = v.get("bpb") or {}
    if not b.get("usable"):
        return {"indicators": [], "summary_lines": [f"NTFS volume in {where}: not read ({v.get('error')})."],
                "attention": "none found"}
    if b.get("problems"):
        add("ntfs_boot_problem", "NTFS boot sector values out of the usual range", "low", "high",
            "\n".join(f"  {p}" for p in b["problems"]), ["ntfs_boot_problem"])
    if v.get("fixup_errors"):
        add("ntfs_fixup_error", f"MFT records whose fixup check fails: {len(v['fixup_errors'])}", "low", "high",
            "Each sector of an MFT record ends with a check number written with the record. These records do not "
            "match it, so they were not read (a write that did not finish, a disk error or a later overwrite can each "
            "cause this):\n" + "\n".join(f"  record {e['number']}: {e['problem']}" for e in v["fixup_errors"][:50]),
            ["ntfs_fixup_error"], ["the content of these records"])
    if v.get("record_problems"):
        add("ntfs_record_problem", f"MFT record structure problems: {len(v['record_problems'])}", "low", "high",
            "\n".join(f"  record {e['number']}: {e['problem']}" for e in v["record_problems"][:50]),
            ["ntfs_record_problem"], ["attributes after the problem in each record"])
    if v.get("time_notes"):
        add("ntfs_si_fn_times", f"$STANDARD_INFORMATION and $FILE_NAME times disagree: {count(len(v['time_notes']), 'record', 'records')}",
            "low", "medium",
            "NTFS keeps times in two places. Programs can set the $STANDARD_INFORMATION times directly; the "
            "$FILE_NAME times are normally set by the system. Earlier $STANDARD_INFORMATION times, or times with a "
            "zero fraction of a second, are an indicator worth a look. They also happen in ordinary use (files "
            "copied or unpacked with their original times, file systems that store whole seconds), so they show "
            "what the record holds, not what a person did:\n" + "\n".join(
                f"  record {n['number']} {_where(n)}: " + "; ".join(n["notes"])
                for n in v["time_notes"][:50]), ["ntfs_si_fn_times", "timestamps"],
            ["$UsnJrnl and $LogFile entries that would show when the times were written"])
    if v.get("future_times"):
        add("ntfs_future_time", f"Times after the analysis time: {count(len(v['future_times']), 'record', 'records')}", "low", "medium",
            "\n".join(f"  record {n['number']} {_where(n)}: "
                      + ", ".join(n["fields"]) for n in v["future_times"][:50]) +
            "\nA wrong clock on the computer that wrote them can cause this.", ["ntfs_future_time", "timestamps"])
    if v.get("deleted"):
        add("ntfs_deleted_records", f"MFT records marked not in use that still hold a name: {len(v['deleted'])}",
            "info", "high",
            "The in-use flag of these records is off; their names and sizes are still in the record. Where their "
            "data runs could be followed, the content was hashed (in the work file); those clusters may have been "
            "reused, so the content may not be the file's own:\n" + "\n".join(
                f"  record {d['number']} {_where(d)}: "
                f"{'folder' if d['is_dir'] else 'size ' + count(d['size'], 'byte', 'bytes')}" for d in v["deleted"][:100]),
            ["ntfs_deleted", "deleted_files"], ["whether the clusters of deleted files were reused ($Bitmap not read)"])
    ranked = [i["severity"] for i in ind if i["severity"] in ("low", "medium", "high")]
    attention = max(ranked, key=lambda s: ORDER[s]) if ranked else "none found"
    recs = v.get("records_read", 0)
    pa = v.get("paths") or {}
    lines = [f"NTFS volume in {where}: {b.get('bytes_per_sector')} bytes per sector, {b.get('cluster_size')} bytes "
             f"per cluster, MFT record size {b.get('record_size')}, MFT at cluster {b.get('mft_lcn')}, serial "
             f"{b.get('serial')}.",
             f"  MFT records read: {recs} (the first {recs} only); MFT data runs: "
             f"{len(v['mft_runs']) if v.get('mft_runs') else 'not readable'}; not in use with a name "
             f"{len(v.get('deleted', []))}; fixup errors {len(v.get('fixup_errors', []))}.",
             f"  Folder paths (from $FILE_NAME parent references): {pa.get('complete', 0)} of "
             f"{count(pa.get('named_records', 0), 'named record', 'named records')} have a full path; the others "
             "list the reason in the work file (parent not read, reused or not a folder)."]
    c = v.get("content")
    if c:
        lines.append(f"  File contents ($DATA): {c['read']} of {count(c['files'], 'file', 'files')} read and hashed "
                     f"(deleted {c['deleted_read']}, with holes or uninitialized parts read as zeros "
                     f"{c['sparse_or_uninitialized']}); not read: compressed {c['compressed']}, encrypted "
                     f"{c['encrypted']}, other {c['not_read']}; named streams not read {c['named_streams']}; "
                     f"extracted {c['extracted']}.")
    for s in v.get("incomplete_steps", []):
        lines.append(f"  Not finished: {s['step']} ({s['reason']}); checks that need it were not evaluated.")
    return {"indicators": ind, "summary_lines": lines, "attention": attention}


# ----- ext2/ext3/ext4 volumes (session 2026-12-14b) -----------------------------------------------------------------
def ext_checks(v: dict, where: str) -> dict:
    """Indicators and summary lines for one ext4.read_volume() result."""
    ind = []
    sb = v.get("sb") or {}
    kind = sb.get("kind") or "ext"

    def add(iid, title, severity, confidence, detail, tags, not_checked=()):
        ind.append({"id": iid, "title": f"{title} ({where})", "severity": severity, "confidence": confidence,
                    "detail": detail, "tags": ["disk", "ext4", *tags], "not_checked": list(not_checked)})

    if not sb.get("usable"):
        return {"indicators": [], "summary_lines": [f"ext volume in {where}: not read ({v.get('error')})."],
                "attention": "none found"}
    if sb.get("stop_reason"):
        add("ext_unknown_feature", f"{article(kind).capitalize()} {kind} volume uses features this reader does not "
            "know", "info", "high", f"Only the superblock and the group descriptors were read: {sb['stop_reason']}.",
            ["ext_unknown_feature", "could-not-parse"], ["every file and folder of this volume"])
    if sb.get("checksum") == "does not match":
        add("ext_superblock_checksum", "ext superblock checksum (CRC32C) does not match", "low", "high",
            f"Stored 0x{sb['checksum_stored']:08X}, calculated 0x{sb['checksum_calculated']:08X}. The superblock was "
            "changed after its checksum was written, or it is damaged; the values were still read.",
            ["ext_superblock_checksum", "checksum"], ["which superblock value differs"])
    gm = v.get("group_mismatches") or []
    if gm:
        add("ext_group_checksum", f"Group descriptor checksums that do not match: "
            f"{count(v['group_checksums']['does not match'], 'group', 'groups')}", "low", "high",
            "\n".join(f"  group {g['group']}: stored {g['stored']}, calculated {g['calculated']}" for g in gm[:50]),
            ["ext_group_checksum", "checksum"], ["which descriptor value differs"])
    im = v.get("inode_mismatches") or []
    if im:
        add("ext_inode_checksum", f"Inode checksums that do not match: "
            f"{count(v['inode_checksums']['does not match'], 'inode', 'inodes')}", "low", "high",
            "An inode changed after its checksum was written, or a damaged inode, gives this. The values were still "
            "read and are listed:\n" + "\n".join(f"  inode {x['inode']} {_q(x['path'])}" for x in im[:50]),
            ["ext_inode_checksum", "checksum"], ["which inode value differs"])
    probs = (v.get("group_problems") or []) + (v.get("problems") or [])
    if probs:
        add("ext_structure_problem", f"ext structure problems: {len(probs)}", "low", "high",
            "Each problem below stopped the reading of one item; nothing was guessed after it:\n"
            + "\n".join(f"  {p}" for p in probs[:50]), ["ext_structure_problem"], ["the items named below"])
    if v.get("type_mismatches"):
        add("ext_type_mismatch", f"Folder entries whose type differs from the inode: {len(v['type_mismatches'])}",
            "low", "high", "\n".join(f"  {_q(x['path'])} (inode {x['inode']}): the entry says {x['entry_says']}, "
                                     f"the inode says {x['inode_says']}" for x in v["type_mismatches"][:50]),
            ["ext_type_mismatch"], ["which of the two was written last"])
    if v.get("loops"):
        add("ext_folder_loop", f"Folders reached by a second name: {len(v['loops'])}", "low", "high",
            "A folder normally has one name. These entries name a folder already read, so it was not read again:\n"
            + "\n".join(f"  {_q(x['path'])} (inode {x['inode']})" for x in v["loops"][:50]),
            ["ext_folder_loop"], ["the contents under these second names"])
    if v.get("future_times"):
        add("ext_future_time", f"Times after the analysis time: "
            f"{count(len(v['future_times']), 'inode', 'inodes')}", "low", "medium",
            "\n".join(f"  {_q(x['path'])} (inode {x['inode']}): " + ", ".join(x["fields"])
                      for x in v["future_times"][:50]) +
            "\nA wrong clock on the computer that wrote them can cause this.", ["ext_future_time", "timestamps"])
    if v.get("deleted"):
        add("ext_deleted_entries", f"Leftover folder entries (names no longer listed): "
            f"{count(len(v['deleted']), 'entry', 'entries')}", "info", "low",
            "These names remain in unused space of folder blocks. A leftover can come from a deleted file or from a "
            "rename, and its inode number may since have been reused. ext4 clears the block map of a deleted inode, "
            "so no content was read for these names:\n" + "\n".join(
                f"  {_q(d['folder'])}: {_q(d['name'])}, inode {d['inode'] if d['inode'] else 'not kept'}, "
                f"{d['dirent_type']}, {d['inode_state']}" for d in v["deleted"][:MAX_DELETED_LISTED]),
            ["ext_deleted_entries", "deleted_files"], ["the content of the files these names belonged to"])
    for n in sb.get("notes", []):
        if "needs_recovery" in n:
            add("ext_journal_pending", "The ext journal holds changes that were not replayed", "low", "high",
                f"The superblock says: {n}.", ["ext_journal_pending"], ["the changes inside the journal"])
    ranked = [i["severity"] for i in ind if i["severity"] in ("low", "medium", "high")]
    attention = max(ranked, key=lambda s: ORDER[s]) if ranked else "none found"
    c = v.get("counts") or {}
    gc, ic = v.get("group_checksums") or {}, v.get("inode_checksums") or {}
    lines = [f"{kind} volume in {where}: block size {sb.get('block_size')}, {count(sb.get('groups'), 'group', 'groups')} "
             f"({v.get('groups_read')} read), {sb.get('inodes_count')} inodes, label {_q(sb.get('label'))}, UUID "
             f"{sb.get('uuid')}, state {sb.get('state')}.",
             f"  Features: {', '.join(sb.get('features') or []) or 'none'}.",
             f"  Entries read: {c.get('entries', 0)} (files {c.get('files', 0)}, folders {c.get('folders', 0)}, "
             f"symbolic links {c.get('links', 0)}); extracted {len(v.get('extracted') or [])}; files with holes or "
             f"unwritten parts read as zeros {v.get('sparse_files', 0)}; leftover folder entries "
             f"{c.get('deleted_leftovers', 0)}.",
             f"  Checksums: superblock {sb.get('checksum')}; group descriptors {gc.get('matches', 0)} match, "
             f"{gc.get('does not match', 0)} do not; inodes {ic.get('matches', 0)} match, "
             f"{ic.get('does not match', 0)} do not."]
    for n in sb.get("notes", []):
        lines.append(f"  Note: {n}.")
    for p in sb.get("problems", []):
        lines.append(f"  Superblock: {p}.")
    for s in v.get("incomplete_steps", []):
        lines.append(f"  Not finished: {s['step']} ({s['reason']}); checks that need it were not evaluated.")
    return {"indicators": ind, "summary_lines": lines, "attention": attention}


# ----- carving (session 2026-12-14b, Part B) ------------------------------------------------------------------------
def carve_finding(c: dict, regions: list, not_checked: list, ntfs_or_ext: bool = False) -> dict:
    """The one carving finding for the add-on (keyword arguments for the add-on's add()). not_checked:
    notchecked.carving()."""
    files = c["files"]
    lines = [f"Searched: {count(len(regions), 'region', 'regions')}"
             + (": " + "; ".join(sorted({r[0] for r in regions})[:10]) if regions else " (no unused space known)")
             + "."]
    if files:
        lines.append("Carving looks for files by their own structure in space that no listed file uses. Each line is "
                     "a possible file, found where it starts and ends; the volume does not list it, and its name and "
                     "times are not known:")
        for f in files[:200]:
            lines.append(f"  {f['type']} at byte {f['offset']}, {count(f['length'], 'byte', 'bytes')}, confidence "
                         f"{f['confidence']} ({f['how']}), SHA-256 {f['sha256']}, stored as {f.get('stored_as')}, "
                         f"in {f['where']}")
        lines.append("Confidence high means the format's own checksums match end to end (PNG chunk CRCs, ZIP member "
                     "CRCs); medium means the structure reaches its end marker but has no checksum; low means only "
                     "a start and an end marker were found.")
    else:
        lines.append("No possible file was found in the searched space. This does not mean the space holds nothing: "
                     "only five file types are looked for, and fragmented files are not handled.")
    if c["skipped"]:
        lines.append(f"Start markers that did not lead to a possible file: {len(c['skipped'])} (for example "
                     + "; ".join(f"{s['type']} at byte {s['offset']}: {s['reason']}" for s in c["skipped"][:5]) + ").")
    if c["nested"]:
        lines.append(f"Start markers inside a file already carved (not counted again): {c['nested']}.")
    if ntfs_or_ext:
        lines.append("NTFS and ext volumes were read, but their free space was not carved (their bitmaps are not "
                     "read).")
    for s in c["incomplete_steps"]:
        lines.append(f"Not finished: {s['step']} ({s['reason']}).")
    return {"title": f"Possible files found by carving: {len(files)}", "severity": "info",
            "confidence": "low" if not files or any(f["confidence"] == "low" for f in files) else "medium",
            "detail": "\n".join(lines), "not_checked": list(not_checked),
            "tags": ["disk", "carving"] + (["carved_files"] if files else [])}

