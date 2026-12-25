"""Disk images add-on (Stage 4a): evidence in, findings out.

Steps for one evidence item (the same pattern as Programs and Malware and Pictures):
  1. Refuse live devices; fingerprint the image file (read only, streaming) and compare it with the fingerprint
     taken at registration. A difference stops the analysis (custody entry analysis_refused).
  2. Read the partition tables through the read-only image reader (forensicsre/engines/disk: MBR, extended chain,
     GPT with CRC and backup checks); turn the facts into indicators (forensicsre/engines/disk/checks.py).
  3. Save the full result as a work file in the case's work folder (never next to the evidence).
  4. Write findings in the standard format and record everything in the chain of custody.

Stage 4b (session 2026-12-13b): FAT12/16/32 volumes are read too: a volume image whose sector 0 is a FAT boot
sector, and every partition whose type says FAT (MBR 0x01, 0x04, 0x06, 0x0B, 0x0C, 0x0E and their hidden forms) or
that is a GPT basic-data / EFI system partition starting with a FAT boot sector. Each volume gets its own read-only
reader (READ_BUDGET bytes, VOLUME_SECONDS seconds); allocated files are copied into the case work folder under
generated names (never the names from the volume) with their SHA-256; the full listing is a work file.
Session 2026-12-14b (0.4.0): ext2, ext3 and ext4 volumes are read too (forensicsre/engines/disk/ext4.py): a volume
image with the ext superblock at byte 1,024, MBR type 0x83 partitions and GPT Linux filesystem data partitions;
allocated files are hashed and extracted the same way, leftover folder entries are listed only.
Carving (same session, Part B; opt-in since 2026-12-14: run(..., carve=True), `run.py analyze --carve`;
off by default, and then every output says "carving not run"): unpartitioned space, a raw image with no table and no known filesystem, and the
free clusters of FAT volumes are searched for possible JPEG, PNG, GIF, PDF and ZIP files
(forensicsre/engines/carve); carved files go to work/<stem>-carved/ under generated names with their SHA-256.
Other filesystems are not read (gaps G39, G40, G47, G48).
Demo build item 1 (2026-12-14, branch image-limits): run(..., max_read_mib=N, max_seconds=S) (`run.py analyze --addon
disk --max-read-mib N --max-seconds S`) sets the read and time budget of every image reader opened here (tables, each
volume, carving). Without them the defaults below are unchanged. The limits used are in the analysis_started custody
entry and the work file; a change by the examiner is stated in the summary finding (tag "limits-changed"). Limits
inside the readers (16 MiB per FAT copy, extraction caps, carving file caps, NTFS record count) are not changed here.
Branch img-01 (2026-12-22, 0.9.0): an E01 set is read through forensicsre/engines/disk/ewf.py; everything after that
sees the disk inside it. Every segment is fingerprinted, the stored MD5/SHA-1 are compared with the data.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path

from forensicsre import TOOL_NAME, __version__
from forensicsre.core import packs
from forensicsre.core.custody import utc_now
from forensicsre.core.hashing import hash_file
from forensicsre.engines import carve as carving
from forensicsre.engines import disk
from forensicsre.engines.disk import checks, encrypted, ewf, ewf_checks, exfil, ext4, fat, notchecked, ntfs
from forensicsre.engines.disk import reader as disk_reader

MAX_VOLUMES = 16
CARVE_SECONDS = 20.0
CARVE_READ_BUDGET = 256 * 1024 * 1024
MAX_CARVE_REGIONS = 10_000
VOLUME_SECONDS = 20.0
VOLUME_READ_BUDGET = 256 * 1024 * 1024
FAT_GPT_TYPES = {"ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"}
NTFS_MBR_TYPES = {0x07, 0x17}
EXT_MBR_TYPES = {0x83}
EXT_GPT_TYPES = {"0fc63daf-8483-4772-8e79-3d69d8477de4"}

MIB = 1024 * 1024
MAX_READ_MIB_ALLOWED = 1024 * 1024      # 1 TiB per reader: the largest value the option accepts
MAX_SECONDS_ALLOWED = 86_400.0          # one day per reader

ADDON_ID = "disk"
SOURCE = ADDON_ID


def _write_json(path: Path, obj) -> str:
    text = json.dumps(obj, indent=2, ensure_ascii=False, default=str)
    path.write_text(text, encoding="utf-8", newline="\n")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def reader_size_ok(path, source=None) -> bool:
    return (source.size if source else Path(path).stat().st_size) >= 2048


def _is_ext(path, base, read_budget=disk_reader.READ_BUDGET, seconds=disk_reader.TIME_LIMIT, source=None) -> bool:
    """True when an ext superblock is at byte 1,024 of the volume (read only)."""
    with disk.ImageReader(path, source=source, read_budget=read_budget, seconds=seconds) as r:
        return r.size >= base + 2048 and ext4.looks_like_ext(r.read(base + 1024, 1024))


def limits_for(max_read_mib=None, max_seconds=None) -> dict:
    """The read and time budgets of the three kinds of reader. None keeps the default. Raises ValueError for a value
    that is not a whole number of MiB from 1 to MAX_READ_MIB_ALLOWED or a number of seconds from 1 to
    MAX_SECONDS_ALLOWED."""
    if max_read_mib is not None and (isinstance(max_read_mib, bool) or not isinstance(max_read_mib, int)
                                     or not 1 <= max_read_mib <= MAX_READ_MIB_ALLOWED):
        raise ValueError(f"--max-read-mib must be a whole number from 1 to {MAX_READ_MIB_ALLOWED:,} "
                         f"(got {max_read_mib!r})")
    if max_seconds is not None and (isinstance(max_seconds, bool) or not isinstance(max_seconds, (int, float))
                                    or not math.isfinite(max_seconds)
                                    or not 1 <= max_seconds <= MAX_SECONDS_ALLOWED):
        raise ValueError(f"--max-seconds must be a number from 1 to {MAX_SECONDS_ALLOWED:,.0f} (got {max_seconds!r})")
    defaults = {"read_bytes": {"tables": disk_reader.READ_BUDGET, "volumes": VOLUME_READ_BUDGET,
                               "carving": CARVE_READ_BUDGET},
                "seconds": {"tables": float(disk_reader.TIME_LIMIT), "volumes": float(VOLUME_SECONDS),
                            "carving": float(CARVE_SECONDS)}}
    read = ({k: max_read_mib * MIB for k in defaults["read_bytes"]} if max_read_mib is not None
            else dict(defaults["read_bytes"]))
    secs = ({k: float(max_seconds) for k in defaults["seconds"]} if max_seconds is not None
            else dict(defaults["seconds"]))
    return {"changed": max_read_mib is not None or max_seconds is not None,
            "requested": {"max_read_mib": max_read_mib,
                          "max_seconds": None if max_seconds is None else float(max_seconds)},
            "read_bytes": read, "seconds": secs, "defaults": defaults}


def ntfs_records_for(ntfs_records=None) -> dict:
    """How many MFT records the NTFS reader reads per volume (demo build item 2). None keeps ntfs.MAX_RECORDS."""
    if ntfs_records is not None and (isinstance(ntfs_records, bool) or not isinstance(ntfs_records, int)
                                     or not 1 <= ntfs_records <= ntfs.MAX_RECORDS_ALLOWED):
        raise ValueError(f"--ntfs-records must be a whole number from 1 to {ntfs.MAX_RECORDS_ALLOWED:,} "
                         f"(got {ntfs_records!r})")
    value = ntfs.MAX_RECORDS if ntfs_records is None else ntfs_records
    return {"value": value, "default": ntfs.MAX_RECORDS, "changed": ntfs_records is not None}


def check_options(max_read_mib=None, max_seconds=None, ntfs_records=None) -> None:
    """Raises ValueError for any option value the add-on would refuse (used by the command line first)."""
    limits_for(max_read_mib, max_seconds)
    ntfs_records_for(ntfs_records)


def limits_line(limits: dict) -> str:
    """The summary line for limits changed by the examiner."""
    req, d = limits["requested"], limits["defaults"]
    read = f"up to {req['max_read_mib']:,} MiB read" if req["max_read_mib"] is not None else "default read limits"
    secs = f"{req['max_seconds']:g} seconds" if req["max_seconds"] is not None else "default time limits"
    dflt = ", ".join(f"{k} {d['read_bytes'][k] // MIB:,} MiB / {d['seconds'][k]:g} seconds"
                     for k in ("tables", "volumes", "carving"))
    return (f"Limits changed by the examiner: {read} and {secs} per image reader (partition tables, each volume, "
            f"carving); defaults: {dflt}.")


def _open_container(case, evidence_id, addon, item, path):
    """(E01 source, facts of its segment files) or (None, None) for a raw image. The first segment was compared with
    the register by run(); the others are fingerprinted here, and compared when they are registered too."""
    if ewf.file_kind(path) is None:
        return None, None
    source = ewf.EwfSource(path)
    try:
        known = {e["path"]: e for e in case.evidence.all()}
        segments = [dict(source.segments[0], sha256=item["sha256"], registered="registered, unchanged")]
        for s in source.segments[1:]:
            sha256, reg = hash_file(s["path"])["sha256"], known.get(str(Path(s["path"]).resolve()))
            if reg and reg["sha256"] != sha256:
                case.custody.record("analysis_refused", {
                    "evidence_id": evidence_id, "addon": addon, "reason": "fingerprint of a segment changed since "
                    "registration", "segment": s["name"], "sha256_registered": reg["sha256"], "sha256_now": sha256})
                raise ValueError(f"segment {s['name']} ({reg['id']}) has changed since it was registered. Analysis "
                                 "refused.")
            segments.append(dict(s, sha256=sha256, registered="registered, unchanged" if reg else "not registered"))
    except BaseException:
        source.close()
        raise
    return source, segments


def _refuse_container(case, evidence_id, addon, item, path, name, reason, root) -> dict:
    """A recognised container that is not read: one finding, one work file, and the reason in custody."""
    f = case.findings.add(source=SOURCE, evidence_id=evidence_id, location=str(path),
                          **ewf_checks.refused(name, reason))
    work = case.dir / "work"
    work.mkdir(exist_ok=True)
    run_no = len(list(work.glob(f"{evidence_id}-{ADDON_ID}-[0-9][0-9][0-9].json"))) + 1
    report_path = work / f"{evidence_id}-{ADDON_ID}-{run_no:03d}.json"
    digest = _write_json(report_path, {"tool": {"name": TOOL_NAME, "version": __version__}, "addon": addon,
                                       "packs": packs.snapshot(root), "analyzed_at": utc_now(), "evidence": item,
                                       "static_only": True, "refused": {"kind": name, "reason": reason},
                                       "findings": [f.id]})
    case.custody.record("analysis_refused", {"evidence_id": evidence_id, "addon": addon, "reason": reason,
                                             "findings": [f.id], "outputs": {report_path.name: {"sha256": digest}}})
    return {"report_path": str(report_path), "findings": [f.id], "file_type": name, "attention": "none found",
            "summary_text": f"Disk container: {name}, not read.\nReason: {reason}", "warnings": []}


def run(case, evidence_id: str, root=None, manifest: dict | None = None, carve: bool = False,
        max_read_mib=None, max_seconds=None, ntfs_records=None, chosen_by: str = "examiner") -> dict:
    """Analyze one evidence item of an open case as a disk image. Returns what was produced. carve=True also searches
    unused space for possible files (off by default). max_read_mib / max_seconds change the reader budgets."""
    limits = limits_for(max_read_mib, max_seconds)        # refused before anything is read or logged
    nrec = ntfs_records_for(ntfs_records)
    root = Path(root or case.root)
    manifest = manifest or {"id": ADDON_ID, "version": "unknown"}
    addon = {"id": ADDON_ID, "version": manifest.get("version", "unknown")}
    item = next((e for e in case.evidence.all() if e["id"] == evidence_id), None)
    if item is None:
        raise FileNotFoundError(f"evidence {evidence_id} is not registered in case {case.case_id}")
    path = Path(item["path"])

    # 1. Devices are refused before anything is opened; then the fingerprint of the whole image (read only).
    problem = disk.device_problem(item["path"])
    if problem:
        case.custody.record("analysis_refused", {"evidence_id": evidence_id, "addon": addon,
                                                 "reason": "live device path"})
        raise disk.DeviceRefused(f"evidence {evidence_id}: {problem}")
    sha256 = hash_file(path)["sha256"]
    if sha256 != item["sha256"]:
        case.custody.record("analysis_refused", {
            "evidence_id": evidence_id, "addon": addon, "reason": "fingerprint changed since registration",
            "sha256_registered": item["sha256"], "sha256_now": sha256})
        raise ValueError(f"evidence {evidence_id} has changed since it was registered "
                         f"(SHA-256 now {sha256[:16]}..., registered {item['sha256'][:16]}...). Analysis refused.")
    try:
        source, segments = _open_container(case, evidence_id, addon, item, path)
    except ewf.NotReadable as exc:
        return _refuse_container(case, evidence_id, addon, item, path, ewf.file_kind(path) or "unknown", str(exc), root)
    try:
        return _run(case, evidence_id, root, addon, item, path, sha256, source, segments, carve, limits, nrec,
                    chosen_by)
    finally:
        if source is not None:
            source.close()


def _run(case, evidence_id, root, addon, item, path, sha256, source, segments, carve, limits, nrec, chosen_by) -> dict:
    """Steps 2 to 4 of run(), on a raw image (source None) or on the disk inside an E01 set."""
    lim_read, lim_secs = limits["read_bytes"], limits["seconds"]
    case.custody.record("analysis_started", {
        "evidence_id": evidence_id, "addon": addon, "sha256_verified": sha256,
        "mode": "static, read-only (the image file is read; nothing in it is run or mounted)", "carve": bool(carve),
        "limits": limits, "ntfs_records": nrec, "addon_chosen_by": chosen_by,
        **({"container": "E01", "segments": segments} if source else {})})
    container = None if source is None else {"kind": "E01", "info": source.info, "problems": source.problems,
                                             "segments": segments, "verify": source.verify()}

    # 2. Read the tables.
    with disk.ImageReader(path, source=source, read_budget=lim_read["tables"], seconds=lim_secs["tables"]) as reader:
        result = disk.analyze_image(reader)
        result["bytes_read"] = reader.bytes_read
    found = checks.checks(result)

    # Stage 4b: FAT volumes (in the whole image or in partitions).
    volumes = []
    if result["scheme"].startswith("none (filesystem") and str((result.get("filesystem") or {}).get("kind",
                                                                                                    "")).startswith(
            ("FAT", "NTFS")):
        volumes.append(("the whole image", 0))
    elif result["scheme"] == "none" and reader_size_ok(path, source) and _is_ext(path, 0, lim_read["tables"],
                                                                                          lim_secs["tables"], source):
        volumes.append(("the whole image", 0))
    for p in result["partitions"]:
        t = p["type"]
        fat_type = (p["table"].startswith("MBR") and int(t, 16) in fat.FAT_TYPES | NTFS_MBR_TYPES | EXT_MBR_TYPES) or \
                   (p["table"] == "GPT" and t in FAT_GPT_TYPES | EXT_GPT_TYPES)
        if fat_type and p["start"] * reader.sector_size < reader.size:
            volumes.append((f"partition {p['table']} {p['index']}", p["start"] * reader.sector_size))
    skipped_volumes = max(0, len(volumes) - MAX_VOLUMES)
    not_reached = {where for where, _ in volumes[MAX_VOLUMES:]}
    volumes = volumes[:MAX_VOLUMES]

    created = []

    def add(**kw):
        kw["title"] = " ".join(str(kw["title"]).splitlines())
        f = case.findings.add(source=SOURCE, evidence_id=evidence_id, location=str(path), **kw)
        created.append(f.id)
        return f

    # 3. Work file name (written after the findings so it can list them).
    work = case.dir / "work"
    work.mkdir(exist_ok=True)
    run_no = len(list(work.glob(f"{evidence_id}-{ADDON_ID}-[0-9][0-9][0-9].json"))) + 1
    stem = f"{evidence_id}-{ADDON_ID}-{run_no:03d}"

    files = {}
    content_files = []          # every in-use file: (path, size, stored name or None) for the encrypted-files check

    deleted_names = []          # deleted entries with a name, for the exfiltration-traces check (archives by name)

    def note_deleted(vno, rows, start_of=None):
        for row in rows:
            name = row.get("path") or row.get("name")
            if isinstance(name, str) and not row.get("is_dir"):
                item = {"path": name, "volume": f"V{vno}", "size": row.get("size") or row.get("content_size")}
                if isinstance(row.get("sha256"), str):
                    item["sha256"] = row["sha256"]
                if start_of is not None:
                    item["start"] = start_of(row)
                deleted_names.append(item)

    def fat_start(base, bpb):
        """Absolute byte where a deleted FAT entry's data starts (its first cluster), for matching carved files."""
        def start(row):
            c = row.get("first_cluster")
            if not isinstance(c, int) or c < 2 or not bpb or "first_data_sector" not in bpb:
                return None
            return base + (bpb["first_data_sector"] + (c - 2) * bpb["sectors_per_cluster"]) * bpb["bytes_per_sector"]
        return start

    def note_files(vno, rows, is_file, stored_of):
        for row in rows:
            if is_file(row):
                s = row.get("extracted")
                content_files.append({"path": row.get("path"), "size": row.get("size") or row.get("content_size")
                                      or 0, "volume": f"V{vno}",
                                      "stored": s if isinstance(s, str) and s.startswith(f"{stem}-files/") else None})

    fat_results = []
    ntfs_results = []
    ext_results = []
    for vno, (where, base) in enumerate(volumes, 1):
        with disk.ImageReader(path, source=source, read_budget=lim_read["volumes"],
                              seconds=lim_secs["volumes"]) as vreader:
            head = vreader.read(base, 2048) if base + 2048 <= vreader.size else (
                vreader.read(base, 512) if base + 512 <= vreader.size else b"")
            out_dir = work / f"{stem}-files"

            def store(data, n, _v=vno, _d=out_dir):
                _d.mkdir(exist_ok=True)
                name = f"V{_v}-{n:04d}.bin"                 # generated name: never a name from the volume
                with open(_d / name, "xb") as handle:      # create-only: an existing file is never replaced
                    handle.write(data)
                return f"{_d.name}/{name}"

            if len(head) >= 2048 and ext4.looks_like_ext(head[1024:2048]):
                eres = ext4.read_volume(vreader, base=base, extract_to=store)
                note_files(vno, eres["entries"], lambda r: r.get("type") == "file", None)
                note_deleted(vno, eres["deleted"])
                lname = f"{stem}-ext4-V{vno}.json"
                files[lname] = _write_json(work / lname, {"where": where, "base": base, "sb": eres["sb"],
                                                          "entries": eres["entries"], "deleted": eres["deleted"]})
                eres.pop("entries")
                ext_results.append({"where": where, "base": base, "read": True, "listing_file": lname, **eres})
                continue
            head = head[:512]
            if ntfs.looks_like_ntfs(head):
                nres = ntfs.read_volume(vreader, base=base, max_records=nrec["value"], extract_to=store)
                note_files(vno, nres["records"], lambda r: r.get("in_use") and r.get("content") not in
                           (None, "no unnamed $DATA stream") and r.get("path") and not r.get("is_dir"), None)
                note_deleted(vno, [r for r in nres["records"] if not r.get("in_use") and r.get("path")])
                lname = f"{stem}-ntfs-V{vno}.json"
                files[lname] = _write_json(work / lname, {"where": where, "base": base, "bpb": nres["bpb"],
                                                          "records": ntfs.listing(nres)})
                nres.pop("records")
                ntfs_results.append({"where": where, "base": base, "read": True, "listing_file": lname, **nres})
                continue
            if not fat.looks_like_fat(head):
                fat_results.append({"where": where, "base": base, "read": False,
                                    "why": "the partition does not start with a FAT or NTFS boot sector or an ext superblock"})
                continue
            vres = fat.read_volume(vreader, base=base, extract_to=store)
        listing = vres.pop("listing")
        note_files(vno, listing, lambda r: not r.get("is_dir") and not r.get("deleted"), None)
        note_deleted(vno, [r for r in listing if r.get("deleted")], fat_start(base, vres.get("bpb")))
        lname = f"{stem}-fat-V{vno}.json"
        files[lname] = _write_json(work / lname, {"where": where, "base": base, "type": vres.get("type"),
                                                  "bpb": vres.get("bpb"), "entries": listing})
        fat_results.append({"where": where, "base": base, "read": True, "listing_file": lname, **vres})
    # Part B of 2026-12-14b: carving of space that no known structure uses.
    regions = [(f"unpartitioned space, sectors {g['start']} to {g['end']}", g["start"] * reader.sector_size,
                (g["end"] + 1) * reader.sector_size) for g in result.get("gaps", [])]
    if result["scheme"] == "none" and not volumes:
        regions.append(("the whole image (no partition table and no known filesystem)", 0, reader.size))
    for v in fat_results:
        if v.get("read"):
            regions += [(f"free clusters of the FAT volume in {v['where']}", v["base"] + r["offset"],
                         v["base"] + r["offset"] + r["bytes"]) for r in v.get("free_runs") or []]
    all_regions = list(regions)
    carve_cut = len(regions) > MAX_CARVE_REGIONS
    regions = regions[:MAX_CARVE_REGIONS] if carve else []
    carve_dir = work / f"{stem}-carved"

    def carve_store(data, n, ext):
        carve_dir.mkdir(exist_ok=True)
        name = f"C{n:04d}.{ext}"                            # generated name
        with open(carve_dir / name, "xb") as handle:       # create-only
            handle.write(data)
        return f"{carve_dir.name}/{name}"

    if carve:
        with disk.ImageReader(path, source=source, read_budget=lim_read["carving"],
                              seconds=lim_secs["carving"]) as creader:
            carved = carving.carve(creader, regions, store=carve_store)
        if carve_cut:
            carved["incomplete_steps"].append({"step": "carving", "reason": f"more than {MAX_CARVE_REGIONS} regions"})
        found["summary_lines"].insert(-1, f"Carving: {checks.count(len(carved['files']), 'possible file', 'possible files')}"
                                          f" in {checks.count(len(regions), 'region', 'regions')} searched "
                                          "(unpartitioned space, raw image, FAT free clusters).")
    else:
        carved = {"run": False}
        found["summary_lines"].insert(-1, "Carving: not run (off by default; run.py analyze --addon disk --carve "
                                          "searches unused space for possible files).")
    # What was not checked, from the results in hand (2026-12-17: the fixed texts contradicted the run).
    cstate = notchecked.Carved(carve, all_regions, carved)
    fs_line = notchecked.filesystems(result, fat_results, ntfs_results, ext_results, not_reached)
    contents_line = notchecked.contents(content_files)
    for ind in found["indicators"]:
        if "gap" in ind:
            sentence, line = notchecked.gap(ind.pop("gap"), reader.sector_size, cstate)
            ind["detail"] += " " + sentence
            ind["not_checked"].append(line)
        ind["not_checked"].append(fs_line)
    fat_found = []
    for v in fat_results:
        if v.get("read"):
            fat_found.append((checks.fat_checks(v, v["where"], carve and bool(v.get("free_runs"))), contents_line))
    fat_found += [(checks.ntfs_checks(v, v["where"]), notchecked.ntfs_records(v)) for v in ntfs_results]
    fat_found += [(checks.ext_checks(v, v["where"]), notchecked.EXT_JOURNAL) for v in ext_results]
    for ff, line in fat_found:                          # each volume's findings get that volume's own line
        for ind in ff["indicators"]:
            ind["not_checked"].append(line)
    fat_found = [ff for ff, _ in fat_found]
    for ff in fat_found:
        found["summary_lines"][-1:-1] = ff["summary_lines"]
        found["indicators"] += ff["indicators"]
        if checks.ORDER[ff["attention"]] > checks.ORDER[found["attention"]]:
            found["attention"] = ff["attention"]
    if fat_found:
        found["summary_lines"][-1] = f"Attention: {found['attention']}" + (
            " (none found does not mean the disk holds nothing of interest; file contents were looked at only "
            "for signs of encryption and upload)"
            if found["attention"] == "none found" else "")
    for v in fat_results:
        if not v.get("read"):
            found["summary_lines"].insert(-1, f"Volume in {v['where']}: not read ({v['why']}).")
    if skipped_volumes:
        found["summary_lines"].insert(-1, f"{skipped_volumes} more FAT, NTFS or ext partitions were not read (limit "
                                          f"{MAX_VOLUMES}).")
    fat_incomplete = [s for v in fat_results + ntfs_results + ext_results for s in v.get("incomplete_steps", [])]

    # Encrypted-files check (demo build item 5): only files whose content was extracted.
    enc_files = []
    for cf in content_files:
        head = None
        if cf["stored"] and (work / cf["stored"]).is_file():
            with open(work / cf["stored"], "rb") as handle:
                head = handle.read(encrypted.HEAD)
        enc_files.append({"path": cf["path"], "size": cf["size"], "head": head, "volume": cf["volume"]})
    enc = encrypted.assess(enc_files)
    exf = exfil.assess(enc_files, deleted_names, carved.get("files", []) if carved.get("run", True) else [],
                       unused_note=notchecked.unused_archives(cstate))
    found["summary_lines"].insert(-1, exfil.summary_line(exf))
    if exf["indicator"]:
        exf["indicator"]["not_checked"].append(fs_line)
        found["indicators"].append(exf["indicator"])
        if checks.ORDER[exf["indicator"]["severity"]] > checks.ORDER[found["attention"]]:
            found["attention"] = exf["indicator"]["severity"]
            found["summary_lines"][-1] = f"Attention: {found['attention']}"
    if content_files:
        found["summary_lines"].insert(-1, encrypted.summary_line(enc))
    if enc["indicator"]:
        enc["indicator"]["not_checked"].append(fs_line)
        found["indicators"].append(enc["indicator"])
        if checks.ORDER[enc["indicator"]["severity"]] > checks.ORDER[found["attention"]]:
            found["attention"] = enc["indicator"]["severity"]
            found["summary_lines"][-1] = f"Attention: {found['attention']}"

    if container is not None:
        cfound = ewf_checks.checks(container)
        found["summary_lines"][1:1] = cfound["summary_lines"]
        found["indicators"] = cfound["indicators"] + found["indicators"]
        worst = max((i["severity"] for i in cfound["indicators"]), key=lambda s: checks.ORDER.get(s, 0))
        if checks.ORDER.get(worst, 0) > checks.ORDER[found["attention"]]:
            found["attention"] = worst
            found["summary_lines"][-1] = f"Attention: {worst}"
    if limits["changed"]:
        found["summary_lines"].insert(-1, limits_line(limits))
    if nrec["changed"]:
        found["summary_lines"].insert(-1, f"NTFS record limit changed by the examiner: {nrec['value']:,} records "
                                          f"(default {nrec['default']:,}).")

    found["not_checked"] = notchecked.summary(result, fs_line, cstate, fat_results, ntfs_results, ext_results,
                                              content_files)

    # 4. Findings.
    summary_text = "\n".join(found["summary_lines"])
    add(title=f"Disk image summary: {found['headline']}", severity="info", confidence="medium",
        detail=summary_text, not_checked=found["not_checked"],
        tags=["summary", "disk_image", "disk", f"attention:{found['attention']}"]
        + (["limits-changed"] if limits["changed"] or nrec["changed"] else []))
    if fat_incomplete:
        add(title="Could not read a FAT, NTFS or ext volume completely", severity="info", confidence="high",
            detail="Steps that did not finish:\n" + "\n".join(f"  {s['step']} ({s['reason']})" for s in
                                                               fat_incomplete[:50]) +
                   "\nWhat could be read is listed in the other findings; nothing was guessed after the stop.",
            not_checked=["filesystem structures after the point where reading stopped"], tags=["disk", "fat",
                                                                                     "could-not-parse"])
    if not result["ok"]:
        add(title="Could not read the partition tables completely", severity="info", confidence="high",
            detail=f"Reason: {result.get('error') or 'not every step finished'}. What could be read is listed in "
                   "the other findings; nothing was guessed after the stop.",
            not_checked=["partition-table structures after the point where reading stopped"],
            tags=["disk", "could-not-parse"])
    for ind in found["indicators"]:
        add(title=ind["title"], severity=ind["severity"], confidence=ind["confidence"], detail=ind["detail"],
            not_checked=ind["not_checked"], tags=ind["tags"])

    if carve:
        add(**checks.carve_finding(carved, regions, notchecked.carving(ntfs_results, ext_results),
                                   ntfs_or_ext=bool(ntfs_results or ext_results)))

    report_path = work / f"{stem}.json"
    report = {"tool": {"name": TOOL_NAME, "version": __version__}, "addon": addon, "packs": packs.snapshot(root),
              "analyzed_at": utc_now(), "evidence": item, "static_only": True, "container": container,
              "result": result,
              "checks": {k: v for k, v in found.items() if k != "summary_lines"}, "summary": found["summary_lines"],
              "fat_volumes": fat_results, "ntfs_volumes": ntfs_results, "ext_volumes": ext_results,
              "carving": carved, "limits": limits, "ntfs_records": nrec, "encrypted_files": encrypted.public(enc),
              "exfil_traces": exfil.public(exf),
              "findings": created}
    digest = _write_json(report_path, report)
    files[report_path.name] = digest
    extracted = [x for v in fat_results + ext_results + ntfs_results for x in v.get("extracted", [])]
    case.custody.record("analysis_finished", {
        "evidence_id": evidence_id, "addon": addon, "file_type": "disk image", "scheme": result["scheme"],
        "attention": found["attention"], "findings": created, "rule_packs": [],
        "outputs": {name: {"sha256": d} for name, d in files.items()},
        "extracted_files": len(extracted),
        "carving": "run" if carve else "not run",
        "limits_changed": limits["changed"] or nrec["changed"],
        "carved_files": len(carved["files"]) if carve else None,
        "carved_sha256": hashlib.sha256("\n".join(f"{x.get('stored_as')} {x['sha256']}" for x in carved["files"])
                                        .encode("utf-8")).hexdigest() if carve and carved["files"] else None,
        "extracted_sha256": hashlib.sha256("\n".join(f"{x['stored_as']} {x['sha256']}" for x in extracted)
                                          .encode("utf-8")).hexdigest() if extracted else None})
    return {"report_path": str(report_path), "findings": created, "file_type": "disk image",
            "summary_text": summary_text, "attention": found["attention"], "warnings": result["warnings"][:20]}
