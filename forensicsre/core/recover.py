"""run.py recover: deleted files of a disk image, recovered into the case work folder (GUI v2 round 3, item 3).

Steps, in order; any refusal stops before anything is written:
  1. the evidence is registered, not a live device, and its SHA-256 still matches the register (the image is read
     again, read only);
  2. the latest disk analysis of it is found in the custody log (analysis_finished), and each volume listing it wrote
     still has the SHA-256 that entry recorded (a changed listing stops the run);
  3. the deleted entries asked for (by path, or all) are looked up in those listings, and every one is checked again
     on the evidence itself by engines/disk/recover.py (free clusters / blocks now, not as the listing says);
  4. the recovered bytes are written only inside cases/<case>/work/<evidence>-recover-NNN/ under generated names,
     create-only (an existing file is never replaced); never next to the evidence;
  5. a work file <evidence>-recover-NNN.json lists every entry tried (recovered or not, with the reason), one finding
     sums it up, and one custody entry (files_recovered) records the inputs, every output with its SHA-256, and the
     finding.
A recovered file is "recovered, possibly overwritten" with a confidence, never "the original". Standard library only.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from pathlib import Path

from forensicsre import TOOL_NAME, __version__
from forensicsre.core.hashing import hash_file

SOURCE = "recovery"
LISTING_RE = re.compile(r"(E\d{3,6})-disk-(\d{3})-(fat|ntfs|ext4)-V(\d+)\.json")
READ_BUDGET = 1 << 40
SECONDS = 3600.0
MAX_LINES = 60


class Refused(ValueError):
    """Nothing was recovered and nothing was written."""


# 1.1: an optional count callback for this thread only, called before each file with (files done, files asked). The
# GUI's job runner sets it to show the count and to stop at Stop (the callback raises).
_count = threading.local()


def set_progress(callback, written=None) -> None:
    """Set (or clear with None) the count callback of the current thread. written(name, finding_id) is told the record of a run
    as soon as its finding and custody entry are saved, so a job knows which record is its own."""
    _count.fn = callback
    _count.written = written


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def latest_disk_run(case, evidence_id) -> dict:
    """The latest analysis_finished of the disk add-on for this evidence: {"seq", "listings": {name: sha256}}."""
    found = None
    for e in case.custody.entries():
        d = e.get("detail") or {}
        if e.get("action") != "analysis_finished" or (d.get("addon") or {}).get("id") != "disk" \
                or d.get("evidence_id") != evidence_id or not isinstance(d.get("outputs"), dict):
            continue
        listings = {n: (v or {}).get("sha256") for n, v in d["outputs"].items() if LISTING_RE.fullmatch(n)}
        found = {"seq": e.get("seq"), "listings": listings}
    if found is None:
        raise Refused(f"evidence {evidence_id} has no disk analysis yet: run run.py analyze --addon disk first")
    if not found["listings"]:
        raise Refused(f"the latest disk analysis of {evidence_id} (custody entry #{found['seq']}) read no FAT, NTFS or "
                      "ext volume, so there are no deleted entries to recover")
    return found


def entry_path(kind, row) -> str:
    """The path the GUI shows for a listed entry (the same rules as the workbench listing)."""
    if kind == "ext4":
        folder = str(row.get("folder") or "/").rstrip("/")
        return f"{folder}/{row.get('name')}"
    if kind == "ntfs":
        names = row.get("names") or []
        nm = names[0] if names and isinstance(names[0], str) else None
        return row.get("path") or (f"<path not known>/{nm}" if nm else "(no path)")
    return row.get("path") or f"/{row.get('name')}"


def row_key(kind, row) -> str:
    """One deleted entry's key, the same in the recovery work file and in the GUI (kind fat, ntfs, ext or ext4)."""
    if kind == "fat":
        return f"fat:{row.get('first_cluster')}:{row.get('size')}:{row.get('path')}"
    if kind == "ntfs":
        return f"ntfs:{row.get('number')}"
    return f"ext:{row.get('inode')}:{row.get('folder')}:{row.get('name')}"


def deleted_entries(kind, data) -> list:
    """(path, key, row) for each deleted entry of a listing that names a file."""
    out = []
    if kind == "fat":
        for e in data.get("entries") or []:
            if isinstance(e, dict) and e.get("deleted") and not e.get("is_dir"):
                out.append((entry_path(kind, e), row_key(kind, e), e))
    elif kind == "ntfs":
        for r in data.get("records") or []:
            if isinstance(r, dict) and not r.get("in_use") and r.get("names") and not r.get("is_dir"):
                out.append((entry_path(kind, r), row_key(kind, r), r))
    else:
        for lo in data.get("deleted") or []:
            if isinstance(lo, dict) and lo.get("dirent_type") not in ("dir", "directory"):
                out.append((entry_path(kind, lo), row_key(kind, lo), lo))
    return out


def live_owner(kind, data, row):
    """The path of a live FAT entry that starts at the same cluster as a deleted one (a rename or move leaves the old
    entry deleted and the clusters in use by the new one), or None."""
    if kind != "fat" or not isinstance(row.get("first_cluster"), int) or row["first_cluster"] < 2:
        return None
    for e in data.get("entries") or []:
        if isinstance(e, dict) and not e.get("deleted") and not e.get("is_dir") and \
                e.get("first_cluster") == row["first_cluster"]:
            return entry_path(kind, e)
    return None


def _open(item):
    from forensicsre.engines import disk
    from forensicsre.engines.disk import ewf
    path = Path(item["path"])
    source = ewf.EwfSource(path) if ewf.file_kind(path) else None
    return disk.ImageReader(path, source=source, read_budget=READ_BUDGET, seconds=SECONDS), source


def checked(case, evidence_id, listing, what) -> tuple:
    """(evidence item, its SHA-256 now, latest disk run, {listing name: data}) after the checks every copy from the
    evidence needs: registered, not a live device, unchanged since registration, listings unchanged since the analysis
    wrote them. Raises Refused; a changed evidence item is logged as <what>_refused."""
    from forensicsre.engines import disk
    item = next((e for e in case.evidence.all() if e["id"] == evidence_id), None)
    if item is None:
        raise Refused(f"evidence {evidence_id} is not registered in case {case.case_id}")
    problem = disk.device_problem(item["path"])
    if problem:
        raise Refused(f"evidence {evidence_id}: {problem}")
    sha256 = hash_file(Path(item["path"]))["sha256"]
    if sha256 != item["sha256"]:
        case.custody.record(f"{what}_refused", {"evidence_id": evidence_id, "reason": "fingerprint changed since "
                                                "registration", "sha256_registered": item["sha256"],
                                                "sha256_now": sha256})
        raise Refused(f"evidence {evidence_id} has changed since it was registered; {what} refused")
    run = latest_disk_run(case, evidence_id)
    work = case.dir / "work"
    chosen = {}
    for name, want in sorted(run["listings"].items()):
        if listing and name != listing:
            continue
        p = work / name
        if not p.is_file():
            raise Refused(f"the listing {name} of custody entry #{run['seq']} is missing from the work folder")
        if want and _sha(p) != want:
            raise Refused(f"the listing {name} has changed since the analysis wrote it (custody entry #{run['seq']}); "
                          f"{what} refused")
        chosen[name] = json.loads(p.read_text(encoding="utf-8"))
    if listing and listing not in chosen:
        raise Refused(f"{listing} is not a volume listing of the latest disk analysis of {evidence_id}")
    return item, sha256, run, chosen


def recover(case, evidence_id, paths=None, all_deleted=False, listing=None, chosen_by="examiner",
            progress=None) -> dict:
    """Recover deleted files of one evidence item. paths: exact paths as the listing shows them; all_deleted: every
    deleted entry; listing: only this listing file. Returns the summary dict. Raises Refused (nothing written).

    progress(done, total, path) is called before each file. If it (or the count callback of this thread) raises, the
    run stops at that file: the copies made so far get their work file, finding and custody entry, which say how many
    entries were not tried, and then the same exception is raised. Before the first file nothing is written."""
    from forensicsre.engines.disk import recover as eng
    paths = [p for p in (paths or []) if isinstance(p, str) and p]
    if not paths and not all_deleted:
        raise Refused("name the deleted entries to recover (--path, one or more) or ask for all (--all)")
    if paths and all_deleted:
        raise Refused("give --path or --all, not both")
    item, sha256, run, chosen = checked(case, evidence_id, listing, "recovery")
    work = case.dir / "work"
    targets = []
    for name, data in chosen.items():
        kind = LISTING_RE.fullmatch(name).group(3)
        for path, key, row in deleted_entries(kind, data):
            if all_deleted or path in paths:
                targets.append((name, kind, data, path, key, row))
    missing = [p for p in paths if p not in {t[3] for t in targets}]
    if paths and missing:
        raise Refused(f"no deleted file entry with the path {missing[0]!r} in the listings of {evidence_id}"
                      + (f" ({listing})" if listing else ""))
    if not targets:
        raise Refused(f"the listings of {evidence_id} hold no deleted file entries")

    run_no = len(list(work.glob(f"{evidence_id}-recover-[0-9][0-9][0-9].json"))) + 1
    stem = f"{evidence_id}-recover-{run_no:03d}"
    out_dir = work / stem
    results, outputs, stop = [], {}, None
    reader, source = _open(item)
    try:
        with reader:
            vols = {}
            for name, kind, data, path, key, row in targets:
                try:                                                    # the next file boundary: count, or stop here
                    for tell in (getattr(_count, "fn", None), progress and (lambda i, n: progress(i, n, path))):
                        if tell:
                            tell(len(results), len(targets))
                except BaseException as exc:                            # noqa: B036 - Stop, Cancel, Ctrl+C
                    stop = exc
                    break
                base = data.get("base") or 0
                if name not in vols:
                    if kind == "fat":
                        vols[name] = eng.FatVolume(reader, base)
                    elif kind == "ntfs":
                        top = max([r.get("number") or 0 for _, k, d, _, _, r in targets if k == "ntfs" and d is data] + [0])
                        vols[name] = eng.NtfsVolume(reader, base, top)
                    else:
                        vols[name] = eng.ExtVolume(reader, base)
                v = vols[name]
                r = v.recover(row) if kind != "ntfs" else v.recover(row.get("number"))
                rec = {"listing": name, "volume": data.get("where"), "path": path, "key": key, "kind": kind,
                       **eng.public(r)}
                owner = live_owner(kind, data, row) if r["state"] == eng.NOT_RECOVERED else None
                if owner:
                    rec["live_owner"] = owner
                    rec["why"] += (f"; that space starts the live file {owner} now (it may be the same file renamed "
                                   "or moved, or other data: open the live file instead)")
                if r.get("_data") is not None:
                    out_dir.mkdir(parents=True, exist_ok=True)
                    stored = f"{stem}/R{len(outputs) + 1:04d}.bin"     # generated name: never a name from the image
                    target = work / stored
                    if work.resolve() not in target.resolve().parents:
                        raise Refused("a recovered file would be written outside the case work folder")
                    with open(target, "xb") as handle:
                        handle.write(r["_data"])
                    if _sha(target) != r["sha256"]:
                        raise Refused(f"the written copy {stored} does not have the SHA-256 that was read")
                    rec["stored_as"] = stored
                    outputs[stored] = {"sha256": r["sha256"], "size": r["size"]}
                results.append(rec)
    finally:
        if source is not None:
            source.close()

    if stop is not None and not results:
        raise stop                                                      # stopped before the first file: nothing written
    not_tried = [t[3] for t in targets[len(results):]]
    n_rec = sum(1 for r in results if r.get("stored_as"))
    summary = {"tool": TOOL_NAME, "version": __version__, "evidence_id": evidence_id, "sha256_verified": sha256,
               "from_analysis": run, "chosen_by": chosen_by, "asked": "all deleted entries" if all_deleted else paths,
               "results": results, "recovered": n_rec, "tried": len(results),
               "honesty": eng.HONESTY}
    if stop is not None:
        summary.update(stopped=True, not_tried=not_tried)
    text = json.dumps(summary, indent=2, ensure_ascii=False)
    (work / f"{stem}.json").write_text(text, encoding="utf-8", newline="\n")
    outputs[f"{stem}.json"] = {"sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}

    lines = []
    for r in results[:MAX_LINES]:
        if r.get("stored_as"):
            lines.append(f'  "{r["path"]}" -> {r["stored_as"]} ({r["size"]:,} bytes, SHA-256 {r["sha256"]}): '
                         f'{r["state"]} (confidence {r["confidence"]}); {r["why"]}')
        else:
            lines.append(f'  "{r["path"]}": {r["state"]}: {r["why"]}')
    if len(results) > MAX_LINES:
        lines.append(f"  ... {len(results) - MAX_LINES} more in the work file")
    kinds = sorted({r["kind"] for r in results})
    finding = case.findings.add(
        title=f"Deleted files recovered: {n_rec} of {len(results)} tried (possibly overwritten)"
              + (f"; stopped by the examiner, {len(not_tried)} not tried" if stop is not None else ""),
        detail="Each deleted entry was checked again on the evidence: its content is copied only when the clusters "
               "or blocks it last used are free now. " + eng.HONESTY + " The copies are in the case work folder; the "
               "evidence was only read.\n" + "\n".join(lines),
        severity="info", confidence="low" if n_rec else "high", source=SOURCE, evidence_id=evidence_id,
        location=str(item["path"]),
        tags=["recovery", "deleted_files", "recovered_files"] + [f"recovery:{k}" for k in kinds],
        not_checked=["whether a recovered copy is the original content: free space may have been written and freed "
                     "again", "fragmented FAT files (only clusters one after another from the first cluster are read)",
                     "deleted files whose entry or record was not listed by the disk analysis (for NTFS, only the "
                     "records it read)", "ext4 files whose size and block map were cleared at deletion"]
                    + ([f"{len(not_tried)} deleted entries that were not tried because the run was stopped (their paths "
                        "are in the work file)"] if stop is not None else []))
    case.custody.record("files_recovered", {
        "code": {"id": "recovery (forensicsre/core/recover.py)", "version": __version__},
        "evidence_id": evidence_id, "sha256_verified": sha256, "mode": "read only: copies written to the case work "
        "folder only", "from_analysis": run, "chosen_by": chosen_by,
        "asked": "all deleted entries" if all_deleted else paths, "tried": len(results), "recovered": n_rec,
        "outputs": outputs, "findings": [finding.id], **({"stopped": True, "not_tried": len(not_tried)} if stop else {})})
    summary.update(work_file=f"{stem}.json", finding=finding.id, outputs=outputs)
    if getattr(_count, "written", None):
        _count.written(f"{stem}.json", finding.id)
    if stop is not None:
        raise stop
    return summary


def recovered_index(case) -> dict:
    """{(listing, key): result with stored_as} of every recovery run of this case, the latest first wins, for the GUI.
    Only copies whose SHA-256 still matches the files_recovered custody entry are given."""
    out = {}
    good = {}
    for e in case.custody.entries():
        if e.get("action") == "files_recovered":
            for k, v in ((e.get("detail") or {}).get("outputs") or {}).items():
                good[k] = (v or {}).get("sha256")
    work = case.dir / "work"
    for p in sorted(work.glob("E*-recover-[0-9][0-9][0-9].json")):
        if good.get(p.name) and _sha(p) != good[p.name]:
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for r in d.get("results") or []:
            if isinstance(r, dict) and r.get("listing") and r.get("key"):
                if r.get("stored_as") and good.get(r["stored_as"]) != r.get("sha256"):
                    continue
                out[(r["listing"], r["key"])] = dict(r, work_file=p.name)
    return out
