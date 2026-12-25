"""run.py extract: the content of live files the disk analysis listed but did not save (its per-volume limits:
500 files and 64 MiB, or 32 MiB per ext file), read from the evidence into the case work folder (GUI v2 round 3,
item 5). Standard library only.

The same checks as run.py recover (core/recover.py: evidence unchanged, listings unchanged since the analysis wrote
them). The content is read the way the file system says now: FAT chain, NTFS $DATA (resident or data runs), ext inode;
state "extracted (live file)", confidence high. Copies go only to work/<evidence>-extract-NNN/ (generated names,
create-only), with a work file and one file_extracted custody entry. The evidence is only read.
"""
from __future__ import annotations

import hashlib
import json
import re

from forensicsre import TOOL_NAME, __version__
from forensicsre.core import recover as rc

Refused = rc.Refused
STORED_RE = re.compile(r"E[0-9]{3,6}-disk-[0-9]{3}-files/[A-Za-z0-9][A-Za-z0-9_.-]{0,150}")


def stored(value):
    """The saved copy's name of a listing row's "extracted" field, or None (the field can also hold a reason such
    as "not extracted (extraction limit reached)")."""
    return value if isinstance(value, str) and STORED_RE.fullmatch(value) else None


def live_entries(kind, data) -> list:
    """(path, key, row) for each live file of a listing (FAT, NTFS, ext4)."""
    out = []
    if kind == "fat":
        for e in data.get("entries") or []:
            if isinstance(e, dict) and not e.get("deleted") and not e.get("is_dir"):
                out.append((rc.entry_path(kind, e), f"fat-live:{e.get('first_cluster')}:{e.get('path')}", e))
    elif kind == "ntfs":
        for r in data.get("records") or []:
            if isinstance(r, dict) and r.get("in_use") and not r.get("is_dir") and (r.get("path") or r.get("names")):
                out.append((rc.entry_path(kind, r), f"ntfs-live:{r.get('number')}", r))
    else:
        for e in data.get("entries") or []:
            if isinstance(e, dict) and e.get("type") == "file":
                out.append((e.get("path"), f"ext-live:{e.get('inode')}:{e.get('path')}", e))
    return out


def live_key(kind, row) -> str:
    if kind == "fat":
        return f"fat-live:{row.get('first_cluster')}:{row.get('path')}"
    if kind == "ntfs":
        return f"ntfs-live:{row.get('number')}"
    return f"ext-live:{row.get('inode')}:{row.get('path')}"


def extract(case, evidence_id, listing, paths, chosen_by="examiner") -> dict:
    """Extract live files (by path, within one listing) that have no saved content. Raises Refused (nothing written)."""
    from forensicsre.engines.disk import recover as eng
    paths = [p for p in (paths or []) if isinstance(p, str) and p]
    if not paths:
        raise Refused("name the live files to extract (--path, one or more)")
    if not listing:
        raise Refused("name the volume listing (--listing), for example E001-disk-001-fat-V1.json")
    item, sha256, run, chosen = rc.checked(case, evidence_id, listing, "extraction")
    data = chosen[listing]
    kind = rc.LISTING_RE.fullmatch(listing).group(3)
    found = {p: (k, r) for p, k, r in live_entries(kind, data) if p in paths}
    missing = [p for p in paths if p not in found]
    if missing:
        raise Refused(f"no live file with the path {missing[0]!r} in {listing}")
    saved = [p for p in paths if stored(found[p][1].get("extracted"))]
    if saved:
        raise Refused(f"{saved[0]!r} was saved by the analysis already ({found[saved[0]][1]['extracted']}); open that copy")

    work = case.dir / "work"
    run_no = len(list(work.glob(f"{evidence_id}-extract-[0-9][0-9][0-9].json"))) + 1
    stem = f"{evidence_id}-extract-{run_no:03d}"
    results, outputs = [], {}
    reader, source = rc._open(item)
    try:
        with reader:
            base = data.get("base") or 0
            if kind == "fat":
                vol = eng.FatVolume(reader, base)
            elif kind == "ntfs":
                vol = eng.NtfsVolume(reader, base, max(found[p][1].get("number") or 0 for p in paths))
            else:
                vol = eng.ExtVolume(reader, base)
            for p in paths:
                key, row = found[p]
                r = vol.extract_live(row.get("number") if kind == "ntfs" else row)
                rec = {"listing": listing, "volume": data.get("where"), "path": p, "key": key, "kind": kind,
                       **eng.public(r)}
                if r.get("_data") is not None and isinstance(row.get("size"), int) and kind != "ntfs" and \
                        len(r["_data"]) != row["size"]:
                    rec.update(state=eng.NOT_HERE, why=f"{len(r['_data']):,} bytes read, the listing says "
                                                       f"{row['size']:,}: not saved")
                    r["_data"] = None
                if r.get("_data") is not None:
                    (work / stem).mkdir(parents=True, exist_ok=True)
                    name = f"{stem}/X{len(outputs) + 1:04d}.bin"
                    target = work / name
                    if work.resolve() not in target.resolve().parents:
                        raise Refused("an extracted file would be written outside the case work folder")
                    with open(target, "xb") as handle:
                        handle.write(r["_data"])
                    if hashlib.sha256(target.read_bytes()).hexdigest() != r["sha256"]:
                        raise Refused(f"the written copy {name} does not have the SHA-256 that was read")
                    rec["stored_as"] = name
                    outputs[name] = {"sha256": r["sha256"], "size": r["size"]}
                results.append(rec)
    finally:
        if source is not None:
            source.close()
    summary = {"tool": TOOL_NAME, "version": __version__, "evidence_id": evidence_id, "sha256_verified": sha256,
               "from_analysis": run, "chosen_by": chosen_by, "listing": listing, "asked": paths, "results": results,
               "extracted": len(outputs), "tried": len(results)}
    text = json.dumps(summary, indent=2, ensure_ascii=False)
    (work / f"{stem}.json").write_text(text, encoding="utf-8", newline="\n")
    outputs[f"{stem}.json"] = {"sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}
    case.custody.record("file_extracted", {
        "code": {"id": "extraction (forensicsre/core/extract.py)", "version": __version__},
        "evidence_id": evidence_id, "sha256_verified": sha256, "listing": listing, "chosen_by": chosen_by,
        "mode": "read only: copies written to the case work folder only", "asked": paths,
        "tried": len(results), "extracted": len(outputs) - 1, "outputs": outputs})
    summary.update(work_file=f"{stem}.json", outputs=outputs)
    return summary


def extracted_index(case) -> dict:
    """{(listing, key): result with stored_as} of every extraction run, the latest wins; only copies whose SHA-256
    still matches their file_extracted custody entry."""
    good = {}
    for e in case.custody.entries():
        if e.get("action") == "file_extracted":
            for k, v in ((e.get("detail") or {}).get("outputs") or {}).items():
                good[k] = (v or {}).get("sha256")
    out = {}
    for p in sorted((case.dir / "work").glob("E*-extract-[0-9][0-9][0-9].json")):
        try:
            if good.get(p.name) and hashlib.sha256(p.read_bytes()).hexdigest() != good[p.name]:
                continue
            d = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for r in d.get("results") or []:
            if isinstance(r, dict) and r.get("stored_as") and good.get(r["stored_as"]) == r.get("sha256"):
                out[(r["listing"], r["key"])] = dict(r, work_file=p.name)
    return out
