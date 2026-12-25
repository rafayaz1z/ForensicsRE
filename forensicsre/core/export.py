"""run.py export: copies of saved content (live extracted files, recovered files, carved files) for the examiner to
take away, with a manifest (GUI v2 round 3, item 4). Standard library only.

Rules:
  * Only content already saved inside cases/<case>/work/ is exported; the evidence itself is never read or written
    here, and nothing is written next to it.
  * Each export goes to a new folder cases/<case>/exports/<UTC time>/ (create-only: an existing file is never
    replaced); file names are generated (a number and a cleaned copy of the listed name, never a path).
  * Before copying, the saved copy's SHA-256 is compared with the one the analysis or recovery recorded; a changed
    copy is left out and named. After copying, the exported file's SHA-256 must equal the saved copy's.
  * manifest.csv: export name, source path, evidence id, kind, size, SHA-256, recovered yes/no, confidence, saved copy
    (work folder), and the note; cells that a spreadsheet would read as a formula are shown as text.
  * One custody entry (files_exported) lists every exported file with its SHA-256 and the manifest's SHA-256.

Items come from content_items() (run.py export) or from the GUI's rows (web/v2/workbench.py), in one shape:
{"source_path", "evidence_id", "kind" (live | recovered | carved), "saved" (path relative to work/), "sha256"
(recorded, or None), "recovered" (bool), "confidence", "note", "row" (GUI row id or None)}.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from forensicsre.core.codes import formula_safe

KINDS = ("live", "recovered", "carved")
MAX_ITEMS = 20_000
MANIFEST_COLUMNS = ["export_name", "source_path", "evidence_id", "kind", "size", "sha256", "recovered", "confidence",
                    "saved_copy", "note"]
WORK_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,150}(/[A-Za-z0-9][A-Za-z0-9_.-]{0,150})?")


class Refused(ValueError):
    """Nothing was exported and nothing was written."""


def sha_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def safe_name(name: str) -> str:
    """A file name made of letters, digits and . _ - only (spaces become _), at most 80 characters, never a dot file."""
    base = str(name or "").replace("\\", "/").rsplit("/", 1)[-1]
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", base.replace(" ", "_")).strip("._") or "file"
    if len(base) > 80:
        stem, dot, ext = base.rpartition(".")
        base = (stem[:70] + "." + ext[:9]) if dot and len(ext) <= 9 else base[:80]
    return base


def saved_path(case, rel) -> Path:
    """The saved copy in the case work folder; anything else is refused (no other folder, no links)."""
    if not isinstance(rel, str) or not WORK_RE.fullmatch(rel):
        raise Refused(f"{rel!r} is not a file of the case work folder")
    work = (case.dir / "work").resolve()
    p = (case.dir / "work" / rel)
    if p.is_symlink() or not p.is_file():
        raise Refused(f"the saved copy work/{rel} is not there")
    rp = p.resolve()
    if work not in rp.parents:
        raise Refused(f"work/{rel} is outside the case work folder")
    return rp


def _work_json(case, name):
    try:
        return json.loads((case.dir / "work" / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def content_items(case, evidence=None, kinds=KINDS) -> list:
    """Every saved content file of the case's latest disk analyses and recovery runs, as export items."""
    from forensicsre.core import extract, recover
    items = []
    work = case.dir / "work"
    for main in sorted(work.glob("E*-disk-[0-9][0-9][0-9].json")):
        eid = main.name.split("-", 1)[0]
        if evidence and eid != evidence:
            continue
        d = _work_json(case, main.name) or {}
        if "carved" in kinds:
            for n, f in enumerate((d.get("carving") or {}).get("files") or []):
                if isinstance(f, dict) and isinstance(f.get("stored_as"), str):
                    items.append({"source_path": f"carved {f.get('type')} at byte {f.get('offset')}", "evidence_id": eid,
                                  "kind": "carved", "saved": f["stored_as"], "sha256": f.get("sha256"),
                                  "recovered": False, "confidence": f.get("confidence"),
                                  "note": "carved: no name or folder; possibly not the whole file", "row": None,
                                  "name": f"carved_{n + 1:04d}.{f.get('type') or 'bin'}"})
        if "live" in kinds:
            for name in sorted(work.glob(f"{main.stem}-*-V*.json")):
                m = recover.LISTING_RE.fullmatch(name.name)
                if not m:
                    continue
                lst = _work_json(case, name.name) or {}
                rows = lst.get("entries") if m.group(3) != "ntfs" else lst.get("records")
                for r in rows or []:
                    if isinstance(r, dict) and extract.stored(r.get("extracted")) and not r.get("deleted") and \
                            r.get("in_use", True):
                        path = recover.entry_path(m.group(3), r) if m.group(3) != "ext4" else r.get("path")
                        items.append({"source_path": path, "evidence_id": eid, "kind": "live", "saved": r["extracted"],
                                      "sha256": r.get("sha256"), "recovered": False, "confidence": None,
                                      "note": f"saved by the disk analysis ({name.name})", "row": None})
    if "live" in kinds:
        for (listing, _), r in sorted(extract.extracted_index(case).items()):
            eid = listing.split("-", 1)[0]
            if not evidence or eid == evidence:
                items.append({"source_path": r["path"], "evidence_id": eid, "kind": "live", "saved": r["stored_as"],
                              "sha256": r.get("sha256"), "recovered": False, "confidence": None,
                              "note": f"extracted on request ({r['work_file']}): {r['why']}", "row": None})
    if "recovered" in kinds:
        for (listing, _), r in sorted(recover.recovered_index(case).items()):
            eid = listing.split("-", 1)[0]
            if r.get("stored_as") and (not evidence or eid == evidence):
                items.append({"source_path": r["path"], "evidence_id": eid, "kind": "recovered", "saved": r["stored_as"],
                              "sha256": r.get("sha256"), "recovered": True, "confidence": r.get("confidence"),
                              "note": f"{r['state']}: {r['why']}", "row": None})
    return items


def _stamp(case) -> Path:
    base = case.dir / "exports"
    base.mkdir(exist_ok=True)
    t = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for n in range(1, 1000):
        p = base / (t if n == 1 else f"{t}-{n}")
        try:
            p.mkdir()
            return p
        except FileExistsError:
            continue
    raise Refused("no free export folder name")


def export(case, items, chosen_by="examiner", what="") -> dict:
    """Copy the items into a new export folder with manifest.csv and one custody entry. Raises Refused (nothing
    written) when there is nothing to export; items whose saved copy is missing or changed are left out and listed."""
    items = list(items or [])
    if not items:
        raise Refused("nothing to export: choose rows with saved content (live extracted, recovered or carved files)")
    if len(items) > MAX_ITEMS:
        raise Refused(f"at most {MAX_ITEMS:,} files per export")
    checked, skipped, seen = [], [], set()
    for it in items:
        if it.get("kind") not in KINDS:
            skipped.append({"source_path": it.get("source_path"), "why": "not a live, recovered or carved file"})
            continue
        try:
            p = saved_path(case, it.get("saved"))
        except Refused as exc:
            skipped.append({"source_path": it.get("source_path"), "why": str(exc)})
            continue
        if p in seen:
            continue
        seen.add(p)
        sha = sha_file(p)
        if it.get("sha256") and it["sha256"] != sha:
            skipped.append({"source_path": it.get("source_path"), "why": f"the saved copy work/{it['saved']} has changed "
                            f"since it was saved (SHA-256 now {sha}, recorded {it['sha256']})"})
            continue
        checked.append((it, p, sha))
    if not checked:
        raise Refused("nothing exported: " + "; ".join(f"{s['source_path']}: {s['why']}" for s in skipped[:5]))
    folder = _stamp(case)
    rows, outputs = [], {}
    for n, (it, p, sha) in enumerate(checked, 1):
        name = f"{n:04d}_{safe_name(it.get('name') or it.get('source_path') or p.name)}"
        target = folder / name
        with open(p, "rb") as src, open(target, "xb") as dst:     # create-only
            while chunk := src.read(1 << 20):
                dst.write(chunk)
        got = sha_file(target)
        if got != sha:
            raise Refused(f"the exported copy {name} does not have the saved copy's SHA-256 ({got} against {sha}); "
                          f"the export folder {folder.name} is incomplete")
        size = target.stat().st_size
        outputs[name] = {"sha256": got, "size": size, "saved_copy": f"work/{it['saved']}", "kind": it["kind"]}
        rows.append([name, it.get("source_path") or "", it.get("evidence_id") or "", it["kind"], size, got,
                     "yes" if it.get("recovered") else "no", it.get("confidence") or "", f"work/{it['saved']}",
                     it.get("note") or ""])
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(MANIFEST_COLUMNS)
    for r in rows:
        w.writerow([formula_safe(str(c)) for c in r])
    text = buf.getvalue()
    with open(folder / "manifest.csv", "x", encoding="utf-8", newline="") as f:
        f.write(text)
    manifest_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    case.custody.record("files_exported", {
        "folder": f"exports/{folder.name}", "chosen_by": chosen_by, "what": what or "chosen rows",
        "files": len(outputs), "outputs": outputs, "manifest": {"name": "manifest.csv", "sha256": manifest_sha},
        "left_out": skipped[:200], "mode": "copies of saved content from the case work folder; the evidence was "
                                          "not read or written"})
    return {"folder": folder, "relative": f"exports/{folder.name}", "files": len(outputs), "outputs": outputs,
            "manifest": folder / "manifest.csv", "manifest_sha256": manifest_sha, "skipped": skipped}
