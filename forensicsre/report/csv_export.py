"""The findings of a case as a CSV file: `run.py finding export` (branch csv-export, 2026-12-18).

Analogy: a typed copy of the notebook for someone who works with a spreadsheet. The notebook itself stays the original.

  * One row for each finding, every field, "not checked" always filled ("not recorded" when a finding has none).
  * UTF-8 with a BOM (Excel then shows Urdu and other letters), comma, every cell quoted, CRLF (RFC 4180).
  * Finding text can come from evidence, so a file named "=cmd|..." must not become a formula: a cell whose first
    visible character is one of = + - @ | % (or a full-width form), or that begins with a tab or
    line break, gets a leading '. Hidden characters are shown as
    codes such as [U+202E], as in the report. Excel takes 32,767 characters in a cell: a longer text is cut and says so.
  * Saved as cases/<ID>/exports/findings-NNN.csv, never overwritten, then logged ("findings_exported": file, SHA-256,
    size, filters, counts). Findings and evidence are only read; no finding is added.
  * --share: locations that are paths keep only the file name, as in a shared report. Paths in titles and details stay.
"""
from __future__ import annotations

import csv
import hashlib
import io
import re

from ..core import case as case_mod
from ..core.codes import code_text, formula_safe
from .save import _sync_folder, _write_new
from .share import base_name, looks_like_path, path_problem, shorten

COLUMNS = ("case_id", "finding_id", "severity", "confidence", "title", "detail", "not_checked", "source", "evidence_id",
           "evidence_file", "evidence_sha256", "location", "event_time", "created", "tags", "corrects", "corrected_by")
MAX_CELL = 32_767
NAME_RE = re.compile(r"findings-([0-9]{3,})\.csv(?:\.partial)?")
TRIES = 20


def _cell(value, counts) -> str:
    text = code_text("" if value is None else value)
    shown = formula_safe(text)
    counts["cells_as_text"] += shown != text
    text = shown
    if len(text) > MAX_CELL:
        keep = MAX_CELL - 100
        text = text[:keep] + f" ... [{len(text) - keep} characters left out; see finding show]"
        counts["cells_cut"] += 1
    return text


def build_csv(case, findings, everything, share=False) -> tuple:
    """(bytes, counts). `everything` is every finding of the case (for corrected_by)."""
    counts = {"cells_as_text": 0, "cells_cut": 0}
    evidence = {e.get("id"): e for e in case.evidence.all()}
    buf = io.StringIO(newline="")
    out = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    out.writerow(COLUMNS)
    for f in findings:
        ev = evidence.get(f.evidence_id) or {}
        location = shorten(f.location) if share and looks_like_path(f.location) else f.location
        row = (case.case_id, f.id, f.severity, f.confidence or "not recorded", f.title, f.detail,
               "\n".join(f.not_checked or []) or "not recorded", f.source, f.evidence_id,
               (shorten if share else base_name)(ev["path"]) if ev.get("path") else "", ev.get("sha256"), location, f.event_time, f.created,
               "; ".join(f.tags or []), f.corrects, "; ".join(c.id for c in everything if c.corrects == f.id))
        out.writerow([_cell(v, counts) for v in row])
    return b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8", "replace"), counts


def export_findings(case, share=False, **filters) -> dict:
    """Write and log one export. ValueError: wrong filter or a linked folder. OSError: not saved, or saved and not
    logged ("status" "not_logged")."""
    filters = {k: v for k, v in filters.items() if v is not None}
    findings = case.findings.filter(**filters)
    everything, problems = case.findings.read()
    if not findings:
        return {"status": "nothing", "total": len(everything)}
    folder = case.dir / "exports"
    case_mod.refuse_link(folder, "exports folder")
    data, counts = build_csv(case, findings, everything, share)
    folder.mkdir(exist_ok=True)
    for _ in range(TRIES):
        taken = [int(m.group(1)) for p in folder.iterdir() if (m := NAME_RE.fullmatch(p.name))]
        path = folder / f"findings-{max(taken, default=0) + 1:03d}.csv"
        try:
            _write_new(path, data)
            break
        except FileExistsError:                       # another program took the number: try the next one
            continue
    else:
        raise OSError(f"no free export number after {TRIES} tries")
    _sync_folder(folder)
    intact = case.custody.verify()[0]
    detail = {"file": f"exports/{path.name}", "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
              "findings": len(findings), "findings_in_case": len(everything), "unreadable_lines": len(problems),
              "filters": filters, "share": bool(share), "custody_intact": intact, **counts}
    result = {"status": "saved", "path": path, "detail": detail,
              "paths_in_text": [f.id for f in findings
                                if any(path_problem(t) for t in (f.title, f.detail, *f.not_checked))]}
    try:
        case.custody.record("findings_exported", detail)
    except OSError as exc:
        result.update(status="not_logged", reason=str(exc))
    return result
