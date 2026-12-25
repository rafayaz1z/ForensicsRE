"""Save a report (Stage 3, checkpoint 3f): `run.py report`.

Analogy: a numbered evidence bag. The report is built and checked first; only a report that passes the honesty checks
gets a new numbered bag (folder); the bag is filled, sealed (written to disk), and only then is it written into the
custody diary. A bag is never reopened or replaced.

Decisions (docs/STAGE3_PLAN.md, "Decisions for checkpoint 3f"):
  * one folder per report: cases/<ID>/reports/R0001/ with report.html, report.pdf (as asked) and honesty-notes.json;
  * the number is read tentatively, the report is built and honesty-checked WITH that number, then the folder is made
    with mkdir (fails if it exists); if the number was taken in between, the number is recomputed and the report is
    built and checked again. A folder is never overwritten and a number is never reused;
  * every file is written as <name>.partial (create-only), flushed and fsync'ed, then renamed to its final name in the
    new, empty folder; on POSIX the folder is fsync'ed after the renames (Windows has no folder fsync: skipped). A
    rename that fails with PermissionError (antivirus, indexer) is retried a few times; then the .partial file is kept
    and the result is "files_not_saved" (exit code 3). 3f3: any other OSError while writing (disk full, I/O error)
    gives "files_not_saved" too, with the list of complete files and of the .partial files kept;
  * the custody entry "report_created" is added LAST, after every file is saved. It records the file names, sizes and
    SHA-256, the report time, formats, whether evidence was re-checked, the number of honesty notes, custody_intact,
    the fingerprint the report printed and fingerprint_mismatch;
  * the report printed the custody fingerprint from BEFORE this entry. Just before logging, the current fingerprint is
    compared with the printed one (fingerprint_mismatch in the entry, loud warning). After logging, the entry's
    prev_hash is compared again; if another program wrote in between, a second entry "report_fingerprint_mismatch" is
    added (an entry is never changed after it is written);
  * a refused report saves nothing, makes no folder and adds "report_refused" with rule ids and counts only; if that
    entry cannot be written (disk full, lock timeout), the refusal is still returned with logged False and the reason
    (owner decision for G32 point 11, 2026-12-12);
  * a broken custody chain does not stop the report: it is saved, says NOT intact, and records custody_intact false.
Nothing outside the new report folder is written, except the custody entry. Evidence is never opened for writing and
EvidenceStore.verify() (which writes a custody entry) is never called.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time

from ..core.custody import utc_now
from . import honesty
from .case_pdf import html_to_pdf
from .case_report import render_case_report
from .model import build_report_data
from .share import share_data

FORMATS = ("html", "pdf")
REPORT_DIR_RE = re.compile(r"R([0-9]{4,})")
NOTES_FILE = "honesty-notes.json"
RENAME_TRIES = 5
RENAME_WAIT = 0.25                       # seconds between tries
NUMBER_TRIES = 20
POSIX = os.name != "nt"


class FilesNotSaved(Exception):
    """A file could not be moved to its final name; its .partial file is kept."""

    def __init__(self, partial, reason):
        self.partial = partial
        super().__init__(f"{partial.name}: {reason}")


# small seams, so the tests can simulate a locked file or a racing run without touching the real OS functions
def _rename(src, dst):
    os.rename(src, dst)


def _sleep(seconds):
    time.sleep(seconds)


def _make_folder(path):
    path.mkdir()                          # raises FileExistsError when the number is taken


def _before_logging(case):
    """Called after the files are saved and before the custody entry is added (a seam for tests)."""


def _fsync_dir_handle(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _sync_folder(path):
    if POSIX:                             # Windows cannot open a folder for fsync; the file fsyncs are what it has
        _fsync_dir_handle(path)


def next_number(reports) -> int:
    """1 + the highest report folder number (R0001, R0002, ...), or 1. Folders only; anything else is ignored."""
    highest = 0
    if reports.is_dir():
        for p in reports.iterdir():
            m = REPORT_DIR_RE.fullmatch(p.name)
            if m and p.is_dir():
                highest = max(highest, int(m.group(1)))
    return highest + 1


def _write_new(final, data: bytes):
    """Write bytes to `final` safely: <name>.partial (create-only), fsync, then rename (retried on PermissionError)."""
    partial = final.with_name(final.name + ".partial")
    with open(partial, "xb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    last = None
    for attempt in range(RENAME_TRIES):
        if attempt:
            _sleep(RENAME_WAIT)
        if final.exists():                # never replace a file (the folder is new, so this is only a guard)
            raise FilesNotSaved(partial, "the final name already exists")
        try:
            _rename(partial, final)
            return
        except PermissionError as exc:
            last = exc
    raise FilesNotSaved(partial, f"could not be renamed after {RENAME_TRIES} tries ({last})")


def _build(case, rid, now, formats, recheck, share=False):
    data = build_report_data(case, now, recheck_evidence=recheck, report_id=rid)
    if share:
        data = share_data(data)                    # 3f2: local paths shortened; fingerprints, ids, findings unchanged
    files, result = {}, None
    text, result = render_case_report(data, case)   # report round: the case report; honesty-checked first
    if "html" in formats:
        files["report.html"] = text.encode("utf-8")
    if "pdf" in formats:
        files["report.pdf"] = html_to_pdf(text, data)[0]     # 1.1: the same report, typeset on A4 pages
    notes = {"report_id": rid, "notes": result["notes"]}
    files[NOTES_FILE] = (json.dumps(notes, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    return data, files, result


def save_report(case, formats=FORMATS, recheck=True, clock=utc_now, share=False) -> dict:
    """Build, check, save and log one report. Returns a result dictionary; never prints.

    status: "saved" (exit 0), "refused" (exit 2, nothing saved), "files_not_saved" or "not_logged" (exit 3)."""
    formats = tuple(f for f in FORMATS if f in formats)
    if not formats:
        raise ValueError("no report format chosen (html, pdf or both)")
    reports = case.reports_dir()                    # 3f3: refused if it is a symlink or a junction
    for _ in range(NUMBER_TRIES):
        rid = f"R{next_number(reports):04d}"
        now = clock()
        try:
            data, files, result = _build(case, rid, now, formats, recheck, share)
        except honesty.HonestyError as exc:
            rules: dict = {}
            for p in exc.problems:
                rules[p["rule"]] = rules.get(p["rule"], 0) + 1
            try:                                      # G32 point 11: the reasons are printed even if this fails
                case.custody.record("report_refused", {"rules": rules, "problems": len(exc.problems)})
            except OSError as log_exc:
                return {"status": "refused", "problems": exc.problems, "rules": rules, "logged": False,
                        "log_error": str(log_exc)}
            return {"status": "refused", "problems": exc.problems, "rules": rules, "logged": True}
        folder = reports / rid
        try:
            _make_folder(folder)
        except FileExistsError:
            continue                              # taken in between: recompute, build and check again
        break
    else:
        raise FileExistsError(f"no free report number after {NUMBER_TRIES} tries in {reports}")

    custody = data["custody"]
    shown = custody["final_fingerprint"] if custody["intact"] else custody.get("last_readable_fingerprint")
    base = {"status": None, "report_id": rid, "folder": folder, "notes": result["notes"], "data": data,
            "fingerprint_shown": shown, "custody_intact": custody["intact"], "rechecked": recheck,
            "formats": list(formats), "share": bool(share)}
    complete = []
    try:
        for name, blob in files.items():
            _write_new(folder / name, blob)
            complete.append(name)
        _sync_folder(folder)
        _sync_folder(reports)                        # 3f3: the new folder's own name, inside the error handling
    except (FilesNotSaved, OSError) as exc:          # 3f3: disk full and other OSErrors too, never a traceback
        kept = sorted(p.name for p in folder.iterdir() if p.name.endswith(".partial"))
        return dict(base, status="files_not_saved", complete=complete, partials=kept, reason=str(exc))

    saved = {}
    for name in files:
        blob = (folder / name).read_bytes()           # fingerprint what is on disk, not what was meant to be written
        saved[name] = {"sha256": hashlib.sha256(blob).hexdigest(), "size": len(blob)}
    _before_logging(case)
    current = case.custody.last_hash()
    detail = {"report_id": rid, "report_time": now, "formats": list(formats), "files": saved,
              "rechecked": recheck, "honesty_ok": True, "honesty_notes": len(result["notes"]),
              "custody_intact": custody["intact"], "custody_lines_before": custody["lines"],
              "fingerprint_shown": shown, "fingerprint_mismatch": current != shown, "share": bool(share)}
    try:
        entry = case.custody.record("report_created", detail)
    except OSError as exc:
        return dict(base, status="not_logged", files=saved, reason=str(exc))
    late = entry.get("prev_hash") != current
    if late:                                          # another program wrote between the check and the append
        try:
            case.custody.record("report_fingerprint_mismatch", {"report_id": rid, "fingerprint_shown": shown,
                                                                "prev_hash": entry.get("prev_hash")})
        except OSError:
            pass
    return dict(base, status="saved", files=saved, entry=entry,
                fingerprint_mismatch=detail["fingerprint_mismatch"] or late)
