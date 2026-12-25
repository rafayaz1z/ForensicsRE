"""Report data (Stage 3, checkpoint 3b): everything a report will show, as one plain dictionary.

Analogy: the packing list for the report. It says what goes in the box, not how the box looks.
The HTML and PDF writers (later checkpoints) only print what is in here.

Rules (CLAUDE.md section 4, docs/STAGE3_PLAN.md section 6):
  * READ ONLY. It never writes, creates or deletes a file and never adds a custody entry. In particular it does not
    call EvidenceStore.verify(), because that writes an "evidence_verified" custody entry; evidence is re-hashed here
    with hashing.hash_file, which only reads. The "report_created" custody entry belongs to the step that saves a
    report (checkpoint 3f).
  * Problems become WARNINGS, never a crash and never hidden: a skipped findings line, a custody chain that is not
    intact (the custody result comes from the fixed CustodyLog.verify(), gap G24), changed or unreadable evidence,
    changed or missing work files, a correction whose target cannot be found, and more.
  * Nothing is invented: a missing confidence stays missing (confidence_recorded = False); an empty "not checked"
    list is marked not_checked_recorded = False. No verdict such as "safe" or "malicious" is made here.
  * A final custody fingerprint is given ONLY when the chain is intact.
  * Checkpoint 3e2: a warning that quotes a value from evidence (a path, an error message, a custody message) also
    carries "parts": the tool's wording and the value (origin "evidence", between double quotes). The parts always
    join to the warning text. From 3e3 the value is coded (quote_value): no raw double quote or line break inside.
  * Checkpoint 3f1: a system error message is cut to 200 characters with a visible " [shortened]" after the quotes;
    the report number of a saved report is in generated.report_id (None for a preview).
"""
from __future__ import annotations

import json
from pathlib import Path

from .. import TOOL_NAME, __version__
from ..core import packs
from ..core.findings import SEVERITIES
from ..core.hashing import hash_file
from .codes import code_text

FORMAT = "forensicsre-report-data/1"
SEVERITY_ORDER = tuple(reversed(SEVERITIES))            # critical first
CASE_GROUP = "case"                                     # findings not tied to one evidence item
GENERAL_LIMITS = (
    "This report only repeats what is recorded in this case (evidence register, findings, custody log and work "
    "files). The report maker does not analyze anything itself.",
    "Findings are indicators with a confidence level, not proof.",
    "\"Not checked\" lists come from the modules that wrote the findings. Where a finding has none, the report says "
    "\"not recorded\"; that does not mean everything was checked.",
    "No threat-intelligence lookup was made (that add-on is planned for Stage 3b of the build plan).",
    "The custody log is tamper-evident, not tamper-proof: it shows changes, it cannot prevent them.",
)


class _Evidence(str):
    """Marks a value that comes from evidence or from a file the tool does not control (path, error message)."""


def from_evidence(value) -> _Evidence:
    return _Evidence(str(value))


def quote_value(value) -> str:
    """A value ready to stand between double quotes (checkpoint 3e3): a double quote becomes [U+0022], line breaks
    become [U+000D] / [U+000A], hidden characters their codes and a literal "[U+" becomes "[U+005B]U+". There is no
    backslash escaping (the 3e2 form \\" could close the quotes when the value itself ended in a backslash)."""
    return code_text(value, single_line=True, quoted=True)


def text_parts(*pieces) -> list:
    """Join tool wording (plain str) and values from evidence (from_evidence) into parts [{"origin", "text"}].

    Each value from evidence becomes its own part with origin "evidence", between double quotes that belong to the
    tool's wording (gap G28 point 1: a listed word inside a quoted value must not refuse the report; the honesty checks
    still read every tool part strictly).
    """
    parts: list = []

    def put(origin, text):
        if not text:
            return
        if parts and origin == "tool" and parts[-1]["origin"] == "tool":
            parts[-1]["text"] += text
        else:
            parts.append({"origin": origin, "text": text})

    for p in pieces:
        if isinstance(p, _Evidence):
            put("tool", '"')
            put("evidence", quote_value(p))
            put("tool", '"')
        else:
            put("tool", str(p))
    return parts


SHORT_LIMIT = 200
SHORTENED = " [shortened]"


def _cut(exc) -> tuple:
    """(value from evidence, marker) for a system error message (3f1): the first 200 characters of the message, and
    " [shortened]" as tool text right after the closing quote when the message was longer (gap G26 point 6)."""
    text = str(exc)
    return from_evidence(text[:SHORT_LIMIT]), (SHORTENED if len(text) > SHORT_LIMIT else "")


def _warn(out: list, kind: str, *pieces) -> None:
    parts = text_parts(*pieces)
    warning = {"kind": kind, "text": "".join(p["text"] for p in parts)}
    if any(p["origin"] != "tool" for p in parts):
        warning["parts"] = parts
    out.append(warning)


def _safe_work_name(name) -> bool:
    """A work file name from the custody log must be a plain file name inside the case's work folder."""
    if not isinstance(name, str) or not name or name in (".", ".."):
        return False
    return not any(ch in name for ch in ("/", "\\", ":", "\x00"))


def _case_part(case) -> dict:
    meta = case.meta if isinstance(case.meta, dict) else {}
    auth = meta.get("authorization") if isinstance(meta.get("authorization"), dict) else {}
    return {"id": case.case_id, "title": meta.get("title"), "examiner": meta.get("examiner"),
            "created": meta.get("created"), "folder": str(case.dir),
            "authorization": {"confirmed": auth.get("confirmed") is True, "statement": auth.get("statement"),
                              "time": auth.get("time")}}


def _evidence_part(case, recheck: bool, warnings: list) -> list:
    try:
        items = case.evidence.all()
        if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
            raise ValueError("not a list of evidence records")
    except (OSError, ValueError) as exc:            # json.JSONDecodeError is a ValueError
        _warn(warnings, "evidence_register_unreadable", "The evidence register (evidence.json) could not be read: ",
              *_cut(exc), ". No evidence is listed.")
        return []
    out = []
    for item in items:
        ev = {k: item.get(k) for k in ("id", "path", "size", "sha256", "md5", "added", "note", "type")}
        check = {"status": "not_rechecked", "sha256_now": None, "error": None}
        if recheck:
            try:
                now = hash_file(item.get("path"))
                same = now["sha256"] == item.get("sha256") and now["md5"] == item.get("md5")
                check = {"status": "unchanged" if same else "changed", "sha256_now": now["sha256"], "error": None}
                if not same:
                    _warn(warnings, "evidence_changed",
                          f"Evidence {ev['id']} has changed since it was registered (SHA-256 now "
                          f"{now['sha256'][:16]}..., registered {str(item.get('sha256'))[:16]}...).")
            except (OSError, TypeError, ValueError) as exc:
                check = {"status": "could_not_read", "sha256_now": None, "error": str(exc)[:200]}
                _warn(warnings, "evidence_unreadable", f"Evidence {ev['id']} could not be read for the re-check: ",
                      *_cut(exc), ".")
        else:
            _warn(warnings, "evidence_not_rechecked",
                  f"Evidence {ev['id']} was not re-checked for this report; its fingerprint is the registered one.")
        ev["recheck"] = check
        ev["attention"] = []
        out.append(ev)
    return out


def _findings_part(case, evidence: list, warnings: list):
    findings, problems = case.findings.read()
    for p in problems:
        _warn(warnings, "findings_line_skipped", f"Findings file: could not read line {p['line']}: ",
              from_evidence(p["reason"]), ". The line was skipped in this report (the file was not changed).")
    ids = {f.id for f in findings}
    known_evidence = {e["id"] for e in evidence}
    corrected_by: dict = {}
    for f in findings:
        if f.corrects:
            corrected_by.setdefault(f.corrects, []).append(f.id)
            if f.corrects not in ids:
                _warn(warnings, "correction_target_missing",
                      f"Finding {f.id} corrects {f.corrects}, which cannot be found (or its line could not be read).")
        if f.evidence_id is not None and f.evidence_id not in known_evidence:
            _warn(warnings, "finding_unknown_evidence", f"Finding {f.id} refers to evidence ",
                  from_evidence(f.evidence_id), ", which is not in the evidence register.")
    group_order = [e["id"] for e in evidence]
    for f in findings:
        g = f.evidence_id if f.evidence_id in known_evidence else CASE_GROUP
        if g not in group_order:
            group_order.append(g)

    def key(f):
        g = f.evidence_id if f.evidence_id in known_evidence else CASE_GROUP
        return group_order.index(g), SEVERITY_ORDER.index(f.severity), f.id

    rows, groups = [], {}
    for f in sorted(findings, key=key):
        d = f.to_dict()
        d["corrects"] = f.corrects
        d["confidence_recorded"] = f.confidence is not None
        d["not_checked_recorded"] = bool(f.not_checked)
        d["corrected_by"] = corrected_by.get(f.id, [])
        rows.append(d)
        groups.setdefault(f.evidence_id if f.evidence_id in known_evidence else CASE_GROUP, []).append(f.id)
    by_ev = {e["id"]: e for e in evidence}
    for d in rows:
        for t in d["tags"]:
            if t.startswith("attention:") and d["evidence_id"] in by_ev:
                by_ev[d["evidence_id"]]["attention"].append({"finding_id": d["id"], "level": t.split(":", 1)[1]})
    not_checked, index = [], {}
    for d in rows:
        for text in d["not_checked"]:
            if text not in index:
                index[text] = {"text": text, "finding_ids": []}
                not_checked.append(index[text])
            index[text]["finding_ids"].append(d["id"])
    return rows, groups, not_checked, len(problems)


def _custody_part(case, current_packs: dict, warnings: list):
    log = case.custody
    ok, message, count = log.verify()
    rows = log.lines()
    entries = [(r["line"], r["entry"]) for r in rows if r["entry"] is not None]
    damaged = [{"line": r["line"], "reason": r["reason"]} for r in rows if r["reason"]]
    if not ok:
        _warn(warnings, "custody_not_intact", "The custody log is NOT intact: ", from_evidence(message),
              ". No final fingerprint is given for it.")
    used, seen = [], {}
    for line, e in entries:
        if e.get("action") == "analysis_finished" and isinstance(e.get("packs"), dict):
            k = json.dumps(e["packs"], sort_keys=True)
            if k not in seen:
                seen[k] = {"packs": e["packs"], "lines": []}
                used.append(seen[k])
            seen[k]["lines"].append(line)
    for u in used:
        for pack_id, version in u["packs"].items():
            if pack_id in current_packs and current_packs[pack_id] != version:
                _warn(warnings, "pack_version_differs",
                      f"Analyses at custody line(s) {', '.join(map(str, u['lines']))} used {pack_id} {version}; "
                      f"the installed version now is {current_packs[pack_id]}. Results may differ if re-run.")
    times = [e.get("time") for _, e in entries if isinstance(e.get("time"), str)]
    custody = {"intact": ok, "message": message, "lines": count,
               "final_fingerprint": log.last_hash() if ok else None,
               "last_readable_fingerprint": log.last_hash(),
               "damaged_lines": damaged, "pack_versions_used": used,
               "first_time": times[0] if times else None, "last_time": times[-1] if times else None}
    return custody, entries


def _work_files_part(case, entries: list, warnings: list) -> list:
    out = []
    work = case.dir / "work"
    for line, e in entries:
        if e.get("action") != "analysis_finished" or not isinstance(e.get("detail"), dict):
            continue
        outputs = e["detail"].get("outputs")
        if not isinstance(outputs, dict):
            continue
        for name, info in outputs.items():
            recorded = info.get("sha256") if isinstance(info, dict) else None
            row = {"name": name, "evidence_id": e["detail"].get("evidence_id"), "custody_line": line,
                   "sha256_recorded": recorded, "status": None, "sha256_now": None}
            out.append(row)
            if not _safe_work_name(name):
                row["status"] = "unsafe_name"
                _warn(warnings, "work_file_unsafe_name", f"Custody line {line} names a work file ", from_evidence(name),
                      " that is not a plain file name; it was not opened.")
                continue
            path = work / name
            if not path.is_file():
                row["status"] = "missing"
                _warn(warnings, "work_file_missing", "Work file ", from_evidence(name),
                      f" (custody line {line}) is missing.")
                continue
            try:
                row["sha256_now"] = hash_file(path)["sha256"]
            except OSError as exc:
                row["status"] = "could_not_read"
                _warn(warnings, "work_file_unreadable", "Work file ", from_evidence(name), " could not be read: ",
                      *_cut(exc), ".")
                continue
            row["status"] = "matches" if row["sha256_now"] == recorded else "changed"
            if row["status"] == "changed":
                _warn(warnings, "work_file_changed", "Work file ", from_evidence(name),
                      f" has changed since custody line {line} recorded its fingerprint.")
    return out


def _report_folders_part(case, entries: list, warnings: list) -> None:
    """3f: a report folder without a report_created custody entry (power cut, failed save) becomes a warning."""
    import re as _re
    reports = case.dir / "reports"
    if not reports.is_dir():
        return
    logged = {e["detail"].get("report_id") for _, e in entries
              if e.get("action") == "report_created" and isinstance(e.get("detail"), dict)}
    for p in sorted(reports.iterdir()):
        if p.is_dir() and _re.fullmatch(r"R[0-9]{4,}", p.name) and p.name not in logged:
            partial = any(q.name.endswith(".partial") for q in p.iterdir())
            _warn(warnings, "report_not_logged",
                  f"Report folder {p.name} has no report_created entry in the custody log (incomplete or not logged)"
                  + (", and it contains unfinished .partial files." if partial else "."))


def build_report_data(case, now: str, recheck_evidence: bool = True, root=None, report_id=None) -> dict:
    """Build the report data for an open case. Reads only. `now` is the report time (ISO 8601 with offset +00:00),
    given by the caller. `report_id` (3f1) is the number of the saved report, for example "R0001", or None for a
    preview that is not saved; the report prints it."""
    root = Path(root) if root is not None else Path(case.root)
    warnings: list = []
    try:
        current_packs = packs.snapshot(root)
    except (OSError, ValueError) as exc:
        current_packs = {}
        _warn(warnings, "packs_unreadable", "The installed pack versions could not be read: ",
              *_cut(exc), ".")
    case_part = _case_part(case)
    if not case_part["authorization"]["confirmed"]:
        _warn(warnings, "authorization_not_recorded", "case.json does not record a confirmed authorization.")
    evidence = _evidence_part(case, recheck_evidence, warnings)
    findings, groups, not_checked, skipped = _findings_part(case, evidence, warnings)
    custody, entries = _custody_part(case, current_packs, warnings)
    work_files = _work_files_part(case, entries, warnings)
    _report_folders_part(case, entries, warnings)
    by_sev = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        by_sev[f["severity"]] += 1
    return {
        "format": FORMAT,
        "generated": {"time": now, "tool": {"name": TOOL_NAME, "version": __version__}, "packs": current_packs,
                      "report_id": report_id},
        "case": case_part,
        "evidence": evidence,
        "findings": findings,
        "findings_by_evidence": groups,
        "not_checked": not_checked,
        "general_limits": list(GENERAL_LIMITS),
        "custody": custody,
        "work_files": work_files,
        "warnings": warnings,
        "counts": {"evidence": len(evidence), "findings": len(findings), "by_severity": by_sev,
                   "warnings": len(warnings), "findings_lines_skipped": skipped},
    }
