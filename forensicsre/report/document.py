"""Report text (Stage 3, checkpoint 3d): turns the report data into the segments the honesty checks read.

Analogy: the script of a play. Every line says who speaks it (origin) and in which scene (section). The HTML and PDF
writers only perform this script; they never add lines of their own.

Each segment is {"section", "origin", "text", "kind", optional "role"}:
  * origin "tool": the report maker's own fixed wording (checked for verdict words);
  * origin "module" / "examiner": text written by an analysis module or typed by the examiner, shown as written;
  * origin "evidence": text that comes from the evidence (paths, locations), quoted as found;
  * kind "h1", "h2", "h3" or "p": how the writer lays it out (a heading or a paragraph);
  * optional "parts" (3e2): a tool sentence that quotes a value from evidence (a path, an error message, a custody
    message, a work-file name) lists its pieces; the value is a part of origin "evidence" between double quotes;
  * optional "exact": True (3f1): only for the code legend (EXACT_TOOL_TEXTS); printed as written, not coded.

Rules: nothing is invented (a missing confidence says "not recorded"); nothing is hidden (every warning, every
"not checked" entry and every general limit is its own segment); module and evidence text are never mixed into the
report maker's sentences, so the honesty checks know whose words they are. This module only reads the data.
"""
from __future__ import annotations

from . import scanpart
from .model import from_evidence, text_parts
from .share import CASE_FOLDER_LINE, SHARE_NOTES

KNOWN_ATTENTION = ("none found", "low", "medium", "high")
NOT_SAFE_SENTENCE = "No warning signs matched. This does not mean the file is safe."
# 3e2: said next to what relies on a custody log that failed verification
CAVEAT_PACKS = "These pack versions are read from a custody log that failed verification, so they cannot be trusted."
CAVEAT_WORK_FILES = ("These work-file fingerprints are compared with a custody log that failed verification, so they "
                     "cannot be trusted.")
# 3f1: the code legend among the limits. It shows example codes, so it contains a literal "[U+" that every other tool
# line would code. It is the only "exact" sentence: printed as written ONLY when a segment marked "exact" with this role
# carries exactly this text (checked by honesty.py and again by html.segment_text). The same text anywhere else
# (a finding, a warning value, an evidence line) has no mark and is coded as usual.
CODE_LEGEND = ("Codes such as [U+202E] stand for a character shown as its code: one that is hidden or controls the "
               "text, one this report cannot show, or one coded on purpose (a double quote or a line break inside a "
               "quoted value). Text that itself contains \"[U+\" is shown as \"[U+005B]U+\". A double quote inside a "
               "name from a disk image is shown as ' in findings; the work-file listing keeps the exact name.")
EXACT_TOOL_TEXTS = {"code_legend": CODE_LEGEND}
EXACT_SECTIONS = {"code_legend": "limits"}
PREVIEW_LINE = "Report number: none (preview, not saved)"
FINGERPRINT_PHRASE = "before this report was logged"


def _origin_of(finding) -> str:
    return "examiner" if finding.get("source") == "manual" else "module"


def _plural(n, word):
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def build_segments(data) -> list:
    """Return the report as a list of segments, in reading order. Reads only."""
    out = []

    def add(section, origin, text, kind="p", role=None, parts=None, exact=False):
        seg = {"section": section, "origin": origin, "text": text, "kind": kind}
        if role:
            seg["role"] = role
        if parts:
            seg["parts"] = parts
        if exact:
            seg["exact"] = True
        out.append(seg)

    def add_quoted(section, *pieces, role=None):
        """Tool wording with quoted values from evidence (from_evidence); the values are parts of origin evidence."""
        parts = text_parts(*pieces)
        add(section, "tool", "".join(p["text"] for p in parts), role=role,
            parts=parts if any(p["origin"] != "tool" for p in parts) else None)

    gen = data["generated"]
    case = data["case"]
    counts = data["counts"]
    custody = data["custody"]
    warnings = data["warnings"]
    evidence = data["evidence"]
    findings = data["findings"]

    # ----- header ------------------------------------------------------------------------------------------------
    add("header", "tool", "ForensicsRE case report", "h1")
    add("header", "tool", f"Tool: {gen['tool']['name']} {gen['tool']['version']}", role="tool_version")
    packs = ", ".join(f"{k} {v}" for k, v in sorted(gen["packs"].items())) or "none installed"
    add("header", "tool", f"Packs: {packs}", role="pack_versions")
    add("header", "tool", f"Report time: {gen['time']}")
    rid = gen.get("report_id")
    add("header", "tool", f"Report {rid}" if rid is not None else PREVIEW_LINE, role="report_id")

    # ----- case --------------------------------------------------------------------------------------------------
    add("case", "tool", "Case", "h2")
    if case.get("title"):
        add("case", "examiner", f"Case name: {case['title']}")
    add("case", "examiner", f"Case ID: {case.get('id')}")
    add("case", "examiner", f"Examiner: {case.get('examiner') or 'not recorded'}")
    add("case", "tool", f"Case created: {case.get('created') or 'not recorded'}")
    shared = bool((data.get("share") or {}).get("enabled"))          # 3f2: run.py report --share
    if shared:
        add("case", "tool", CASE_FOLDER_LINE, role="case_folder")
    else:
        add("case", "evidence", f"Case folder: {case.get('folder')}")          # session d: a path from the system
    auth = case.get("authorization") or {}
    if auth.get("confirmed"):
        add("case", "tool", f"Authorization: confirmed by the examiner at {auth.get('time') or 'an unrecorded time'}.")
        if auth.get("statement"):
            add("case", "examiner", f"Statement: {auth['statement']}")
    else:
        add("case", "tool", "Authorization: not recorded in case.json (see Warnings).")

    # ----- plain summary -----------------------------------------------------------------------------------------
    sev = counts["by_severity"]
    add("summary", "tool", "Summary", "h2")
    add("summary", "tool",
        f"{_plural(counts['evidence'], 'evidence item')}, {_plural(counts['findings'], 'finding')} "
        f"(critical {sev.get('critical', 0)}, high {sev.get('high', 0)}, medium {sev.get('medium', 0)}, "
        f"low {sev.get('low', 0)}, info {sev.get('info', 0)}), {_plural(counts['warnings'], 'warning')}.")
    add("summary", "tool", "Custody log: chain intact." if custody["intact"]
        else "Custody log: the chain is NOT intact (see Warnings and Chain of custody).")
    status_words = {"unchanged": "fingerprint unchanged since it was registered",
                    "changed": "fingerprint CHANGED since it was registered (see Warnings)",
                    "could_not_read": "could not be read for the re-check (see Warnings)",
                    "not_rechecked": "not re-checked for this report (see Warnings)"}
    for ev in evidence:
        n = len(data["findings_by_evidence"].get(ev["id"], []))
        status = status_words.get((ev.get("recheck") or {}).get("status"), "re-check status unknown")
        add("summary", "tool", f"Evidence {ev['id']}: {status}; {_plural(n, 'finding')}.")
    add("summary", "tool", "Findings are indicators with a confidence level, not proof. The technical part below "
                           "lists every finding with what was not checked.")

    # ----- evidence (plain part per item) ------------------------------------------------------------------------
    add("evidence", "tool", "Evidence", "h2")
    if not evidence:
        add("evidence", "tool", "No evidence is registered in this case.")
    for ev in evidence:
        sec = f"evidence:{ev['id']}"
        add(sec, "tool", f"Evidence {ev['id']}", "h3")
        if shared:
            add(sec, "evidence", f"File name: {ev.get('path')}", role="evidence_path")
        else:
            add(sec, "evidence", f"Path: {ev.get('path')}")
        if ev.get("note"):
            add(sec, "examiner", f"Note: {ev['note']}")
        add(sec, "tool", f"Size: {ev.get('size')} bytes. Registered: {ev.get('added')}.")
        add(sec, "tool", f"SHA-256: {ev.get('sha256')}")
        add(sec, "tool", f"MD5: {ev.get('md5')}")
        check = ev.get("recheck") or {}
        status = check.get("status")
        if status == "unchanged":
            add(sec, "tool", "Re-check for this report: the SHA-256 and MD5 computed now match the register.")
        elif status == "changed":
            add(sec, "tool", f"Re-check for this report: the file has CHANGED. SHA-256 now: {check.get('sha256_now')}")
        elif status == "could_not_read":
            add(sec, "tool", "Re-check for this report: the file could not be read (see Warnings).")
        else:
            add(sec, "tool", "Re-check for this report: not done; the fingerprint above is the registered one.")
        for a in ev.get("attention") or []:
            level = a.get("level")
            if level == "none found":
                add(sec, "tool", f"Attention (finding {a['finding_id']}): none found. {NOT_SAFE_SENTENCE}",
                    role="attention")
            elif level in KNOWN_ATTENTION:
                add(sec, "tool", f"Attention (finding {a['finding_id']}): {level}. These are warning signs to review, "
                                 "not proof.", role="attention")
            else:
                add(sec, "module", f"Attention level recorded by finding {a['finding_id']}: {level}", role="attention")

    # ----- vulnerability scan (va-24): only in cases that hold a run of "vuln run" ---------------------------------
    for top, rows in scanpart.runs(findings):
        add("scan", "tool", "Vulnerability scan", "h2")
        add("scan", _origin_of(top), f"{top['title']} ({top['id']})")
        add("scan", "tool", "The results of this run, the most severe first. They are indicators with a source, and nothing was tried out on the target. "
                            "Place, source and what helps stand with each finding below.")
        for r in rows:
            add("scan", "module", scanpart.line(r))
        add("scan", "tool", "Not checked in this run:")
        for t in top.get("not_checked") or []:
            add("scan", "module", t)

    # ----- technical part: every finding -------------------------------------------------------------------------
    add("findings", "tool", "Findings in detail", "h2")
    if not findings:
        add("findings", "tool", "No findings are recorded in this case.")
    for f in findings:
        sec = f"finding:{f['id']}"
        origin = _origin_of(f)
        add(sec, origin, f["title"], "h3")
        add(sec, "tool", f"{f['id']} · Severity: {f['severity']} · Source: {f['source']}", role="severity")
        if f.get("detail"):
            add(sec, origin, f["detail"])
        add(sec, "tool", f"Evidence: {f.get('evidence_id') or 'none (case-wide finding)'}")
        if f.get("location"):
            if shared:
                add(sec, "evidence", f"Location: {f['location']}", role="finding_location")
            else:
                add(sec, "evidence", f"Location: {f['location']}")
        if f.get("event_time"):
            add(sec, "tool", f"Event time: {f['event_time']}")
        add(sec, "tool", f"Recorded: {f.get('created')}")
        if f.get("confidence_recorded"):
            add(sec, "tool", f"Confidence: {f['confidence']}", role="confidence")
        else:
            add(sec, "tool", "Confidence: not recorded", role="confidence")
        if f.get("not_checked_recorded"):
            add(sec, "tool", "Not checked:")
            for t in f["not_checked"]:
                add(sec, origin, t, role="not_checked")
        else:
            add(sec, "tool", "Not checked: not recorded (this does not mean everything was checked)",
                role="not_checked")
        if f.get("tags"):
            add(sec, origin, "Tags: " + ", ".join(f["tags"]))
        if f.get("corrects"):
            add(sec, "tool", f"Corrects: {f['corrects']} (this finding corrects an earlier one, which stays listed)")
        if f.get("corrected_by"):
            add(sec, "tool", f"Corrected by: {', '.join(f['corrected_by'])} (read the correction too)")

    # ----- case-wide not checked, limits, warnings ----------------------------------------------------------------
    add("not_checked", "tool", "Not checked", "h2")
    if data["not_checked"]:
        add("not_checked", "tool", "What the modules and the examiner recorded as not checked, for the whole case:")
        manual = {f["id"] for f in findings if f.get("source") == "manual"}
        for n in data["not_checked"]:
            # examiner's words only when every finding that lists it was typed by the examiner
            who = "examiner" if n["finding_ids"] and set(n["finding_ids"]) <= manual else "module"
            add("not_checked", who, n["text"])
            add("not_checked", "tool", f"(from {', '.join(n['finding_ids'])})")
    else:
        add("not_checked", "tool", "No finding records a not checked list. This does not mean everything was checked.")

    add("limits", "tool", "Limits of this report", "h2")
    for t in data["general_limits"]:
        add("limits", "tool", t)
    add("limits", "tool", CODE_LEGEND, role="code_legend", exact=True)
    if shared:
        for t in SHARE_NOTES:
            add("limits", "tool", t, role="share_note")

    add("warnings", "tool", "Warnings", "h2")
    if not warnings:
        add("warnings", "tool", "Warnings: none")
    for w in warnings:
        add("warnings", "tool", w["text"], role="warning", parts=w.get("parts"))

    # ----- custody and work files --------------------------------------------------------------------------------
    add("custody", "tool", "Chain of custody", "h2")
    if custody["intact"]:
        add("custody", "tool", f"Custody check: chain intact ({_plural(custody['lines'], 'line')}, first entry "
                               f"{custody.get('first_time')}, last entry {custody.get('last_time')}).",
            role="custody_result")
        add("custody", "tool", f"Final fingerprint of the custody log (SHA-256 of its last entry) {FINGERPRINT_PHRASE}: "
                               f"{custody['final_fingerprint']}. Saving this report adds a \"report_created\" entry "
                               "after it, so the log's current final fingerprint is different; that entry records this "
                               "value.", role="final_fingerprint")
    else:
        add_quoted("custody", "Custody check: the chain is NOT intact: ", from_evidence(custody["message"]),
                   ". The log file was not changed.", role="custody_result")
        if custody.get("last_readable_fingerprint"):
            add("custody", "tool", "Fingerprint of the last readable entry (not a valid final fingerprint): "
                                   f"{custody['last_readable_fingerprint']}")
        for d in custody.get("damaged_lines") or []:
            add_quoted("custody", f"Custody line {d['line']} could not be read: ", from_evidence(d["reason"]))
    for u in custody.get("pack_versions_used") or []:
        used = ", ".join(f"{k} {v}" for k, v in sorted(u["packs"].items()))
        add("custody", "tool", f"Analyses at custody line(s) {', '.join(map(str, u['lines']))} used: {used}")
    if not custody["intact"] and custody.get("pack_versions_used"):
        add("custody", "tool", CAVEAT_PACKS, role="custody_caveat")
    add("custody", "tool", "The custody log is tamper-evident, not tamper-proof.")

    add("work_files", "tool", "Work files", "h2")
    if not data["work_files"]:
        add("work_files", "tool", "No work files are recorded in the custody log.")
    status_text = {"matches": "fingerprint matches the custody log", "changed": "CHANGED since it was recorded",
                   "missing": "MISSING", "could_not_read": "could not be read",
                   "unsafe_name": "not opened (not a plain file name)"}
    for wf in data["work_files"]:
        add_quoted("work_files", from_evidence(wf["name"]), f" (evidence {wf.get('evidence_id')}, custody line "
                   f"{wf.get('custody_line')}): {status_text.get(wf.get('status'), 'unknown status')}",
                   role="work_file_name" if shared else None)          # session c: checked by R10 when shared
    if not custody["intact"] and data["work_files"]:
        add("work_files", "tool", CAVEAT_WORK_FILES, role="custody_caveat")
    return out
