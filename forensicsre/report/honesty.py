"""Honesty checks (Stage 3, checkpoint 3c): a report that breaks the honesty rules is refused, not saved.

Analogy: the teacher's checklist before an essay is handed in. It does not rewrite the essay; it lists what is wrong,
and the essay goes back until the list is empty.

Two inputs:
  * the report DATA from model.build_report_data() (3b);
  * the report TEXT as a list of segments {"section", "origin", "text", optional "role"}. The origin says whose words
    they are: "tool" (the report maker's own wording), "module" (written by an analysis module or rule pack),
    "examiner" (typed by the examiner) or "evidence" (content taken from an evidence file).

Rules (docs/STAGE3_PLAN.md section 6): confidence and "not checked" shown for every finding and never invented;
"Not checked", "Limits" and "Warnings" sections present and complete; no warning hidden; the custody result shown and
a final fingerprint only for an intact chain; tool and pack versions shown; "NONE FOUND" always with "does not mean the
file is safe"; no verdict or proof words in the report maker's own text.

Decision D1 (docs/OVERNIGHT_LOG.md): verdict words in module or examiner text are NOTES (shown for review), not
problems, because rule packs describe their test sets with words such as "harmless"; evidence content is not judged.

Checkpoint 3e2: a segment (or a warning in the data) may carry "parts": the tool's wording plus values from evidence
(paths, error messages, custody messages), each value between double quotes of the tool's wording. Every tool part is
still checked strictly; an evidence part is not judged (gap G28 point 1). Add-on names such as "Safe Run Box" are
approved names. A broken custody chain must say that the pack versions and work-file fingerprints relying on it cannot
be trusted.

Checkpoint 3f1: the report time must be ISO 8601 with offset +00:00 (R6); the report number line must match the data;
the code legend must be shown once among the limits, and only the fixed sentences may be marked "exact" (printed
without codes); the intact-chain fingerprint line must say it is from before this report was logged.

This module only reads its inputs. It never changes them, never fixes anything and never judges the evidence.
"""
from __future__ import annotations

import re
from datetime import datetime

from ..core.findings import CONFIDENCES, SEVERITIES
from .codes import coded_problem
from .document import EXACT_SECTIONS, EXACT_TOOL_TEXTS, FINGERPRINT_PHRASE, PREVIEW_LINE
from .model import FORMAT
from .share import CASE_FOLDER_LINE, SHARE_NOTES, file_name_problem, path_problem

ORIGINS = ("tool", "module", "examiner", "evidence")
FORBIDDEN_WORDS = ("safe", "clean", "malicious", "infected", "harmless", "benign", "proves", "proven", "proof",
                   "definitely", "certainly", "guaranteed")
FORBIDDEN_PHRASES = ("confirmed malware",)
# Honest sentences that contain a forbidden word. They are removed before the word search (only the phrase itself).
APPROVED_PHRASES = ("does not mean the file is safe", "not tamper-proof", "not proof")
# Names of add-ons (addons/*/addon.json) that contain a listed word. Matched exactly, case included, as whole words.
# A test reads every manifest and fails if a name is refused, so a new add-on name must be added here (3e2).
APPROVED_NAMES = ("Safe Run Box",)
_WORD_RE = re.compile(r"\b(" + "|".join(FORBIDDEN_WORDS) + r")\b", re.IGNORECASE)
_APPROVED_RE = re.compile("|".join(re.escape(p) for p in APPROVED_PHRASES), re.IGNORECASE)
_NAMES_RE = re.compile(r"\b(?:" + "|".join(re.escape(n) for n in APPROVED_NAMES) + r")\b")
NOT_RECORDED = "not recorded"
REPORT_ID_RE = re.compile(r"R[0-9]{4,}")
NOT_SAFE = "does not mean the file is safe"


class HonestyError(ValueError):
    """Raised by enforce(): the report breaks at least one honesty rule. .problems lists them all."""

    def __init__(self, problems):
        self.problems = list(problems)
        super().__init__("report refused by the honesty checks: " + "; ".join(p["text"] for p in self.problems[:5])
                         + (f" (and {len(self.problems) - 5} more)" if len(self.problems) > 5 else ""))


def _short(text, n=80) -> str:
    text = str(text)
    return text if len(text) <= n else text[:n] + "..."


def utc_time_problem(value):
    """None when value is an ISO 8601 time written with the offset +00:00 (3f1, rule R6); else the reason. A time
    without an offset, another offset or "Z" is refused, so the report never depends on the PC's time zone."""
    if not (isinstance(value, str) and value):
        return "report time missing (a report must say when it was made)"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        parsed = None
    if parsed is None or parsed.tzinfo is None or not value.endswith("+00:00") or parsed.utcoffset().total_seconds():
        return f"report time {_short(value)!r} is not an ISO 8601 time with offset +00:00"
    return None


def verdict_words(text: str) -> list:
    """Forbidden words and phrases found in text, after removing the approved honest phrases."""
    if not isinstance(text, str):
        return []
    cleaned = _NAMES_RE.sub(" ", _APPROVED_RE.sub(" ", text))
    found = [m.group(1).lower() for m in _WORD_RE.finditer(cleaned)]
    low = cleaned.lower()
    found += [p for p in FORBIDDEN_PHRASES if p in low]
    return sorted(set(found))


def parts_problem(parts, text):
    """None when `parts` (a list of {"origin", "text"}) join exactly to `text` and every part that is not the tool's
    own wording stands between double quotes of tool parts and is already coded (3e3: no raw double quote, no raw
    line break, no raw hidden character, no "[U+" that is not a well-formed code); else the reason."""
    if not (isinstance(parts, list) and parts and all(isinstance(p, dict) and isinstance(p.get("text"), str)
                                                       and p.get("origin") in ORIGINS for p in parts)):
        return "text parts are not a list of {origin, text} with a known origin"
    if "".join(p["text"] for p in parts) != text:
        return "text parts do not join to the text"
    for i, p in enumerate(parts):
        if p["origin"] == "tool":
            continue
        before = parts[i - 1] if i > 0 else None
        after = parts[i + 1] if i + 1 < len(parts) else None
        if not (before and after and before["origin"] == "tool" and after["origin"] == "tool"
                and before["text"].endswith('"') and after["text"].startswith('"')):
            return f"a {p['origin']} part is not quoted by the tool's wording: {_short(p['text'])!r}"
        reason = coded_problem(p["text"], single_line=True, quoted=True)     # 3e3
        if reason:
            return f"a {p['origin']} part is not coded: {reason}: {_short(p['text'])!r}"
    return None


# ----- data rules --------------------------------------------------------------------------------------------------

def _data_problems(data) -> list:
    out = []

    def bad(rule, text):
        out.append({"rule": rule, "text": text})

    if not isinstance(data, dict):
        bad("R0", "report data is not a dictionary")
        return out
    if data.get("format") != FORMAT:
        bad("R0", f"report data format is {_short(data.get('format'))!r}, expected {FORMAT}")
    gen = data.get("generated") if isinstance(data.get("generated"), dict) else {}
    tool = gen.get("tool") if isinstance(gen.get("tool"), dict) else {}
    time_problem = utc_time_problem(gen.get("time"))
    if time_problem:
        bad("R6", time_problem)
    rid = gen.get("report_id")
    if rid is not None and not (isinstance(rid, str) and REPORT_ID_RE.fullmatch(rid)):
        bad("R6", f"report number {_short(rid)!r} is not of the form R0001")
    if not (isinstance(tool.get("name"), str) and tool.get("name")):
        bad("R6", "tool name missing")
    if not (isinstance(tool.get("version"), str) and tool.get("version")):
        bad("R6", "tool version missing (a report must be repeatable)")
    if not isinstance(gen.get("packs"), dict):
        bad("R6", "pack versions missing (a report must be repeatable)")
    limits = data.get("general_limits")
    if not (isinstance(limits, list) and limits and all(isinstance(t, str) and t for t in limits)):
        bad("R3", "general limits missing (every report states its limits)")
    if not isinstance(data.get("not_checked"), list):
        bad("R3", "case-wide not checked list missing")

    warnings = data.get("warnings") if isinstance(data.get("warnings"), list) else []
    if not isinstance(data.get("warnings"), list):
        bad("R8", "warnings list missing")
    for i, w in enumerate(warnings):
        if not (isinstance(w, dict) and isinstance(w.get("kind"), str) and w.get("kind")
                and isinstance(w.get("text"), str) and w.get("text")):
            bad("R8", f"warning {i + 1} has no kind or no text")
        elif "parts" in w:
            reason = parts_problem(w["parts"], w["text"])
            if reason:
                bad("R8", f"warning {i + 1} ({w.get('kind')}): {reason}")
    kinds = [w.get("kind") for w in warnings if isinstance(w, dict)]

    def has_warning(kind, about=None):
        return any(isinstance(w, dict) and w.get("kind") == kind and (about is None or about in str(w.get("text")))
                   for w in warnings)

    findings = data.get("findings") if isinstance(data.get("findings"), list) else []
    for f in findings:
        fid = f.get("id", "?") if isinstance(f, dict) else "?"
        if not isinstance(f, dict):
            bad("R1", "a finding is not a dictionary")
            continue
        if f.get("severity") not in SEVERITIES:
            bad("R1", f"finding {fid}: severity {_short(f.get('severity'))!r} is not allowed")
        recorded = f.get("confidence") in CONFIDENCES
        if f.get("confidence_recorded") is not recorded:
            bad("R1", f"finding {fid}: the confidence mark does not match the recorded confidence "
                      "(a confidence must never be invented or hidden)")
        nc = f.get("not_checked")
        nc_recorded = isinstance(nc, list) and len(nc) > 0
        if f.get("not_checked_recorded") is not nc_recorded:
            bad("R2", f"finding {fid}: the not checked mark does not match the recorded list "
                      "(a not checked list must never be invented or hidden)")

    custody = data.get("custody") if isinstance(data.get("custody"), dict) else None
    if custody is None:
        bad("R8", "custody result missing")
    else:
        fp = custody.get("final_fingerprint")
        if custody.get("intact") is True:
            if not (isinstance(fp, str) and re.fullmatch(r"[0-9a-f]{64}", fp)):
                bad("R6", "intact custody chain without a final fingerprint")
            if custody.get("damaged_lines"):
                bad("R8", "custody chain marked intact although it has damaged lines")
        else:
            if fp is not None:
                bad("R8", "final fingerprint given for a custody chain that is not intact")
            if not has_warning("custody_not_intact"):
                bad("R8", "custody chain not intact but there is no custody_not_intact warning")

    status_warning = {"changed": "evidence_changed", "could_not_read": "evidence_unreadable",
                      "not_rechecked": "evidence_not_rechecked"}
    evidence = data.get("evidence") if isinstance(data.get("evidence"), list) else []
    for ev in evidence:
        if not isinstance(ev, dict):
            continue
        status = (ev.get("recheck") or {}).get("status") if isinstance(ev.get("recheck"), dict) else None
        kind = status_warning.get(status)
        if kind and not has_warning(kind, str(ev.get("id"))):
            bad("R7", f"evidence {ev.get('id')} is {status} but there is no {kind} warning for it")

    case = data.get("case") if isinstance(data.get("case"), dict) else {}
    auth = case.get("authorization") if isinstance(case.get("authorization"), dict) else {}
    if auth.get("confirmed") is not True and not has_warning("authorization_not_recorded"):
        bad("R8", "authorization is not confirmed and there is no authorization_not_recorded warning")

    counts = data.get("counts") if isinstance(data.get("counts"), dict) else {}
    if counts.get("findings") != len(findings):
        bad("R8", "count of findings does not match the findings list")
    if counts.get("evidence") != len(evidence):
        bad("R8", "count of evidence does not match the evidence list")
    if counts.get("warnings") != len(warnings):
        bad("R8", "count of warnings does not match the warnings list")
    by_sev = counts.get("by_severity") if isinstance(counts.get("by_severity"), dict) else {}
    for s in SEVERITIES:
        if by_sev.get(s) != sum(1 for f in findings if isinstance(f, dict) and f.get("severity") == s):
            bad("R8", f"count of {s} findings does not match the findings list")
            break
    if counts.get("findings_lines_skipped") != kinds.count("findings_line_skipped"):
        bad("R8", "number of skipped findings lines does not match the findings_line_skipped warnings")
    return out


# ----- text rules --------------------------------------------------------------------------------------------------

def _text_problems(data, segments):
    out, notes = [], []

    def bad(rule, text):
        out.append({"rule": rule, "text": text})

    if not isinstance(segments, list):
        bad("D0", "report text is not a list of segments")
        return out, notes
    good = []
    for i, s in enumerate(segments):
        if not (isinstance(s, dict) and isinstance(s.get("section"), str) and isinstance(s.get("text"), str)):
            bad("D0", f"text segment {i + 1} has no section or no text")
            continue
        if s.get("origin") not in ORIGINS:
            bad("D0", f"text segment {i + 1} has an unknown origin {_short(s.get('origin'))!r} "
                      f"(allowed: {', '.join(ORIGINS)})")
            continue
        good.append(s)
        if "exact" in s:                       # 3f1: only the fixed sentences may be printed without codes
            role_name = s.get("role")
            if not (s["exact"] is True and s["origin"] == "tool" and not s.get("parts")
                    and role_name in EXACT_TOOL_TEXTS and s["text"] == EXACT_TOOL_TEXTS[role_name]
                    and s["section"] == EXACT_SECTIONS.get(role_name)):
                bad("D0", f"text segment {i + 1} (section {s['section']}) is marked exact but is not one of the fixed "
                          f"tool sentences in its place: {_short(s['text'])!r}")
        pieces = [(s["origin"], s["text"])]
        if "parts" in s:                       # 3e2: tool wording with quoted values from evidence
            reason = parts_problem(s["parts"], s["text"])
            if reason:
                bad("D0", f"text segment {i + 1} (section {s['section']}): {reason}")
            elif s["origin"] == "tool":
                pieces = [(p["origin"], p["text"]) for p in s["parts"]]
        for origin, text in pieces:
            words = verdict_words(text)
            if not words:
                continue
            if origin == "tool":
                bad("R4", f"verdict or proof word {', '.join(repr(w) for w in words)} in the report maker's own text "
                          f"(section {s['section']}): {_short(text)!r}")
            elif origin in ("module", "examiner"):
                notes.append({"origin": origin, "section": s["section"],
                              "text": f"{origin} text in section {s['section']} uses {', '.join(words)}: "
                                      f"{_short(text)!r} (shown as written; review it)"})
            # evidence content is quoted as found and not judged

    def in_section(section):
        return [s for s in good if s["section"] == section]

    def role(section, name):
        return [s for s in good if s["section"] == section and s.get("role") == name]

    def any_role(name):
        return [s for s in good if s.get("role") == name]

    if not isinstance(data, dict):
        return out, notes
    for section, title in (("not_checked", "Not checked"), ("limits", "Limits"), ("warnings", "Warnings")):
        if not in_section(section):
            bad("R3", f"{title} section is missing (it must be present even when empty)")
    for n in data.get("not_checked") or []:
        text = n.get("text") if isinstance(n, dict) else None
        if isinstance(text, str) and not any(text in s["text"] for s in in_section("not_checked")):
            bad("R3", f"not checked entry not shown: {_short(text)!r}")
    for t in data.get("general_limits") or []:
        if isinstance(t, str) and not any(t in s["text"] for s in in_section("limits")):
            bad("R3", f"general limit not shown: {_short(t)!r}")
    legend = [s for s in role("limits", "code_legend") if s.get("exact") is True
              and s["text"] == EXACT_TOOL_TEXTS["code_legend"] and s["origin"] == "tool"]
    if len(legend) != 1:
        bad("R3", "the code legend must be shown once among the limits (it explains the [U+XXXX] codes)")
    for w in data.get("warnings") or []:
        if isinstance(w, dict) and isinstance(w.get("text"), str) \
                and not any(w["text"] in s["text"] for s in in_section("warnings")):
            bad("R8", f"warning hidden ({w.get('kind')}): {_short(w['text'])!r}")

    for f in data.get("findings") or []:
        if not isinstance(f, dict):
            continue
        sec = f"finding:{f.get('id')}"
        conf = role(sec, "confidence")
        if not conf:
            bad("R1", f"finding {f.get('id')}: confidence not shown")
        elif not f.get("confidence_recorded"):
            if not any(NOT_RECORDED in s["text"].lower() for s in conf):
                bad("R1", f"finding {f.get('id')}: a missing confidence must say '{NOT_RECORDED}'")
        elif isinstance(f.get("confidence"), str) and not any(f["confidence"] in s["text"].lower() for s in conf):
            bad("R1", f"finding {f.get('id')}: the shown confidence is not the recorded one ({f['confidence']})")
        nc = role(sec, "not_checked")
        if not nc:
            bad("R2", f"finding {f.get('id')}: not checked list not shown")
        elif not f.get("not_checked_recorded"):
            if not any(NOT_RECORDED in s["text"].lower() for s in nc):
                bad("R2", f"finding {f.get('id')}: an empty not checked list must say '{NOT_RECORDED}'")
        else:
            for t in f.get("not_checked") or []:
                if isinstance(t, str) and not any(t in s["text"] for s in nc):
                    bad("R2", f"finding {f.get('id')}: not checked entry not shown: {_short(t)!r}")

    custody = data.get("custody") if isinstance(data.get("custody"), dict) else {}
    if not any_role("custody_result"):
        bad("R8", "custody result not shown")
    shown_fp = any_role("final_fingerprint")
    if custody.get("intact") is True:
        fp = custody.get("final_fingerprint")
        if not any(isinstance(fp, str) and fp in s["text"] for s in shown_fp):
            bad("R6", "final fingerprint not shown for an intact custody chain")
        elif not any(FINGERPRINT_PHRASE in s["text"] for s in shown_fp):
            bad("R6", f"the final fingerprint line must say '{FINGERPRINT_PHRASE}' (saving the report adds a custody "
                      "entry after it)")
    elif shown_fp:
        bad("R8", "final fingerprint shown for a custody chain that is not intact")
    # 3e2: what relies on a broken chain (pack versions used, work-file fingerprints) must say it cannot be trusted
    if custody.get("intact") is True:
        if any_role("custody_caveat"):
            bad("R8", "a 'cannot be trusted' custody caveat is shown for an intact chain")
    elif custody:
        if custody.get("pack_versions_used") and not role("custody", "custody_caveat"):
            bad("R8", "broken custody chain: the pack versions used come from it, but the report does not say they "
                      "cannot be trusted")
        if data.get("work_files") and not role("work_files", "custody_caveat"):
            bad("R8", "broken custody chain: the work-file fingerprints are compared with it, but the report does not "
                      "say they cannot be trusted")

    gen = data.get("generated") if isinstance(data.get("generated"), dict) else {}
    rid = gen.get("report_id")
    shown_id = role("header", "report_id")
    expected_id = f"Report {rid}" if rid is not None else PREVIEW_LINE
    if len(shown_id) != 1 or shown_id[0]["text"] != expected_id:
        bad("R6", f"the report number line must be shown once in the header as {expected_id!r}")
    version = (gen.get("tool") or {}).get("version") if isinstance(gen.get("tool"), dict) else None
    if not any(isinstance(version, str) and version in s["text"] for s in any_role("tool_version")):
        bad("R6", "tool version not shown")
    pv = any_role("pack_versions")
    packs = gen.get("packs") if isinstance(gen.get("packs"), dict) else {}
    if not pv or not all(any(k in s["text"] and str(v) in s["text"] for s in pv) for k, v in packs.items()):
        bad("R6", "pack versions not shown")

    for ev in data.get("evidence") or []:
        if not isinstance(ev, dict):
            continue
        sec = f"evidence:{ev.get('id')}"
        if ev.get("attention") and not role(sec, "attention"):
            bad("R4", f"evidence {ev.get('id')}: attention level not shown")
    for s in good:
        if s["origin"] == "tool" and "none found" in s["text"].lower() and NOT_SAFE not in s["text"].lower():
            bad("R4", f"'NONE FOUND' shown without '{NOT_SAFE}' (section {s['section']})")
    _share_problems(data, good, role, any_role, bad, notes)
    return out, notes


SHARE_ROLES = ("case_folder", "evidence_path", "finding_location", "work_file_name")
SHARE_PREFIXES = {"evidence_path": "File name: ", "finding_location": "Location: "}


def _share_problems(data, good, role, any_role, bad, notes):
    """R10 (3f2; rule 9 of docs/STAGE3_PLAN.md section 6 is the chat helper rule): a shared report has no local path in the fields the tool knows, shows the case folder line and the
    share note; a report that is not shared shows neither. Paths in other text give notes, not refusals.
    Session c (G35): every known path field (evidence path, finding location, work-file name, and the value printed
    on their lines) must be only a file name: no / or \\, no drive-letter prefix, no file: URL, no ~."""
    share = data.get("share")
    shared = isinstance(share, dict) and share.get("enabled") is True
    if not shared:
        if any_role("share_note") or any_role("case_folder"):
            bad("R10", "share note or left-out case folder line in a report that is not marked as shared")
        return
    if [s["text"] for s in role("limits", "share_note")] != list(SHARE_NOTES):
        bad("R10", "shared report: the share note must be shown once among the limits")
    if [s["text"] for s in role("case", "case_folder")] != [CASE_FOLDER_LINE]:
        bad("R10", f"shared report: the case folder line must be {CASE_FOLDER_LINE!r}")
    if any(s["section"] == "case" and s["text"].startswith("Case folder:") and s.get("role") != "case_folder"
           for s in good):
        bad("R10", "shared report: a case folder line other than the left-out line is shown")
    case = data.get("case") if isinstance(data.get("case"), dict) else {}
    if case.get("folder") is not None:
        bad("R10", "shared report: the case folder is still in the report data")
    fields = [("evidence", ev.get("id"), ev.get("path")) for ev in data.get("evidence") or [] if isinstance(ev, dict)]
    fields += [("finding", f.get("id"), f.get("location")) for f in data.get("findings") or [] if isinstance(f, dict)]
    fields += [("work file of custody line", w.get("custody_line"), w.get("name"))
               for w in data.get("work_files") or [] if isinstance(w, dict)]
    for kind, fid, value in fields:
        if value is None or value == "":
            continue
        found = file_name_problem(value)
        if found:
            bad("R10", f"shared report: {kind} {fid} is not only a file name ({found})")
    for s in good:
        if s.get("role") in SHARE_ROLES and s.get("role") != "case_folder":
            if s.get("parts"):
                values = [p["text"][1:-1] for p in s["parts"] if p.get("origin") != "tool"]
            else:
                prefix = SHARE_PREFIXES.get(s["role"], "")
                values = [s["text"][len(prefix):] if s["text"].startswith(prefix) else s["text"]]
            for v in values:
                found = file_name_problem(v)
                if found:
                    bad("R10", f"shared report: a {s['role']} line is not only a file name ({found})")
            continue
        found = path_problem(s["text"])
        if not found:
            continue
        if s.get("role") in SHARE_ROLES:
            bad("R10", f"shared report: a {s['role']} line still contains {found}")
        else:
            notes.append({"origin": s["origin"], "section": s["section"],
                          "text": f"shared report: {s['origin']} text in section {s['section']} looks like it contains "
                                  f"{found} (not removed; review it before sharing)"})


def check(data, segments) -> dict:
    """Return {"ok": bool, "problems": [...], "notes": [...]}. Reads only."""
    problems = _data_problems(data)
    text_problems, notes = _text_problems(data, segments)
    problems += text_problems
    return {"ok": not problems, "problems": problems, "notes": notes}


def enforce(data, segments) -> dict:
    """Like check(), but raises HonestyError when there is any problem. Returns the result (with notes) when clean."""
    result = check(data, segments)
    if not result["ok"]:
        raise HonestyError(result["problems"])
    return result
