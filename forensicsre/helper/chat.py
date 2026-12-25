"""Chat helper without AI (Stage 3, checkpoint 3h): `run.py ask --case ID "question"`.

Analogy: a librarian with a fixed card index. The question is only used to pick a card (an intent); the answer is
built from the case's findings, the guides and the add-on manifests, never from the question's words, so a question
can never make the helper say something new, run something or change something.

Intents (deterministic keyword matching, checked in this order):
  not_checked  "what was not checked", "not checked", "unchecked", "what was missed", "not covered"
  define       "what does X mean", "what is X", "define X", "meaning of X" where X is a word from the guides' teaching
  addon_fit    "which add-on", "what add-on", "add-on fits", "fits this file" (an evidence id such as E002 picks that
               evidence; otherwise every evidence item): the add-on run.py analyze chooses by content, the rule table's
               suggestions for it, and what already ran on it (GUI v2 step 7, 2026-12-23)
  why          "why", "reason", "explain" (a finding id such as F0003 picks that finding; otherwise the program summary
               findings)
  next_steps   "next", "what should I do", "what now", "what do I do", "suggest", "recommend"
  unknown      anything else: "I cannot answer that from this case." and the list of questions it can answer.
Every answer:
  * is a list of lines made of (origin, text) parts: the helper's own wording is "tool"; guide and manifest text is
    "module"; finding text is "module" (add-on findings) or "examiner" (manual findings); custody messages "evidence".
    The command prints each line with terminal.say_parts (quoted and coded, report rules);
  * ends with "Finding ids used: ..." (or "none"); every finding it uses shows severity, confidence and "not checked";
  * suggestions show the add-on, the exact trigger and finding id, what it would do, its risk, its status and the
    choices "Run it / Install it first / Not now" as text only: nothing runs, installs or changes;
  * never echoes the question; the tool wording passes honesty.verdict_words (checked at run time: a tool line with a
    verdict word is a bug and raises); module and examiner text with a verdict word gets a note (decision D1).
Custody: one "ask_answered" entry per question with ONLY {"intent", "finding_ids", "answer_sha256"} (SHA-256 of the
answer text as printed, UTF-8), through CustodyLog.record() and its lock. Nothing else is written.
"""
from __future__ import annotations

import hashlib
import re

from ..core.terminal import safe_parts
from ..report.honesty import verdict_words
from . import rules
from .guides import GuideError, load_all

INTENTS = ("next_steps", "why", "not_checked", "define", "addon_fit", "unknown")
UNKNOWN = "I cannot answer that from this case."
MAX_QUESTION = 20_000                   # characters looked at; the rest is ignored
MAX_DETAIL_LINES = 40
ID_RE = re.compile(r"\bf(\d{4,6})\b")
EVIDENCE_ID_RE = re.compile(r"E[0-9]{3,6}")
SEVERITIES = ("info", "low", "medium", "high", "critical")
CONFIDENCES = ("low", "medium", "high")
NOT_CHECKED_RE = re.compile(r"\b(not checked|not check|unchecked|what was missed|not covered|not looked at)\b")
DEFINE_RE = re.compile(r"\b(mean|means|meaning|define|definition)\b|^what (is|are|does) ")
WHY_RE = re.compile(r"\b(why|reason|explain|explanation)\b")
FIT_RE = re.compile(r"\b(which|what) add-?ons?\b|\badd-?ons? (fits?|suits?|for this)\b|\bfits? (this|the) (file|evidence)\b")
EV_RE = re.compile(r"\be(\d{3,6})\b")
NEXT_RE = re.compile(r"\b(next|what should i do|what now|what do i do|suggest|suggestion|recommend)\b")


def _norm(question) -> str:
    q = question if isinstance(question, str) else ""
    q = q[:MAX_QUESTION].lower()
    return " ".join(re.sub(r"[^a-z0-9:\- ]+", " ", q).split())


def detect(question, terms) -> tuple:
    """(intent, detail): detail is a list of finding ids for "why", the matched term for "define", else None."""
    n = _norm(question)
    if NOT_CHECKED_RE.search(n):
        return "not_checked", None
    if FIT_RE.search(n):
        return "addon_fit", [f"E{m}" for m in dict.fromkeys(EV_RE.findall(n))]
    if DEFINE_RE.search(n):
        for term in sorted(terms, key=len, reverse=True):
            if re.search(r"(?<![a-z0-9])" + re.escape(term.lower()) + r"(?![a-z0-9])", n):
                return "define", term
    if WHY_RE.search(n):
        return "why", [f"F{m}" for m in dict.fromkeys(ID_RE.findall(n))]
    if NEXT_RE.search(n):
        return "next_steps", None
    return "unknown", None


class _Answer:
    def __init__(self):
        self.lines, self.ids = [], []

    def line(self, *parts):
        for origin, text in parts:
            if origin == "tool" and verdict_words(text):
                raise RuntimeError(f"helper wording uses verdict words: {verdict_words(text)}")
        self.lines.append(list(parts))

    def use(self, fid):
        if fid not in self.ids:
            self.ids.append(fid)


def T(text):
    return ("tool", text)


def _origin(f) -> str:
    return "examiner" if f.source == "manual" else "module"


def _sev(f) -> str:
    return f.severity if f.severity in SEVERITIES else "unknown severity"


def _conf(f) -> str:
    return f"confidence {f.confidence}" if f.confidence in CONFIDENCES else "confidence not recorded"


def _note_words(a, text, origin):
    if verdict_words(text):
        who = "examiner's" if origin == "examiner" else "module's"
        a.line(T(f"    Note: the quoted text above uses a word from the verdict list; it is the {who} wording, "
                 "not the helper's."))


def _finding_block(a, f, store, detail=False):
    o = _origin(f)
    a.use(f.id)
    a.line(T(f"{f.id} ({_sev(f)}, {_conf(f)}): "), (o, f.title if isinstance(f.title, str) else ""))
    _note_words(a, f.title if isinstance(f.title, str) else "", o)
    if f.not_checked:
        for nc in f.not_checked:
            a.line(T("    not checked: "), (o, str(nc)))
            _note_words(a, str(nc), o)
    else:
        a.line(T("    not checked: not recorded"))
    if detail and isinstance(f.detail, str) and f.detail.strip():
        rows = [r for r in f.detail.split("\n") if r.strip()]
        for r in rows[:MAX_DETAIL_LINES]:
            a.line(T("    detail: "), (o, r))
            _note_words(a, r, o)
        if len(rows) > MAX_DETAIL_LINES:
            a.line(T(f"    detail: {len(rows) - MAX_DETAIL_LINES} more lines not shown (see finding show)"))
    if getattr(f, "corrects", None):
        a.line(T(f"    this finding corrects {f.corrects}" if re.fullmatch(r"F\d{4,6}", str(f.corrects))
                 else "    this finding corrects another finding"))
    later = store.corrected_by(f.id)
    if later:
        ids = [c.id for c in later]
        a.line(T(f"    corrected by {', '.join(ids)}"))
    return [c.id for c in later]


def _where(item) -> str:
    if item.get("finding_id"):
        return f" in finding {item['finding_id']}"
    ev = item.get("evidence_id")
    return f" in evidence {ev}" if isinstance(ev, str) and EVIDENCE_ID_RE.fullmatch(ev) else " in an evidence item"


def _next_steps(a, found, store, evidence, packs, addons):
    if not found:
        a.line(T("This case has no findings yet. Add evidence and run analyze first; then ask again."))
    guides = [g for p in packs for g in p["guides"]]
    label = {g["id"]: f"pack {p['id']} {p['version']}" for p in packs for g in p["guides"]}
    m = rules.match_case(found, evidence, guides, addons)
    for h in m["guides"]:
        g = h["guide"]
        a.line(T(f"Guide {g['id']} ({label[g['id']]}): "), ("module", g["title"]))
        a.line(T(f"  Why this guide: {h['condition'][0]} "), ("module", h["condition"][1]), T(_where(h) + "."))
        if h.get("finding_id"):
            a.use(h["finding_id"])
        a.line(T("  Meaning: "), ("module", g["meaning"]))
        for i, step in enumerate(g["next_steps"], start=1):
            a.line(T(f"  Step {i}: "), ("module", step))
        for lim in g["limits"]:
            a.line(T("  Limit: "), ("module", lim))
    if found and not m["guides"]:
        a.line(T("No guide matches the findings of this case."))
    for s in m["suggestions"]:
        a.line(T("Suggestion: "), ("module", s["name"]), T(f" (add-on {s['addon']})"))
        a.line(T(f"  Reason: {s['condition'][0]} "), ("module", s["condition"][1]),
               T(_where(s) + f" ({s['via']})."))
        if s.get("finding_id"):
            a.use(s["finding_id"])
        if s["withheld"]:
            a.line(T("  What it would do: description not shown (it is empty or uses a word from the verdict list)"))
        else:
            a.line(T("  What it would do: "), ("module", s["what"]))
        a.line(T("  Risk: " + s["risk"]))
        a.line(T("  Status: " + rules.STATUS_TEXT.get(s["status"], "unknown")))
        a.line(T("  Choices (text only; asking never runs, installs or changes anything): " + rules.CHOICES))
    for aid, ids in m["already_run"].items():
        a.line(T(f"Already run in this case, so not suggested again: add-on {aid} (findings {', '.join(ids[:10])}"
                 + (" ..." if len(ids) > 10 else "") + ")."))
    if found and a.ids:
        a.line(T("Findings used:"))
        by_id = {f.id: f for f in found}
        for fid in list(a.ids):
            if fid in by_id:
                _finding_block(a, by_id[fid], store)
    return m


def _why(a, ids, found, store):
    by_id = {f.id: f for f in found}
    a.line(T("Attention levels and severities describe the signs that matched, not the file itself; the reasons are "
             "in the finding details."))
    targets = ids if ids else [f.id for f in found if "summary" in (f.tags or [])]
    if not targets:
        a.line(T("This case has no program summary finding; name a finding id, for example: why F0001."))
    for fid in targets:
        f = by_id.get(fid)
        if f is None:
            a.line(T(f"There is no finding {fid} in this case."))
            continue
        later = _finding_block(a, f, store, detail=True)
        for cid in later:
            if cid in by_id:
                _finding_block(a, by_id[cid], store, detail=True)


def _not_checked(a, found, store):
    if not found:
        a.line(T("This case has no findings, so nothing was checked yet."))
        return
    a.line(T("What each finding says was not checked (the tool reads files; it never runs them):"))
    for f in found:
        _finding_block(a, f, store)


def _define(a, term, packs):
    for pack, g in ((p, g) for p in packs for g in p["guides"]):
        for t in g["teaching"]:
            if t["term"] == term:
                a.line(T("Meaning of "), ("module", t["term"]),
                       T(f" (guide {g['id']}, pack {pack['id']} {pack['version']}):"))
                a.line(T("  "), ("module", t["meaning"]))
                return


def _addon_fit(a, ev_ids, case, found, packs, addons):
    """Which add-on fits each evidence item: by content (run.py analyze's choice) and by the rule table."""
    from ..cli import choose_addon
    evidence = case.evidence.all()
    if not evidence:
        a.line(T("This case has no evidence yet. Add a data source first; then ask again."))
        return []
    known = {e["id"] for e in evidence}
    for eid in ev_ids:
        if eid not in known:
            a.line(T(f"There is no evidence {eid} in this case."))
    targets = [e for e in evidence if not ev_ids or e["id"] in ev_ids]
    guides = [g for p in packs for g in p["guides"]]
    m = rules.match_case(found, evidence, guides, addons)
    finding_ev = {f.id: f.evidence_id for f in found}
    actions = []
    for e in targets:
        eid = e["id"]
        try:
            aid, kind = choose_addon(case, eid)
        except (OSError, ValueError):
            aid, kind = None, None
        name = str(e.get("path", "")).replace("\\", "/").rsplit("/", 1)[-1]
        a.line(T(f"{eid} "), ("evidence", name), T(": content type " + (kind or "none of the kinds the rule table knows by their first bytes (picture, disk "
                                                            "or volume image, network recording)")
                                                    + (f"; run.py analyze without --addon chooses {aid}." if aid else ".")))
        if aid:
            actions.append({"addon": aid, "evidence_id": eid, "via": "content", "status": addons.get(aid, {}).get("status")})
        for s in m["suggestions"]:
            target = s.get("evidence_id") or finding_ev.get(s.get("finding_id"))
            if target != eid:
                continue
            a.line(T("  Suggested by the rule table: "), ("module", s["name"]),
                   T(f" (add-on {s['addon']}); reason: {s['condition'][0]} "), ("module", s["condition"][1]),
                   T(f" ({s['via']}); status: " + rules.STATUS_TEXT.get(s["status"], "unknown") + "."))
            if s.get("finding_id"):
                a.use(s["finding_id"])
            if not any(x["addon"] == s["addon"] and x["evidence_id"] == eid for x in actions):
                actions.append({"addon": s["addon"], "evidence_id": eid, "via": s["via"], "status": s["status"]})
        ran = sorted({f.source for f in found if f.evidence_id == eid and f.source in addons})
        a.line(T("  Already run on it: " + (", ".join(ran) if ran else "nothing yet") + "."))
    a.line(T("Choices (text only; asking never runs, installs or changes anything): " + rules.CHOICES))
    return actions


def _unknown(a, terms):
    a.line(T(UNKNOWN))
    a.line(T("I can answer these questions about this case:"))
    a.line(T("- What should I do next?"))
    a.line(T("- Why is finding F0001 (or the attention level) what it is?"))
    a.line(T("- What was not checked?"))
    a.line(T("- Which add-on fits this file (or E002)?"))
    if terms:
        a.line(T("- What does a word mean? Words from the guides: "), ("module", ", ".join(sorted(terms))))


def build_answer(case, question, root=None) -> dict:
    """The answer to a question about a case. Reads only (no custody entry; see ask())."""
    root = case.root if root is None else root
    a = _Answer()
    a.line(T(f"Case {case.case_id}: answer from the rule table and the guides (no AI)."))
    ok, message, _ = case.custody.verify()
    if not ok:
        a.line(T("Note: the custody log of this case is NOT intact: "), ("evidence", message),
               T(". Findings may have been changed after they were written."))
    try:
        packs, broken = load_all(root)
        for exc in broken:
            a.line(T("Note: one guide pack could not be read and is left out: "), ("module", str(exc)))
    except GuideError as exc:
        packs = []
        a.line(T("Note: the guide pack could not be read, so no guide is used: "), ("module", str(exc)))
    found, problems = case.findings.read()
    if problems:
        a.line(T(f"Note: {len(problems)} line(s) of the findings file could not be read and are left out."))
    terms = {t["term"] for p in packs for g in p["guides"] for t in g["teaching"]}
    intent, detail = detect(question, terms)
    guides_used, suggestions = [], []
    if intent == "next_steps":
        m = _next_steps(a, found, case.findings, case.evidence.all(), packs, rules.load_addons(root))
        guides_used, suggestions = m["guides"], m["suggestions"]
    elif intent == "why":
        _why(a, detail, found, case.findings)
    elif intent == "not_checked":
        _not_checked(a, found, case.findings)
    elif intent == "define":
        _define(a, detail, packs)
    elif intent == "addon_fit":
        suggestions = _addon_fit(a, detail, case, found, packs, rules.load_addons(root))
    else:
        _unknown(a, terms)
    a.line(T("Finding ids used: " + (", ".join(a.ids) if a.ids else "none")))
    text = "\n".join(safe_parts(line) for line in a.lines)
    return {"intent": intent, "lines": a.lines, "text": text, "finding_ids": list(a.ids),
            "guides": guides_used, "suggestions": suggestions,
            "answer_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}


def ask(case, question, root=None) -> dict:
    """Answer and log: one "ask_answered" custody entry with only the intent, the finding ids and the answer hash.
    If the entry cannot be written (disk full, lock timeout), the answer is still returned with logged False."""
    answer = build_answer(case, question, root)
    try:
        answer["entry"] = case.custody.record("ask_answered", {"intent": answer["intent"],
                                                               "finding_ids": answer["finding_ids"],
                                                               "answer_sha256": answer["answer_sha256"]})
        answer["logged"] = True
    except OSError as exc:
        answer["logged"], answer["log_error"] = False, str(exc)
    return answer
