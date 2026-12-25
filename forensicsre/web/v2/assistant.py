"""GUI v2 step 7: the Assistant panel (the chat helper beside the workbench).

* Rule-made answers: helper/chat.ask(), the function run.py ask calls. Same text, same "ask_answered" custody entry
  (intent, finding ids, SHA-256 of the answer). The panel shows that text line by line, the finding ids used (links
  to the findings), the guides that matched, and the suggestions as links to Choose analyses with that add-on ticked.
  Asking never runs, installs or changes anything.
* Context: the row selected in the workbench. A finding adds its id to the question, any other row of an evidence
  item adds the evidence id (when the question names none). The ids added are shown with the answer, and the same
  question gives the same answer with run.py ask --case ID -- "question F0002".
* Local AI (EXPERIMENTAL, off by default): run.py ask --ai-chat as a job, so a model that needs minutes is waited for,
  with Cancel. Before the job: the settings of ai_config.json and a short connection test of its address
  (127.0.0.1 only). When AI is off or LM Studio is not running, the panel says so and nothing is sent or written.
  The AI's answer is checked by words, not by meaning: it can cite a real finding and still describe it wrongly.
"""
from __future__ import annotations

import re
import socket
from pathlib import Path
from urllib.parse import quote, urlencode

from ...core.codes import code_text
from ..gui import Refused
from ..gui_case import RUNNABLE
from . import batch as batches
from . import route
from .layout import as_json
from .start import field, open_case

CASE = r"c/([A-Za-z0-9][A-Za-z0-9_-]{1,63})"
MAX_Q = 2000
QUICK = {"next": "What should I do next?", "explain": "Explain this finding", "notchecked": "What was not checked?",
         "fit": "Which add-on fits this file?"}
ROW_FINDING = re.compile(r"f:(F[0-9]{4,6})")
ROW_EVIDENCE = re.compile(r"[a-z]{1,8}:(E[0-9]{3,6})(?![0-9])")
WARNING = ("EXPERIMENTAL. The answer is written by a local AI model and can have a wrong meaning even when it names "
           "real findings: check every sentence against the findings it cites. The rule-made answer follows it.")
SLOW = 150          # seconds: the model on the owner's PC needed 75 to 126 s


def _addon_names(root) -> dict:
    from ...core import addons as addons_mod
    return {a["id"]: a.get("name", a["id"]) for a in addons_mod.list_addons(root) if "error" not in a}


def selection(case, row) -> tuple:
    """(finding id, evidence id) from the selected row id; refused when it names something the case does not have."""
    row = row or ""
    if not row:
        return None, None
    if len(row) > 300:
        raise Refused("The selection is too long. Nothing was asked.")
    found, _ = case.findings.read()
    m = ROW_FINDING.fullmatch(row)
    if m:
        f = next((f for f in found if f.id == m.group(1)), None)
        if f is None:
            raise Refused(f"There is no finding {m.group(1)} in this case. Nothing was asked.")
        return f.id, None
    if row.startswith("f:"):
        raise Refused("This selection is not a finding id. Nothing was asked.")
    m = ROW_EVIDENCE.match(row)
    if m:
        if m.group(1) not in {e["id"] for e in case.evidence.all()}:
            raise Refused(f"There is no evidence {m.group(1)} in this case. Nothing was asked.")
        return None, m.group(1)
    return None, None


def question(ctx, case):
    """(the question as asked, the ids added from the selection)."""
    quick = field(ctx, "quick")
    if quick and quick not in QUICK:
        raise Refused("Unknown question button. Nothing was asked.")
    q = QUICK.get(quick) or field(ctx, "q").strip()
    if not q:
        raise Refused("Type a question or choose one of the questions. Nothing was asked.")
    if len(q) > MAX_Q:
        raise Refused(f"A question may have at most {MAX_Q} characters. Nothing was asked.")
    fid, eid = selection(case, field(ctx, "context"))
    if quick == "explain" and not fid:
        raise Refused("Select a finding in the table first; then ask to explain it. Nothing was asked.")
    added = []
    if fid and not re.search(r"(?i)(?<![a-z0-9])F[0-9]{4,6}(?![0-9])", q):
        added.append(fid)
    if eid and not re.search(r"(?i)(?<![a-z0-9])E[0-9]{3,6}(?![0-9])", q):
        added.append(eid)
    return (q + " " + " ".join(added) if added else q), added


def _finding_link(ctx, case, f) -> dict:
    href = ctx.url(f"v2/c/{case.case_id}/") + "?" + urlencode({"node": "findings", "row": f"f:{f.id}", "tab": "finding"})
    return {"id": f.id, "severity": f.severity, "title": code_text(f.title if isinstance(f.title, str) else ""),
            "href": href}


def actions(ctx, case, suggestions) -> list:
    """Suggestions (rule table, or by content) as links to Choose analyses with that add-on ticked."""
    names = _addon_names(ctx.gui.root)
    found, _ = case.findings.read()
    finding_ev = {f.id: f.evidence_id for f in found}
    evidence = [e["id"] for e in case.evidence.all()]
    out = []
    for s in suggestions:
        aid = s.get("addon")
        eid = s.get("evidence_id") or finding_ev.get(s.get("finding_id"))
        targets = [eid] if eid in evidence else evidence
        name = names.get(aid, aid)
        key = (aid, tuple(targets))
        if any(o["_key"] == key for o in out):
            continue
        if aid in RUNNABLE and targets:
            tick = ",".join(f"{e}:{aid}" for e in targets)
            out.append({"_key": key, "addon": aid, "evidence": targets, "runnable": True,
                        "label": f"Run {name} on {', '.join(targets)}",
                        "href": ctx.url(f"v2/c/{case.case_id}/analyses") + "?tick=" + quote(tick, safe=",")})
        else:
            out.append({"_key": key, "addon": aid, "evidence": targets, "runnable": False, "href": None,
                        "label": f"{name}: not built yet, so it cannot run" if aid not in RUNNABLE else f"{name}: no evidence"})
    for o in out:
        del o["_key"]
    return out


@route("POST", CASE + r"/assist/ask")
def ask(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    from ...helper import chat
    asked, added = question(ctx, case)
    answer = chat.ask(case, asked, root=ctx.gui.root)
    found, _ = case.findings.read()
    by_id = {f.id: f for f in found}
    entry = answer.get("entry") or {}
    return as_json({
        "intent": answer["intent"], "asked_with": added, "lines": answer["text"].split("\n"),
        "finding_ids": answer["finding_ids"],
        "findings": [_finding_link(ctx, case, by_id[i]) for i in answer["finding_ids"] if i in by_id],
        "guides": [{"id": h["id"], "title": code_text(h["guide"].get("title", ""))} for h in answer.get("guides") or []],
        "actions": actions(ctx, case, answer.get("suggestions") or []),
        "logged": answer.get("logged", False), "custody_seq": entry.get("seq"), "answer_sha256": answer["answer_sha256"],
        "command": f'run.py ask --case {case.case_id} -- "<your question{" " + " ".join(added) if added else ""}>"'})


# ------------------------------------------------------------------------------------------------------- local AI
def ai_status(root) -> dict:
    """Is the local AI usable now? Reads ai_config.json and tries one TCP connection to its address (nothing sent)."""
    from ...helper.ai import AIUnavailable, load_config
    try:
        cfg = load_config(root)
    except AIUnavailable as exc:
        return {"ready": False, "reason": f"{exc}. To turn it on: copy ai_config.example.json to ai_config.json in "
                                          "the project folder, set enabled to true and the model name of LM Studio."}
    if cfg["host"] != "127.0.0.1" or not cfg["base_url"].startswith("http://"):
        return {"ready": False, "reason": "The AI chat only uses http://127.0.0.1 (this computer); change base_url in "
                                          "ai_config.json. Nothing was sent."}
    try:
        socket.create_connection((cfg["host"], cfg["port"]), timeout=1.5).close()
    except OSError:
        return {"ready": False, "reason": f"LM Studio is not running: nothing answers on {cfg['host']}:{cfg['port']}. "
                                          "Start LM Studio's local server with the model loaded, then try again. "
                                          "Nothing was sent."}
    t = cfg["timeout_seconds"]
    warn = (f"timeout_seconds in ai_config.json is {t:g}; the model on this PC needed 75 to 126 s, so set it to 180 "
            "or more (at most 300), or the answer will not arrive in time." if t < SLOW else "")
    return {"ready": True, "model": cfg["model"], "timeout": t, "warning": warn, "reason": ""}


@route("GET", CASE + r"/api/assist/ai")
def api_ai(ctx, m):
    if open_case(ctx, m.group(1)) is None:
        return None
    return as_json(dict(ai_status(ctx.gui.root), label=WARNING))


@route("POST", CASE + r"/assist/ai")
def ask_ai(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    asked, added = question(ctx, case)
    st = ai_status(ctx.gui.root)
    if not st["ready"]:
        raise Refused(st["reason"])
    argv = ["ask", "--case", case.case_id, "--ai-chat", "--", asked]
    shown = ["ask", "--case", case.case_id, "--ai-chat", "--", "<your question>"]
    b = batches.start(ctx.gui, f"AI question (EXPERIMENTAL) in {case.case_id}", case.case_id,
                      [("run.py ask --ai-chat", argv, shown)])
    if not hasattr(ctx.gui, "v2_ai"):
        ctx.gui.v2_ai = {}
    ctx.gui.v2_ai[b.id] = {"case": case.case_id, "seq": len(case.custody.lines())}
    return as_json({"batch": b.id, "asked_with": added, "model": st["model"], "timeout": st["timeout"],
                    "warning": st["warning"]})


@route("GET", CASE + r"/api/assist/ai/(B[0-9]{4,6})")
def api_ai_job(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    info = getattr(ctx.gui, "v2_ai", {}).get(m.group(2))
    b = batches.get(ctx.gui, m.group(2))
    if info is None or b is None or info["case"] != case.case_id:
        return as_json({"error": "No such AI question in this GUI session (questions are kept in memory)."}, 404)
    job = ctx.gui.jobs.get(b.jobs[0]) if b.jobs else None
    out = {"status": b.status, "finished": b.finished, "seconds": round(job.seconds(), 1) if job else 0,
           "output": job.output()[-20000:] if job else "", "finding_ids": [], "result": "", "note": ""}
    if b.finished:
        for line in case.custody.lines()[info["seq"]:]:
            e = line.get("entry") if isinstance(line, dict) else None
            if isinstance(e, dict) and e.get("action") == "ai_chat_answer":
                d = e.get("detail") or {}
                out["finding_ids"], out["result"] = list(d.get("finding_ids") or []), str(d.get("result") or "")
    if b.status == "cancelled":
        out["note"] = ("Cancelled: the answer is not shown. A question already sent cannot be taken back; when the "
                       "model answers, its answer is still written to the custody log (ai_chat_answer).")
    return as_json(out)
