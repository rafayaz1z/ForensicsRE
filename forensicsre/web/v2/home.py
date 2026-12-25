"""GUI v2 step 10: the Case overview (c/<case>/home), the page a case opens on.

Read only: counts of findings by severity, by add-on and by data source; the state of the custody log
(CustodyLog.verify); "what to do next" from the same rule table and guides as run.py ask (helper/chat.build_answer,
which writes nothing: this page view is not a question, so no ask_answered entry is made); the recent jobs of this
case in this GUI session; and the buttons that start the usual work. Every button runs the same run.py commands as
before (timeline and report as jobs, the others are links to their pages).
"""
from __future__ import annotations

import html as _html
from collections import Counter
from pathlib import Path

from ...core.codes import code_text
from ..gui import attr, esc
from . import batch as batches
from . import route
from .assistant import actions
from .layout import empty, icon, page, sev_badge, words
from .start import open_case

CASE = r"c/([A-Za-z0-9][A-Za-z0-9_-]{1,63})"
SEVS = ("critical", "high", "medium", "low", "info")
RECENT_JOBS = 8
TIMELINE_ADDONS = ("disk", "pictures", "windows_activity")     # the analyses run.py timeline reads (core/timeline.py)


def timeline_due(case) -> dict:
    """{"due", "reason"}: due when a disk, pictures or Windows Activity analysis finished after the last timeline_built (or there is no
    timeline yet). Read from the custody log only."""
    last_tl, last_an = None, None
    for line in case.custody.lines():
        e = line.get("entry") if isinstance(line, dict) else None
        if not isinstance(e, dict):
            continue
        d = e.get("detail") if isinstance(e.get("detail"), dict) else {}
        if e.get("action") == "timeline_built":
            last_tl = e.get("seq")
        elif e.get("action") == "analysis_finished" and (d.get("addon") or {}).get("id") in TIMELINE_ADDONS:
            last_an = e.get("seq")
    if last_an is None:
        return {"due": False, "reason": "no disk, pictures or Windows Activity analysis yet: the timeline reads only those"}
    if last_tl is None:
        return {"due": True, "reason": "no timeline yet: the disk, pictures or Windows Activity analyses have times to put in order"}
    if last_an > last_tl:
        return {"due": True, "reason": f"the timeline (custody entry #{last_tl}) is older than the last disk, pictures or Windows Activity "
                                       f"analysis (custody entry #{last_an})"}
    return {"due": False, "reason": f"the timeline (custody entry #{last_tl}) includes the last disk, pictures or Windows Activity analysis"}


def timeline_offer(ctx, case) -> str:
    st = timeline_due(case)
    if not st["due"]:
        return ""
    base = ctx.url(f"v2/c/{case.case_id}/")
    return (f'<div class="notice offer">{icon("clock")} <span>Timeline: {esc(st["reason"])}.</span> '
            f'<button class="btn small primary js-act" type="button" data-api="{attr(base)}" data-action="do/timeline">'
            'Make timeline now</button></div>')


@route("GET", CASE + r"/api/timeline")
def api_timeline(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    from .layout import as_json
    return as_json(timeline_due(case))


def buttons(base) -> str:
    return ('<div class="row home-actions">'
            f'<a class="btn primary" href="{base}">{icon("eye")} Open the workbench</a>'
            f'<a class="btn" data-key="a" href="{base}add">{icon("plus")} Add Data Source</a>'
            f'<a class="btn" href="{base}analyses">{icon("play")} Choose analyses</a>'
            f'<button class="btn js-act" type="button" data-api="{attr(base)}" data-action="do/timeline">{icon("clock")} '
            'Make timeline</button>'
            f'<button class="btn js-act" type="button" data-api="{attr(base)}" data-action="do/report">{icon("report")} '
            'Make report</button>'
            f'<a class="btn" href="{base}vuln">{icon("bug")} Vulnerability workspace</a></div>')


@route("GET", CASE + r"/home")
def home(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    from ...helper import chat
    base = ctx.url(f"v2/c/{case.case_id}/")
    meta = case.meta
    found, problems = case.findings.read()
    evidence = case.evidence.all()
    ok, message, n_custody = case.custody.verify()
    body = [f'<div class="row" style="justify-content:space-between;align-items:flex-end">'
            f'<div><p class="muted" style="margin:0">Case overview</p>'
            f'<h1 style="margin:2px 0 4px">{icon("case", size=22)} {esc(meta.get("title") or case.case_id)} '
            f'<span class="muted mono" style="font-size:15px">{esc(case.case_id)}</span></h1>'
            f'<p class="muted" style="margin:0">Examiner {esc(meta.get("examiner") or "-")} · created '
            f'{esc(meta.get("created") or "-")}' + (f' · {esc(meta.get("description"))}' if meta.get("description") else "")
            + '</p></div>'
            + (f'<span class="pill ok">{icon("custody", size=14)} Custody log: intact ({n_custody} entries)</span>' if ok else
               f'<span class="pill bad">{icon("alert", size=14)} Custody log: NOT intact: {esc(message)}</span>')
            + "</div>", buttons(base), timeline_offer(ctx, case)]
    if problems:
        body.append(f'<p class="notice warn">{len(problems)} line(s) of the findings file could not be read and are left '
                    'out of the counts.</p>')
    if not evidence:
        body.append('<div class="card">' + empty("disk", "No data source yet: click Add Data Source",
                                                 "A case starts with a data source: a disk image (raw or E01), a folder, a "
                                                 "file or a network recording. It is fingerprinted and opened read-only.",
                                                 f'<a class="btn primary" href="{base}add">{icon("plus")} Add Data Source</a>')
                    + "</div>")
    # ---- counts by severity
    sev = Counter(f.severity for f in found)
    tiles = "".join(f'<a class="tile sev-{s}" href="{base}?node=findings:{s}" data-sev="{s}" data-count="{sev.get(s, 0)}">'
                    f'<span class="n">{sev.get(s, 0)}</span>{sev_badge(s)}</a>' for s in SEVS)
    body.append(f'<h2>Findings by severity <span class="muted">({len(found)} in all)</span></h2>'
                f'<div class="tiles">{tiles}</div>'
                '<p class="hint">Severities describe the signs that matched, not proof of anything; "no findings" never '
                'means nothing is there.</p>')
    # ---- by add-on and by data source
    by_addon = Counter(f.source for f in found)
    rows_a = "".join(f'<tr data-addon="{attr(a)}" data-count="{n}"><td class="mono">{esc(a)}</td><td class="num">{n}</td></tr>'
                     for a, n in sorted(by_addon.items(), key=lambda x: (-x[1], x[0])))
    ran = {}
    for f in found:
        ran.setdefault(f.evidence_id, set()).add(f.source)
    rows_e = []
    for e in evidence:
        n = sum(1 for f in found if f.evidence_id == e["id"])
        rows_e.append(f'<tr data-evidence="{attr(e["id"])}" data-count="{n}"><td class="mono">'
                      f'<a href="{base}?node=sources&amp;row=ev:{attr(e["id"])}&amp;tab=meta">{esc(e["id"])}</a></td>'
                      f'<td>{esc(code_text(Path(e["path"]).name))}</td><td class="num">{esc(e.get("size"))}</td>'
                      f'<td class="mono" title="{attr(e.get("sha256") or "")}">{esc((e.get("sha256") or "")[:16])}...</td>'
                      f'<td class="words">{words(", ".join(sorted(ran.get(e["id"], set()))) or "nothing yet")}</td><td class="num">{n}</td></tr>')
    body.append('<div class="cards two">'
                f'<div class="card"><h2 style="margin-top:0">By add-on</h2>'
                + (f'<table class="grid zebra"><thead><tr><th>Add-on</th><th class="num">Findings</th></tr></thead>'
                   f'<tbody>{rows_a}</tbody></table>' if rows_a else '<p class="muted">No findings yet.</p>') + '</div>'
                f'<div class="card"><h2 style="margin-top:0">By data source</h2>'
                + ('<table class="grid zebra"><thead><tr><th>Id</th><th>Name</th><th class="num">Size</th><th>SHA-256</th>'
                   f'<th>Analyses run</th><th class="num">Findings</th></tr></thead><tbody>{"".join(rows_e)}</tbody></table>'
                   if rows_e else '<p class="muted">No data source yet.</p>') + '</div></div>')
    # ---- what to do next (the assistant's rules, read only)
    ans = chat.build_answer(case, "What should I do next?", ctx.gui.root)
    acts = actions(ctx, case, ans.get("suggestions") or [])
    links = "".join(f'<a class="btn small primary" href="{attr(a["href"])}">{esc(a["label"])}</a>' if a["runnable"] else
                    f'<span class="pill">{esc(a["label"])}</span>' for a in acts)
    for e in evidence:                          # data sources with no analysis yet: by content, as run.py analyze
        if not ran.get(e["id"]):
            from ... import cli
            try:
                aid, _ = cli.choose_addon(case, e["id"])
            except (OSError, ValueError):
                continue
            more = actions(ctx, case, [{"addon": aid, "evidence_id": e["id"]}])
            for a in more:
                if a["label"] not in links:
                    links += f'<a class="btn small primary" href="{attr(a["href"])}">{esc(a["label"])}</a>'
    body.append('<div class="card"><h2 style="margin-top:0">' + icon("chat") + ' What to do next</h2>'
                f'<pre class="wrap">{esc(chr(10).join(ans["text"].split(chr(10))[1:]), single_line=False)}</pre>'
                + (f'<div class="chips">{links}</div>' if links else "")
                + '<p class="hint">From the rule table and the guides, the same as run.py ask "What should I do next?". '
                  'Shown here only: it is not written to the custody log (ask in the Assistant to log a question). '
                  'Nothing runs until you press Start on Choose analyses.</p></div>')
    # ---- recent jobs of this case
    jobs = [j for j in sorted(ctx.gui.jobs.items.values(), key=lambda j: j.id, reverse=True) if j.case_id == case.case_id]
    bs = [b for b in batches.all_batches(ctx.gui) if b.case_id == case.case_id]
    rows_j = []
    for b in bs[:RECENT_JOBS]:
        rows_j.append(f'<tr><td class="mono"><a href="{ctx.url("v2/jobs?batch=" + b.id)}">{esc(b.id)}</a></td>'
                      f'<td>{esc(b.label)}</td><td><span class="pill">{esc(b.status)}</span></td>'
                      f'<td>{esc(", ".join(b.jobs) or "-")}</td></tr>')
    in_batch = {j for b in bs for j in b.jobs}
    for j in [j for j in jobs if j.id not in in_batch][:RECENT_JOBS]:
        rows_j.append(f'<tr><td class="mono"><a href="{ctx.url("v2/jobs/" + j.id)}">{esc(j.id)}</a></td>'
                      f'<td>{esc(j.label)}</td><td><span class="pill">{esc(j.status)}</span></td><td>-</td></tr>')
    body.append('<div class="card"><h2 style="margin-top:0">' + icon("jobs") + ' Recent jobs</h2>'
                + ('<table class="grid zebra"><thead><tr><th>Id</th><th>What</th><th>State</th><th>Jobs</th></tr></thead>'
                   f'<tbody>{"".join(rows_j)}</tbody></table>' if rows_j else
                   '<p class="muted">No jobs for this case in this GUI session (jobs are kept in memory while the GUI '
                   'runs; their results stay in the case).</p>')
                + f'<p><a href="{ctx.url("v2/jobs")}">All jobs</a></p></div>')
    body.append(f'<p class="limits">{_html.escape("Counts are read from findings.jsonl and evidence.json now; the custody log was checked link by link when this page was made.")}</p>')
    return page(ctx, f"{meta.get('title') or case.case_id}: overview", body, case=case)
