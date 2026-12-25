"""GUI v2 step 1: the start screen (New Case, Open Case, recent cases; demo and test cases behind a toggle), the New
Case wizard (name, number, examiner, description, authorization) and the first case screen.

A new case is made by run.py init (cli.run_args through a job), never by writing case.json here."""
from __future__ import annotations

import html as _html
import re
from datetime import datetime, timezone

from ...core.case import AUTH_STATEMENT, CASE_ID_RE
from .. import gui_jobs
from ..gui import Refused, attr, esc
from . import route
from .layout import CSP, as_json, empty, icon, page

# Case ids of demos, rehearsals and tests (hidden until "Show demo and test cases" is ticked).
DEMO_OR_TEST = re.compile(r"(?i)^(demo|test|tests|tour|gui|cli|scen|scenario|tmp|e2e|rehearsal)[-_0-9]")
RECENT = 12
MAX_NAME, MAX_DESC, MAX_EXAMINER = 300, 2000, 200


def field(ctx, name, default="") -> str:
    vals = (ctx.fields or {}).get(name)
    return vals[0] if vals else default


def _count_lines(p) -> int:
    try:
        with open(p, "rb") as fh:
            return sum(1 for line in fh if line.strip())
    except OSError:
        return 0


def case_info(gui, name) -> dict:
    """What the start screen shows of one case (read only). A case that cannot be read keeps its name only."""
    info = {"id": name, "name": "", "examiner": "", "created": "", "description": "", "evidence": 0, "findings": 0,
            "last": 0.0, "demo_or_test": bool(DEMO_OR_TEST.match(name)), "readable": False}
    case = gui.case(name)
    if case is None:
        return info
    m = case.meta
    info.update(name=str(m.get("title") or ""), examiner=str(m.get("examiner") or ""), created=str(m.get("created") or ""),
                description=str(m.get("description") or ""), readable=True)
    try:
        info["evidence"] = len(case.evidence.all())
    except (OSError, ValueError):
        pass
    info["findings"] = _count_lines(case.dir / "findings.jsonl")
    try:
        info["last"] = (case.dir / "custody.jsonl").stat().st_mtime
    except OSError:
        pass
    return info


def cases(gui, show_all=False):
    rows = [case_info(gui, n) for n in gui.case_names()]
    rows.sort(key=lambda r: (-r["last"], r["id"]))
    hidden = sum(1 for r in rows if r["demo_or_test"])
    if not show_all:
        rows = [r for r in rows if not r["demo_or_test"]]
    return rows, hidden


def _when(ts) -> str:
    if not ts:
        return "-"
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


@route("GET", r"")
def start(ctx, m):
    show_all = ctx.q("all") == "1"
    rows, hidden = cases(ctx.gui, show_all)
    v2 = ctx.url("v2/")
    body = ['<h1>Welcome to the workbench</h1>',
            '<p class="muted">Start a case, add data sources, run analyses and read the results in one window. '
            'Every button runs the same code as run.py, on this computer only.</p>',
            '<div class="cards">',
            f'<a class="card action-card" href="{v2}new">'
            f'<span class="big">{icon("plus", size=24)}</span><span><strong>New Case</strong>'
            '<span class="muted">Name, number, examiner, description and your authorization.</span></span></a>',
            f'<a class="card action-card" href="#open">'
            f'<span class="big">{icon("open", size=24)}</span><span><strong>Open Case</strong>'
            '<span class="muted">Every case of this project, with a filter.</span></span></a>',
            f'<a class="card action-card" href="{ctx.url("v2/jobs")}">'
            f'<span class="big">{icon("jobs", size=24)}</span><span><strong>Jobs</strong>'
            '<span class="muted">What is running now and what ran in this session.</span></span></a>',
            '</div>']
    toggle = (f'<label class="toggle"><input type="checkbox" id="show-all"{" checked" if show_all else ""}> '
              f'<a href="{v2}{"" if show_all else "?all=1"}">Show demo and test cases ({hidden} hidden)</a></label>'
              if hidden or show_all else "")
    body.append(f'<div class="row" style="justify-content:space-between"><h2 id="recent">Recent cases</h2>{toggle}</div>')
    if not rows:
        body.append('<div class="card">' + empty(
            "case", "No cases yet", "Click <strong>New Case</strong> to start one" +
            (" (demo and test cases are hidden; tick the box to show them)." if hidden else "."),
            f'<a class="btn primary" href="{v2}new">{icon("plus")} New Case</a>') + "</div>")
    else:
        body.append('<div class="cards">')
        for r in rows[:RECENT]:
            body.append(f'<a class="card action-card" href="{v2}c/{attr(r["id"])}/home">'
                        f'<span class="big">{icon("case", size=22)}</span><span>'
                        f'<strong>{esc(r["name"] or r["id"])}</strong>'
                        f'<span class="mono">{esc(r["id"])}</span><br>'
                        f'<span class="muted">{r["evidence"]} data source{"" if r["evidence"] == 1 else "s"} · '
                        f'{r["findings"]} finding{"" if r["findings"] == 1 else "s"} · {_html.escape(_when(r["last"]))}'
                        '</span></span></a>')
        body.append("</div>")
    body.append('<h2 id="open">Open Case</h2>')
    if rows:
        trs = []
        for r in rows:
            href = f'{v2}c/{attr(r["id"])}/home'
            trs.append(f'<tr data-href="{href}" tabindex="0"><td><a href="{href}">{esc(r["id"])}</a></td>'
                       f'<td>{esc(r["name"] or "-")}</td><td>{esc(r["examiner"] or "-")}</td>'
                       f'<td data-v="{r["evidence"]}">{r["evidence"]}</td><td data-v="{r["findings"]}">{r["findings"]}</td>'
                       f'<td data-v="{r["last"]}">{_html.escape(_when(r["last"]))}</td></tr>')
        body += ['<div class="card">',
                 '<div class="row"><input type="search" id="case-filter" placeholder="Filter cases (o)" '
                 f'aria-label="Filter cases" style="max-width:24em"><span class="muted" id="case-count">{len(rows)} shown</span></div>',
                 '<table class="grid sortable" id="case-table"><thead><tr><th data-sort="text">Number</th>'
                 '<th data-sort="text">Name</th><th data-sort="text">Examiner</th><th data-sort="num">Data sources</th>'
                 '<th data-sort="num">Findings</th><th data-sort="num">Last activity</th></tr></thead><tbody>',
                 *trs, "</tbody></table></div>"]
    else:
        body.append('<p class="muted">Nothing to open yet.</p>')
    body.append('<p class="limits">Lists the case folders under cases/ of this project. Demo and test cases are '
                'recognised by their number only (DEMO-, TEST-, TOUR-, GUI-, CLI-, SCEN-, TMP-, E2E-); last activity is '
                'the time of the custody log file.</p>')
    return page(ctx, "Start", body)


_SCRIPT = {}


@route("GET", r"static/app\.js")
def script(ctx, m):
    """Our own script, read once from web/v2/app.js."""
    if "js" not in _SCRIPT:
        from pathlib import Path
        _SCRIPT["js"] = (Path(__file__).parent / "app.js").read_bytes()
    return ("raw", 200, _SCRIPT["js"], "text/javascript; charset=utf-8", CSP)


@route("GET", r"api/cases")
def api_cases(ctx, m):
    rows, hidden = cases(ctx.gui, ctx.q("all") == "1")
    return as_json({"cases": rows, "hidden": hidden})


@route("GET", r"new")
def wizard(ctx, m):
    v2 = ctx.url("v2/")
    body = ['<h1>New Case</h1>',
            '<ol class="steps" aria-label="Steps"><li class="cur">Step 1: the case</li><li>Step 2: people</li>'
            '<li>Step 3: authorization</li></ol>',
            f'<form class="card wizard" method="post" action="{ctx.url("v2/cases/new")}">', ctx.csrf_field(),
            '<fieldset class="step"><legend>Step 1: the case</legend>',
            '<label class="f" for="nc-name">Case name</label>'
            f'<input type="text" id="nc-name" name="name" required maxlength="{MAX_NAME}" autocomplete="off" '
            'placeholder="For example: Harbour office theft">',
            '<label class="f" for="nc-number">Case number</label>'
            '<input type="text" id="nc-number" name="number" required maxlength="64" pattern="[A-Za-z0-9][A-Za-z0-9_\\-]{1,63}" '
            'autocomplete="off" placeholder="For example: HT-2026-01">'
            '<div class="hint">Letters, numbers, - and _ (2 to 64). It is the case folder name and is used once only.</div>',
            '<div class="row" style="margin-top:14px"><button class="btn primary" data-step="next">Next</button></div></fieldset>',
            '<fieldset class="step"><legend>Step 2: people and description</legend>',
            '<label class="f" for="nc-examiner">Examiner</label>'
            f'<input type="text" id="nc-examiner" name="examiner" required maxlength="{MAX_EXAMINER}" autocomplete="name">',
            '<label class="f" for="nc-desc">Description</label>'
            f'<textarea id="nc-desc" name="description" maxlength="{MAX_DESC}" '
            'placeholder="What the case is about (optional)"></textarea>',
            '<div class="row" style="margin-top:14px"><button class="btn" data-step="back">Back</button>'
            '<button class="btn primary" data-step="next">Next</button></div></fieldset>',
            '<fieldset class="step"><legend>Step 3: authorization</legend>',
            '<label class="check"><input type="checkbox" name="authorized" value="on" required>'
            f'<span>{esc(AUTH_STATEMENT)}<br><span class="hint">Written to the custody log with the time, as run.py init '
            'does. Without it nothing is created.</span></span></label>',
            '<div class="row" style="margin-top:14px"><button class="btn" data-step="back">Back</button>'
            f'<button class="btn primary" type="submit">{icon("plus")} Create case</button>'
            f'<a class="btn" href="{v2}">Cancel</a></div></fieldset>',
            '</form>',
            '<p class="limits">Runs run.py init --case-id NUMBER --examiner ... --title NAME --description ... --authorized. '
            'The case folder is made under cases/ of this project.</p>']
    return page(ctx, "New Case", body)


@route("POST", r"cases/new")
def create(ctx, m):
    name = field(ctx, "name").strip()
    number = field(ctx, "number").strip()
    examiner = field(ctx, "examiner").strip()
    desc = field(ctx, "description").replace("\r\n", "\n").strip()
    if not name or len(name) > MAX_NAME:
        raise Refused(f"Give the case name (1 to {MAX_NAME} characters). Nothing was created.")
    if not CASE_ID_RE.fullmatch(number):
        raise Refused("The case number may use letters, numbers, - and _ (2 to 64 characters). Nothing was created.")
    if not examiner or len(examiner) > MAX_EXAMINER:
        raise Refused("Give the examiner's name. Nothing was created.")
    if len(desc) > MAX_DESC:
        raise Refused(f"The description is longer than {MAX_DESC} characters. Nothing was created.")
    if field(ctx, "authorized") not in ("on", "yes", "1"):
        raise Refused("Authorization first: tick the box to confirm that you are authorized. Nothing was created.")
    if number in ctx.gui.case_names():
        raise Refused(f"A case {number} exists already; a case number is used once only. Nothing was created.")
    argv = ["init", "--case-id", number, f"--examiner={examiner}", f"--title={name}"]
    if desc:
        argv.append(f"--description={desc}")
    argv.append("--authorized")
    try:
        job = ctx.gui.jobs.start(f"Create case {number}", argv, number)
    except gui_jobs.Busy as exc:
        raise Refused(f"Wait until the running job has finished: {exc}. Nothing was created.")
    ctx.gui.jobs.wait(job, 20)
    if job.status == "done":
        return ("redirect", ctx.url(f"v2/c/{number}/home"))
    if job.finished:
        raise Refused(f"run.py init did not create the case: {job.output().strip()[-400:]} Nothing was created.")
    return ("redirect", ctx.url("v2/jobs"))


def open_case(ctx, case_id):
    case = ctx.gui.case(case_id)
    if case is None:
        return None
    ctx.case = case
    return case
