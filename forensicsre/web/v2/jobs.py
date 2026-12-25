"""GUI v2 jobs panel: every job (one run.py command) and batch (several, one after another) of this GUI session,
with progress (bytes while hashing; otherwise the time and the last printed line) and Cancel.

Cancel is cooperative (web/gui_jobs.py): a job stops at its next hashing chunk or printed line. An analysis prints
little until its end, so it may finish before it stops. What finished stays in the case and in its custody log."""
from __future__ import annotations

import re

from ..gui import esc
from . import batch as batches
from . import route
from .layout import as_json, empty, icon, page

OUTPUT_TAIL = 64 * 1024


def last_line(job) -> str:
    text = job.output().rstrip("\n")
    return text.rsplit("\n", 1)[-1][-200:] if text else ""


def job_row(job) -> dict:
    return {"id": job.id, "label": job.label, "status": job.status, "finished": job.finished, "case": job.case_id,
            "seconds": round(job.seconds(), 1), "command": job.command_line(), "exit_code": job.exit_code,
            "progress": getattr(job, "progress", None), "last": last_line(job), "cancel_requested": job.cancel_requested}


def all_jobs(gui) -> list:
    return sorted(gui.jobs.items.values(), key=lambda j: j.id, reverse=True)


@route("GET", r"api/jobs")
def api_jobs(ctx, m):
    return as_json({"jobs": [job_row(j) for j in all_jobs(ctx.gui)],
                    "batches": [b.row(ctx.gui.jobs) for b in batches.all_batches(ctx.gui)]})


@route("GET", r"api/jobs/(J[0-9]{4,6})")
def api_job(ctx, m):
    job = ctx.gui.jobs.get(m.group(1))
    if job is None:
        return as_json({"error": "No such job in this GUI session."}, 404)
    row = job_row(job)
    out = job.output()
    row["output"] = out[-OUTPUT_TAIL:]
    row["output_cut"] = max(0, len(out) - OUTPUT_TAIL) + job.dropped
    return as_json(row)


def progress_html(row) -> str:
    p = row.get("progress")
    if row["finished"]:
        return ""
    if p and p.get("total") and p.get("what") == "recovering":
        return (f'<progress max="{int(p["total"])}" value="{int(p["done"])}" aria-label="recovering"></progress> '
                f'<span class="muted">recovering: {int(p["done"])} of {int(p["total"])} files done</span>')
    if p and p.get("total"):
        pct = min(100, int(p["done"] * 100 / p["total"]))
        return (f'<progress max="100" value="{pct}" aria-label="hashing">{pct}%</progress> '
                f'<span class="muted">hashing {pct}%</span>')
    return f'<progress aria-label="running"></progress> <span class="muted">{row["seconds"]:.0f} s</span>'


@route("GET", r"jobs")
def jobs_page(ctx, m):
    items = all_jobs(ctx.gui)
    bl = batches.all_batches(ctx.gui)
    body = [f'<h1>{icon("jobs", size=22)} Jobs</h1>',
            '<p class="muted">Every button runs one run.py command as a job, one at a time. This page updates itself.</p>']
    bid = ctx.q("batch")
    this = batches.get(ctx.gui, bid) if re.fullmatch(r"B[0-9]{4,6}", bid or "") else None
    if this is not None:
        from .source import batch_card
        body += ["<h2>This batch</h2>", batch_card(ctx, this)]
    body.append('<div id="jobs-live" data-live="jobs">')
    if not items:
        body.append('<div class="card">' + empty("jobs", "No jobs yet", "Jobs appear here when you create a case, add a "
                                                 "data source or start an analysis.") + "</div>")
    else:
        if bl:
            trs = []
            for b in bl:
                r = b.row(ctx.gui.jobs)
                cancel = ("" if b.finished else
                          f'<button class="btn small danger js-cancel-batch" data-batch="{b.id}">{icon("stop")} Cancel all</button>')
                trs.append(f'<tr data-batch="{b.id}"><td class="mono">{b.id}</td><td>{esc(b.label)}</td>'
                           f'<td class="js-state">{esc(b.status)}</td><td><span class="js-count">{r["started"]} of '
                           f'{r["total"]} started</span>{(" · " + esc(b.note)) if b.note else ""}</td>'
                           f'<td class="js-time">{r["seconds"]:.0f} s</td><td>{cancel}</td></tr>')
            body.append('<h2>Batches</h2><div class="card"><table class="grid zebra"><thead><tr><th>Batch</th><th>What</th>'
                        f'<th>State</th><th>Steps</th><th>Time</th><th></th></tr></thead><tbody>{"".join(trs)}</tbody>'
                        '</table></div>')
        trs = []
        for j in items:
            r = job_row(j)
            cancel = ("" if j.finished else
                      f'<button class="btn small danger js-cancel-job" data-job="{j.id}">{icon("stop")} Cancel</button>')
            trs.append(f'<tr data-job="{j.id}"><td><a class="mono" href="{ctx.url("v2/jobs/" + j.id)}">{j.id}</a></td>'
                       f'<td>{esc(j.label)}<br><span class="muted mono js-last">{esc(r["last"])}</span></td>'
                       f'<td class="js-state">{esc(j.status)}</td><td class="js-progress">{progress_html(r)}</td>'
                       f'<td class="js-time">{j.seconds():.1f} s</td><td>{cancel}</td></tr>')
        body.append('<h2>Jobs</h2><div class="card"><table class="grid zebra"><thead><tr><th>Job</th><th>What</th><th>State</th>'
                    f'<th>Progress</th><th>Time</th><th></th></tr></thead><tbody>{"".join(trs)}</tbody></table></div>')
    body.append("</div>")
    body.append('<p class="limits">Progress in bytes is shown while a file is hashed; other steps show the time and the '
                'last printed line. Cancel stops a job at its next step; an analysis may finish first. Jobs are kept in '
                'memory for this GUI session only (the custody log keeps what they did).</p>')
    return page(ctx, "Jobs", body)


@route("GET", r"jobs/(J[0-9]{4,6})")
def job_page(ctx, m):
    job = ctx.gui.jobs.get(m.group(1))
    if job is None:
        return None
    case = ctx.gui.case(job.case_id) if job.case_id else None
    r = job_row(job)
    cancel = ("" if job.finished else
              f'<button class="btn small danger js-cancel-job" data-job="{job.id}">{icon("stop")} Cancel</button>')
    back = (f'<a class="btn" href="{ctx.url("v2/c/" + case.case_id + "/")}">{icon("back")} Back to the case</a>'
            if case else "")
    body = [f'<h1>{icon("jobs", size=22)} Job <span class="mono">{job.id}</span></h1>',
            f'<div class="card" id="job-card" data-job="{job.id}" data-finished="{str(job.finished).lower()}">',
            f'<p><strong>{esc(job.label)}</strong></p>',
            f'<p>Command (the same as typing it): <code>{esc(job.command_line())}</code></p>',
            f'<p>State: <span class="pill js-state">{esc(job.status)}</span> '
            f'<span class="js-progress">{progress_html(r)}</span> {cancel}</p>',
            f'<pre class="card mono" id="job-output" style="max-height:32em;overflow:auto">{esc(job.output()[-OUTPUT_TAIL:], single_line=False)}</pre>',
            f'<p class="row">{back}<a class="btn" href="{ctx.url("v2/jobs")}">All jobs</a></p></div>']
    return page(ctx, f"Job {job.id}", body, case=case)


@route("POST", r"jobs/(J[0-9]{4,6})/cancel")
def cancel_job(ctx, m):
    if ctx.gui.jobs.get(m.group(1)) is None:
        return None
    return as_json({"cancelled": ctx.gui.jobs.cancel(m.group(1))})


@route("POST", r"batches/(B[0-9]{4,6})/cancel")
def cancel_batch(ctx, m):
    if batches.get(ctx.gui, m.group(1)) is None:
        return None
    return as_json({"cancelled": batches.cancel(ctx.gui, m.group(1))})



