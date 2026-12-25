"""Pages and actions of the GUI (web/gui.py). Pages read the case; actions start run.py's own function as a job.

handle() returns ("page", status, bytes), ("redirect", url), ("file", bytes, type, filename, csp) or None (404).
Every case page and action is looked up in the registries PAGES and ACTIONS; the later GUI steps add theirs from
their own modules (gui_case, gui_programs, gui_vuln, gui_artifacts) through register().
"""
from __future__ import annotations

import html as _html
import re
from pathlib import Path

from ..core import coverage
from ..core.case import CASE_ID_RE
from .gui import (CASE_PAGES, NOT_IN_GUI, SEVERITIES, Ctx, Refused, attr, check_evidence_path, esc, link, page, table,
                  work_file)

PAGES = {}           # case page name -> function(ctx) -> ("page", status, bytes) or None
ACTIONS = {}         # case action name -> function(ctx, fields) -> result
BUILT = {"": "Overview", "evidence": "Evidence", "custody": "Custody log"}


def register(pages=None, actions=None, built=None):
    PAGES.update(pages or {})
    ACTIONS.update(actions or {})
    BUILT.update(built or {})


def ok(ctx, title, body, current=None, refresh=None, limits=None):
    return ("page", 200, page(ctx, title, body, current=current, refresh=refresh, limits=limits))


def field(fields, name, default="") -> str:
    vals = fields.get(name) if fields else None
    return vals[0] if vals else default


def ticked(fields, name) -> bool:
    return field(fields, name) in ("on", "yes", "1")


# --------------------------------------------------------------------------------------------------------- dispatch
def handle(gui, name, groups, session, query, fields, method):
    _load_steps()
    ctx = Ctx(gui, session, query=query)
    if name == "v2":
        from . import v2
        return v2.handle(gui, groups[0] or "", session, query, fields, method)
    if name == "home":
        return home(ctx)
    if name == "board":
        return board(ctx)
    if name == "jobs":
        return jobs_page(ctx)
    if name == "job":
        return job_page(ctx, groups[0])
    if name == "theme":
        t = field(fields, "theme")
        session["theme"] = t if t in ("auto", "light", "dark") else "auto"
        return ("redirect", ctx.url())
    if name == "new_case":
        return new_case(ctx, fields)
    if name == "cancel":
        gui.jobs.cancel(groups[0])
        return ("redirect", ctx.url(f"jobs/{groups[0]}"))
    case = gui.case(groups[0])
    if case is None:
        return None
    ctx.case = case
    if name == "case":
        return overview(ctx)
    if name == "case_page":
        fn = PAGES.get(groups[1])
        if fn is None:
            label = dict(CASE_PAGES).get(groups[1])
            if label is None:
                return None
            return ok(ctx, label, ["<p>Not in the GUI yet. Use run.py for this part; see the home page.</p>"], current=groups[1])
        return fn(ctx)
    if name == "finding":
        fn = PAGES.get("finding")
        return fn(ctx, groups[1]) if fn else None
    if name == "file":
        return download(ctx, groups[1], groups[2])
    if name == "report_file":
        fn = PAGES.get("report_file")
        return fn(ctx, groups[1], groups[2]) if fn else None
    if name == "case_action":
        fn = ACTIONS.get(groups[1])
        if fn is None:
            return None
        return fn(ctx, fields)
    return None


_loaded = False


def _load_steps():
    """The modules of the later GUI steps register their pages (import errors are not hidden)."""
    global _loaded
    if _loaded:
        return
    _loaded = True
    import importlib
    for mod in ("gui_case", "gui_programs", "gui_vuln", "gui_artifacts", "gui_more", "gui_evidence"):
        try:
            importlib.import_module(f"forensicsre.web.{mod}")
        except ModuleNotFoundError as exc:
            if exc.name != f"forensicsre.web.{mod}":
                raise


# ------------------------------------------------------------------------------------------------------------ home
def home(ctx):
    gui = ctx.gui
    names = gui.case_names()
    body = [f'<p><a href="{ctx.url("v2/")}">Open the new workbench (GUI v2)</a>: three panes, data source wizard, '
            'the same run.py functions.</p>', "<h2>Cases</h2>"]
    if names:
        rows = []
        for n in names:
            c = gui.case(n)
            meta = c.meta if c else {}
            rows.append([link(ctx.url(f"c/{n}/"), n), esc(meta.get("title") or "-"), esc(meta.get("examiner") or "-"),
                         esc(meta.get("created") or "-")])
        body.append(table(["Case", "Title", "Examiner", "Created"], rows, raw_cols=(0, 1, 2, 3)))
    else:
        body.append("<p>No cases yet.</p>")
    body += ["<h2>New case</h2>",
             ctx.post(ctx.url("cases/new"),
                      '<p><label>Case id (letters, numbers, - and _): <input type="text" name="case_id" required '
                      'maxlength="64" pattern="[A-Za-z0-9][A-Za-z0-9_-]{1,63}"></label></p>'
                      '<p><label>Examiner: <input type="text" name="examiner" required maxlength="200"></label></p>'
                      '<p><label>Title: <input type="text" name="title" maxlength="300"></label></p>'
                      f'<p><label><input type="checkbox" name="authorized" value="on"> {esc(_auth_statement())}</label></p>',
                      "Create case (run.py init)", cls="block"),
             "<h2>Pages of every case</h2>", "<ul>"]
    for rest, label in CASE_PAGES:
        state = "in the GUI" if rest in BUILT else "not in the GUI yet (use run.py)"
        body.append(f"<li>{_html.escape(label)}: {state}</li>")
    body += ["</ul>", "<h2>Not in the GUI (command line only)</h2>", "<ul>"]
    body += [f"<li>{_html.escape(a)}: {_html.escape(b)}</li>" for a, b in NOT_IN_GUI]
    body.append("</ul>")
    return ok(ctx, "Home and cases", body,
              limits="Lists the case folders under cases/ of this project. A case whose case.json cannot be read is "
                     "shown without its title. Creating a case needs the authorization tick, as run.py init does.")


def _auth_statement():
    from ..core.case import AUTH_STATEMENT
    return AUTH_STATEMENT


def new_case(ctx, fields):
    case_id, examiner, title = field(fields, "case_id").strip(), field(fields, "examiner").strip(), field(fields, "title").strip()
    if not CASE_ID_RE.fullmatch(case_id):
        raise Refused("The case id may use letters, numbers, - and _ (2 to 64 characters).")
    if not examiner:
        raise Refused("Give the examiner's name.")
    if not ticked(fields, "authorized"):
        raise Refused("Authorization first: tick the box to confirm that you are authorized. Nothing was created.")
    if case_id in ctx.gui.case_names():
        raise Refused(f"A case {case_id} exists already. A case name is used once only.")
    return ctx.gui.start_job(ctx, f"Create case {case_id}",
                             ["init", "--case-id", case_id, f"--examiner={examiner}", f"--title={title}", "--authorized"],
                             case_id)


def board(ctx):
    rows = coverage.build_board(ctx.gui.root)
    order = ["Core", "Add-on", "Slot", "Pack"]
    rows = sorted(rows, key=lambda r: (order.index(r["kind"]), coverage.ORDER.get(r["status"], 9), r["name"]))
    counts = coverage.summary(rows)
    body = [f"<p>Totals: {esc(', '.join(f'{coverage.LABEL[k]} {counts[k]}' for k in coverage.ORDER))}</p>",
            table(["Kind", "Name", "Status", "Where", "Note"],
                  [[r["kind"], r["name"], coverage.LABEL.get(r["status"], r["status"]), r["where"], r["note"]] for r in rows])]
    return ok(ctx, "Coverage Board", body,
              limits="The same rows as run.py board, read from the add-on manifests, slots and installed packs. "
                     "\"Partial\" means some of the feature is built; the limits of each part are in docs/GAPS.md.")


# ------------------------------------------------------------------------------------------------------------ jobs
def jobs_page(ctx):
    items = sorted(ctx.gui.jobs.items.values(), key=lambda j: j.id, reverse=True)
    rows = [[link(ctx.url(f"jobs/{j.id}"), j.id), esc(j.label), esc(j.case_id or "-"), esc(j.status),
             esc(f"{j.seconds():.1f} s")] for j in items]
    body = [table(["Job", "What", "Case", "Status", "Time"], rows, raw_cols=(0, 1, 2, 3, 4)) if rows
            else "<p>No jobs yet in this GUI session.</p>"]
    return ok(ctx, "Jobs", body, refresh=3 if any(not j.finished for j in items) else None,
              limits="Jobs of this GUI session only (kept in memory, the newest 60). The case's custody log is the "
                     "lasting record of what was run.")


def job_page(ctx, job_id):
    job = ctx.gui.jobs.get(job_id)
    if job is None:
        return None
    state = {"queued": "waiting", "running": "running", "done": "finished", "failed": "finished with a problem",
             "cancelled": "cancelled"}[job.status]
    body = [f"<p>What: {esc(job.label)}</p>",
            f"<p>Status: <strong>{esc(state)}</strong>" + (f" (exit code {job.exit_code})" if job.exit_code is not None else "")
            + f", {job.seconds():.1f} s</p>",
            f"<p>The same on the command line: <code>{esc(job.command_line())}</code></p>"]
    if not job.finished:
        body.append("<p>This page reloads every 2 seconds. The lines below are what the command printed so far.</p>")
        body.append(ctx.post(ctx.url(f"jobs/{job.id}/cancel"), "", "Cancel this job"))
        body.append("<p class=\"limits\">Cancel stops the job at its next printed line. An analysis prints at its end "
                    "and usually finishes; scans print often. Steps finished before stay in the case and its custody "
                    "log (nothing is deleted).</p>")
        if job.cancel_requested:
            body.append("<p><strong>Cancel was asked for.</strong></p>")
    out = job.output()
    body.append(f"<pre>{esc(out or '(nothing printed yet)', single_line=False)}</pre>")
    if job.dropped:
        body.append(f"<p>{job.dropped} more characters were printed and not kept here.</p>")
    if job.finished and job.case_id and ctx.gui.case(job.case_id):
        body.append(f"<p>{link(ctx.url(f'c/{job.case_id}/'), f'Open case {job.case_id}')}</p>")
    return ok(ctx, f"Job {job.id}", body, refresh=None if job.finished else 2,
              limits="Shows the printed lines of one command. The case's work files and custody log are the record.")


# ------------------------------------------------------------------------------------------------------- one case
def overview(ctx):
    c = ctx.case
    ev = c.evidence.all()
    found, problems = c.findings.read()
    counts = {s: sum(1 for f in found if f.severity == s) for s in SEVERITIES}
    body = ["<h2>Case</h2>",
            table(["Field", "Value"], [["Case id", c.case_id], ["Title", c.meta.get("title") or "-"],
                                       ["Examiner", c.meta.get("examiner") or "-"], ["Created", c.meta.get("created") or "-"],
                                       ["Authorization", "confirmed and logged" if (c.meta.get("authorization") or {}).get("confirmed") else "not recorded"]]),
            "<h2>Evidence</h2>",
            table(["Id", "Size (bytes)", "SHA-256", "Path"], [[e["id"], e["size"], e["sha256"], e["path"]] for e in ev])
            if ev else "<p>No evidence yet.</p>",
            "<h2>Findings</h2>",
            f"<p>{len(found)} findings: " + ", ".join(f"{s} {n}" for s, n in counts.items()) + "</p>"]
    if problems:
        body.append(f"<p class=\"bad\">{len(problems)} line(s) of the findings file could not be read and are left out.</p>")
    mine = [j for j in ctx.gui.jobs.items.values() if j.case_id == c.case_id]
    if mine:
        body += ["<h2>Jobs in this GUI session</h2>",
                 table(["Job", "What", "Status"], [[link(ctx.url(f"jobs/{j.id}"), j.id), esc(j.label), esc(j.status)]
                                                   for j in sorted(mine, key=lambda j: j.id, reverse=True)], raw_cols=(0, 1, 2))]
    return ok(ctx, f"Case {c.case_id}", body, current="",
              limits="An overview read from case.json, evidence.json and findings.jsonl. Open a page on the left for details.")


def _extracted(case) -> list:
    """Files that analyses saved in the work folder, with the original path when the work file names it."""
    import json
    work = case.dir / "work"
    out, names = [], {}
    if not work.is_dir():
        return out
    for j in sorted(work.glob("E*-disk-*.json")):
        try:
            data = json.loads(j.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for key in ("fat_volumes", "ntfs_volumes", "ext_volumes"):
            for v in data.get(key) or []:
                for e in v.get("extracted") or []:
                    if isinstance(e, dict) and isinstance(e.get("stored_as"), str):
                        names[e["stored_as"].replace("\\", "/")] = e.get("path") or ""
    for sub in sorted(p for p in work.iterdir() if p.is_dir() and not p.is_symlink()):
        for f in sorted(sub.iterdir())[:3000]:
            if f.is_file() and not f.is_symlink():
                rel = f"{sub.name}/{f.name}"
                out.append((rel, names.get(rel, ""), f.stat().st_size))
    for f in sorted(work.glob("*.bin")):
        out.append((f.name, "", f.stat().st_size))
    return out


def evidence_page(ctx):
    c = ctx.case
    ev = c.evidence.all()
    body = []
    if ev:
        body.append(table(["Id", "Size (bytes)", "SHA-256", "MD5", "Added", "Note", "Path"],
                          [[e["id"], e["size"], e["sha256"], e["md5"], e["added"], e.get("note") or "-", e["path"]] for e in ev]))
    else:
        body.append("<p>No evidence yet.</p>")
    body.append(ctx.post(ctx.curl("do/evidence_verify"), "", "Verify all fingerprints (run.py evidence verify)"))
    body += ["<h2>Add evidence by path</h2>",
             ctx.post(ctx.curl("do/evidence_add"),
                      '<p><label>Full path of the file: <input type="text" name="path" required maxlength="1024" size="70"></label></p>'
                      '<p><label>Note: <input type="text" name="note" maxlength="300"></label></p>',
                      "Add (run.py evidence add)", cls="block"),
             "<p class=\"limits\">The file is opened read-only and fingerprinted (SHA-256 and MD5); it is never changed "
             "or copied. Folders, links and devices are refused here.</p>"]
    q = ctx.q("q").strip()
    files = _extracted(c)
    if files:
        shown = [f for f in files if not q or q.lower() in (f[0] + " " + f[1]).lower()]
        body += ["<h2>Add a file that an analysis saved in this case</h2>",
                 f'<form method="get" action="{ctx.curl("evidence")}"><label>Search by name or original path: '
                 f'<input type="text" name="q" value="{attr(q)}"></label><button type="submit">Search</button></form>',
                 f"<p>{len(shown)} of {len(files)} files" + (" (the first 200 are shown)" if len(shown) > 200 else "") + "</p>"]
        rows = []
        for rel, orig, size in shown[:200]:
            rows.append([esc(rel), esc(orig or "-"), esc(size),
                         ctx.post(ctx.curl("do/evidence_add"),
                                  f'<input type="hidden" name="work" value="{attr(rel)}">'
                                  f'<input type="hidden" name="note" value="{attr(("saved by an analysis: " + orig)[:300])}">',
                                  "Add as evidence")])
        body.append(table(["Stored as", "Original path", "Size", "Action"], rows, raw_cols=(0, 1, 2, 3)))
    return ok(ctx, "Evidence", body, current="evidence",
              limits="The evidence register of this case (evidence.json). Fingerprints are re-checked only when you "
                     "press Verify; this page does not read the evidence files.")


def evidence_add(ctx, fields):
    note = field(fields, "note")[:300]
    if field(fields, "work"):
        path = str(work_file(ctx.case, field(fields, "work")))
    else:
        path = check_evidence_path(ctx.gui.root, ctx.case.case_id, field(fields, "path"))
    argv = ["evidence", "add", path, "--case", ctx.case.case_id] + ([f"--note={note}"] if note else [])
    return ctx.gui.start_job(ctx, f"Add evidence {Path(path).name}", argv, ctx.case.case_id)


def verify_argv(what, case_id) -> list:
    """run.py evidence verify or custody verify (both GUIs)."""
    return [what, "verify", "--case", case_id]


def evidence_verify(ctx, fields):
    return ctx.gui.start_job(ctx, "Verify evidence fingerprints", verify_argv("evidence", ctx.case.case_id),
                             ctx.case.case_id)


def custody_page(ctx):
    rows = []
    for row in ctx.case.custody.lines():
        e = row["entry"]
        if e is None:
            rows.append([row["line"], "-", "-", "-", f"could not read: {row['reason']}"])
            continue
        detail = e.get("detail")
        short = ", ".join(f"{k}={v}" for k, v in detail.items() if not isinstance(v, (dict, list)))[:300] \
            if isinstance(detail, dict) else str(detail)[:300]
        rows.append([e.get("seq", "?"), e.get("time", "?"), e.get("actor", "?"), e.get("action", "?"), short])
    body = [ctx.post(ctx.curl("do/custody_verify"), "", "Verify the chain (run.py custody verify)"),
            table(["Seq", "Time", "Actor", "Action", "Detail (short)"], rows)]
    return ok(ctx, "Custody log", body, current="custody",
              limits="The lines of custody.jsonl as run.py custody show reads them, with a short detail. The chain is "
                     "tamper-evident, not tamper-proof: Verify finds changed, removed or reordered lines.")


def custody_verify(ctx, fields):
    return ctx.gui.start_job(ctx, "Verify the custody log", verify_argv("custody", ctx.case.case_id),
                             ctx.case.case_id)


TEXT_TYPES = {".csv": "text/csv; charset=utf-8", ".json": "application/json; charset=utf-8",
              ".txt": "text/plain; charset=utf-8", ".md": "text/plain; charset=utf-8"}


def download(ctx, folder, name):
    """A work or export file as a download (never shown as a page, so nothing in it can run)."""
    from .gui import MAX_DOWNLOAD
    try:
        p = work_file(ctx.case, name, folders=(folder,))
    except Refused:
        return None
    if p.stat().st_size > MAX_DOWNLOAD:
        raise Refused("The file is too large to download here; open it in the case folder.")
    ctype = TEXT_TYPES.get(p.suffix.lower(), "application/octet-stream")
    return ("file", p.read_bytes(), ctype, re.sub(r"[^A-Za-z0-9_.-]", "_", p.name), "default-src 'none'; sandbox")


register(pages={"evidence": evidence_page, "custody": custody_page},
         actions={"evidence_add": evidence_add, "evidence_verify": evidence_verify, "custody_verify": custody_verify})
