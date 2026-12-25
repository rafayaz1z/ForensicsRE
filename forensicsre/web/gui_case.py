"""GUI step 2 (branch gui-02): Analyze (with the rule table's suggestion), Findings (filters, details, manual finding,
CSV export), Reports (make, list, download with the custody check of web/server.py) and Score (Accuracy Scoring).

Every action builds the run.py arguments and starts them as a job (web/gui_jobs.py); nothing here writes to a case."""
from __future__ import annotations

import html as _html
import re
from pathlib import Path

from ..core import addons as addons_mod
from ..core.case import is_link
from .gui import SEVERITIES, Refused, attr, esc, link, options, table
from .gui_pages import field, ok, register, ticked

FILTERS = ("severity", "min_severity", "tag", "evidence", "source")
RUNNABLE = ("disk", "pictures", "programs_malware", "code_viewer", "windows_activity", "web_activity",
            "network", "anti_cover_up", "vulnerability_check")


def check_input_file(text, what="file") -> str:
    """A file the examiner names as input (ground truth, found lists, CRL): full path, regular file, no link."""
    if not isinstance(text, str) or not text.strip():
        raise Refused(f"Give the full path of the {what}.")
    text = text.strip().strip('"')
    if len(text) > 1024 or any(ord(c) < 32 for c in text):
        raise Refused(f"This {what} path is not accepted.")
    p = Path(text)
    if not p.is_absolute():
        raise Refused(f"Give the full path of the {what}, not a relative one.")
    if any(is_link(q) for q in [p, *p.parents]) or not p.is_file():
        raise Refused(f"No {what} at this path (folders and links are not accepted).")
    return text


def evidence_ids(case) -> list:
    return [e["id"] for e in case.evidence.all()]


def pick_evidence(ctx, fields) -> str:
    eid = field(fields, "evidence")
    if eid not in evidence_ids(ctx.case):
        raise Refused("Choose evidence of this case.")
    return eid


# ---------------------------------------------------------------------------------------------------------- analyze
def suggestion(ctx):
    """(by content {evidence id: (add-on, kind)}, rule-table suggestions) as run.py analyze and run.py ask make them."""
    from .. import cli
    from ..helper import rules
    from ..helper.guides import load_all
    by_content = {}
    for e in ctx.case.evidence.all():
        try:
            by_content[e["id"]] = cli.choose_addon(ctx.case, e["id"])
        except (OSError, ValueError):
            by_content[e["id"]] = (None, None)
    try:
        packs, _ = load_all(ctx.gui.root)
        guides = [g for p in packs for g in p["guides"]]
    except Exception:  # noqa: BLE001 - a broken guide pack only removes the suggestions
        guides = []
    found, _ = ctx.case.findings.read()
    m = rules.match_case(found, ctx.case.evidence.all(), guides, rules.load_addons(ctx.gui.root))
    return by_content, m


TICK_TYPES = ("jump_list", "recycle_bin")        # 1.2: the types pre-ticked here (their default add-on is another one)


def ticked_for(ctx) -> list:
    """The jump lists and Recycle Bin records the workbench would tick Windows Activity for (the same plan())."""
    from .v2.source import plan
    return [r for r in plan(ctx) if r["type"] in TICK_TYPES and "windows_activity" in r["ticked"]]


def analyze_page(ctx):
    case = ctx.case
    ev = case.evidence.all()
    if not ev:
        return ok(ctx, "Analyze", [f"<p>No evidence yet. {link(ctx.curl('evidence'), 'Add evidence first')}.</p>"],
                  current="analyze", limits="An analysis needs evidence of this case; nothing can run without it.")
    by_content, m = suggestion(ctx)
    names = {a["id"]: a.get("name", a["id"]) for a in addons_mod.list_addons(ctx.gui.root) if "error" not in a}
    rows = []
    for e in ev:
        aid, kind = by_content.get(e["id"], (None, None))
        rows.append([e["id"], Path(e["path"]).name, kind or "not a picture or disk image (the default add-on)",
                     f"{names.get(aid, aid)} ({aid})" if aid else "-"])
    body = ["<h2>Suggested by content</h2>",
            "<p>The add-on that run.py analyze chooses when no add-on is given: by the first bytes of the file, never "
            "by its name.</p>",
            table(["Evidence", "File", "Content", "Add-on chosen by content"], rows)]
    if m["suggestions"]:
        body += ["<h2>Suggested by the rule table</h2>",
                 table(["Add-on", "Status", "Why", "What it does", "Risk"],
                       [[f"{s['name']} ({s['addon']})", s["status"], f"{s['trigger']} ({s['via']})",
                         s["what"] if not s["withheld"] else "(description withheld)", s["risk"]]
                        for s in m["suggestions"]]),
                 "<p>Only add-ons with code can run; planned add-ons are shown, not runnable.</p>"]
    traces = ticked_for(ctx)
    if traces:
        boxes = "".join(f'<label><input type="checkbox" name="pick" value="{attr(r["id"])}" checked> '
                        f'{esc(r["id"])} {esc(r["name"])}: {esc(r["label"])}</label><br>' for r in traces)
        body += ["<h2>Ticked for you: Windows Activity</h2>",
                 "<p>These files are jump lists or Recycle Bin records by their first bytes. Ticked items run one after "
                 "another; the Jobs page shows each as it starts. Untick what you do not want.</p>",
                 ctx.post(ctx.curl("do/analyze_ticked"), boxes, "Analyze the ticked items (run.py analyze)", cls="block")]
    ev_opts = options([(e["id"], f"{e['id']} {Path(e['path']).name}") for e in ev], ctx.q("evidence"))
    add_opts = options([("", "chosen by content (as run.py analyze without --addon)")] +
                       [(a, f"{names.get(a, a)} ({a})") for a in RUNNABLE if a in names], ctx.q("addon"))
    body += ["<h2>Run an analysis</h2>",
             ctx.post(ctx.curl("do/analyze"),
                      f'<p><label>Evidence: <select name="evidence">{ev_opts}</select></label> '
                      f'<label>Add-on: <select name="addon">{add_opts}</select></label></p>'
                      '<fieldset><legend>Disk add-on only</legend>'
                      '<label><input type="checkbox" name="carve" value="on"> also carve unused space (--carve)</label><br>'
                      '<label>Read budget MiB: <input type="number" name="max_read_mib" min="1" max="1048576"></label> '
                      '<label>Time budget s: <input type="number" name="max_seconds" min="1" max="86400"></label> '
                      '<label>NTFS records: <input type="number" name="ntfs_records" min="1" max="10000000"></label>'
                      '<br><label><input type="checkbox" name="demo_limits" value="on"> the demo limits '
                      '(8192 MiB, 1800 s, 100000 records)</label></fieldset>'
                      '<fieldset><legend>Programs add-on only</legend>'
                      '<label><input type="checkbox" name="extract_resources" value="on"> save the resources '
                      '(--extract-resources)</label><br><label><input type="checkbox" name="extract_unpacked" value="on"> '
                      'save the unpacked program of a UPX file (--extract-unpacked)</label><br>'
                      '<label>Known passwords of an encrypted archive (one on each line, at most 5; never written down):'
                      '<textarea name="passwords" rows="2" maxlength="2000" autocomplete="off"></textarea></label>'
                      '</fieldset>', "Analyze (run.py analyze)", cls="block"),
             "<p class=\"limits\">Static analysis: the evidence is read, never run. Long analyses run in the "
             "background; the job page shows their lines.</p>",
             "<h2>Score against a planted ground truth (Accuracy Scoring)</h2>",
             ctx.post(ctx.curl("do/score"),
                      f'<p><label>Evidence: <select name="evidence">{ev_opts}</select></label></p>'
                      '<p><label>Ground truth file: <input type="text" name="truth" size="70" maxlength="1024"></label></p>'
                      '<p><label>Other tool\'s found list (optional), name: <input type="text" name="compare_name" '
                      'maxlength="60" value="Sleuth Kit"></label> <label>file: <input type="text" name="compare_file" '
                      'size="60" maxlength="1024"></label></p>', "Score (run.py score)", cls="block")]
    return ok(ctx, "Analyze", body, current="analyze",
              limits="Suggestions come from the first bytes of each file and from the rule table (the same as run.py "
                     "ask); they never run anything by themselves. Only add-ons with code can be chosen.")


def _int(fields, name, low, high):
    text = field(fields, name).strip()
    if not text:
        return None
    if not text.isdigit() or not low <= int(text) <= high:
        raise Refused(f"{name.replace('_', ' ')} must be a whole number from {low} to {high}.")
    return text


def analyze_ticked(ctx, fields):
    picks = list(dict.fromkeys(fields.get("pick") or []))
    if not picks:
        raise Refused("Tick at least one item.")
    offered = {r["id"] for r in ticked_for(ctx)}                 # only what the page offered
    if any(p not in offered for p in picks):
        raise Refused("Choose from the ticked list of this case. Reload the Analyze page if it has changed.")
    steps = [(f"Analyze {e} with windows_activity",
              ["analyze", "--case", ctx.case.case_id, "--evidence", e, "--addon", "windows_activity"]) for e in picks]
    if len(steps) == 1:
        return ctx.gui.start_job(ctx, steps[0][0], steps[0][1], ctx.case.case_id)
    from .v2 import batch as batches
    batches.start(ctx.gui, "Analyze the ticked items", ctx.case.case_id, steps)
    return ("redirect", ctx.url("jobs"))


def analyze(ctx, fields):
    eid = pick_evidence(ctx, fields)
    addon = field(fields, "addon")
    if addon and addon not in RUNNABLE:
        raise Refused("Choose an add-on with code.")
    argv = ["analyze", "--case", ctx.case.case_id, "--evidence", eid] + (["--addon", addon] if addon else [])
    if ticked(fields, "carve"):
        argv.append("--carve")
    if ticked(fields, "demo_limits"):
        argv += ["--max-read-mib", "8192", "--max-seconds", "1800", "--ntfs-records", "100000"]
    else:
        for name, flag, low, high in (("max_read_mib", "--max-read-mib", 1, 1048576),
                                      ("max_seconds", "--max-seconds", 1, 86400),
                                      ("ntfs_records", "--ntfs-records", 1, 10000000)):
            v = _int(fields, name, low, high)
            if v:
                argv += [flag, v]
    if ticked(fields, "extract_resources"):
        argv.append("--extract-resources")
    if ticked(fields, "extract_unpacked"):
        argv.append("--extract-unpacked")
    pw = field(fields, "passwords").replace("\r\n", "\n").strip("\n")
    return ctx.gui.start_job(ctx, f"Analyze {eid}" + (f" with {addon}" if addon else ""), argv, ctx.case.case_id,
                             password_text=pw if pw else None)


def score_argv(ctx, fields) -> tuple:
    """(job label, run.py score arguments) from a score form, checked (both GUIs)."""
    eid = pick_evidence(ctx, fields)
    truth = check_input_file(field(fields, "truth"), "ground truth file")
    argv = ["score", "--case", ctx.case.case_id, "--evidence", eid, "--truth", truth]
    if field(fields, "compare_file").strip():
        name = field(fields, "compare_name").strip() or "Other tool"
        if not re.fullmatch(r"[A-Za-z0-9 ._-]{1,60}", name):
            raise Refused("The tool name may use letters, numbers, spaces, . _ and - (at most 60).")
        argv += ["--compare", f"{name}={check_input_file(field(fields, 'compare_file'), 'found list')}"]
    return f"Score {eid}", argv


def score(ctx, fields):
    label, argv = score_argv(ctx, fields)
    return ctx.gui.start_job(ctx, label, argv, ctx.case.case_id)


# --------------------------------------------------------------------------------------------------------- findings
def _filters(ctx) -> dict:
    out = {}
    for k in FILTERS:
        v = ctx.q(k).strip()
        if v:
            if k in ("severity", "min_severity") and v not in SEVERITIES:
                raise Refused(f"{k.replace('_', ' ')}: choose one of {', '.join(SEVERITIES)}.")
            out[k] = v
    return out


def findings_page(ctx):
    store = ctx.case.findings
    found, problems = store.read()
    flt = _filters(ctx)
    shown = store.filter(severity=flt.get("severity"), min_severity=flt.get("min_severity"), tag=flt.get("tag"),
                         evidence_id=flt.get("evidence"), source=flt.get("source"))
    sev = options([("", "any")] + [(s, s) for s in SEVERITIES], flt.get("severity", ""))
    minsev = options([("", "any")] + [(s, s) for s in SEVERITIES], flt.get("min_severity", ""))
    tags = sorted({t for f in found for t in f.tags})
    sources = sorted({f.source for f in found})
    evs = sorted({f.evidence_id for f in found if f.evidence_id})
    body = [f'<form method="get" action="{ctx.curl("findings")}"><fieldset><legend>Filter (as run.py finding list)</legend>'
            f'<label>Severity: <select name="severity">{sev}</select></label>'
            f'<label>At least: <select name="min_severity">{minsev}</select></label>'
            f'<label>Tag: <select name="tag">{options([("", "any")] + [(t, t) for t in tags], flt.get("tag", ""))}</select></label>'
            f'<label>Evidence: <select name="evidence">{options([("", "any")] + [(e, e) for e in evs], flt.get("evidence", ""))}</select></label>'
            f'<label>Source: <select name="source">{options([("", "any")] + [(s, s) for s in sources], flt.get("source", ""))}</select></label>'
            '<button type="submit">Show</button></fieldset></form>']
    if problems:
        body.append(f'<p class="bad">{len(problems)} line(s) of the findings file could not be read and are left out.</p>')
    body.append(f"<p>{len(shown)} of {len(found)} findings shown.</p>")
    corrected = {}
    for f in found:
        if f.corrects:
            corrected.setdefault(f.corrects, []).append(f.id)
    rows = []
    for f in shown:
        notes = ([f"corrects {f.corrects}"] if f.corrects else []) + \
                ([f"corrected by {', '.join(corrected[f.id])}"] if f.id in corrected else [])
        rows.append([link(ctx.curl(f"findings/{f.id}"), f.id), f'<span class="sev-{attr(f.severity)}">{esc(f.severity)}</span>',
                     esc(f.confidence or "not recorded"), esc(f.source), esc(f.evidence_id or "-"),
                     esc(f.title) + (f" <em>[{esc('; '.join(notes))}]</em>" if notes else ""),
                     esc(len(f.not_checked))])
    if rows:
        body.append(table(["Id", "Severity", "Confidence", "Source", "Evidence", "Title", "Not checked (items)"], rows,
                          raw_cols=(0, 1, 2, 3, 4, 5, 6)))
    hidden = "".join(f'<input type="hidden" name="{k}" value="{attr(v)}">' for k, v in flt.items())
    body += ["<h2>Export</h2>",
             ctx.post(ctx.curl("do/export"), hidden + '<label><input type="checkbox" name="share" value="on"> for sharing '
                      '(locations keep only the file name)</label>', "Export these findings as CSV (run.py finding export)"),
             _exports(ctx),
             "<h2>Add a finding by hand</h2>",
             ctx.post(ctx.curl("do/finding_add"),
                      '<p><label>Title: <input type="text" name="title" required maxlength="300" size="60"></label></p>'
                      '<p><label>Detail: <textarea name="detail" rows="3" maxlength="4000"></textarea></label></p>'
                      f'<p><label>Severity: <select name="severity">{options([(s, s) for s in SEVERITIES], "info")}</select></label>'
                      f'<label>Confidence: <select name="confidence">{options([(c, c) for c in ("low", "medium", "high")], "medium")}</select></label>'
                      f'<label>Evidence: <select name="evidence">{options([("", "none")] + [(e, e) for e in evidence_ids(ctx.case)], "")}</select></label></p>'
                      '<p><label>Not checked (one item on each line): <textarea name="not_checked" rows="2" maxlength="2000"></textarea></label></p>'
                      '<p><label>Tags (separated by spaces): <input type="text" name="tags" maxlength="300"></label></p>',
                      "Save the finding (run.py finding add)", cls="block")]
    return ok(ctx, "Findings", body, current="findings",
              limits="The findings of findings.jsonl with the same filters as run.py finding list. A finding is an "
                     "indicator with a confidence; open it to see what was not checked. Findings are never changed: a "
                     "correction is a new finding that names the old one.")


def _exports(ctx) -> str:
    folder = ctx.case.dir / "exports"
    if is_link(folder) or not folder.is_dir():
        return "<p>No exports yet.</p>"
    files = sorted(p.name for p in folder.iterdir() if p.is_file() and not is_link(p))
    if not files:
        return "<p>No exports yet.</p>"
    return "<p>Saved exports: " + ", ".join(link(ctx.curl(f"file/exports/{n}"), n) for n in files[-20:]) + "</p>"


def finding_page(ctx, fid):
    store = ctx.case.findings
    f = store.get(fid)
    if f is None:
        return None
    rows = [("Id", f.id), ("Title", f.title), ("Severity", f.severity), ("Confidence", f.confidence or "not recorded"),
            ("Source", f.source), ("Evidence", f.evidence_id or "-"), ("Location", f.location or "-"),
            ("Event time", f.event_time or "not known"), ("Recorded", f.created), ("Tags", ", ".join(f.tags) or "-")]
    if f.corrects:
        rows.append(("Corrects", f.corrects))
    later = [c.id for c in store.corrected_by(f.id)]
    if later:
        rows.append(("Corrected by", ", ".join(later)))
    body = [table(["Field", "Value"], [list(r) for r in rows]), "<h2>Detail</h2>",
            f"<pre>{esc(f.detail or '(none)', single_line=False)}</pre>", "<h2>Not checked</h2>"]
    if f.not_checked:
        body += ["<ul>"] + [f"<li>{esc(n)}</li>" for n in f.not_checked] + ["</ul>"]
    else:
        body.append("<p>not recorded (this does not mean everything was checked)</p>")
    body.append(f"<p>{link(ctx.curl('findings'), 'Back to all findings')}</p>")
    return ok(ctx, f"Finding {f.id}", body, current="findings",
              limits="The same fields as run.py finding show. The detail is the module's own text, shown as text.")


def export(ctx, fields):
    argv = ["finding", "export", "--case", ctx.case.case_id]
    for k in FILTERS:
        v = field(fields, k).strip()
        if v:
            if k in ("severity", "min_severity") and v not in SEVERITIES:
                raise Refused("Unknown severity.")
            argv += [f"--{k.replace('_', '-')}", v]
    if ticked(fields, "share"):
        argv.append("--share")
    return ctx.gui.start_job(ctx, "Export findings as CSV", argv, ctx.case.case_id)


def finding_add(ctx, fields):
    title = field(fields, "title").strip()
    if not title:
        raise Refused("Give a title.")
    sev, conf = field(fields, "severity"), field(fields, "confidence")
    if sev not in SEVERITIES or conf not in ("low", "medium", "high"):
        raise Refused("Choose a severity and a confidence.")
    argv = ["finding", "add", "--case", ctx.case.case_id, f"--title={title}", "--severity", sev, "--confidence", conf]
    if field(fields, "detail").strip():
        argv += [f"--detail={field(fields, 'detail')}"]
    eid = field(fields, "evidence")
    if eid:
        if eid not in evidence_ids(ctx.case):
            raise Refused("Choose evidence of this case.")
        argv += ["--evidence", eid]
    nc = [x.strip() for x in field(fields, "not_checked").splitlines() if x.strip()]
    if nc:
        argv += ["--not-checked", *nc]
    tags = field(fields, "tags").split()
    if tags:
        argv += ["--tags", *tags]
    if any(a.startswith("-") for a in nc + tags):
        raise Refused("A not-checked item or a tag may not start with '-'.")
    return ctx.gui.start_job(ctx, "Add a finding", argv, ctx.case.case_id)


# ---------------------------------------------------------------------------------------------------------- reports
def _pages(ctx):
    from .server import Pages
    return Pages(ctx.case, ctx.gui.root, ctx.gui.token)


def reports_page(ctx):
    from .server import FILE_STATUS, REPORT_FILES
    pg = _pages(ctx)
    folders = pg._report_folders()
    body = [ctx.post(ctx.curl("do/report"),
                     f'<label>Format: <select name="format">{options([("both", "HTML and PDF"), ("html", "HTML"), ("pdf", "PDF")], "both")}</select></label>'
                     '<label><input type="checkbox" name="share" value="on"> for sharing (local paths left out)</label>'
                     '<label><input type="checkbox" name="no_recheck" value="on"> do not re-hash the evidence (the '
                     'report says so)</label>', "Make a report (run.py report)", cls="block")]
    if not folders:
        body.append("<p>No saved reports yet.</p>")
    rows = []
    for folder in folders:
        for name in REPORT_FILES:
            p = folder / name
            if p.is_file() and not is_link(p):
                status = pg.file_status(folder.name, name)[0]
                cell = link(ctx.curl(f"reports/{folder.name}/{name}"), "download") if status == "matches" else "not served"
                rows.append([esc(folder.name), esc(name), esc(p.stat().st_size),
                             f'<span class="{"ok" if status == "matches" else "bad"}">{esc(FILE_STATUS[status])}</span>', cell])
    if rows:
        body.append(table(["Report", "File", "Bytes", "Custody check", "Download"], rows, raw_cols=(0, 1, 2, 3, 4)))
    return ok(ctx, "Reports", body, current="reports",
              limits="A report is honesty-checked before it is saved; a report that breaks the rules is refused and "
                     "nothing is saved. A saved file is served only when its SHA-256 equals the one in its "
                     "report_created custody entry. CSV exports are on the Findings page.")


def report_file(ctx, rid, name):
    from .server import FILE_CSP
    got = _pages(ctx).report_file(rid, name)
    if got is None:
        return None
    if got[0] == "refused":
        raise Refused(f"{rid} {name} does not match its custody entry, so it is not served.")
    blob, ctype = got
    return ("file", blob, ctype, f"{rid}-{name}", FILE_CSP)


def report(ctx, fields):
    fmt = field(fields, "format", "both")
    if fmt not in ("both", "html", "pdf"):
        raise Refused("Choose a format.")
    argv = ["report", "--case", ctx.case.case_id, "--format", fmt]
    if ticked(fields, "share"):
        argv.append("--share")
    if ticked(fields, "no_recheck"):
        argv.append("--no-recheck")
    return ctx.gui.start_job(ctx, "Make a report", argv, ctx.case.case_id)


register(pages={"analyze": analyze_page, "findings": findings_page, "finding": finding_page, "reports": reports_page,
                "report_file": report_file},
         actions={"analyze": analyze, "analyze_ticked": analyze_ticked, "score": score, "export": export, "finding_add": finding_add, "report": report},
         built={"analyze": "Analyze", "findings": "Findings", "reports": "Reports"})
