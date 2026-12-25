"""GUI v2 step 1.1-2: the tools that only the classic GUI had, now in the workbench.

Analogy: the same workshop drawer, now on the new bench. Each button builds its run.py command with the very function
the classic GUI uses (so the checks cannot drift apart) and runs it as a job; this module only draws the pages."""
from __future__ import annotations

import html as _html
import re
from urllib.parse import quote
from pathlib import Path

from ..gui import Refused, attr, esc, options
from ..gui_case import score_argv
from ..gui_evidence import COPY_LIMITS, SEARCH_LIMITS, copy_argv, copy_records, filter_hits, hit_options, search_argv
from ..gui_pages import verify_argv
from ..gui_view import load_json, work_files
from ..gui_vuln import match_argv
from . import batch as batches
from . import route
from .layout import empty, icon, page
from .start import field, open_case

CASE = r"c/([A-Za-z0-9][A-Za-z0-9_-]{1,63})"
# slug -> (title, icon, one line)
TOOLS = {
    "verify": ("Verify hashes and custody", "shield",
               "Hash every evidence file again, and check that the custody log was not changed."),
    "score": ("Score against a truth file", "target",
              "Planted against found: compare the findings of one data source with a ground truth you made."),
    "copy": ("Copy evidence", "archive", "Copy an image file into the case and compare source and copy by their hashes."),
    "search": ("Search inside files", "search",
               "Look for texts, patterns or known file hashes in the bytes of the evidence and of saved files."),
    "match": ("Match the CVE list to a saved scan", "bug",
              "Compare program versions from a saved Nmap XML scan with your offline CVE list. Nothing is sent or tested."),
}


def _url(ctx, case, rest="") -> str:
    return ctx.url(f"v2/c/{case.case_id}/{rest}")


def _form(ctx, case, slug, inner, label, ic="play") -> str:
    return (f'<form class="card" method="post" action="{_url(ctx, case, "tools/" + slug)}" style="margin:10px 0">'
            f'{ctx.csrf_field()}{inner}<p><button class="btn primary" type="submit">{icon(ic)} {_html.escape(label)}'
            '</button></p></form>')


def _batch(ctx, case):
    bid = ctx.q("batch")
    b = batches.get(ctx.gui, bid) if re.fullmatch(r"B[0-9]{4,6}", bid or "") else None
    return b if b is not None and b.case_id == case.case_id else None


def _run_card(ctx, case) -> tuple:
    """(batch or None, its first job or None, html): the job's state and its printed lines, live until it ends."""
    from .source import batch_card
    b = _batch(ctx, case)
    if b is None:
        return None, None, ""
    jid = b.jobs[0] if b.jobs else ""
    job = ctx.gui.jobs.get(jid) if jid else None
    card = batch_card(ctx, b, offer_timeline=False).replace('id="batch-card"', 'id="batch-card" data-reload="1"', 1)
    out = esc(job.output()[-20000:], single_line=False) if job else ""
    return b, job, (f'<h2>This run</h2>{card}'
                    + (f'<p class="muted">Command (the same as typing it): <code>{esc(job.command_line())}</code></p>' if job else "")
                    + f'<pre class="card mono" id="live-output" data-job="{attr(jid)}" style="max-height:24em;overflow:auto">{out}</pre>')


def _start(ctx, case, slug, label, argv):
    b = batches.start(ctx.gui, label, case.case_id, [(label, argv)])
    return ("redirect", _url(ctx, case, f"tools/{slug}?batch={b.id}"))


def _evidence_options(ctx, case, first=()) -> str:
    rows = [(e["id"], f"{e['id']} {Path(e['path']).name}") for e in case.evidence.all()]
    return options([*first, *rows], ctx.q("evidence"))


def _no_evidence(ctx, case) -> str:
    return ('<div class="card">' + empty("disk", "No evidence yet", "Add a data source first.",
                                         f'<a class="btn" href="{_url(ctx, case, "add")}">{icon("plus")} Add Data Source</a>') + "</div>")


def _input(name, label, extra="", value="") -> str:
    return (f'<label class="f" for="f-{name}">{_html.escape(label)}</label>'
            f'<input type="text" id="f-{name}" name="{name}" value="{attr(value)}" maxlength="1024" autocomplete="off" {extra}>')


def _work_link(ctx, case, name) -> str:
    return f'<a href="{ctx.url(f"c/{case.case_id}/file/work/{name}")}">{esc(name)}</a>'


def _page(ctx, case, slug, body, limits):
    title, ic, line = TOOLS[slug]
    head = [f'<p><a class="btn small" href="{_url(ctx, case, "tools")}">{icon("back")} All tools</a></p>',
            f'<h1>{icon(ic, size=22)} {_html.escape(title)}</h1>', f'<p class="muted">{_html.escape(line)}</p>']
    return page(ctx, title, head + body + [f'<p class="limits">{_html.escape(limits)}</p>'], case=case)


@route("GET", CASE + r"/tools")
def tools_page(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    body = [f'<h1>{icon("target", size=22)} Tools</h1>', '<div class="cards">']
    for slug, (title, ic, line) in TOOLS.items():
        body.append(f'<a class="card action-card" href="{_url(ctx, case, "tools/" + slug)}"><span class="big">{icon(ic, size=22)}'
                    f'</span><span><strong>{_html.escape(title)}</strong><span class="muted">{_html.escape(line)}</span></span></a>')
    return page(ctx, "Tools", body + ["</div>"], case=case)


# ----------------------------------------------------------------------------------------------------------- verify
VERIFY_LIMITS = ("Verify compares each evidence file with the fingerprints made when it was added. The custody check finds "
                 "changed, removed or reordered lines; the log is tamper-evident, not tamper-proof: someone who rewrites the "
                 "whole log is not found without a fingerprint kept somewhere else.")
VERDICTS = {"evidence": ("All fingerprints match.", "NOT verified: at least one evidence file is missing or changed. Read the lines below."),
            "custody": ("The chain is intact.", "NOT verified: the custody log check did not pass. Read the lines below.")}


@route("GET", CASE + r"/tools/verify")
def verify_page(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    b, job, card = _run_card(ctx, case)
    body = []
    if job is not None and job.finished:
        good, bad = VERDICTS["custody" if job.argv[0] == "custody" else "evidence"]
        if job.status == "done":
            body.append(f'<div class="notice ok" role="status">{icon("shield")} {good}</div>')
        else:
            body.append(f'<div class="notice bad" role="alert">{icon("alert")} '
                        f'{esc("Cancelled: nothing was verified." if job.status == "cancelled" else bad)}</div>')
    ev = case.evidence.all()
    if ev:
        rows = "".join(f'<tr><td class="mono">{esc(e["id"])}</td><td>{esc(Path(e["path"]).name)}</td><td class="num">{esc(e["size"])}</td>'
                       f'<td class="mono" style="white-space:normal">{esc(e["sha256"])}</td>'
                       f'<td class="mono" style="white-space:normal">{esc(e["md5"])}</td></tr>' for e in ev)
        body += [_form(ctx, case, "verify", '<input type="hidden" name="what" value="evidence">',
                       "Verify all fingerprints (run.py evidence verify)", "hash"),
                 '<div class="card"><table class="grid"><thead><tr><th>Id</th><th>File</th><th>Bytes</th><th>SHA-256 when added</th>'
                 f'<th>MD5 when added</th></tr></thead><tbody>{rows}</tbody></table></div>']
    else:
        body.append('<div class="card">' + empty("disk", "No evidence yet", "There is nothing to hash again.") + "</div>")
    body += [_form(ctx, case, "verify", '<input type="hidden" name="what" value="custody">',
                   "Verify the custody chain (run.py custody verify)", "custody"), card]
    return _page(ctx, case, "verify", body, VERIFY_LIMITS)


@route("POST", CASE + r"/tools/verify")
def verify(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    what = field(ctx, "what")
    if what not in VERDICTS:
        raise Refused("Choose what to verify: the evidence or the custody log.")
    if what == "evidence" and not case.evidence.all():
        raise Refused("This case has no evidence yet.")
    label = "Verify evidence fingerprints" if what == "evidence" else "Verify the custody log"
    return _start(ctx, case, "verify", label, verify_argv(what, case.case_id))


# ------------------------------------------------------------------------------------------------------------ score
SCORE_LIMITS = ("Compares names, sizes and SHA-256 of what the disk add-on found with a ground truth you made "
                "(docs/GROUND_TRUTH_FORMAT.md). Run that analysis first. It never runs another tool, and a score says "
                "nothing about files that are not in the truth file.")


@route("GET", CASE + r"/tools/score")
def score_page(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    _b, _job, card = _run_card(ctx, case)
    body = []
    if case.evidence.all():
        body.append(_form(ctx, case, "score",
                          f'<label class="f" for="f-evidence">Data source</label><select id="f-evidence" name="evidence">'
                          f'{_evidence_options(ctx, case)}</select>'
                          + _input("truth", "Ground truth file (full path)", "required")
                          + _input("compare_name", "Other tool's name (optional)", value="Sleuth Kit")
                          + _input("compare_file", "Other tool's found list (optional, full path)"),
                          "Score (run.py score)", "target"))
    else:
        body.append(_no_evidence(ctx, case))
    body.append(card)
    sheets = work_files(case, r"E[0-9]{3,6}-accuracy-[0-9]{3}\.md")
    if sheets:
        newest = case.dir / "work" / sheets[-1]
        body += ["<h2>Comparison sheets</h2>", "<ul>" + "".join(f"<li>{_work_link(ctx, case, n)}</li>" for n in sheets) + "</ul>",
                 f'<h3>{esc(sheets[-1])}</h3><pre class="card mono">'
                 f'{esc(newest.read_bytes()[:200_000].decode("utf-8", "replace"), single_line=False)}</pre>']
    return _page(ctx, case, "score", body, SCORE_LIMITS)


@route("POST", CASE + r"/tools/score")
def score(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    label, argv = score_argv(ctx, ctx.fields)
    return _start(ctx, case, "score", label, argv)


# ------------------------------------------------------------------------------------------------------------- copy
@route("GET", CASE + r"/tools/copy")
def copy_page(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    _b, _job, card = _run_card(ctx, case)
    body = [_form(ctx, case, "copy",
                  _input("source", "Full path of the source file", "required")
                  + _input("name", "Name of the copy in this case (new name, ending dd, img, raw, bin, iso, E01, pcap or pcapng)",
                           'required maxlength="90"')
                  + '<p class="hint">The source is opened read-only. MD5 and SHA-256 are made while copying; then source and copy '
                  'are both read again and compared. Sectors that cannot be read become zeros and are listed.</p>',
                  "Copy and check (run.py copy)", "archive"), card, "<h2>Copies in this case</h2>"]
    rows = []
    for made, r, here in copy_records(case):
        state = ('<span class="pill ok">equal</span>' if r.get("verified") else '<span class="pill bad">NOT equal, do not use</span>')
        add = "-"
        if here:
            note = ("copy of " + Path(str(r.get("source"))).name)[:300]
            add = (f'<form method="post" action="{_url(ctx, case, "sources/add")}">{ctx.csrf_field()}<input type="hidden" name="kind" '
                   f'value="file"><input type="hidden" name="path" value="{attr(str(case.dir / "work" / made))}"><input type="hidden" '
                   f'name="note" value="{attr(note)}"><button class="btn small" type="submit" style="white-space:nowrap">Add as evidence</button></form>')
        rows.append(f'<tr><td>{esc(made)}</td><td>{esc(r.get("source"))}</td><td class="num">{esc(r.get("size"))}</td>'
                    f'<td class="mono" style="white-space:normal">{esc(r.get("sha256"))}</td>'
                    f'<td class="mono" style="white-space:normal">{esc(r.get("md5"))}</td><td>{state}</td>'
                    f'<td class="num">{esc(r.get("unreadable_sectors"))}</td><td>{add}</td></tr>')
    body.append('<div class="card"><table class="grid"><thead><tr><th>Copy</th><th>Source</th><th>Bytes</th><th>SHA-256</th><th>MD5</th>'
                f'<th>Second read</th><th>Unreadable sectors</th><th>Action</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>'
                if rows else '<p class="muted">No copies yet.</p>')
    return _page(ctx, case, "copy", body, COPY_LIMITS)


@route("POST", CASE + r"/tools/copy")
def copy(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    label, argv = copy_argv(ctx, ctx.fields)
    return _start(ctx, case, "copy", label, argv)


# ----------------------------------------------------------------------------------------------------------- search
HITS = 200                      # rows of one page of hits


def _table(headers, rows) -> str:
    """rows hold HTML; every text in them was escaped by the caller."""
    head = "".join(f"<th>{_html.escape(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<div class="card"><table class="grid zebra"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _lines(value) -> str:
    """A part of a search work file (dict or list) as escaped lines."""
    if not value:
        return '<p class="muted">Nothing is listed.</p>'
    items = [f"{k}: {v}" for k, v in value.items()] if isinstance(value, dict) else list(value)
    return "<ul>" + "".join(f"<li>{esc(x)}</li>" for x in items[:HITS]) + "</ul>"


def _search_results(ctx, case) -> list:
    from ...core.search import where_text
    names = work_files(case, r"search-[0-9]{3}\.json")
    if not names:
        return ['<p class="muted">No search yet in this case.</p>']
    chosen = ctx.q("w") if ctx.q("w") in names else names[-1]
    d = load_json(case, chosen)
    terms, hits = d.get("terms") or [], d.get("hits") or []
    start = int(ctx.q("start")) if re.fullmatch(r"[0-9]{1,7}", ctx.q("start")) else 0
    label = {t["number"]: t["term"] for t in terms}
    here = _url(ctx, case, "tools/search")
    term, encoding = ctx.q("term"), ctx.q("encoding")
    shown = filter_hits(hits, term, encoding)
    term_opts, encoding_opts = hit_options(terms, hits, term, encoding)
    keep = "".join(f"&amp;{k}={attr(quote(v, safe=''))}" for k, v in (("term", term), ("encoding", encoding)) if v)
    count = f"Hits {min(start + 1, len(shown))} to {min(start + HITS, len(shown))} of {len(shown)}"
    if term or encoding:
        count += f" that match the filter ({len(hits)} in all)"
    out = ["<h2>Results</h2>",
           "<p>Searches of this case: " + " ".join(f'<a class="btn small" href="{here}?w={attr(n)}">{esc(n)}</a>' for n in names) + "</p>",
           f"<p>{esc(chosen)}: searched at {esc(d.get('searched_at'))}; "
           + ("complete." if d.get("complete") else "<strong>not finished, see what was not searched.</strong>") + "</p>",
           _table(["No.", "Kind", "Searched for", "Hits"],
                  [[esc(t["number"]), esc(t["kind"]), esc(t["term"]), esc(t["hits"])] for t in terms]),
           f'<form method="get" action="{here}"><input type="hidden" name="w" value="{attr(chosen)}">'
           f'<p><label>Term: <select name="term">{term_opts}</select></label> <label>Encoding: <select name="encoding">'
           f'{encoding_opts}</select></label> <button class="btn small" type="submit">Show</button></p></form>',
           f'<p>{count}</p>',
           _table(["Searched for", "Where", "Encoding", "Text around it"],
                  [[esc(label.get(h["term"], h["term"])), esc(where_text(h)), esc(h["encoding"]),
                    f"{esc(h['before'])}<mark>{esc(h['match'])}</mark>{esc(h['after'])}"] for h in shown[start:start + HITS]])]
    pages = [(text, at) for text, at, show in (("Previous", max(0, start - HITS), start > 0),
                                               ("Next", start + HITS, start + HITS < len(shown))) if show]
    if pages:
        out.append("<p>" + " ".join(f'<a class="btn small" href="{here}?w={attr(chosen)}&amp;start={at}{keep}">{text}</a>'
                                    for text, at in pages) + "</p>")
    if d.get("hash_lists"):
        found = d.get("hash_hits") or []
        out += [f"<h3>Files on a hash list ({len(found)})</h3>",
                _table(["Where", "Hash", "List", "Line"],
                       [[esc(where_text(h)), esc(f"{h['algorithm']} {h['hash']}"), esc(h["list"]), esc(h["line"])]
                        for h in found[:HITS]])]
    out += ["<h3>What was not searched</h3>", _lines(d.get("not_checked") or d.get("not_searched")),
            "<details><summary>What was searched</summary>", _lines(d.get("searched")), "</details>"]
    csv_name = chosen[:-5] + ".csv"
    if work_files(case, re.escape(csv_name)):
        out.append(f"<p>All hits that were kept, as CSV: {_work_link(ctx, case, csv_name)}</p>")
    return out


@route("GET", CASE + r"/tools/search")
def search_page(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    _b, _job, card = _run_card(ctx, case)
    body = []
    if case.evidence.all():
        body.append(_form(ctx, case, "search",
                          '<label class="f" for="f-text">Texts, one on each line</label><textarea id="f-text" name="text" maxlength="4000"></textarea>'
                          '<label class="f" for="f-pattern">Patterns, one on each line (for example [a-z]+@[a-z]+[.]com)</label>'
                          '<textarea id="f-pattern" name="pattern" maxlength="4000"></textarea>'
                          + _input("hash_list", "Hash list, full path (optional; MD5, SHA-1 or SHA-256, one on each line)")
                          + '<label class="f" for="f-evidence">Evidence</label><select id="f-evidence" name="evidence">'
                          f'{_evidence_options(ctx, case, [("", "all")])}</select>'
                          '<label class="f" for="f-sec">Time limit in seconds</label><input type="number" id="f-sec" name="max_seconds" '
                          'min="1" max="86400" value="900"><p><label><input type="checkbox" name="ignore_case" value="on"> ignore upper '
                          'and lower case (--ignore-case)</label><br><label><input type="checkbox" name="no_extracted" value="on"> leave '
                          'out the copies that analyses saved (--no-extracted)</label></p>', "Search (run.py search)", "search"))
    else:
        body.append(_no_evidence(ctx, case))
    return _page(ctx, case, "search", body + [card] + _search_results(ctx, case), SEARCH_LIMITS)


@route("POST", CASE + r"/tools/search")
def search(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    label, argv = search_argv(ctx, ctx.fields)
    return _start(ctx, case, "search", label, argv)


# -------------------------------------------------------------------------------------------------------- CVE match
MATCH_LIMITS = ("Compares version numbers with a CVE list that lies on this computer (made with run.py vuln data). Nothing is "
                "scanned, sent or attacked. A match means \"possible\", not \"vulnerable\": a repair can be in place "
                "without a new version number. No match never means safe.")


@route("GET", CASE + r"/tools/match")
def match_page(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    _b, _job, card = _run_card(ctx, case)
    saved = work_files(case, r"vuln-services-[0-9]{3}\.json")
    body = [_form(ctx, case, "match",
                  _input("data", "CVE list file on this computer (full path, for example D:\\lists\\cve-index.sqlite)", "required")
                  + '<label class="f" for="f-evidence">Saved scan (Nmap XML data source)</label><select id="f-evidence" name="evidence">'
                  f'{_evidence_options(ctx, case, [("", "none")])}</select>'
                  '<p><label><input type="checkbox" name="services" value="on"> the last service check of this case (--services'
                  f'{"" if saved else "; there is none yet"})</label></p>'
                  + _input("cpe", "CPE names, separated by spaces (optional)"), "Match (run.py vuln match)", "bug"), card]
    names = work_files(case, r"vuln-match-[0-9]{3}\.json")
    body.append("<h2>Saved results</h2>")
    if names:
        body.append("<ul>" + "".join(f"<li>{_work_link(ctx, case, n)}</li>" for n in names) + "</ul>")
        body.append(f'<p><a class="btn" href="{_url(ctx, case, "vuln")}">{icon("bug")} Vulnerability workspace</a> '
                    f'<a class="btn" href="{_url(ctx, case, "?node=cat:vulns")}">{icon("eye")} Findings in the workbench</a></p>')
    else:
        body.append('<p class="muted">No match has been run in this case.</p>')
    return _page(ctx, case, "match", body, MATCH_LIMITS)


@route("POST", CASE + r"/tools/match")
def match(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    label, argv = match_argv(ctx, ctx.fields)
    return _start(ctx, case, "match", label, ["vuln", *argv])
