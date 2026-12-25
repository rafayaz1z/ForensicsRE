"""GUI step 8 (branch show-01): Network recordings, Search and Copy evidence.

The pages read the work files of run.py analyze (add-on network), run.py search and run.py copy. Every button builds one run.py
command and starts it as a job. A copy made here goes into the work folder of the case under a new name; run.py copy can write to
other places, the page cannot."""
from __future__ import annotations

import re
from pathlib import Path

from .gui import Refused, attr, check_evidence_path, esc, link, options, table
from .gui_artifacts import _head, _nav, _pick
from .gui_case import check_input_file, evidence_ids
from .gui_pages import field, ok, register, ticked
from .gui_view import ROWS, file_picker, load_json, section, start_of, work_files

MAX_TERMS, MAX_TERM = 50, 500
COPY_NAME = re.compile(r"(?!(?:con|prn|aux|nul|com[0-9]|lpt[0-9])\.)[a-z0-9][a-z0-9_-]{0,80}\.(?:dd|img|raw|bin|iso|e01|pcap|pcapng)", re.I)


def _evidence_options(ctx, first=None) -> str:
    rows = [(e["id"], f"{e['id']} {Path(e['path']).name}") for e in ctx.case.evidence.all()]
    return options(([first] if first else []) + rows, ctx.q("evidence"))


# ----------------------------------------------------------------------------------------------------------- network
NETWORK_LIMITS = ("Shows what run.py analyze read from a recording that was made earlier; nothing is recorded, looked up or contacted here. "
                  "Encrypted content is not read. Passwords and cookies are never shown; they are still in the recording. Names and "
                  "connections are listed, not judged. 200 rows at a time.")


def _end(pair) -> str:
    host, port = pair
    return str(host) if port is None else f"[{host}]:{port}" if ":" in str(host) else f"{host}:{port}"


def _network_rows(t) -> dict:
    return {
        "flows": ("Connections", ["First packet", "Protocol", "Started by", "To", "Names", "Bytes out", "Bytes back", "Packets"],
                  [[f["first"], f["proto"], _end(f["client"]), _end(f["server"]), ", ".join(f["names"]), f["bytes_out"], f["bytes_in"],
                    f["packets_out"] + f["packets_in"]] for f in t.get("flows") or []]),
        "dns": ("DNS", ["Time", "From", "To", "Kind", "Names", "Answers"],
                [[m["time"], m["src"], m["dst"], "answer" if m["response"] else "question", ", ".join(f"{q[0]} ({q[1]})" for q in m["questions"]),
                  ", ".join(str(a[2]) for a in m["answers"])] for m in t.get("dns") or []]),
        "http": ("HTTP requests", ["Time", "From", "To", "Method", "Host", "Path", "Login data"],
                 [[r["time"], r["src"], _end((r["dst"], r["dport"])), r["method"], r["host"], r["path"],
                   ", ".join(x for x in (r["authorization"] and f"{r['authorization']} header", r["cookie"] and "cookie",
                                         r["secret_in_address"] and "in the address") if x) or "-"] for r in t.get("http") or []]),
        "tls": ("TLS server names", ["Time", "From", "To", "Name"],
                [[r["time"], r["src"], _end((r["dst"], r["dport"])), r["name"] or "(no name sent)"] for r in t.get("tls") or []])}


def network_page(ctx):
    ev = _evidence_options(ctx)
    body = [ctx.post(ctx.curl("do/analyze"), f'<input type="hidden" name="addon" value="network"><label>Recording (pcap or pcapng): '
                     f'<select name="evidence">{ev}</select></label>', "Read the recording (run.py analyze)")] if ev else [
        f"<p>No evidence yet. {link(ctx.curl('evidence'), 'Add a recording first')}.</p>"]
    names, chosen, d = _pick(ctx, "network", r"E[0-9]{3}-network-[0-9]{3}\.json")
    if d is None:
        return ok(ctx, "Network recordings", body + ["<p>No network recording was analyzed yet.</p>"], current="network", limits=NETWORK_LIMITS)
    body += [file_picker(ctx, "network", names, chosen)] + _head(d)
    t = d.get("traffic")
    if not t:
        body.append(f"<p><strong>This file could not be read as a recording:</strong> {esc(d.get('problem') or 'no reason given')}. Nothing was guessed.</p>")
        return ok(ctx, "Network recordings", body, current="network", limits=NETWORK_LIMITS)
    lists = _network_rows(t)
    kind = ctx.q("list") if ctx.q("list") in lists else "flows"
    title, headers, rows = lists[kind]
    q, start = ctx.q("q").strip()[:200], start_of(ctx)
    shown = [r for r in rows if not q or q.lower() in " ".join(map(str, r)).lower()]
    total = {k: t.get(f"{k}_total", len(v[2])) for k, v in lists.items()}
    body += [table(["Field", "Value"], [["Packets", t.get("packets")], ["Bytes on the network", t.get("bytes")], ["First packet", t.get("first")],
                                        ["Last packet", t.get("last")], *[[v[0], total[k]] for k, v in lists.items()]]),
             f'<form method="get" action="{ctx.curl("network")}"><input type="hidden" name="w" value="{attr(chosen)}">'
             f'<label>List: <select name="list">{options([(k, f"{v[0]} ({total[k]})") for k, v in lists.items()], kind)}</select></label>'
             f'<label>Contains: <input type="text" name="q" value="{attr(q)}"></label><button type="submit">Show</button></form>',
             f"<h2>{esc(title)}</h2>", _nav(ctx, "network", start, len(shown), {"w": chosen, "list": kind, "q": q}),
             table(headers, shown[start:start + ROWS])]
    if total[kind] > len(rows):
        body.append(f"<p>The work file holds the first {len(rows)} of {esc(total[kind])}.</p>")
    body += [section("Parts that could not be read", {k: t[k] for k in ("problems", "stopped", "bad_packets", "cut_packets", "fragments", "tcp_gaps",
                                                                        "other_frames") if t.get(k)}),
             f"<p>{link(ctx.curl('findings') + '?source=network', 'Findings of this add-on')} (each lists what was not checked). "
             f"{link(ctx.curl(f'file/work/{chosen}'), 'Download the work file')}.</p>"]
    return ok(ctx, "Network recordings", body, current="network", limits=NETWORK_LIMITS)


# ------------------------------------------------------------------------------------------------------------ search
SEARCH_LIMITS = ("Searches the bytes of the evidence and of files that analyses saved, free space too. Not searched: packed content (archives, "
                 ".docx, .xlsx, PDF text, compression, encryption). Not found does not mean that it is not there. 200 rows at a time; the "
                 "CSV file holds all hits that were kept.")


def _terms(fields, name, what) -> list:
    out = [t for t in field(fields, name).replace("\r\n", "\n").split("\n") if t.strip()]
    if len(out) > MAX_TERMS or any(len(t) > MAX_TERM or any(ord(c) < 32 and c != "\t" for c in t) for t in out):
        raise Refused(f"At most {MAX_TERMS} {what}, one on each line, each at most {MAX_TERM} characters, without control characters.")
    return out


def search_page(ctx):
    if evidence_ids(ctx.case):
        body = [ctx.post(ctx.curl("do/search"),
                         '<p><label>Texts, one on each line: <textarea name="text" rows="3" cols="60" maxlength="4000"></textarea></label></p>'
                         '<p><label>Patterns, one on each line (for example [a-z]+@[a-z]+[.]com): <textarea name="pattern" rows="2" cols="60" '
                         'maxlength="4000"></textarea></label></p>'
                         '<p><label>Hash list, full path (optional; MD5, SHA-1 or SHA-256, one on each line): <input type="text" name="hash_list" size="60" '
                         'maxlength="1024"></label></p>'
                         f'<p><label>Evidence: <select name="evidence">{_evidence_options(ctx, ("", "all"))}</select></label> '
                         '<label>Time limit s: <input type="number" name="max_seconds" min="1" max="86400" value="900"></label></p>'
                         '<p><label><input type="checkbox" name="ignore_case" value="on"> ignore upper and lower case (--ignore-case)</label> '
                         '<label><input type="checkbox" name="no_extracted" value="on"> leave out the copies that analyses saved '
                         '(--no-extracted)</label></p>', "Search (run.py search)", cls="block")]
    else:
        body = [f"<p>No evidence yet. {link(ctx.curl('evidence'), 'Add evidence first')}.</p>"]
    names, chosen, d = _pick(ctx, "search", r"search-[0-9]{3}\.json")
    if d is None:
        return ok(ctx, "Search", body + ["<p>No search yet in this case.</p>"], current="search", limits=SEARCH_LIMITS)
    from ..core.search import where_text
    terms, hits = d.get("terms") or [], d.get("hits") or []
    body += ["<h2>Results</h2>", file_picker(ctx, "search", names, chosen),
             f"<p>Searched at {esc(d.get('searched_at'))}; " + ("complete." if d.get("complete") else "<strong>not finished, see what was not searched.</strong>")
             + "</p>", table(["No.", "Kind", "Searched for", "Hits"], [[t["number"], t["kind"], t["term"], t["hits"]] for t in terms])]
    term, encoding, q, start = ctx.q("term"), ctx.q("encoding"), ctx.q("q").strip()[:200], start_of(ctx)
    shown = [h for h in filter_hits(hits, term, encoding)
             if not q or q.lower() in f"{where_text(h)} {h['before']}{h['match']}{h['after']}".lower()]
    label = {t["number"]: t["term"] for t in terms}
    term_opts, encoding_opts = hit_options(terms, hits, term, encoding)
    body += [f'<form method="get" action="{ctx.curl("search")}"><input type="hidden" name="w" value="{attr(chosen)}">'
             f'<label>Term: <select name="term">{term_opts}</select></label>'
             f'<label>Encoding: <select name="encoding">{encoding_opts}</select></label>'
             f'<label>Place or text contains: <input type="text" name="q" value="{attr(q)}"></label><button type="submit">Show</button></form>',
             _nav(ctx, "search", start, len(shown), {"w": chosen, "term": term, "encoding": encoding, "q": q}),
             table(["Searched for", "Where", "Encoding", "Text around it"],
                   [[esc(label.get(h["term"], h["term"])), esc(where_text(h)), esc(h["encoding"]),
                     f"{esc(h['before'])}<mark>{esc(h['match'])}</mark>{esc(h['after'])}"] for h in shown[start:start + ROWS]], raw_cols=(0, 1, 2, 3))]
    if d.get("hash_lists"):
        found = d.get("hash_hits") or []
        body += [f"<h3>Files on a hash list ({len(found)})</h3>",
                 table(["Where", "Hash", "List", "Line"], [[where_text(h), f"{h['algorithm']} {h['hash']}", h["list"], h["line"]] for h in found[:ROWS]])]
    csv_name = chosen[:-5] + ".csv"
    body += [section("What was searched", d.get("searched")), section("What was not searched", d.get("not_checked") or d.get("not_searched"), open_=True)]
    if csv_name in work_files(ctx.case, r"search-[0-9]{3}\.csv"):
        body.append(f"<p>{link(ctx.curl(f'file/work/{csv_name}'), 'Download the hits as CSV')}</p>")
    return ok(ctx, "Search", body, current="search", limits=SEARCH_LIMITS)


def filter_hits(hits, term: str, encoding: str) -> list:
    """The hits of one term (its number) and one encoding; an empty value means any (both GUIs)."""
    return [h for h in hits if (not term or str(h["term"]) == term) and (not encoding or h["encoding"] == encoding)]


def hit_options(terms, hits, term: str, encoding: str) -> tuple:
    """The <option> lists of the two filters (both GUIs)."""
    return (options([("", "any")] + [(str(t["number"]), t["term"]) for t in terms], term),
            options([("", "any")] + [(e, e) for e in sorted({h["encoding"] for h in hits})], encoding))


def search_argv(ctx, fields) -> tuple:
    """(job label, run.py search arguments) from a search form, checked (both GUIs)."""
    argv = ["search", "--case", ctx.case.case_id]
    argv += [f"--text={t}" for t in _terms(fields, "text", "texts")] + [f"--pattern={t}" for t in _terms(fields, "pattern", "patterns")]
    if field(fields, "hash_list").strip():
        argv.append(f"--hash-list={check_input_file(field(fields, 'hash_list'), 'hash list')}")
    if len(argv) == 3:
        raise Refused("Give a text, a pattern or a hash list.")
    evidence, seconds = field(fields, "evidence"), field(fields, "max_seconds").strip()
    if evidence:
        if evidence not in evidence_ids(ctx.case):
            raise Refused("Choose evidence of this case.")
        argv += ["--evidence", evidence]
    argv += [flag for name, flag in (("ignore_case", "--ignore-case"), ("no_extracted", "--no-extracted")) if ticked(fields, name)]
    if seconds:
        if not re.fullmatch(r"[0-9]{1,5}", seconds) or not 1 <= int(seconds) <= 86400:
            raise Refused("The time limit must be a whole number from 1 to 86400.")
        argv += ["--max-seconds", seconds]
    return "Search the evidence", argv


def search(ctx, fields):
    label, argv = search_argv(ctx, fields)
    return ctx.gui.start_job(ctx, label, argv, ctx.case.case_id)


# -------------------------------------------------------------------------------------------------------------- copy
COPY_LIMITS = ("Copies a file (for example a disk image), not a disk: devices are refused here. The copier was tested only on our own image files, "
               "never on a real disk. The copy goes into the work folder of this case; run.py copy can write to another drive. An existing file is "
               "never replaced and nothing is deleted.")


def copy_records(case) -> list:
    """[(file name of the copy, run.py copy's result, may it be added as evidence)] from the copy work files. A copy may
    be added when the second read was equal and it lies in this case's work folder (both GUIs)."""
    out, inside = [], {n for n in work_files(case, r".+") if COPY_NAME.fullmatch(n)}
    for name in work_files(case, r"copy-[0-9]{3}\.json"):
        r = load_json(case, name).get("result") or {}
        made = Path(str(r.get("written_as"))).name
        here = bool(r.get("verified") and made in inside and Path(str(r.get("written_as"))) == case.dir / "work" / made)
        out.append((made, r, here))
    return out


def copy_page(ctx):
    body = [ctx.post(ctx.curl("do/copy"),
                     '<p><label>Full path of the source: <input type="text" name="source" required maxlength="1024" size="70"></label></p>'
                     '<p><label>Name of the copy in this case (new name, ending dd, img, raw, bin, iso, E01, pcap or pcapng): '
                     '<input type="text" name="name" required maxlength="90"></label></p>', "Copy and check (run.py copy)", cls="block"),
            "<p>The source is opened read-only. MD5 and SHA-256 are made while copying; then source and copy are both read again and compared. "
            "Sectors that cannot be read become zeros and are listed.</p>", "<h2>Copies in this case</h2>"]
    rows = []
    for made, r, here in copy_records(ctx.case):
        add = ctx.post(ctx.curl("do/evidence_add"), f'<input type="hidden" name="work" value="{attr(made)}"><input type="hidden" name="note" '
                       f'value="{attr(("copy of " + Path(str(r.get("source"))).name)[:300])}">', "Add as evidence") if here else "-"
        rows.append([esc(made), esc(r.get("source")), esc(r.get("size")), esc(r.get("sha256")), esc(r.get("md5")),
                     '<span class="ok">equal</span>' if r.get("verified") else '<span class="bad">NOT equal, do not use</span>',
                     esc(r.get("unreadable_sectors")), add])
    body.append(table(["Copy", "Source", "Bytes", "SHA-256", "MD5", "Second read", "Unreadable sectors", "Action"], rows, raw_cols=range(8)) if rows
                else "<p>No copies yet.</p>")
    return ok(ctx, "Copy evidence", body, current="copy", limits=COPY_LIMITS)


def copy_argv(ctx, fields) -> tuple:
    """(job label, run.py copy arguments) from a copy form, checked (both GUIs)."""
    source = check_evidence_path(ctx.gui.root, ctx.case.case_id, field(fields, "source")).strip()
    name = field(fields, "name").strip()
    if not COPY_NAME.fullmatch(name):
        raise Refused("The name of the copy may use letters, numbers, - and _ and must end in .dd, .img, .raw, .bin, .iso, .E01, .pcap or .pcapng.")
    return f"Copy {Path(source).name}", ["copy", "--case", ctx.case.case_id, "--source", source, "--dest", str(ctx.case.dir / "work" / name)]


def copy(ctx, fields):
    label, argv = copy_argv(ctx, fields)
    return ctx.gui.start_job(ctx, label, argv, ctx.case.case_id)


register(pages={"network": network_page, "search": search_page, "copy": copy_page}, actions={"search": search, "copy": copy},
         built={"network": "Network recordings", "search": "Search", "copy": "Copy evidence"})
