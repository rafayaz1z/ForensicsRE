"""Read-only views of a case's work files for the GUI: a generic JSON renderer (tables for lists of records,
key/value tables for objects) and a text viewer with search, paging and side by side. Nothing here writes.

Limits are stated on the page: lists show at most ROWS records, texts PAGE lines at a time, long values are cut and
say so; the full file is always one click away as a download."""
from __future__ import annotations

import html as _html
import json
import re

from ..core.case import is_link
from .gui import Refused, attr, esc, link, options

ROWS = 200
PAGE = 400
CUT = 3000
MAX_JSON = 64 * 1024 * 1024
MAX_TEXT = 128 * 1024 * 1024
WORK_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,150}")


def work_files(case, pattern) -> list:
    """Names of files in the case's work folder that match a regular expression (no links)."""
    work = case.dir / "work"
    if is_link(work) or not work.is_dir():
        return []
    rx = re.compile(pattern)
    return sorted(p.name for p in work.iterdir() if rx.fullmatch(p.name) and p.is_file() and not is_link(p))


def load_json(case, name):
    if not WORK_NAME.fullmatch(name or "") or ".." in name:
        raise Refused("This file name is not accepted.")
    p = case.dir / "work" / name
    if is_link(p) or not p.is_file():
        raise Refused("No such work file in this case.")
    if p.stat().st_size > MAX_JSON:
        raise Refused("The work file is too large to show here; download it.")
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise Refused(f"The work file could not be read: {type(exc).__name__}.")


def load_text(case, name) -> list:
    if not WORK_NAME.fullmatch(name or "") or ".." in name:
        raise Refused("This file name is not accepted.")
    p = case.dir / "work" / name
    if is_link(p) or not p.is_file():
        raise Refused("No such work file in this case.")
    if p.stat().st_size > MAX_TEXT:
        raise Refused("The text is too large to show here; download it.")
    return p.read_text(encoding="utf-8", errors="replace").splitlines()


def scalar(v) -> str:
    if v is None:
        return "-"
    if isinstance(v, bool):
        return "yes" if v else "no"
    s = str(v)
    if len(s) > CUT:
        return esc(s[:CUT]) + f" <em>[cut: {len(s)} characters; download the work file for all]</em>"
    return esc(s, single_line=False)


def render(v, depth=0) -> str:
    """Any JSON value as HTML (everything escaped)."""
    if isinstance(v, dict):
        if not v:
            return "<em>empty</em>"
        if depth >= 4:
            return _pre(v)
        rows = "".join(f"<tr><th scope=\"row\">{esc(k)}</th><td>{render(x, depth + 1)}</td></tr>" for k, x in v.items())
        return f"<table>{rows}</table>"
    if isinstance(v, list):
        if not v:
            return "<em>none</em>"
        if all(isinstance(x, dict) for x in v):
            cols = []
            for x in v[:ROWS]:
                for k in x:
                    if k not in cols:
                        cols.append(k)
            if len(cols) <= 14 and depth < 4:
                head = "".join(f"<th scope=\"col\">{esc(c)}</th>" for c in cols)
                body = "".join("<tr>" + "".join(f"<td>{render(x.get(c), depth + 1)}</td>" for c in cols) + "</tr>"
                               for x in v[:ROWS])
                more = f"<p><em>{len(v) - ROWS} more not shown (first {ROWS} of {len(v)}).</em></p>" if len(v) > ROWS else ""
                return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>{more}"
        if all(not isinstance(x, (dict, list)) for x in v):
            items = "".join(f"<li>{scalar(x)}</li>" for x in v[:ROWS])
            more = f"<li><em>{len(v) - ROWS} more not shown</em></li>" if len(v) > ROWS else ""
            return f"<ul>{items}{more}</ul>"
        return "".join(f"<div>{render(x, depth + 1)}</div>" for x in v[:ROWS])
    return scalar(v)


def _pre(v) -> str:
    text = json.dumps(v, ensure_ascii=False, indent=1)
    if len(text) > CUT * 4:
        text = text[:CUT * 4] + "\n[cut; download the work file for all]"
    return f"<pre>{esc(text, single_line=False)}</pre>"


def section(title, value, open_=False) -> str:
    """A collapsible section of one key; empty values say "not present in this analysis"."""
    if value in (None, {}, []):
        return f"<details><summary>{_html.escape(title)}: not present in this analysis</summary></details>"
    return (f"<details{' open' if open_ else ''}><summary>{_html.escape(title)}</summary>{render(value)}</details>")


def file_picker(ctx, page_name, names, chosen, param="w", label="Work file") -> str:
    if not names:
        return ""
    return (f'<form method="get" action="{ctx.curl(page_name)}"><label>{_html.escape(label)}: '
            f'<select name="{attr(param)}">{options([(n, n) for n in names], chosen)}</select></label>'
            '<button type="submit">Show</button></form>')


def download_link(ctx, name) -> str:
    return link(ctx.curl(f"file/work/{name}"), f"Download {name}")


def text_view(ctx, page_name, name, query, start, keep=None) -> str:
    """Lines of one text work file: PAGE lines from `start`, or (with a query) the lines that contain it."""
    lines = load_text(ctx.case, name)
    out = []
    if query:
        hits = [i for i, line in enumerate(lines) if query.lower() in line.lower()]
        out.append(f"<p>{len(hits)} lines contain &quot;{esc(query)}&quot;" + (f" (the first {ROWS} are shown)" if len(hits) > ROWS else "") + ".</p>")
        rows = []
        for i in hits[:ROWS]:
            rows.append(f"{i + 1:>7}  " + _mark(lines[i], query))
        out.append('<pre class="code">' + "\n".join(rows) + "</pre>")
        return "".join(out)
    start = max(0, min(start, max(0, len(lines) - 1)))
    chunk = lines[start:start + PAGE]
    nav = []
    params = dict(keep or {})
    if start > 0:
        nav.append(link(ctx.curl(page_name) + "?" + _qs(params, start=max(0, start - PAGE)), "Previous lines"))
    if start + PAGE < len(lines):
        nav.append(link(ctx.curl(page_name) + "?" + _qs(params, start=start + PAGE), "Next lines"))
    out.append(f"<p>Lines {start + 1} to {start + len(chunk)} of {len(lines)}. " + " | ".join(nav) + "</p>")
    out.append('<pre class="code">' + "\n".join(f"{start + i + 1:>7}  {esc(line, single_line=False)}"
                                                 for i, line in enumerate(chunk)) + "</pre>")
    return "".join(out)


def _mark(line, query) -> str:
    parts = re.split("(" + re.escape(query) + ")", line, flags=re.IGNORECASE)
    return "".join(f"<mark>{esc(p)}</mark>" if i % 2 else esc(p, single_line=False) for i, p in enumerate(parts))


def _qs(params, **more) -> str:
    from urllib.parse import urlencode
    d = {k: v for k, v in {**params, **more}.items() if v not in (None, "")}
    return urlencode(d)                     # link() escapes it once


def start_of(ctx) -> int:
    s = ctx.q("start", "0")
    return int(s) if s.isdigit() and len(s) < 10 else 0
