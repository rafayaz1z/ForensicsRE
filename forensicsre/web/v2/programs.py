"""GUI v2 step 4: programs and the Code Viewer inside the three panes.

Programs in the tree lists every program analysis (run.py analyze --addon programs_malware) and every code listing
(--addon code_viewer). A program analysis shows its sections as rows (the same sections as the classic GUI's Programs
page); a code listing shows its texts (listing, rebuilt source, pseudo-C ...). The Code tab shows a text 400 lines at a
time, searches it, and puts a second text beside it. Everything is read from the work files; nothing is run.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ...core.codes import code_text
from ..gui import Refused, work_file
from ..gui_programs import CODE_KINDS, PROGRAM_SECTIONS
from ..gui_view import load_text, work_files
from . import workbench as wb

PM_RX = r"E[0-9]{3,6}-programs_malware-[0-9]{3}\.json"
CV_RX = r"E[0-9]{3,6}-code_viewer-[0-9]{3}\.json"
TXT_RX = r"E[0-9]{3,6}-code_viewer-[0-9]{3}(?:-[a-z-]{1,30})?\.txt"
CODE_LINES = 400
MAX_PRETTY = 512 * 1024
SKIP = ("tool", "addon", "packs", "analyzed_at", "evidence", "file_type", "static_only", "findings")


def kind_of(name) -> str:
    m = re.search(r"-code_viewer-[0-9]{3}(?:-([a-z-]+))?\.txt$", name)
    k = (m.group(1) or "") if m else ""
    return dict(CODE_KINDS).get(k, k or "listing")


def runs(case):
    return work_files(case, PM_RX), work_files(case, CV_RX)


def ev_name(case, eid) -> str:
    e = next((e for e in case.evidence.all() if e["id"] == eid), None)
    return Path(e["path"]).name if e else eid


def ev_path(case, eid):
    from ...core.case import is_link
    e = next((e for e in case.evidence.all() if e["id"] == eid), None)
    if e is None:
        return None
    p = Path(e["path"])
    return p if p.is_file() and not is_link(p) else None


def texts_of(case, cv_name) -> list:
    stem = cv_name[:-5]
    names = work_files(case, re.escape(stem) + r"(?:-[a-z-]{1,30})?\.txt")
    return sorted(names, key=lambda n: (n != stem + ".txt", n))       # the listing itself first


def need(case, name, rx, what):
    if not re.fullmatch(rx, name or ""):
        raise Refused(f"This {what} name is not accepted.")
    if name not in work_files(case, re.escape(name)):
        raise wb.NotFound()
    return name


# ------------------------------------------------------------------------------------------------------- tree
def top(ctx, nodes):
    pm, cv = runs(ctx.case)
    for n in nodes:
        if n["id"] == "cat:programs":
            n["count"] = len(pm) + len(cv)
            n["children"] = bool(pm or cv)


def tree(ctx, node):
    if node != "cat:programs":
        return None
    case = ctx.case
    pm, cv = runs(case)
    items = [(n.split("-", 1)[0], 0, n) for n in pm] + [(n.split("-", 1)[0], 1, n) for n in cv]
    out = []
    for eid, k, n in sorted(items):
        if k == 0:
            out.append({"id": f"prog:{n}", "label": f"{eid} {ev_name(case, eid)} · analysis", "icon": "program",
                        "count": None, "children": False})
        else:
            out.append({"id": f"code:{n}", "label": f"{eid} {ev_name(case, eid)} · code", "icon": "code",
                        "count": len(texts_of(case, n)), "children": False})
    return out


# ------------------------------------------------------------------------------------------------------- views
def view(ctx, node, q):
    case = ctx.case
    if node == "cat:programs":
        pm, cv = runs(case)
        rows = []
        for n in pm:
            eid = n.split("-", 1)[0]
            d = wb.cached_json(case, n)
            s = d.get("summary") or {}
            rows.append({"kind": "program analysis", "evidence": eid, "name": ev_name(case, eid),
                         "what": s.get("headline") or d.get("file_type") or "", "attention": s.get("attention") or "-",
                         "work_file": n, "_row": f"pa:{n}", "_node": f"prog:{n}"})
        for n in cv:
            eid = n.split("-", 1)[0]
            d = wb.cached_json(case, n)
            ts = texts_of(case, n)
            rows.append({"kind": "code listing", "evidence": eid, "name": ev_name(case, eid),
                         "what": f"{len(ts)} text{'s' if len(ts) != 1 else ''}: " + ", ".join(kind_of(t) for t in ts)
                                 + (f"; problem: {d.get('problem')}" if d.get("problem") else ""),
                         "attention": "-", "work_file": n, "_row": f"cv:{n}", "_node": f"code:{n}"})
        cols = [wb.col("kind", "Kind"), wb.col("evidence", "Evidence"), wb.col("name", "Name"), wb.col("what", "What"),
                wb.col("attention", "Attention"), wb.col("work_file", "Work file")]
        return ("Programs", cols, rows, "No program analysis yet: choose the Programs and Malware or Code Viewer analysis "
                                        "for a program (\"no findings\" does not mean safe).")
    m = re.fullmatch(r"prog:(.{1,160})", node)
    if m:
        n = m.group(1)
        if not re.fullmatch(PM_RX, n) or n not in work_files(case, re.escape(n)):
            raise Refused("This program analysis is not one of this case's work files.")
        d = wb.cached_json(case, n)
        titles = dict(PROGRAM_SECTIONS)
        keys = [k for k, _ in PROGRAM_SECTIONS if d.get(k) not in (None, [], {})] + \
               [k for k in d if k not in titles and k not in SKIP and d.get(k) not in (None, [], {})]
        rows = []
        for k in keys:
            v = d.get(k)
            rows.append({"section": titles.get(k, k.replace("_", " ")), "key": k,
                         "items": len(v) if isinstance(v, (list, dict)) else 1, "_row": f"ps:{n}:{k}"})
        return (f"Program analysis {n}", [wb.col("section", "Section"), wb.col("items", "Items", "num"), wb.col("key", "Key")],
                rows, "This analysis has no sections with content.")
    m = re.fullmatch(r"code:(.{1,160})", node)
    if m:
        n = m.group(1)
        if not re.fullmatch(CV_RX, n) or n not in work_files(case, re.escape(n)):
            raise Refused("This code listing is not one of this case's work files.")
        rows = []
        for t in texts_of(case, n):
            p = case.dir / "work" / t
            rows.append({"file": t, "kind": kind_of(t), "size": p.stat().st_size, "_row": f"ct:{t}"})
        return (f"Code listing {n}", [wb.col("file", "File"), wb.col("kind", "Kind"), wb.col("size", "Size", "num")], rows,
                "This code listing saved no texts (see its Metadata for the reason).")
    return None


# -------------------------------------------------------------------------------------------------------- rows
def row(ctx, r):
    case = ctx.case
    m = re.fullmatch(r"(pa|cv|ct|ps):(.{1,200})", r)
    if not m:
        return None
    kind, rest = m.groups()
    if kind == "ps":
        mm = re.fullmatch(r"(.{1,160}):([a-z_]{1,40})", rest)
        if not mm or not re.fullmatch(PM_RX, mm.group(1)):
            raise Refused("This row is not known.")
        n = need(case, mm.group(1), PM_RX, "work file")
        d = wb.cached_json(case, n)
        key = mm.group(2)
        if key not in d or key in SKIP:
            raise wb.NotFound()
        pretty = json.dumps(d[key], indent=2, ensure_ascii=False)
        cut = len(pretty) > MAX_PRETTY
        title = dict(PROGRAM_SECTIONS).get(key, key)
        return {"kind": "section", "title": f"{title} ({n})", "content": None,
                "meta": [["Section", title], ["Work file", n], ["Shown", "the first 512 KiB" if cut else "all"]],
                "pretty": code_text(pretty[:MAX_PRETTY], single_line=False), "evidence": n.split("-", 1)[0],
                "match": [n]}
    if kind in ("pa", "cv"):
        n = need(case, rest, PM_RX if kind == "pa" else CV_RX, "work file")
        eid = n.split("-", 1)[0]
        d = wb.cached_json(case, n)
        ev = d.get("evidence") or {}
        s = d.get("summary") or {}
        meta = [["Evidence", f"{eid} {ev.get('path') or ''}"], ["SHA-256", ev.get("sha256")],
                ["Add-on", f"{(d.get('addon') or {}).get('id')} {(d.get('addon') or {}).get('version')}"],
                ["Analyzed", d.get("analyzed_at")], ["Static only (never run)", "yes" if d.get("static_only") else "no"],
                ["Work file", n]]
        if kind == "pa":
            meta += [["File type", d.get("file_type")], ["Headline", s.get("headline")], ["Attention", s.get("attention")],
                     ["Why", s.get("attention_reason")], ["Not checked", "; ".join(s.get("not_checked") or []) or "-"]]
        else:
            meta += [["Problem", d.get("problem") or "none"]]
        source = "programs_malware" if kind == "pa" else "code_viewer"
        cv = [x for x in work_files(case, CV_RX) if x.startswith(eid + "-")]
        texts = texts_of(case, n) if kind == "cv" else (texts_of(case, cv[-1]) if cv else [])
        return {"kind": "program" if kind == "pa" else "code", "title": f"{eid} {ev_name(case, eid)} ({n})",
                "content": ev_path(case, eid), "meta": meta, "evidence": eid, "match": [n], "name": ev_name(case, eid),
                "texts": texts, "finding_filter": lambda f: f.get("evidence_id") == eid and f.get("source") == source}
    n = need(case, rest, TXT_RX, "code text")
    cv_name = re.sub(r"(?:-[a-z-]{1,30})?\.txt$", ".json", n)
    texts = texts_of(case, cv_name) if cv_name in work_files(case, re.escape(cv_name)) else [n]
    if n not in texts:
        texts = [n] + texts
    p = work_file(case, n)
    return {"kind": "codetext", "title": f"{n} ({kind_of(n)})", "content": p,
            "meta": [["File", n], ["Kind", kind_of(n)], ["Size", p.stat().st_size], ["Code listing", cv_name]],
            "evidence": n.split("-", 1)[0], "match": [cv_name], "name": n, "texts": texts, "default": n}


# ---------------------------------------------------------------------------------------------------- code tab
def code_tab(ctx, info):
    texts = info.get("texts")
    if not texts:
        if info["kind"] == "program":
            return {"message": "No code listing for this program yet: choose the Code Viewer analysis for it."}
        return None
    left = ctx.q("file") or info.get("default") or texts[0]
    right = ctx.q("right")
    if left not in texts or (right and right not in texts):
        raise Refused("Choose a text of this code listing.")
    start = wb._int_q(ctx, "start", 1, 1, 10 ** 8)
    find = ctx.q("find").strip()[:200].lower()

    def part(name):
        lines = load_text(ctx.case, name)
        return {"name": name, "kind": kind_of(name), "start": start, "total": len(lines),
                "lines": [code_text(x) for x in lines[start - 1:start - 1 + CODE_LINES]]}, lines
    out = {"files": [{"name": t, "kind": kind_of(t)} for t in texts], "page": CODE_LINES,
           "limits": "Listings are the tool's own reading of the instructions; rebuilt source and pseudo-C are "
                     "approximations, and a part that could not be rebuilt is shown as instructions. Nothing is run."}
    out["left"], lines = part(left)
    if right:
        out["right"], _ = part(right)
    if find:
        out["matches"] = [i + 1 for i, x in enumerate(lines) if find in x.lower()][:200]
        out["find"] = find
    return out


wb.EXT_TOP.append(top)
wb.EXT_TREE.append(tree)
wb.EXT_VIEW.append(view)
wb.EXT_ROW.append(row)
wb.EXT_CODE.append(code_tab)
