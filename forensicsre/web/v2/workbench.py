"""GUI v2 step 3: the main window of a case in three panes (read only).

  left    the tree: data sources (volumes, folders, deleted entries, carved files), results by category (findings by
          severity, programs, pictures, deleted and carved, Windows traces, web history, network, archives and
          documents, vulnerabilities), timeline, reports, custody log;
  middle  a table (sortable, filterable, searchable, paged) of the chosen tree node, from api/view;
  bottom  detail tabs of the chosen row (Hex, Text, Strings, Metadata, Preview, Code, Finding, Custody), from api/detail.

Everything here reads files that run.py wrote (findings.jsonl, custody.jsonl, evidence.json, work files, reports)
or, for Hex/Text/Strings/Preview, the bytes of a saved file or of the evidence (opened "rb"). Nothing is written,
except by the two buttons Make timeline and Make report, which run run.py timeline / run.py report as jobs.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from pathlib import Path
from urllib.parse import quote

from ...core.case import is_link
from ...core import extract as extraction
from ...core import recover as recovery
from ...core.codes import code_text
from ..gui import Refused, attr, esc, work_file
from ..gui_view import load_json, work_files
from . import batch as batches
from . import route
from .layout import CSP, as_json, empty, icon, page
from .start import case_info, field, open_case

CASE = r"c/([A-Za-z0-9][A-Za-z0-9_-]{1,63})"
WNAME = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,150}"
SEVS = ("critical", "high", "medium", "low", "info")
SEV_RANK = {s: i for i, s in enumerate(reversed(SEVS))}
CATS = [("disk", "Disk and file systems", "disk"), ("deleted", "Deleted and carved", "trash"),
        ("coverup", "Cover-up signs", "eye"), ("programs", "Programs", "program"), ("pictures", "Pictures", "picture"),
        ("windows", "Windows traces", "windows"), ("web", "Web history", "globe"), ("network", "Network", "network"),
        ("archives", "Archives and documents", "archive"), ("vulns", "Vulnerabilities", "bug"),
        ("notes", "Examiner notes", "flag"), ("other", "Other findings", "info")]
# The home category of each add-on's findings (every add-on with code has one; a test checks it). A finding can be
# in more categories: see categories().
HOME = {"disk": "disk", "anti_cover_up": "coverup", "programs_malware": "programs", "code_viewer": "programs",
        "pictures": "pictures", "windows_activity": "windows", "web_activity": "web", "network": "network",
        "vulnerability_check": "vulns", "manual": "notes"}
# Categories whose table is not a list of findings (programs, files, hosts): their findings are in a child node.
SPECIAL = ("programs", "deleted", "vulns")
SHOW_IF_ANY = ("notes", "other")         # shown in the tree only when they hold findings
DELETED_TAGS = {"deleted_files", "fat_deleted", "ntfs_deleted", "ext_deleted", "carved_files", "carving"}
COVERUP_TAGS = {"fat_time_anomaly", "ntfs_si_fn_times", "ntfs_future_time", "ext_future_time", "timestomp",
                "anti_forensics", "changed-dates",
                "log-cleared", "cleared_logs", "event:1102", "event:104"}
ARCHIVE_TAGS = {"archive", "split-archive", "document", "macro", "pdf", "office", "script", "xlm", "installer", "zip"}
ARCHIVE_WORDS = re.compile(r"\b(archive|zip|7z|7-zip|rar|cab|chm|msi|inno|pdf|macro|macros|office|excel|word document|"
                           r"vba|installer)\b", re.I)
TABS = ("hex", "text", "strings", "meta", "preview", "code", "finding", "custody")
PDF_PREVIEW = 4 * 1024 * 1024
TAB_LABELS = ("Hex", "Text", "Strings", "Metadata", "Preview", "Code", "Finding", "Custody")
HEX_PAGE = 4096
TEXT_MAX = 256 * 1024
STRINGS_SCAN = 1024 * 1024
MAX_PAGE = 1000
MAX_BLOB = 32 * 1024 * 1024
PICTURE_TYPES = {"jpeg": "image/jpeg", "png": "image/png", "gif": "image/gif", "bmp": "image/bmp", "webp": "image/webp"}
BLOB_CSP = "default-src 'none'; frame-ancestors 'none'"

_cache = {}

# Later steps (v2/programs.py, v2/vuln.py) add their tree nodes, views, rows and the Code tab here.
EXT_TOP = []        # fn(ctx, top nodes) -> None (may change counts)
EXT_TREE = []       # fn(ctx, node) -> list of nodes or None
EXT_VIEW = []       # fn(ctx, node, q) -> (title, columns, rows, empty message) or None
EXT_ROW = []        # fn(ctx, row) -> info dict or None (raises Refused or NotFound)
EXT_CODE = []       # fn(ctx, info) -> dict for the Code tab or None


def cached_json(case, name):
    """A work file as JSON, kept while its size and time do not change (at most 24 files)."""
    p = case.dir / "work" / name
    try:
        st = p.stat()
    except OSError:
        raise Refused("No such work file in this case.")
    key = (str(p), st.st_mtime_ns, st.st_size)
    if key not in _cache:
        if len(_cache) > 24:
            _cache.pop(next(iter(_cache)))
        _cache[key] = load_json(case, name)
    return _cache[key]


# --------------------------------------------------------------------------------------------------- case data
def disk_runs(case) -> list:
    """[(work file name, evidence id, data)] of every disk analysis."""
    out = []
    for name in work_files(case, r"E[0-9]{3,6}-disk-[0-9]{3}\.json"):
        try:
            out.append((name, name.split("-", 1)[0], cached_json(case, name)))
        except Refused:
            continue
    return out


def volumes(case) -> list:
    """[{listing, kind, where, label, evidence, run}] of every volume with a listing file."""
    out = []
    for run, eid, d in disk_runs(case):
        for kind, key in (("fat", "fat_volumes"), ("ntfs", "ntfs_volumes"), ("ext", "ext_volumes")):
            for v in d.get(key) or []:
                lf = v.get("listing_file")
                if isinstance(lf, str) and re.fullmatch(WNAME, lf):
                    label = f"{v.get('where') or 'volume'} · {v.get('type') or kind.upper()}"
                    out.append({"listing": lf, "kind": kind, "where": v.get("where") or "", "label": label,
                                "evidence": eid, "run": run})
    return out


def volume_of(case, listing) -> dict:
    v = next((v for v in volumes(case) if v["listing"] == listing), None)
    if v is None:
        raise Refused("This volume listing is not one of this case's disk analyses.")
    return v


KIND_EXT = {
    "picture": {"jpg", "jpeg", "png", "gif", "bmp", "webp", "tif", "tiff", "heic", "ico"},
    "program": {"exe", "dll", "sys", "scr", "com", "ocx", "cpl", "elf", "so", "o", "ko", "msi", "apk", "dex",
                "jar", "class", "ps1", "vbs", "js", "bat", "cmd", "sh", "py"},
    "archive": {"zip", "7z", "rar", "cab", "gz", "tgz", "bz2", "xz", "tar", "iso", "chm"},
    "document": {"txt", "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "xlsb", "ppt", "pptx", "rtf", "odt", "csv",
                 "log", "md", "htm", "html", "xml", "json", "eml", "msg"},
}


def file_kind(name, is_dir) -> str:
    """The icon kind of a listed entry, by its name only (the content is not read here; the add-ons type by content)."""
    if is_dir:
        return "folder"
    ext = str(name or "").rsplit(".", 1)[-1].lower() if "." in str(name or "") else ""
    return next((k for k, exts in KIND_EXT.items() if ext in exts), "file")


def inside(ents, path) -> dict:
    here = [x for x in ents if x["parent"] == path and x["path"] != path]
    n = {"files": sum(1 for x in here if not x["is_dir"]), "folders": sum(1 for x in here if x["is_dir"]),
         "deleted": sum(1 for x in here if x["deleted"])}
    n["title"] = (f'{n["files"]} file{"" if n["files"] == 1 else "s"}, {n["folders"]} folder'
                  f'{"" if n["folders"] == 1 else "s"} directly inside; {n["deleted"]} deleted')
    return n


def _times(t) -> str:
    return "; ".join(f"{k} {v}" for k, v in (t or {}).items() if v and v != "not set")


def entries(case, listing) -> list:
    """The files and folders of one volume listing, in one shape for the table."""
    v = volume_of(case, listing)
    d = cached_json(case, listing)
    rows = []

    def add(path, name, is_dir, size, deleted, times, extracted, sha, extra="", rkey=None, lkey=None):
        path = path if isinstance(path, str) and path else (f"/{name}" if name else "(no path)")
        name = name or path.rstrip("/").rsplit("/", 1)[-1] or path
        parent = path.rsplit("/", 1)[0] or "/" if path.startswith("/") else "/"
        t = times if isinstance(times, dict) else {}
        if isinstance(extracted, str) and not extraction.stored(extracted):
            extra = "; ".join(x for x in (extra, extracted) if x)      # a reason, such as "not extracted (limit)"
            extracted = None
        rows.append({"idx": len(rows), "path": path, "name": name, "parent": parent, "is_dir": bool(is_dir),
                     "size": size if isinstance(size, int) else None, "deleted": bool(deleted),
                     "modified": t.get("modified") if t.get("modified") not in (None, "not set") else "",
                     "times": _times(t), "extracted": extracted if isinstance(extracted, str) else None,
                     "sha256": sha if isinstance(sha, str) else "", "extra": extra,
                     "rkey": rkey if deleted and not is_dir else None,
                     "lkey": lkey if not deleted and not is_dir else None})
    if v["kind"] == "fat":
        for e in d.get("entries") or []:
            if isinstance(e, dict):
                add(e.get("path"), e.get("name"), e.get("is_dir"), e.get("size"), e.get("deleted"), e.get("times"),
                    e.get("extracted"), e.get("sha256"), rkey=recovery.row_key("fat", e),
                    lkey=extraction.live_key("fat", e))
    elif v["kind"] == "ext":
        for e in d.get("entries") or []:
            if isinstance(e, dict):
                add(e.get("path"), e.get("name"), e.get("type") in ("dir", "directory", "folder"), e.get("size"), False,
                    e.get("times"), e.get("extracted"), e.get("sha256"), str(e.get("type") or ""),
                    lkey=extraction.live_key("ext", e) if e.get("type") == "file" else None)
        for e in d.get("deleted") or []:
            if isinstance(e, dict):
                add(recovery.entry_path("ext4", e), e.get("name"), e.get("dirent_type") in ("dir", "directory"),
                    e.get("size"), True, e.get("times"), None, None,
                    f"leftover folder entry; inode {e.get('inode')}: {e.get('inode_state') or 'state not read'}",
                    rkey=recovery.row_key("ext", e))
    else:
        for r in d.get("records") or []:
            if not isinstance(r, dict) or (not r.get("path") and not r.get("names")):
                continue
            size = r.get("content_size") if isinstance(r.get("content_size"), int) else None
            for a in r.get("attributes") or []:
                if size is None and isinstance(a, dict) and (a.get("type_name") == "$DATA" or a.get("name") == "$DATA") \
                        and not a.get("stream_name") and a.get("type") in (None, "0x80"):
                    size = a.get("real_size", a.get("size"))
            ntimes = r.get("times") or r.get("si_times") or {}
            if not ntimes:
                fn0 = next((x for x in r.get("fn") or [] if isinstance(x, dict)), {})
                ntimes = {f"{k} ($FILE_NAME)": v for k, v in (fn0.get("times") or {}).items()}
            names = r.get("names") or []
            first = names[0] if names else None              # the NTFS listing stores names as text
            nm = first if isinstance(first, str) else (first.get("name") if isinstance(first, dict) else None)
            path = r.get("path")
            if not (isinstance(path, str) and path) and nm:
                path = f"<path not known>/{nm}"           # never shown as if it sat in the root folder
            add(path, nm, r.get("is_dir"), size, not r.get("in_use"), ntimes,
                r.get("extracted"), r.get("sha256"), f"record {r.get('number')}", rkey=recovery.row_key("ntfs", r),
                lkey=extraction.live_key("ntfs", r) if r.get("content") != "no unnamed $DATA stream" else None)
    return rows


def recovered(case) -> dict:
    """{(listing, row key): result} of the case's recovery runs (core/recover.py: copies whose SHA-256 still matches
    their files_recovered custody entry)."""
    try:
        return recovery.recovered_index(case)
    except OSError:
        return {}


def extracted(case) -> dict:
    try:
        return extraction.extracted_index(case)
    except OSError:
        return {}


def carved(case) -> list:
    out = []
    for run, eid, d in disk_runs(case):
        for n, f in enumerate(((d.get("carving") or {}).get("files") or [])):
            if isinstance(f, dict):
                out.append({"run": run, "n": n, "evidence": eid, "type": f.get("type"), "offset": f.get("offset"),
                            "length": f.get("length"), "sha256": f.get("sha256") or "", "where": f.get("where") or "",
                            "confidence": f.get("confidence"), "how": f.get("how"), "stored_as": f.get("stored_as")})
    return out


def findings(case) -> list:
    found, _ = case.findings.read()
    out = []
    for f in found:
        d = {k: getattr(f, k, None) for k in ("id", "title", "detail", "severity", "source", "created", "evidence_id",
                                              "location", "event_time", "confidence", "tags", "not_checked")}
        out.append(d)
    return out


def stored_findings(case) -> dict:
    """{id: every stored field of the finding} as findings.jsonl holds it (read only; unreadable lines left out)."""
    p = case.dir / "findings.jsonl"
    if is_link(p) or not p.is_file() or p.stat().st_size > 256 * 1024 * 1024:
        return {}
    out = {}
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if isinstance(d, dict) and isinstance(d.get("id"), str):
            out[d["id"]] = d
    return out


CORE_CODE = {"files_recovered": {"id": "recovery (forensicsre/core/recover.py)"},
             "file_extracted": {"id": "extraction (forensicsre/core/extract.py)"},
             "files_exported": {"id": "export (forensicsre/core/export.py)"},
             "timeline_created": {"id": "timeline (forensicsre/core/timeline.py)"}}


def made_by(case, fid) -> dict | None:
    """The custody entry that made a finding: an analysis, a timeline, a scan or finding add (its "findings" list or
    its finding id names it)."""
    for e in custody(case):
        d = e.get("detail") if isinstance(e.get("detail"), dict) else {}
        names = d.get("findings") if isinstance(d.get("findings"), list) else []
        if fid in names or d.get("finding_id") == fid or (e.get("action") == "finding_added" and d.get("id") == fid):
            addon = d.get("addon") if isinstance(d.get("addon"), dict) else {}
            if not addon:
                code = d.get("code") if isinstance(d.get("code"), dict) else CORE_CODE.get(e.get("action"))
                if code:
                    addon = {"id": code.get("id"), "version": code.get("version") or e.get("version")}
            outs = d.get("outputs")
            files = sorted(outs) if isinstance(outs, dict) else [x for x in (outs or []) if isinstance(x, str)]
            return {"action": e.get("action"), "custody_seq": e.get("seq"), "time": e.get("time"),
                    "addon": addon.get("id") or d.get("source"), "version": addon.get("version"),
                    "evidence_id": d.get("evidence_id"), "work_files": [f for f in files if re.fullmatch(WNAME, f)],
                    "chosen_by": d.get("addon_chosen_by")}
    return None


def guides_for(root, f_obj) -> list:
    """Guides whose trigger fits this one finding (the rule table's matching, helper/guides.py)."""
    from ...helper.guides import finding_matches, load_all
    try:
        packs, _ = load_all(root)
    except Exception:  # noqa: BLE001 - a broken guide pack only removes the guides here
        return []
    view = {"tags": [x for x in (f_obj.get("tags") or []) if isinstance(x, str)], "title": f_obj.get("title") or ""}
    hits = []
    for pk in packs:
        for g in pk["guides"]:
            cond = finding_matches(g["trigger"], view)
            if cond:
                hits.append((pk, g, cond))
    replaced = {r for _, g, _ in hits for r in g.get("replaces", [])}
    return [{"id": g["id"], "title": code_text(g["title"]), "meaning": code_text(g["meaning"]),
             "next_steps": [code_text(s) for s in g["next_steps"]], "limits": [code_text(s) for s in g["limits"]],
             "pack": f"{pk['id']} {pk['version']}", "why": f"{cond[0]} {cond[1]}"}
            for pk, g, cond in hits if g["id"] not in replaced]


QUOTED_PATH = re.compile(r'"(/[^"\n]{1,400})"')


def finding_links(ctx, f_obj) -> list:
    """Rows a finding names: its evidence, the volumes and carving runs of that evidence, and quoted paths of its
    detail or location found in those volume listings."""
    case = ctx.case
    base = ctx.url(f"v2/c/{case.case_id}/")
    from urllib.parse import urlencode

    def link(label, node, row, tab="meta"):
        return {"label": code_text(label), "node": node, "row": row, "tab": tab,
                "href": base + "?" + urlencode({"node": node, "row": row, "tab": tab})}
    out = []
    eid = f_obj.get("evidence_id")
    ev = next((e for e in case.evidence.all() if e["id"] == eid), None)
    if ev is None:
        return out
    out.append(link(f"{eid} {Path(ev['path']).name}", "sources", f"ev:{eid}"))
    text = f"{f_obj.get('detail') or ''}\n\"{f_obj.get('location') or ''}\""
    wanted = list(dict.fromkeys(QUOTED_PATH.findall(text)))[:40]
    for v in volumes(case):
        if v["evidence"] != eid:
            continue
        out.append(link(f"Volume {v['label']}", f"dir:{v['listing']}:/", f"ev:{eid}"))
        if not wanted:
            continue
        by_path = {}
        for e in entries(case, v["listing"]):
            by_path.setdefault(e["path"], e)
        for path in wanted:
            e = by_path.get(path)
            if e is not None:
                out.append(link(("deleted: " if e["deleted"] else "") + e["path"], f"dir:{v['listing']}:{e['parent']}",
                                f"file:{v['listing']}:{e['idx']}"))
    for run in sorted({c["run"] for c in carved(case) if c["evidence"] == eid}):
        out.append(link("Carved files", f"carved:{run}", f"carved:{run}:0"))
    return out[:60]


EV_IN_TEXT = re.compile(r"\b(E\d{3,6})\]?$")


def detail_structure(ctx, f_obj) -> dict | None:
    """core/detail_items.parse of the finding's detail, every item that names a file or an MFT record linked to its
    row in a volume listing of the finding's evidence (the timeline's lines name their evidence at the end). An item
    is linked only when exactly one listed entry fits: a name that fits several entries is not linked."""
    from urllib.parse import urlencode
    from ...core import detail_items
    s = detail_items.parse(f_obj.get("detail"))
    if s is None:
        return None
    case = ctx.case
    base = ctx.url(f"v2/c/{case.case_id}/")
    index = {}

    def listings(eid):
        if eid not in index:
            rows = []
            for v in volumes(case):
                if v["evidence"] == eid:
                    rows += [(v, e) for e in entries(case, v["listing"])]
            index[eid] = rows
        return index[eid]
    for r in s["items"]:
        eid = f_obj.get("evidence_id")
        m = EV_IN_TEXT.search(r.get("detail") or "")
        if m:
            eid = m.group(1)
        if not eid or not (r["path"] or r["name"] or r["record"] is not None):
            continue
        rows = listings(eid)
        if r["path"]:
            hits = [x for x in rows if x[1]["path"] == r["path"]]
        elif r["record"] is not None:
            hits = [x for x in rows if x[1]["extra"] == f"record {r['record']}"]
        else:
            hits = [x for x in rows if x[1]["name"] == r["name"]]
        if len(hits) == 1:
            v, e = hits[0]
            node, row = f"dir:{v['listing']}:{e['parent']}", f"file:{v['listing']}:{e['idx']}"
            r.update(node=node, row=row, tab="meta", href=base + "?" + urlencode({"node": node, "row": row, "tab": "meta"}))
            r["deleted"] = r["deleted"] or e["deleted"]       # the listed entry says so even when the line does not
        elif len(hits) > 1:
            r["note"] = f"{len(hits)} listed entries fit this name; none is linked"
    for k in ("intro", "outro"):
        s[k] = [code_text(x, single_line=False) for x in s[k]]
    s["fields"] = [[code_text(a), code_text(b)] for a, b in s["fields"]]
    for r in s["items"]:
        for k in ("text", "when", "item", "why", "detail", "where", "group"):
            if isinstance(r.get(k), str):
                r[k] = code_text(r[k])
        r["values"] = [code_text(x) for x in r["values"]]
    s["more"] = code_text(s["more"])
    s["middle"] = [code_text(x) for x in s.get("middle") or []]
    return s


def categories(f) -> list:
    """The tree categories of one finding, home first: the add-on's home (programs and archives are split by the
    archive tags and words), Deleted and carved for disk findings about deleted or carved files, Cover-up signs for
    changed times and cleared logs from any add-on. A finding no category fits is in "other"."""
    tags = {t for t in (f.get("tags") or []) if isinstance(t, str)}
    src = f.get("source")
    out = []
    home = HOME.get(src)
    if home == "programs" and (tags & ARCHIVE_TAGS or ARCHIVE_WORDS.search(str(f.get("title") or ""))):
        home = "archives"
    if home:
        out.append(home)
    if src == "disk" and tags & DELETED_TAGS:
        out.append("deleted")
    if tags & COVERUP_TAGS and "coverup" not in out:
        out.append("coverup")
    return out or ["other"]


def custody(case) -> list:
    p = case.dir / "custody.jsonl"
    if is_link(p) or not p.is_file():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            out.append({"seq": None, "action": "(line could not be read)", "detail": line[:200]})
    return out


def timeline_rows(case):
    names = work_files(case, r"timeline-[0-9]{3}\.csv")
    if not names:
        return None, []
    name = names[-1]
    p = case.dir / "work" / name
    if is_link(p) or p.stat().st_size > 64 * 1024 * 1024:
        raise Refused("The timeline is too large to show here; open it in the classic GUI.")
    return name, list(csv.DictReader(io.StringIO(p.read_text(encoding="utf-8", errors="replace"))))


def report_folders(case) -> list:
    base = case.dir / "reports"
    if is_link(base) or not base.is_dir():
        return []
    out = []
    for p in sorted(base.iterdir()):
        if re.fullmatch(r"R[0-9]{4,9}", p.name) and p.is_dir() and not is_link(p):
            files = sorted(x.name for x in p.iterdir() if x.is_file() and not is_link(x))
            out.append({"id": p.name, "files": files, "time": p.stat().st_mtime})
    return out


# ----------------------------------------------------------------------------------------------------- the tree
def node_counts(case):
    fs = findings(case)
    cats = {c: 0 for c, _, _ in CATS}
    for f in fs:
        for c in categories(f):
            cats[c] += 1
    finding_counts = dict(cats)
    deleted = sum(1 for v in volumes(case) for e in entries(case, v["listing"]) if e["deleted"]) + len(carved(case))
    cats["deleted"] = deleted
    cats["_findings"] = finding_counts
    sev = {s: sum(1 for f in fs if f.get("severity") == s) for s in SEVS}
    return fs, cats, sev


def _findings_node(case, node) -> list:
    """The child "Findings" of Programs, Deleted and carved, and Vulnerabilities."""
    c = node[4:] if node.startswith("cat:") else ""
    if c not in SPECIAL:
        return []
    n = sum(1 for f in findings(case) if c in categories(f))
    return [{"id": f"catf:{c}", "label": "Findings", "icon": "flag", "count": n, "children": False}]


def tree_nodes(ctx, node):
    case = ctx.case
    if not node:
        fs, cats, _ = node_counts(case)
        tl_name, tl = timeline_rows(case)
        nodes = [{"id": "sources", "label": "Data sources", "icon": "disk", "count": len(case.evidence.all()), "children": True},
                 {"id": "findings", "label": "Findings", "icon": "flag", "count": len(fs), "children": True}]
        nodes += [{"id": f"cat:{c}", "label": label, "icon": ic, "count": cats[c], "children": c in SPECIAL}
                  for c, label, ic in CATS if c not in SHOW_IF_ANY or cats[c]]
        nodes += [{"id": "timeline", "label": "Timeline", "icon": "clock", "count": len(tl), "children": False},
                  {"id": "reports", "label": "Reports", "icon": "report", "count": len(report_folders(case)), "children": False},
                  {"id": "custody", "label": "Custody log", "icon": "custody", "count": len(custody(case)), "children": False}]
        for fn in EXT_TOP:
            fn(ctx, nodes)
        return nodes
    for fn in EXT_TREE:
        got = fn(ctx, node)
        if got is not None:
            return got + _findings_node(case, node)
    if node in tuple(f"cat:{c}" for c in SPECIAL):
        return _findings_node(case, node)
    if node == "sources":
        vols = volumes(case)
        return [{"id": f"ev:{e['id']}", "label": f"{e['id']} {Path(e['path']).name}", "icon": "disk" if any(
                    v["evidence"] == e["id"] for v in vols) else "file", "count": None,
                 "children": any(v["evidence"] == e["id"] for v in vols) or any(c["evidence"] == e["id"] for c in carved(case))}
                for e in case.evidence.all()]
    if node == "findings":
        _, _, sev = node_counts(case)
        return [{"id": f"findings:{s}", "label": s.capitalize(), "icon": "alert" if s in ("critical", "high") else "flag",
                 "count": sev[s], "children": False, "sev": s} for s in SEVS]
    m = re.fullmatch(r"ev:(E[0-9]{3,6})", node)
    if m:
        out = []
        for v in volumes(case):
            if v["evidence"] == m.group(1):
                ents = entries(case, v["listing"])
                # gui2-27: the count is what the volume's table shows (the top folder), as for every folder; the
                # whole volume's number is in the title.
                top = inside(ents, "/")
                out.append({"id": f"dir:{v['listing']}:/", "label": v["label"], "icon": "disk",
                            "count": top["files"] + top["folders"], "children": True, "deleted": top["deleted"],
                            "title": f"{top['files']} file{'' if top['files'] == 1 else 's'}, {top['folders']} folder"
                                     f"{'' if top['folders'] == 1 else 's'} directly inside the top folder "
                                     f"({top['deleted']} deleted); {len(ents)} entries listed in the whole volume, "
                                     f"{sum(1 for e in ents if e['deleted'])} deleted"})
                out.append({"id": f"del:{v['listing']}", "label": f"Deleted entries ({v['where'] or 'volume'})",
                            "icon": "trash", "count": sum(1 for e in ents if e["deleted"]), "children": False})
        runs = {c["run"] for c in carved(case) if c["evidence"] == m.group(1)}
        for run in sorted(runs):
            out.append({"id": f"carved:{run}", "label": "Carved files", "icon": "picture",
                        "count": sum(1 for c in carved(case) if c["run"] == run), "children": False})
        return out
    m = re.fullmatch(rf"dir:({WNAME}):(/.{{0,1000}})", node)
    if m:
        listing, path = m.groups()
        ents = entries(case, listing)
        subs = [e for e in ents if e["is_dir"] and e["parent"] == path and e["path"] != path]
        out = []
        for e in subs:
            n = inside(ents, e["path"])
            out.append({"id": f"dir:{listing}:{e['path']}", "label": e["name"] + (" (deleted)" if e["deleted"] else ""),
                        "icon": "folder", "count": n["files"] + n["folders"], **n, "gone": e["deleted"],
                        "children": any(x["is_dir"] and x["parent"] == e["path"] for x in ents)})
        return out
    raise Refused("This tree node is not known.")


@route("GET", CASE + r"/api/tree")
def api_tree(ctx, m):
    if open_case(ctx, m.group(1)) is None:
        return None
    return as_json({"nodes": tree_nodes(ctx, ctx.q("node"))})


# ---------------------------------------------------------------------------------------------------- the views
def col(key, label, kind="text"):
    return {"key": key, "label": label, "type": kind}


F_COLS = [col("id", "Id"), col("severity", "Severity", "sev"), col("title", "Title"), col("source", "Add-on", "addon"),
          col("confidence", "Confidence"), col("evidence_id", "Evidence"), col("created", "Created")]
E_COLS = [col("name", "Name", "name"), col("kind", "Kind", "kind"), col("size", "Size", "num"), col("deleted", "Deleted"),
          col("modified", "Modified"), col("sha256", "SHA-256"), col("path", "Path")]


def f_row(f) -> dict:
    return {"id": f["id"], "severity": f.get("severity"), "title": f.get("title"), "source": f.get("source"),
            "confidence": f.get("confidence"), "evidence_id": f.get("evidence_id"), "created": f.get("created"),
            "_row": f"f:{f['id']}"}


def deleted_text(e, rec) -> str:
    if not e["deleted"]:
        return "no"
    r = rec.get((e.get("listing"), e.get("rkey"))) if e.get("rkey") else None
    if r and r.get("stored_as"):
        return "yes, recovered"
    if r:
        return "yes, not recovered"
    return "yes"


def e_row(listing, e, rec=None, ext=None) -> dict:
    rec = rec or {}
    r_ = rec.get((listing, e.get("rkey"))) if e.get("rkey") else None
    r = {"name": e["name"], "kind": file_kind(e["name"], e["is_dir"]), "size": e["size"],
         "deleted": deleted_text(dict(e, listing=listing), rec), "modified": e["modified"],
         "sha256": e["sha256"] or ((r_ or {}).get("sha256") or ""), "path": e["path"],
         "_row": f"file:{listing}:{e['idx']}", "_deleted": e["deleted"]}
    if not e["is_dir"] and (e["extracted"] or (r_ and r_.get("stored_as"))):
        r["_export"] = True
    elif e.get("lkey") and (listing, e["lkey"]) in (ext or {}):
        r["_export"] = True
    if e["is_dir"]:
        r["_node"] = f"dir:{listing}:{e['path']}"
    return r


def build_view(ctx, node, q):
    """(title, columns, rows, empty message)."""
    case = ctx.case
    for fn in EXT_VIEW:
        got = fn(ctx, node, q)
        if got is not None:
            return got
    no_source = not case.evidence.all()
    if node == "sources":
        rows = [{"id": e["id"], "name": Path(e["path"]).name, "size": e.get("size"), "sha256": e.get("sha256"),
                 "added": e.get("added"), "note": e.get("note"), "path": e["path"], "_row": f"ev:{e['id']}",
                 "_node": f"ev:{e['id']}"} for e in case.evidence.all()]
        return ("Data sources", [col("id", "Id"), col("name", "Name"), col("size", "Size", "num"), col("sha256", "SHA-256"),
                                 col("added", "Added"), col("note", "Note"), col("path", "Path")], rows,
                "No data source yet: click Add Data Source.")
    if node == "findings" or node.startswith("findings:"):
        sev = node.split(":", 1)[1] if ":" in node else None
        if sev is not None and sev not in SEVS:
            raise Refused("This tree node is not known.")
        rows = [f_row(f) for f in findings(case) if sev is None or f.get("severity") == sev]
        msg = ("No findings yet: add a data source and run analyses." if no_source else
               "No findings yet: choose analyses and press Start." if sev is None else f"No {sev} findings.")
        return (f"Findings{' (' + sev + ')' if sev else ''}", F_COLS, rows, msg)
    if node == "cat:deleted":
        rows = []
        rec = recovered(case)
        for v in volumes(case):
            for e in entries(case, v["listing"]):
                if e["deleted"]:
                    r_ = rec.get((v["listing"], e["rkey"])) if e["rkey"] else None
                    saved = "yes" if e["extracted"] else ("recovered" if r_ and r_.get("stored_as") else
                                                          "not recovered" if r_ else "no")
                    rows.append({"kind": "deleted entry", "path": e["path"], "size": e["size"], "where": v["label"],
                                 "sha256": e["sha256"] or ((r_ or {}).get("sha256") or ""), "saved": saved,
                                 "_row": f"file:{v['listing']}:{e['idx']}", "_export": saved in ("yes", "recovered")})
        for c in carved(case):
            rows.append({"kind": "carved", "path": f"{c['type']} at byte {c['offset']}", "size": c["length"],
                         "where": c["where"], "sha256": c["sha256"], "saved": "yes" if c["stored_as"] else "no",
                         "_row": f"carved:{c['run']}:{c['n']}", "_export": bool(c["stored_as"])})
        return ("Deleted and carved", [col("kind", "Kind"), col("path", "Path or place"), col("size", "Size", "num"),
                                       col("where", "Where"), col("saved", "Content saved"), col("sha256", "SHA-256")], rows,
                "Nothing deleted or carved found (that does not mean nothing was deleted). Deleted entries come from the "
                "disk analysis; carving needs the Carve option.")
    m = re.fullmatch(r"(cat|catf):([a-z]+)", node)
    if m and m.group(2) in dict((c, 1) for c, _, _ in CATS) and (m.group(1) == "cat" or m.group(2) in SPECIAL):
        label = next(lbl for c, lbl, _ in CATS if c == m.group(2))
        rows = [f_row(f) for f in findings(case) if m.group(2) in categories(f)]
        title = label if m.group(1) == "cat" else f"{label}: findings"
        return (title, F_COLS, rows, f"No {label.lower()} findings yet. Choose analyses to look for them "
                                     "(\"no findings\" does not mean there is nothing).")
    if m:
        raise Refused("This tree node is not known.")
    m = re.fullmatch(rf"(dir|del):({WNAME})(?::(/.{{0,1000}}))?", node)
    if m:
        kind, listing, path = m.groups()
        ents = entries(case, listing)
        if kind == "dir":
            if path is None:
                raise Refused("This tree node is not known.")
            rec, ext = recovered(case), extracted(case)
            rows = [e_row(listing, e, rec, ext) for e in ents if e["parent"] == path and e["path"] != path]
            return (f"{volume_of(case, listing)['label']} {path}", E_COLS, rows, "This folder is empty in the listing.")
        if path is not None:
            raise Refused("This tree node is not known.")
        rows = [e_row(listing, e, recovered(case)) for e in ents if e["deleted"]]
        return ("Deleted entries", E_COLS, rows, "No deleted entries in this volume's listing.")
    m = re.fullmatch(rf"carved:({WNAME})", node)
    if m:
        rows = [{"type": c["type"], "offset": c["offset"], "size": c["length"], "confidence": c["confidence"],
                 "where": c["where"], "sha256": c["sha256"], "_row": f"carved:{c['run']}:{c['n']}",
                 "_export": bool(c["stored_as"])}
                for c in carved(case) if c["run"] == m.group(1)]
        return ("Carved files", [col("type", "Type"), col("offset", "Offset", "num"), col("size", "Size", "num"),
                                 col("confidence", "Confidence"), col("where", "Where"), col("sha256", "SHA-256")], rows,
                "No carved files in this analysis.")
    m = re.fullmatch(r"ev:(E[0-9]{3,6})", node)
    if m:
        rows = []
        for v in volumes(case):
            if v["evidence"] == m.group(1):
                ents = entries(case, v["listing"])
                rows.append({"volume": v["label"], "files": sum(1 for e in ents if not e["is_dir"]),
                             "folders": sum(1 for e in ents if e["is_dir"]), "deleted": sum(1 for e in ents if e["deleted"]),
                             "listing": v["listing"], "_node": f"dir:{v['listing']}:/", "_row": f"ev:{m.group(1)}"})
        return (f"{m.group(1)} volumes", [col("volume", "Volume"), col("files", "Files", "num"), col("folders", "Folders", "num"),
                                          col("deleted", "Deleted", "num"), col("listing", "Listing")], rows,
                "No volumes: this data source has no disk analysis (or is not a disk image).")
    if node == "timeline":
        name, tl = timeline_rows(case)
        rows = [{"time": r.get("time"), "zone": r.get("zone"), "event": r.get("event"), "item": r.get("item"),
                 "deleted": r.get("deleted"), "source": r.get("source"), "evidence": r.get("evidence"),
                 "findings": r.get("findings"), "_row": f"tl:{name}:{i}"} for i, r in enumerate(tl)]
        return ("Timeline", [col("time", "Time"), col("zone", "Zone"), col("event", "Event"), col("item", "Item"),
                             col("deleted", "Deleted"), col("source", "Source"), col("evidence", "Evidence"),
                             col("findings", "Findings")], rows,
                "No timeline yet: press Make timeline (it reads the disk and picture analyses).")
    if node == "reports":
        rows = [{"id": r["id"], "files": ", ".join(r["files"]), "_row": f"r:{r['id']}",
                 "_report": report_view_url(ctx, case, r) if "report.html" in r["files"] else None,
                 "_links": [[n, ctx.url(f"c/{case.case_id}/reports/{r['id']}/{n}")] for n in r["files"]
                            if n in ("report.pdf", "honesty-notes.json")]} for r in report_folders(case)]
        return ("Reports", [col("id", "Report"), col("files", "Files")], rows, "No reports yet: press Make report.")
    if node == "custody":
        rows = [{"seq": e.get("seq"), "time": e.get("time"), "actor": e.get("actor"), "action": e.get("action"),
                 "detail": json.dumps(e.get("detail"), ensure_ascii=False)[:300], "_row": f"cu:{e.get('seq')}"}
                for e in custody(case)]
        return ("Custody log", [col("seq", "Seq", "num"), col("time", "Time"), col("actor", "Actor"), col("action", "Action"),
                                col("detail", "Detail")], rows, "The custody log is empty.")
    if node == "search":
        return ("Search: " + q, [col("kind", "Kind"), col("what", "What"), col("where", "Where"), col("path", "Path")],
                search(case, q), "Type at least 2 characters in the search box." if len(q.strip()) < 2 else
                f"Nothing found for \"{q}\" in findings, file listings and the timeline (that does not mean it is not on the evidence; "
                "the classic GUI's Search page searches the bytes).")
    raise Refused("This tree node is not known.")


def search(case, q) -> list:
    q = q.strip()
    if len(q) < 2:
        return []
    ql = q.lower()
    out = []
    for f in findings(case):
        text = " ".join(str(f.get(k) or "") for k in ("title", "detail", "location")) + " " + " ".join(f.get("tags") or [])
        if ql in text.lower():
            out.append({"kind": "finding", "what": f"{f['id']} {f.get('title')}", "where": f.get("source"),
                        "path": f.get("location") or "", "_row": f"f:{f['id']}"})
    for v in volumes(case):
        for e in entries(case, v["listing"]):
            if ql in e["path"].lower():
                out.append({"kind": "folder" if e["is_dir"] else ("deleted entry" if e["deleted"] else "file"),
                            "what": e["name"], "where": v["label"], "path": e["path"], "_row": f"file:{v['listing']}:{e['idx']}"})
    name, tl = timeline_rows(case)
    for i, r in enumerate(tl):
        if ql in " ".join(str(x) for x in r.values()).lower():
            out.append({"kind": "timeline", "what": f"{r.get('time')} {r.get('event')}", "where": r.get("source"),
                        "path": r.get("item"), "_row": f"tl:{name}:{i}"})
        if len(out) > 2000:
            break
    return out[:2000]


def _int_q(ctx, name, default, low, high):
    text = ctx.q(name, str(default))
    if not re.fullmatch(r"[0-9]{1,9}", text) or not low <= int(text) <= high:
        raise Refused(f"{name} must be a whole number from {low} to {high}.")
    return int(text)


@route("GET", CASE + r"/api/view")
def api_view(ctx, m):
    if open_case(ctx, m.group(1)) is None:
        return None
    node = ctx.q("node")
    q = ctx.q("q")[:200]
    title, cols, rows, msg = build_view(ctx, node, q)
    rows = filtered(rows, ctx.q("filter"))
    key, direction = ctx.q("sort"), ctx.q("dir", "asc")
    keys = {c["key"]: c["type"] for c in cols}
    if key in keys:
        kind = keys[key]

        def sk(r):
            v = r.get(key)
            if kind == "sev":
                return (0, SEV_RANK.get(v, -1), "")
            if kind == "num":
                return (0 if isinstance(v, (int, float)) else 1, v if isinstance(v, (int, float)) else 0, "")
            return (0, 0, str(v if v is not None else "").lower())
        rows = sorted(rows, key=sk, reverse=direction == "desc")
    size = _int_q(ctx, "size", 100, 1, MAX_PAGE)
    pg = _int_q(ctx, "page", 1, 1, 10 ** 7)
    total = len(rows)
    pages = max(1, (total + size - 1) // size)
    shown = rows[(pg - 1) * size: pg * size]
    for r in shown:                                     # case text is coded (core/codes.py); the script uses textContent
        for k, v in list(r.items()):
            if isinstance(v, str) and not k.startswith("_"):
                r[k] = code_text(v)
    return as_json({"node": node, "title": code_text(title), "columns": cols, "rows": shown, "total": total, "page": pg,
                    "pages": pages, "size": size, "empty": msg if not total else "",
                    "actions": view_actions(ctx.case, node) + (
                        [{"do": "export-all", "label": "Export all in this view", "count": sum(1 for r in rows if r.get("_export")),
                          "title": "Copy every row of this view (all pages, as filtered) that has saved content into "
                                   "cases/<case>/exports/<time>/ with a manifest"},
                         {"do": "export-selected", "label": "Export selected",
                          "title": "Copy the ticked rows into cases/<case>/exports/<time>/ with a manifest"}]
                        if any(r.get("_export") for r in rows) else [])})


def filtered(rows, flt) -> list:
    flt = (flt or "").strip().lower()[:200]
    if flt:
        rows = [r for r in rows if flt in " ".join(str(v) for k, v in r.items() if not k.startswith("_")).lower()]
    return rows


# --------------------------------------------------------------------------------------------------- the details
ROW = re.compile(rf"(?:file:(?P<fl>{WNAME}):(?P<fi>[0-9]{{1,7}})|carved:(?P<cr>{WNAME}):(?P<cn>[0-9]{{1,6}})|"
                 rf"f:(?P<f>F[0-9]{{4,6}})|ev:(?P<ev>E[0-9]{{3,6}})|tl:(?P<tl>{WNAME}):(?P<tn>[0-9]{{1,7}})|"
                 rf"cu:(?P<cu>[0-9]{{1,9}})|r:(?P<r>R[0-9]{{4,9}}))")


class NotFound(Exception):
    pass


def resolve(ctx, row) -> dict:
    """What a row is: {"kind", "title", "content" (Path or None), "meta" [[k, v]], "evidence", "match" [texts]}."""
    case = ctx.case
    for fn in EXT_ROW:
        got = fn(ctx, row or "")
        if got is not None:
            return got
    m = ROW.fullmatch(row or "")
    if not m:
        raise Refused("This row is not known.")
    g = m.groupdict()
    if g["fl"]:
        ents = entries(case, g["fl"])
        i = int(g["fi"])
        if i >= len(ents):
            raise NotFound()
        e, v = ents[i], volume_of(case, g["fl"])
        content = None
        if e["extracted"]:
            try:
                content = work_file(case, e["extracted"])
            except Refused:
                content = None
        ext = extracted(case).get((g["fl"], e["lkey"])) if e["lkey"] and content is None else None
        if ext:
            try:
                content = work_file(case, ext["stored_as"])
            except Refused:
                content, ext = None, None
        rec = recovered(case).get((g["fl"], e["rkey"])) if e["rkey"] else None
        if rec and rec.get("stored_as") and content is None:
            try:
                content = work_file(case, rec["stored_as"])
            except Refused:
                content, rec = None, None
        meta = [["Path", e["path"]], ["Kind", "folder" if e["is_dir"] else "file"], ["Size", e["size"]],
                ["Deleted", "yes" if e["deleted"] else "no"], ["Times", e["times"] or "-"], ["SHA-256", e["sha256"] or "-"],
                ["Volume", v["label"]], ["Evidence", v["evidence"]], ["Listing (work file)", g["fl"]],
                ["Content saved as", e["extracted"] or "not saved (folders and deleted entries are listed only)"]]
        if e["extra"]:
            meta.append(["Note", e["extra"]])
        if rec and rec.get("stored_as"):
            meta[-1 if not e["extra"] else -2] = ["Content saved as", f'{rec["stored_as"]} (recovered copy)']
            meta += [["Recovered", f'{rec["state"]} (confidence {rec["confidence"]})'],
                     ["Recovered SHA-256", rec["sha256"]], ["Recovered size", rec["size"]], ["How", rec["why"]],
                     ["Honesty", rec.get("honesty") or recovery_honesty()], ["Recovery work file", rec["work_file"]]]
        elif rec:
            meta.append(["Recovery", f'{rec["state"]}: {rec["why"]} (work file {rec["work_file"]})'])
        if ext:
            meta[-1 if not e["extra"] else -2] = ["Content saved as", f'{ext["stored_as"]} (extracted on request)']
            meta += [["Extracted", f'{ext["state"]}: {ext["why"]}'], ["Extracted SHA-256", ext["sha256"]],
                     ["Extraction work file", ext["work_file"]]]
        out = {"kind": "file", "title": e["path"], "content": content, "meta": meta, "evidence": v["evidence"],
               "match": [g["fl"], e["path"]] + ([e["extracted"]] if e["extracted"] else []) +
                        ([rec["stored_as"]] if rec and rec.get("stored_as") else []) +
                        ([rec["work_file"]] if rec else []), "name": e["name"]}
        if rec:
            out["recovery"] = {k: rec.get(k) for k in ("state", "confidence", "sha256", "size", "why", "stored_as")}
        if e["lkey"] and content is None:
            out["can_extract"] = {"listing": g["fl"], "path": e["path"]}
        if content is not None and ext:
            out["export"] = {"source_path": e["path"], "evidence_id": v["evidence"], "kind": "live",
                             "saved": ext["stored_as"], "sha256": ext["sha256"], "recovered": False,
                             "confidence": None, "note": f"extracted on request ({ext['work_file']})", "row": row,
                             "name": e["name"]}
        elif content is not None and e["extracted"]:
            out["export"] = {"source_path": e["path"], "evidence_id": v["evidence"], "kind": "live",
                             "saved": e["extracted"], "sha256": e["sha256"] or None, "recovered": False,
                             "confidence": None, "note": f"saved by the disk analysis ({g['fl']})", "row": row,
                             "name": e["name"]}
        elif content is not None and rec and rec.get("stored_as"):
            out["export"] = {"source_path": e["path"], "evidence_id": v["evidence"], "kind": "recovered",
                             "saved": rec["stored_as"], "sha256": rec["sha256"], "recovered": True,
                             "confidence": rec["confidence"], "note": f'{rec["state"]}: {rec["why"]}', "row": row,
                             "name": e["name"]}
        if e["deleted"] and not e["is_dir"] and content is None and e["rkey"]:
            out["can_recover"] = {"listing": g["fl"], "path": e["path"], "tried": bool(rec)}
        return out
    if g["cr"]:
        c = next((c for c in carved(case) if c["run"] == g["cr"] and c["n"] == int(g["cn"])), None)
        if c is None:
            raise NotFound()
        content = None
        if isinstance(c["stored_as"], str):
            try:
                content = work_file(case, c["stored_as"])
            except Refused:
                content = None
        meta = [["Type", c["type"]], ["Offset", c["offset"]], ["Length", c["length"]], ["Confidence", c["confidence"]],
                ["How", c["how"]], ["Where", c["where"]], ["SHA-256", c["sha256"]], ["Saved as", c["stored_as"] or "-"],
                ["Analysis (work file)", c["run"]]]
        out = {"kind": "carved", "title": f"carved {c['type']} at byte {c['offset']}", "content": content, "meta": meta,
               "evidence": c["evidence"], "match": [c["run"]] + ([c["stored_as"]] if c["stored_as"] else []),
               "name": f"C{c['n'] + 1:04d}.{c['type']}"}
        if content is not None:
            out["export"] = {"source_path": f"carved {c['type']} at byte {c['offset']}", "evidence_id": c["evidence"],
                             "kind": "carved", "saved": c["stored_as"], "sha256": c["sha256"] or None,
                             "recovered": False, "confidence": c["confidence"],
                             "note": "carved: no name or folder; possibly not the whole file", "row": row,
                             "name": out["name"]}
        return out
    if g["f"]:
        f = next((f for f in findings(case) if f["id"] == g["f"]), None)
        if f is None:
            raise NotFound()
        raw = stored_findings(case).get(f["id"], f)
        meta = [[k, v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)] for k, v in raw.items()]
        return {"kind": "finding", "title": f"{f['id']} {f.get('title')}", "content": None, "meta": meta,
                "evidence": f.get("evidence_id"), "match": [f["id"]], "finding": f,
                "pretty": json.dumps(raw, ensure_ascii=True, indent=1)}
    if g["ev"]:
        e = next((e for e in case.evidence.all() if e["id"] == g["ev"]), None)
        if e is None:
            raise NotFound()
        p = Path(e["path"])
        content = p if (p.is_file() and not is_link(p)) else None
        meta = [["Id", e["id"]], ["Path", e["path"]], ["Size", e.get("size")], ["SHA-256", e.get("sha256")],
                ["MD5", e.get("md5")], ["Added", e.get("added")], ["Note", e.get("note") or "-"]]
        if content is None:
            meta.append(["Now", "the file is not at its path any more (moved or on a drive that is not connected)"])
        return {"kind": "evidence", "title": f"{e['id']} {p.name}", "content": content, "meta": meta, "evidence": e["id"],
                "match": [e["id"]], "name": p.name}
    if g["tl"]:
        name, tl = timeline_rows(case)
        i = int(g["tn"])
        if name != g["tl"] or i >= len(tl):
            raise NotFound()
        r = tl[i]
        return {"kind": "timeline", "title": f"{r.get('time')} {r.get('event')} {r.get('item')}", "content": None,
                "meta": [[k, v] for k, v in r.items()], "evidence": r.get("evidence"), "match": [name],
                "finding_ids": [x for x in re.split(r"[;, ]+", r.get("findings") or "") if x]}
    if g["cu"]:
        e = next((e for e in custody(case) if str(e.get("seq")) == g["cu"]), None)
        if e is None:
            raise NotFound()
        return {"kind": "custody", "title": f"custody entry {e.get('seq')}: {e.get('action')}", "content": None,
                "meta": [[k, json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v] for k, v in e.items()],
                "evidence": (e.get("detail") or {}).get("evidence_id") if isinstance(e.get("detail"), dict) else None,
                "match": [], "seq": e.get("seq")}
    r = next((r for r in report_folders(case) if r["id"] == g["r"]), None)
    if r is None:
        raise NotFound()
    return {"kind": "report", "title": f"report {r['id']}", "content": None,
            "meta": [["Report", r["id"]], ["Files", ", ".join(r["files"])]], "evidence": None, "match": [r["id"]],
            "report_view": report_view_url(ctx, case, r) if "report.html" in r["files"] else None}


def report_view_url(ctx, case, r) -> str:
    return ctx.url(f"v2/c/{case.case_id}/report-view?r={r['id']}")


def recovery_honesty() -> str:
    from ...engines.disk.recover import HONESTY
    return HONESTY


def read_bytes(p, off, n) -> tuple:
    with open(p, "rb") as fh:                      # read only
        fh.seek(0, 2)
        size = fh.tell()
        fh.seek(off)
        return fh.read(n), size


def hexdump(data, base) -> str:
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk[:8]) + "  " + " ".join(f"{b:02x}" for b in chunk[8:])
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + i:08x}  {hx:<49}  {asc}")
    return "\n".join(lines)


def picture_kind(p) -> str | None:
    from ...engines.image import detect as image_detect
    head, _ = read_bytes(p, 0, 64)
    k = image_detect.detect(head)
    return k if k in PICTURE_TYPES else None


def content_kind(p) -> str:
    """program, picture, pdf, text or other, by the first bytes (never by the name)."""
    head, _ = read_bytes(p, 0, 4096)
    if head[:2] == b"MZ" or head[:4] in (b"\x7fELF", b"\xca\xfe\xba\xbe") or head[:4] == b"dex\n":
        return "program"
    if picture_kind(p):
        return "picture"
    if head[:5] == b"%PDF-":
        return "pdf"
    if head and b"\x00" not in head:
        printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13) or b >= 0x80)
        if printable / len(head) > 0.95:
            try:
                head.decode("utf-8")
                return "text"
            except UnicodeDecodeError as exc:
                if exc.start >= len(head) - 3:                     # a character cut by the 4 KiB read
                    return "text"
    return "other"


LISTED_ONLY = ("This entry is listed only: the analysis read its name, size and times from the file system, but did not "
               "save its content (deleted entries are not saved, and a file the reader could not follow is not "
               "either). There is nothing to show in Hex, Text or Strings.")
LISTED_LIVE = ("This live file is listed, but the analysis did not save its content (it saves at most 500 files and "
               "64 MiB per volume, 32 MiB per ext file; system records keep data in named streams). Extract reads it "
               "from the evidence into the case work folder, with its SHA-256 and a custody entry; the evidence is "
               "only read.")
LISTED_DELETED = ("This deleted entry is listed only: its name, size and times come from the file system; its content was "
                  "not saved. Recover copies the bytes now in the space it last used into the case work folder, only "
                  "if that space is free now; the copy is \"recovered, possibly overwritten\", never proof of the "
                  "original. The evidence is only read.")


def tabs_for(info) -> tuple:
    """(group, tabs in TABS order, message or None): the detail tabs that fit one row.
    finding: Finding, Metadata, Custody. file (content saved): Hex, Text, Strings, Metadata, Custody, plus Preview for
    pictures, PDF and text and Code for programs. listed (no content): Metadata, Custody. code (Code Viewer rows):
    Code, Metadata, Custody, plus Hex, Text, Strings when there is a file. record (timeline, custody, report,
    vulnerability rows): Metadata, Custody."""
    k, p = info["kind"], info.get("content")
    if k == "finding":
        return "finding", ["finding", "meta", "custody"], None
    if k in ("program", "code", "codetext", "section"):
        want = ({"hex", "text", "strings"} if p is not None else set()) | {"meta", "code", "custody"}
        return "code", [t for t in TABS if t in want], None
    if k in ("file", "carved", "evidence"):
        if p is None:
            return "listed", ["meta", "custody"], (LISTED_DELETED if info.get("can_recover") else
                                                   LISTED_LIVE if info.get("can_extract") else LISTED_ONLY)
        try:
            ck = content_kind(p)
        except OSError:
            ck = "other"
        want = {"hex", "text", "strings", "meta", "custody"}
        if ck in ("picture", "pdf", "text"):
            want.add("preview")
        if ck == "program":
            want.add("code")
        return "file", [t for t in TABS if t in want], None
    return "record", ["meta", "custody"], None


def related_findings(ctx, info) -> list:
    out = []
    ids = set(info.get("finding_ids") or [])
    name = info.get("name")
    for f in findings(ctx.case):
        loc = str(f.get("location") or "")
        hit = f["id"] in ids or (info["kind"] == "evidence" and f.get("evidence_id") == info["evidence"])
        if "finding_filter" in info:
            hit = info["finding_filter"](f)
        if not hit and info["kind"] in ("file", "carved"):
            hit = any(t and t in loc for t in info["match"][1:]) or bool(name and name in loc and len(name) > 3)
        if hit:
            out.append(f_row(f))
    return out[:200]


def custody_for(ctx, info) -> list:
    out = []
    for e in custody(ctx.case):
        det = e.get("detail")
        text = json.dumps(det, ensure_ascii=False)
        ev = det.get("evidence_id") if isinstance(det, dict) else None
        if info["kind"] == "custody":
            hit = e.get("seq") == info.get("seq")
        elif info["kind"] == "evidence":
            hit = ev == info["evidence"]
        elif info["kind"] in ("file", "carved", "program", "code", "codetext"):
            hit = (ev == info["evidence"] and str(e.get("action", "")).startswith("analysis")) or \
                  any(t and t in text for t in info["match"])
        else:
            hit = any(t and t in text for t in info["match"])
        if hit:
            out.append({"seq": e.get("seq"), "time": e.get("time"), "actor": e.get("actor"), "action": e.get("action"),
                        "detail": code_text(text[:2000], single_line=False)})
    return out[-200:]


@route("GET", CASE + r"/api/detail")
def api_detail(ctx, m):
    if open_case(ctx, m.group(1)) is None:
        return None
    tab = ctx.q("tab")
    if tab not in TABS:
        raise Refused("This detail tab is not known.")
    try:
        info = resolve(ctx, ctx.q("row"))
    except NotFound:
        return as_json({"error": "No such row in this case."}, 404)
    out = {"row": ctx.q("row"), "tab": tab, "title": code_text(str(info["title"])), "kind": info["kind"]}
    p = info["content"]
    out["analyze"] = info["kind"] in ("file", "carved") and p is not None
    if info.get("export"):
        out["export"] = True
        out["download"] = ctx.url(f"v2/c/{ctx.case.case_id}/download?row={quote(ctx.q('row'), safe='')}")
    if info.get("report_view"):
        out["report_view"] = info["report_view"]
    out["group"], out["tabs"], nocontent = tabs_for(info)
    if nocontent:
        out["nocontent"] = nocontent
    if info.get("can_recover"):
        out["recover"] = dict(info["can_recover"], row=ctx.q("row"))
    if info.get("can_extract"):
        out["extract"] = dict(info["can_extract"], row=ctx.q("row"))
    if info.get("recovery"):
        out["recovery"] = {k: code_text(str(v)) if isinstance(v, str) else v for k, v in info["recovery"].items()}
    if tab not in out["tabs"]:
        out.update(not_here=True, message=f"The {TAB_LABELS[TABS.index(tab)]} tab does not apply to this row.")
        return as_json(out)
    no_content = ("No content for this row: " + {"finding": "a finding is a record, not a file.",
                                                  "timeline": "a timeline line is a record, not a file.",
                                                  "custody": "a custody entry is a record.",
                                                  "report": "open the report from the table's links."}.get(
        info["kind"], "the analysis did not save this content (folders and deleted entries are listed only)."))
    if tab in ("hex", "text", "strings", "preview") and p is None:
        out.update(message=no_content, kind_of_tab="none")
        if tab == "preview":
            out["kind"] = "none"
        return as_json(out)
    try:
        if tab == "hex":
            off = _int_q(ctx, "off", 0, 0, 2 ** 50) // 16 * 16
            data, size = read_bytes(p, off, HEX_PAGE)
            out.update(text=hexdump(data, off), off=off, size=size, next=off + HEX_PAGE if off + HEX_PAGE < size else None,
                       prev=max(0, off - HEX_PAGE) if off else None)
        elif tab == "text":
            data, size = read_bytes(p, 0, TEXT_MAX)
            out.update(text=code_text(data.decode("utf-8", "replace"), single_line=False), size=size,
                       cut=size > TEXT_MAX)
        elif tab == "strings":
            from ...engines.binary.strings import extract
            data, size = read_bytes(p, 0, STRINGS_SCAN)
            res = extract(data, classify_strings=False)
            out.update(strings=[{"offset": s["offset"], "encoding": s["encoding"], "text": code_text(s["text"])}
                                for s in res["strings"][:3000]], size=size, scanned=len(data),
                       cut=size > STRINGS_SCAN or res.get("truncated", False))
        elif tab == "preview":
            pk = picture_kind(p)
            if not pk and content_kind(p) == "pdf":
                from ...engines.document import pdf as pdfr
                data, size = read_bytes(p, 0, PDF_PREVIEW)
                got = pdfr.read(data)
                words = [w for w in (pdfr.text_of(data) or "").split("\n") if w.strip()][:80]
                out.update(kind="pdf", size=size, cut=size > PDF_PREVIEW,
                           facts=[["PDF version", got.get("version") or "-"], ["Objects", got.get("objects")],
                                  ["Encrypted", "yes" if got.get("encrypted") else "no"],
                                  ["Could be read", "yes" if got.get("ok") else f"no: {got.get('error')}"]],
                           text=code_text("\n".join(words), single_line=False),
                           message="Not a rendering of the pages: the PDF's facts and the readable text in it "
                                   "(compressed text is decoded where the reader can).")
            elif pk:
                out.update(kind="image", picture=pk, src=ctx.url(f"v2/c/{ctx.case.case_id}/blob?row={ctx.q('row')}"))
            else:
                data, size = read_bytes(p, 0, 4096)
                printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
                if data and printable / len(data) > 0.9:
                    out.update(kind="text", text=code_text(data.decode("utf-8", "replace"), single_line=False))
                else:
                    out.update(kind="none", message="No preview for this kind of content; see Hex, Text and Strings.")
    except OSError as exc:
        out.update(message=f"The content could not be read now: {exc.strerror or type(exc).__name__}.")
    if tab == "meta":
        out["fields"] = [[str(k), code_text(str(v if v is not None else "-"))] for k, v in info["meta"]]
        if info.get("pretty") is not None:
            out["pretty"] = info["pretty"]
        if out["group"] in ("file", "listed", "record", "code"):
            out["related"] = related_findings(ctx, info)
    elif tab == "finding":
        if info["kind"] == "finding":
            f = dict(info["finding"])
            raw = dict(info["finding"])
            f = {k: (code_text(v, single_line=False) if isinstance(v, str) else v) for k, v in f.items()}
            f["not_checked"] = [code_text(str(x), single_line=False) for x in (raw.get("not_checked") or [])]
            out["finding"] = f
            out["how"] = made_by(ctx.case, raw["id"])
            ev = next((e for e in ctx.case.evidence.all() if e["id"] == raw.get("evidence_id")), None)
            out["evidence"] = None if ev is None else {
                "id": ev["id"], "name": code_text(Path(ev["path"]).name), "sha256": ev.get("sha256"), "md5": ev.get("md5"),
                "size": ev.get("size"), "href": ctx.url(f"v2/c/{ctx.case.case_id}/") + f"?node=sources&row=ev:{ev['id']}&tab=meta"}
            out["guides"] = guides_for(ctx.gui.root, raw)
            out["links"] = finding_links(ctx, raw)
            st = detail_structure(ctx, raw)
            if st is not None:
                out["structure"] = st
            later = [x for x in stored_findings(ctx.case).values() if x.get("corrects") == raw["id"]]
            out["corrected_by"] = [x["id"] for x in later]
        else:
            out["related"] = related_findings(ctx, info)
            out["message"] = "Findings that name this row (by path, name, evidence or id)."
    elif tab == "custody":
        out["entries"] = custody_for(ctx, info)
    elif tab == "code":
        got = None
        for fn in EXT_CODE:
            got = fn(ctx, info)
            if got is not None:
                break
        if got is None:
            out["message"] = ("No code listing for this file yet. Code listings come from the Code Viewer add-on: use "
                              "Analyze this file (or Choose analyses for a data source) and tick Code Viewer; the "
                              "listing then opens under Programs in the tree.")
        else:
            out.update(got)
    return as_json(out)


@route("GET", CASE + r"/blob")
def blob(ctx, m):
    """The bytes of a saved picture (by content: JPEG, PNG, GIF, BMP, WebP) for the Preview tab; nothing else is sent."""
    if open_case(ctx, m.group(1)) is None:
        return None
    try:
        info = resolve(ctx, ctx.q("row"))
    except NotFound:
        return None
    p = info["content"]
    if p is None:
        raise Refused("This row has no saved content.")
    pk = picture_kind(p)
    if pk is None:
        raise Refused("Only pictures are sent for the preview; this content is not a picture by its first bytes.")
    data, size = read_bytes(p, 0, MAX_BLOB + 1)
    if size > MAX_BLOB:
        raise Refused("The picture is too large to preview here.")
    return ("raw", 200, data, PICTURE_TYPES[pk], BLOB_CSP)


# ------------------------------------------------------------------------------------------------------ actions
@route("POST", CASE + r"/do/recover")
def do_recover(ctx, m):
    """Recover one deleted entry (row=file:<listing>:<idx>) or every deleted file of one volume (listing=..., all=1):
    the same code as run.py recover (core/recover.py). Copies go only into the case work folder."""
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    row, listing = field(ctx, "row").strip(), field(ctx, "listing").strip()
    if row:
        mm = re.fullmatch(rf"file:({WNAME}):([0-9]{{1,7}})", row)
        if not mm:
            raise Refused("Recover works on a deleted entry of a volume listing.")
        listing = mm.group(1)
        ents = entries(case, listing)
        i = int(mm.group(2))
        if i >= len(ents):
            raise Refused("No such entry in this listing.")
        e = ents[i]
        if not e["deleted"] or e["is_dir"] or not e["rkey"]:
            raise Refused("Only a deleted file entry can be recovered (live files are saved by the analysis).")
        paths, everything = [e["path"]], False
    elif listing and field(ctx, "all") == "1":
        paths, everything = [], True
    else:
        raise Refused("Choose a deleted entry, or a volume and \"all\".")
    v = volume_of(case, listing)
    # 1.1 "Recover all", 1.2 one row too: a job running run.py recover, with a count and Stop, and the same record
    what = ["--all"] if everything else [f"--path={p}" for p in paths]
    title = f"Recover all deleted files of {v['label']}" if everything else f"Recover {code_text(paths[0])}"
    argv = ["recover", "--case", case.case_id, "--evidence", v["evidence"], *what, "--listing", listing]
    batch = batches.start(ctx.gui, title, case.case_id, [("Recover all" if everything else "Recover", argv)])
    batch.recovery = True
    if field(ctx, "fmt") == "json":
        return as_json({"batch": batch.id})
    return ("redirect", ctx.url(f"v2/jobs?batch={batch.id}"))


@route("GET", CASE + r"/api/recover/(B[0-9]{4,6})")
def recover_state(ctx, m):
    """The count of a running recovery job, or what it did (read from the work file that job wrote)."""
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    b = batches.get(ctx.gui, m.group(2))
    if b is None or b.case_id != case.case_id or not hasattr(b, "recovery"):
        return None
    job = ctx.gui.jobs.get(b.jobs[0]) if b.jobs else None
    if not b.finished:
        p = (job.progress if job else None) or {}
        count = p if p.get("what") == "recovering" else {}
        return as_json({"finished": False, "done": count.get("done", 0), "total": count.get("total", 0)})
    record = job.recover_record if job else None
    if not record:                                                    # refused, failed or stopped before the first file
        lines = job.output().strip().splitlines() if job else []
        why = ("Stopped before the first file; nothing was recovered or written." if b.status == "cancelled"
               else (lines[-1] if lines else "Nothing was recovered or written."))
        return as_json({"finished": True, "stopped": b.status == "cancelled", "recovered": 0, "tried": 0, "not_tried": 0,
                        "message": code_text(why)})
    name, finding = record
    d = cached_json(case, name)
    left = len(d.get("not_tried") or [])
    msg = ((f"Stopped by you: {left} not tried. " if d.get("stopped") else "")
           + f'{d["recovered"]} of {d["tried"]} recovered ("recovered, possibly overwritten") into the case work folder '
             f'(work/{name}, finding {finding}). {recovery_honesty()}')
    shown = [{k: (code_text(r[k]) if isinstance(r.get(k), str) else r.get(k))
              for k in ("path", "state", "confidence", "sha256", "size", "why", "stored_as")} for r in d["results"]]
    return as_json({"finished": True, "stopped": bool(d.get("stopped")), "recovered": d["recovered"], "tried": d["tried"],
                    "not_tried": left, "work_file": name, "finding": finding, "results": shown, "message": msg})


MAX_EXPORT_ROWS = 20_000
MAX_DOWNLOAD = 256 * 1024 * 1024


@route("POST", CASE + r"/do/extract")
def do_extract(ctx, m):
    """Extract one live file the analysis did not save (row=file:<listing>:<idx>): the same code as run.py extract."""
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    mm = re.fullmatch(rf"file:({WNAME}):([0-9]{{1,7}})", field(ctx, "row").strip())
    if not mm:
        raise Refused("Extract works on a live file of a volume listing.")
    listing, i = mm.group(1), int(mm.group(2))
    ents = entries(case, listing)
    if i >= len(ents):
        raise Refused("No such entry in this listing.")
    e = ents[i]
    if not e["lkey"]:
        raise Refused("Only a live file can be extracted (deleted entries are recovered, folders have no content).")
    v = volume_of(case, listing)
    try:
        res = extraction.extract(case, v["evidence"], listing, [e["path"]], chosen_by="examiner (GUI v2)")
    except extraction.Refused as exc:
        raise Refused(f"{exc}; nothing was extracted or written.")
    r = res["results"][0]
    msg = (f'Extracted into the case work folder (work/{r["stored_as"]}, SHA-256 {r["sha256"]}).' if r.get("stored_as")
           else f'Not extracted: {r["why"]}')
    out = {"extracted": res["extracted"], "result": {k: (code_text(r[k]) if isinstance(r.get(k), str) else r.get(k))
                                                      for k in ("path", "state", "sha256", "size", "why", "stored_as")},
           "message": code_text(msg), "work_file": res["work_file"]}
    if field(ctx, "fmt") == "json":
        return as_json(out)
    return ("redirect", ctx.url(f"v2/c/{case.case_id}/"))


@route("POST", CASE + r"/do/export")
def do_export(ctx, m):
    """Export chosen rows (rows=one row id per line), or every row of a view with saved content (node, filter,
    all=1): the same code as run.py export (core/export.py). Into cases/<case>/exports/<time>/ with manifest.csv."""
    from ...core import export as exporter
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    if field(ctx, "all") == "1":
        node = field(ctx, "node").strip()
        _, _, rows, _ = build_view(ctx, node, field(ctx, "q")[:200])
        ids = [r["_row"] for r in filtered(rows, field(ctx, "filter")) if r.get("_export") and r.get("_row")]
        what = f"all rows of the view {node}" + (f" (filter {field(ctx, 'filter')[:60]!r})" if field(ctx, "filter") else "")
    else:
        ids = [x.strip() for x in field(ctx, "rows").replace(",", "\n").splitlines() if x.strip()]
        what = "chosen rows"
    if not ids:
        raise Refused("Nothing to export: choose rows with saved content (live extracted, recovered or carved files).")
    if len(ids) > MAX_EXPORT_ROWS:
        raise Refused(f"At most {MAX_EXPORT_ROWS:,} rows per export.")
    items, skipped = [], []
    for rid in dict.fromkeys(ids):
        try:
            info = resolve(ctx, rid)
        except (NotFound, Refused):
            skipped.append({"source_path": rid, "why": "no such row in this case"})
            continue
        if info.get("export"):
            items.append(info["export"])
        else:
            skipped.append({"source_path": str(info.get("title")), "why": "no saved content (folders, listed-only and "
                            "evidence rows are not exported; recover or extract first)"})
    try:
        res = exporter.export(case, items, chosen_by="examiner (GUI v2)", what=what)
    except exporter.Refused as exc:
        raise Refused(f"{exc}.")
    left = skipped + res["skipped"]
    out = {"folder": res["relative"], "files": res["files"], "manifest_sha256": res["manifest_sha256"],
           "left_out": [{"source_path": code_text(str(s["source_path"])), "why": code_text(str(s["why"]))} for s in left],
           "outputs": {k: {"sha256": v["sha256"], "size": v["size"], "kind": v["kind"]} for k, v in res["outputs"].items()},
           "message": f'{res["files"]} file(s) exported to cases/{case.case_id}/{res["relative"]}/ with manifest.csv; '
                      f'each copy has the SHA-256 of its saved copy.' + (f" {len(left)} left out." if left else "")}
    if field(ctx, "fmt") == "json":
        return as_json(out)
    return ("redirect", ctx.url(f"v2/c/{case.case_id}/"))


@route("GET", CASE + r"/download")
def download(ctx, m):
    """One saved content file as a download (a copy for the examiner; logged as files_downloaded)."""
    from ...core import export as exporter
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    try:
        info = resolve(ctx, ctx.q("row"))
    except NotFound:
        return None
    it = info.get("export")
    if not it:
        raise Refused("This row has no saved content to download (folders, listed-only and evidence rows).")
    try:
        p = exporter.saved_path(case, it["saved"])
    except exporter.Refused as exc:
        raise Refused(str(exc))
    if p.stat().st_size > MAX_DOWNLOAD:
        raise Refused("Too large to download here; use Export (it copies into the case's exports folder).")
    data = p.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    if it.get("sha256") and it["sha256"] != sha:
        raise Refused("The saved copy has changed since it was saved; it is not sent.")
    case.custody.record("file_downloaded", {"row": ctx.q("row"), "saved_copy": f"work/{it['saved']}", "sha256": sha,
                                            "size": len(data), "kind": it["kind"], "chosen_by": "examiner (GUI v2)"})
    return ("file", data, "application/octet-stream", exporter.safe_name(it.get("name") or it["source_path"]), BLOB_CSP)


def view_actions(case, node) -> list:
    """Buttons above the table: Recover all deleted files of a volume (its deleted entries, or its root folder)."""
    m = re.fullmatch(rf"(?:del:({WNAME})|dir:({WNAME}):/)", node)
    listings = [m.group(1) or m.group(2)] if m else ([v["listing"] for v in volumes(case)] if node == "cat:deleted" else [])
    out = []
    for lst in listings:
        try:
            v = volume_of(case, lst)
            n = sum(1 for e in entries(case, lst) if e["rkey"])
        except Refused:
            continue
        if n:
            out.append({"do": "recover", "listing": lst, "count": n,
                        "label": "Recover all deleted files" + (f" ({v['label']})" if len(listings) > 1 else ""),
                        "title": f"Copy the {n} deleted file entr{'y' if n == 1 else 'ies'} of this volume into the case "
                                 "work folder where their space is free now (recovered, possibly overwritten)"})
    return out


@route("GET", CASE + r"/report-view")
def report_view(ctx, m):
    """A saved report.html shown in the browser (Open) or in a hidden frame of this page (Print / save as PDF). It is
    served only when its SHA-256 equals the one in its report_created custody entry, with the report's own strict
    Content-Security-Policy (no scripts); only this GUI's pages may frame it."""
    from ..gui_case import _pages
    from ..server import REPORT_CSP
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    rid = ctx.q("r") or ""
    if not re.fullmatch(r"R[0-9]{4,9}", rid):
        raise Refused("Choose a saved report (R0001 and so on).")
    got = _pages(ctx).report_file(rid, "report.html")
    if got is None:
        return None
    if got[0] == "refused":
        raise Refused(f"{rid} report.html does not match its custody entry, so it is not shown.")
    return ("file", got[0], "text/html; charset=utf-8", None, REPORT_CSP + "; frame-ancestors 'self'")


@route("POST", CASE + r"/do/timeline")
def make_timeline(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    off = field(ctx, "local_offset").strip()
    argv = ["timeline", "--case", case.case_id]
    if off:
        if not re.fullmatch(r"[+-][0-9]{2}:[0-9]{2}", off):
            raise Refused("The local offset must look like +02:00 or -05:30.")
        argv.append(f"--local-offset={off}")
    b = batches.start(ctx.gui, f"Make timeline of {case.case_id}", case.case_id, [("Make timeline", argv)])
    if field(ctx, "fmt") == "json":
        return as_json({"batch": b.id})
    return ("redirect", ctx.url(f"v2/jobs?batch={b.id}"))


@route("POST", CASE + r"/do/report")
def make_report(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    fmt = field(ctx, "format", "both")                   # 1.2: the button saves report.pdf too
    if fmt not in ("html", "pdf", "both"):
        raise Refused("Choose html, pdf or both.")
    argv = ["report", "--case", case.case_id, "--format", fmt] + (["--share"] if field(ctx, "share") == "on" else [])
    b = batches.start(ctx.gui, f"Make report of {case.case_id}", case.case_id, [("Make report", argv)])
    if field(ctx, "fmt") == "json":
        return as_json({"batch": b.id})
    return ("redirect", ctx.url(f"v2/jobs?batch={b.id}"))


# ----------------------------------------------------------------------------------------------------- the page
ICON_SET = ("folder", "file", "picture", "program", "archive", "document", "disk", "trash", "alert", "flag", "eye",
            "windows", "globe", "network", "bug", "clock", "report", "custody", "info", "chat")
WB_STYLE = """
#pane-tree .node .ic { flex: none; color: var(--navy); opacity: .8; }
#pane-tree .node .del { font-size: 11px; color: #9b2c1f; background: #fbe9e7; border-radius: 8px; padding: 0 6px; margin-left: 4px; }
#pane-tree .node.gone .lbl { text-decoration: line-through; color: #9b2c1f; }
#main-table td .ic { vertical-align: -3px; margin-right: 5px; color: var(--navy); opacity: .8; }
#main-table tr.deleted td { color: #9b2c1f; }
#main-table tr.deleted td:first-child::after { content: "deleted"; font-size: 10px; margin-left: 6px; padding: 0 5px;
  border-radius: 6px; background: #fbe9e7; }
.ctxmenu { position: fixed; z-index: 50; background: #fff; border: 1px solid var(--line); border-radius: 8px;
  box-shadow: 0 6px 20px rgba(16,42,67,.18); padding: 4px; min-width: 200px; }
.ctxmenu button { display: block; width: 100%; text-align: left; border: 0; background: none; padding: 7px 10px; border-radius: 6px;
  font: inherit; cursor: pointer; }
.ctxmenu button:hover, .ctxmenu button:focus { background: #e8f3f3; }
#detail-body h4 { margin: 14px 0 4px; font-size: 13px; color: var(--navy); text-transform: uppercase; letter-spacing: .4px; }
#detail-body .guide { border: 1px solid var(--line); border-left: 4px solid var(--teal); border-radius: 6px; padding: 8px 12px;
  margin: 6px 0; background: #fbfdfd; }
#detail-body .guide p { margin: 4px 0; }
#detail-body .chips { display: flex; flex-wrap: wrap; gap: 6px; }
#detail-body table.items { margin: 6px 0 10px; font-size: 12.5px; }
#detail-body table.items td { vertical-align: top; }
#detail-body table.items tr.group th { background: #eef3f8; color: var(--navy); text-align: left; font-weight: 600; }
#main-table th.tick, #main-table td.tick { width: 28px; text-align: center; padding-left: 6px; padding-right: 2px; }
#view-actions { gap: 6px; margin-left: 8px; }
#detail-body table.items td.vals span { display: block; white-space: nowrap; }
#detail-body details.plain summary { cursor: pointer; color: var(--muted); margin: 6px 0; }
main.wb { display: grid; grid-template-columns: var(--tree-w, 290px) 6px minmax(0, 1fr); grid-template-rows: minmax(0, 1fr) 38px;
  height: calc(100vh - 48px - 31px); max-width: none; padding: 0; }
#pane-tree { overflow: auto; background: #fff; border-right: 1px solid var(--line); padding: 8px 4px; }
#right { display: grid; grid-template-rows: minmax(120px, 1fr) 6px var(--detail-h, 300px); min-width: 0; min-height: 0; }
#pane-table, #pane-detail { overflow: hidden; display: flex; flex-direction: column; min-height: 0; background: var(--bg); }
.split { background: var(--line-2); } .split:hover, .split:focus { background: var(--teal); outline: none; }
.split.v { cursor: col-resize; } .split.h { cursor: row-resize; }
ul.tree, ul.tree ul { list-style: none; margin: 0; padding: 0; } ul.tree ul { padding-left: 14px; }
ul.tree button.node { display: flex; width: 100%; align-items: center; gap: 6px; border: 0; background: none; font: inherit;
  color: var(--fg); padding: 3px 6px; border-radius: 5px; cursor: pointer; text-align: left; }
ul.tree button.node:hover { background: var(--hover); } ul.tree button.node[aria-selected=true] { background: var(--sel); font-weight: 600; }
ul.tree .tw { width: 14px; display: inline-grid; place-items: center; color: var(--muted); flex: none; }
ul.tree .lbl { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
ul.tree .cnt { font-size: 11.5px; color: var(--muted); background: var(--line-2); border-radius: 8px; padding: 0 6px; }
ul.tree .grp { font-size: 11px; text-transform: uppercase; letter-spacing: .6px; color: var(--muted); padding: 10px 8px 3px; }
.toolbar { display: flex; gap: 8px; align-items: center; padding: 7px 10px; border-bottom: 1px solid var(--line); background: #fff; }
.toolbar h2 { margin: 0; font-size: 14px; flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.toolbar input[type=search] { width: 16em; padding: 4px 8px; }
.tablewrap { overflow: auto; flex: 1; min-height: 0; }
.tabs { display: flex; gap: 2px; padding: 4px 8px 0; background: #fff; border-bottom: 1px solid var(--line); }
.tabs button { border: 0; background: none; font: inherit; padding: 6px 12px; cursor: pointer; color: var(--muted);
  border-bottom: 2px solid transparent; }
.tabs button[aria-selected=true] { color: var(--navy); border-bottom-color: var(--teal); font-weight: 600; }
#detail-body { overflow: auto; flex: 1; padding: 10px 14px; background: #fff; min-height: 0; }
#detail-body pre { white-space: pre; } #detail-body pre.wrap { white-space: pre-wrap; }
#detail-body img { max-width: 100%; max-height: 260px; border: 1px solid var(--line); background:
  repeating-conic-gradient(#eee 0% 25%, #fff 0% 50%) 50% / 16px 16px; }
dl.kv { display: grid; grid-template-columns: max-content 1fr; gap: 3px 14px; margin: 0; } dl.kv dt { color: var(--muted); }
dl.kv dd { margin: 0; overflow-wrap: anywhere; }
footer.status { grid-column: 1 / -1; display: flex; gap: 14px; align-items: center; height: 38px; padding: 0 12px; background: #fff;
  border-top: 1px solid var(--line); font-size: 12.5px; color: var(--muted); }
footer.status .grow { flex: 1; }
footer.status > span { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
footer.status .btn { white-space: nowrap; }
body.assist-open footer.status .lbl { display: none; }
@media (max-width: 1250px) { footer.status .lbl { display: none; } }
#main-table td:first-child { white-space: nowrap; }
#main-table td.when { white-space: nowrap; font-variant-numeric: tabular-nums; }
#detail-body .row select, #detail-body .row input { width: auto; max-width: 24em; padding: 3px 6px; }
.pager { display: flex; gap: 6px; align-items: center; font-size: 12.5px; color: var(--muted); }
"""


def tree_html(ctx) -> str:
    out = ['<ul class="tree" role="tree" aria-label="Case tree">']

    def li(n, level=1, kids=None):
        tw = (f'<span class="tw" aria-hidden="true">{icon("chevron", size=12)}</span>' if n.get("children")
              else '<span class="tw"></span>')
        cnt = f'<span class="cnt">{n["count"]}</span>' if n.get("count") is not None else ""
        exp = (' aria-expanded="true"' if kids is not None else ' aria-expanded="false"') if n.get("children") else ""
        sub = ""
        if kids is not None:
            sub = '<ul role="group">' + "".join(li(k, level + 1) for k in kids) + "</ul>"
        return (f'<li role="treeitem" aria-level="{level}" data-node="{attr(n["id"])}"{exp}>'
                f'<button class="node" type="button" data-node="{attr(n["id"])}" aria-selected="false">{tw}'
                f'{icon(n.get("icon", "info"), size=16)}<span class="lbl">{esc(n["label"])}</span>{cnt}</button>{sub}</li>')
    top = tree_nodes(ctx, "")
    groups = [("Data", ["sources"]), ("Results", ["findings"] + [f"cat:{c}" for c, _, _ in CATS]),
              ("Case", ["timeline", "reports", "custody"])]
    for title, ids in groups:
        out.append(f'<li class="grp" role="presentation">{_esc(title)}</li>')
        out += [li(n, kids=tree_nodes(ctx, "sources") if n["id"] == "sources" and n["count"] else None)
                for n in top if n["id"] in ids]
    out.append("</ul>")
    return "".join(out)


def _esc(s):
    import html
    return html.escape(s)


@route("GET", CASE + r"/")
def workbench(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    info = case_info(ctx.gui, case.case_id)
    base = ctx.url(f"v2/c/{case.case_id}/")
    q = ctx.q("q")[:200]
    n_ev, n_f = info["evidence"], info["findings"]
    start = "search" if q.strip() else ("findings" if n_f else "sources")
    asked = ctx.q("node")
    if re.fullmatch(r"[A-Za-z0-9_.:/ -]{1,400}", asked) and ".." not in asked:     # the API checks it again
        start = asked
    row = ctx.q("row") if re.fullmatch(r"[A-Za-z0-9_.:/ -]{1,400}", ctx.q("row")) and ".." not in ctx.q("row") else ""
    tab = ctx.q("tab") if ctx.q("tab") in TABS else ("finding" if row.startswith("f:") else "")
    if tab and row:
        try:
            if tab not in tabs_for(resolve(ctx, row))[1]:
                tab = ""
        except (Refused, NotFound):
            tab = ""
    tabs = "".join(f'<button type="button" role="tab" id="tab-{t}" data-tab="{t}" data-key="{i + 1}" '
                   f'aria-selected="{"true" if i == 0 else "false"}" hidden>{lbl}</button>'
                   for i, (t, lbl) in enumerate(zip(TABS, TAB_LABELS)))
    first = ("" if n_ev else
             empty("disk", "No data source yet: click Add Data Source",
                   "A data source is a disk image (raw or E01), a folder, a file or a network recording.",
                   f'<a class="btn primary" href="{base}add">{icon("plus")} Add Data Source</a>'))
    body = [f"<style>{WB_STYLE}</style>",
            f'<h1 class="sr-only">Workbench of case {esc(case.case_id)}</h1>',
            f'<nav id="pane-tree" aria-label="Case tree">{tree_html(ctx)}</nav>',
            '<div id="icon-set" hidden>' + "".join(f'<span data-icon="{n}">{icon(n, size=15)}</span>' for n in ICON_SET)
            + '</div>',
            '<div class="split v" id="split-v" role="separator" aria-orientation="vertical" aria-label="Resize the tree" '
            'tabindex="0"></div>',
            '<section id="right">',
            '<div id="pane-table"><div class="toolbar"><h2 id="table-title">Loading ...</h2><span id="view-actions" class="row"></span>'
            '<input type="search" id="table-filter" placeholder="Filter this table" aria-label="Filter this table" maxlength="200">'
            '<span class="pager"><button class="btn small" id="pg-prev" type="button" aria-label="Previous page">'
            f'{icon("back", size=14)}</button><span id="pg-info">-</span><button class="btn small" id="pg-next" type="button" '
            f'aria-label="Next page">{icon("chevron", size=14)}</button></span></div>'
            f'<div class="tablewrap" id="table-wrap">{first}<table class="grid" id="main-table" aria-label="Rows of the chosen tree node">'
            '<thead></thead><tbody></tbody></table></div></div>',
            '<div class="split h" id="split-h" role="separator" aria-orientation="horizontal" aria-label="Resize the details" '
            'tabindex="0"></div>',
            f'<div id="pane-detail"><div class="tabs" role="tablist" aria-label="Details of the chosen row">{tabs}</div>'
            '<div id="detail-body" role="tabpanel" aria-live="polite"><p class="muted">Choose a row in the table to see its '
            'details. Keys 1 to 8 switch tabs; arrow keys move in the table.</p></div></div>',
            "</section>",
            '<noscript><div class="notice warn">This workbench needs its own script (app.js). The classic GUI works without '
            "scripts.</div></noscript>"]
    status = (f'<footer class="status"><span>{n_ev} data source{"" if n_ev == 1 else "s"}</span>'
              f'<span>{n_f} finding{"" if n_f == 1 else "s"}</span><span>Examiner {esc(info["examiner"])}</span>'
              '<span class="grow"></span>'
              f'<a class="btn small" data-key="a" title="Add Data Source" href="{base}add">{icon("plus", size=14)} '
              '<span class="lbl">Add Data Source</span></a>'
              f'<a class="btn small" title="Choose analyses" href="{base}analyses">{icon("play", size=14)} '
              '<span class="lbl">Choose analyses</span></a>'
              f'<a class="btn small" title="Vulnerability workspace" href="{base}vuln">{icon("bug", size=14)} '
              '<span class="lbl">Vulnerability workspace</span></a>'
              f'<button class="btn small js-action" title="Make timeline" type="button" data-action="do/timeline">'
              f'{icon("clock", size=14)} <span class="lbl">Make timeline</span></button>'
              f'<button class="btn small js-action" title="Make report" type="button" data-action="do/report">'
              f'{icon("report", size=14)} <span class="lbl">Make report</span></button>'
              "</footer>")
    attrs = (f'data-case="{attr(case.case_id)}" data-start-node="{attr(start)}" data-q="{attr(q)}" '
             f'data-start-row="{attr(row)}" data-start-tab="{attr(tab)}" '
             f'data-api="{attr("c/" + case.case_id + "/")}"')
    body.insert(0, f'<span id="wb-meta" hidden {attrs}></span>')
    body.append(status)
    return page(ctx, info["name"] or case.case_id, body, case=case, main_class="wb")


# ----------------------------------------------------------------------------------------- analyze one listed file
@route("POST", CASE + r"/files/analyze")
def analyze_file(ctx, m):
    """Add the saved copy of a listed or carved file as a new data source (run.py evidence add, as a job) and open
    Choose analyses for it. Nothing is analyzed until the examiner presses Start there."""
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    row = field(ctx, "row")
    if not re.match(r"(file|carved):", row or ""):
        raise Refused("Only a file listed from a disk analysis, or a carved file, can be analyzed on its own.")
    try:
        info = resolve(ctx, row)
    except NotFound:
        raise Refused("This row is not known in this case.") from None
    except Refused as exc:
        raise Refused(f"This row is not known in this case ({exc}).") from None
    meta = dict((str(k), v) for k, v in info["meta"])
    if meta.get("Kind") == "folder":
        raise Refused("This is a folder: open it and choose a file in it.")
    if info["content"] is None:
        raise Refused("The content of this file was not saved by the analysis (deleted entries and files it could not "
                      "read are listed only), so there is nothing to add.")
    sha = str(meta.get("SHA-256") or "")
    for e in case.evidence.all():
        if sha and e.get("sha256") == sha:
            raise Refused(f"This file is already data source {e['id']} (same SHA-256): choose analyses for it there.")
    where = meta.get("Path") or info["title"]
    rec = info.get("recovery") or {}
    how = (f"recovered (possibly overwritten, confidence {rec.get('confidence')}) from" if rec.get("stored_as")
           else "extracted from")
    note = code_text(f"{how} {info['evidence']}: {where}")[:280]
    argv = ["evidence", "add", str(info["content"]), "--case", case.case_id, f"--note={note}"]
    b = batches.start(ctx.gui, f"Add extracted file {info.get('name') or Path(str(where)).name}", case.case_id,
                      [(f"Add data source {info.get('name') or 'file'}", argv)])
    nxt = ctx.url(f"v2/c/{case.case_id}/analyses?batch={b.id}")
    if field(ctx, "fmt") == "json":
        return as_json({"batch": b.id, "next": nxt})
    return ("redirect", nxt)
