"""GUI step 5 (branch gui-05): Disk explorer, Timeline, Pictures, Windows traces and Browser history.

All pages read the work files of run.py analyze (add-ons disk, pictures, windows_activity, web_activity) and of
run.py timeline; the only button that runs something is "Make the timeline" (run.py timeline)."""
from __future__ import annotations

import csv
import io
import re

from .gui import Refused, attr, esc, link, options, table
from .gui_pages import field, ok, register
from .gui_view import ROWS, file_picker, load_json, render, section, start_of, work_files

ADD_HINT = "Analyze an evidence item on the {page} page first."


def _pick(ctx, page_name, pattern):
    names = work_files(ctx.case, pattern)
    if not names:
        return names, None, None
    chosen = ctx.q("w") if ctx.q("w") in names else names[-1]
    return names, chosen, load_json(ctx.case, chosen)


def _head(d) -> list:
    ev = (d or {}).get("evidence") or {}
    a = (d or {}).get("addon") or {}
    return [table(["Field", "Value"], [["Evidence", f"{ev.get('id')} {ev.get('path')}"], ["SHA-256", ev.get("sha256")],
                                       ["Add-on", f"{a.get('id')} {a.get('version')}"],
                                       ["Analyzed", d.get("analyzed_at")]])]


def _nav(ctx, page_name, start, total, keep) -> str:
    from urllib.parse import urlencode
    parts = []
    base = {k: v for k, v in keep.items() if v}
    if start > 0:
        parts.append(link(ctx.curl(page_name) + "?" + urlencode({**base, "start": max(0, start - ROWS)}), "Previous"))
    if start + ROWS < total:
        parts.append(link(ctx.curl(page_name) + "?" + urlencode({**base, "start": start + ROWS}), "Next"))
    return f"<p>Rows {start + 1 if total else 0} to {min(total, start + ROWS)} of {total}. " + " | ".join(parts) + "</p>"


# -------------------------------------------------------------------------------------------------------------- disk
def _volume_rows(ctx, kind, listing) -> list:
    """(path, type, size, deleted, times) of one volume's listing file."""
    rows = []
    if kind == "fat":
        for e in listing.get("entries") or []:
            t = e.get("times") or {}
            rows.append((e.get("path"), "folder" if e.get("is_dir") else "file", e.get("size"), bool(e.get("deleted")),
                         "; ".join(f"{k} {v}" for k, v in t.items() if v)))
    elif kind == "ext":
        for e in listing.get("entries") or []:
            t = e.get("times") or {}
            rows.append((e.get("path"), e.get("type"), e.get("size"), False, "; ".join(f"{k} {v}" for k, v in t.items() if v)))
        for e in listing.get("deleted") or []:
            if isinstance(e, dict):
                t = e.get("times") or {}
                rows.append((e.get("path") or e.get("name"), e.get("type"), e.get("size"), True,
                             "; ".join(f"{k} {v}" for k, v in t.items() if v)))
    else:
        for r in listing.get("records") or []:
            if not r.get("path") and not r.get("names"):
                continue
            size = None
            for a in r.get("attributes") or []:
                if isinstance(a, dict) and a.get("type_name") == "$DATA" and a.get("name") in (None, ""):
                    size = a.get("real_size", a.get("size"))
            rows.append((r.get("path") or "(no path)", "folder" if r.get("is_dir") else "file", size,
                         not r.get("in_use"), f"record {r.get('number')}, {r.get('state')}"))
    return rows


def disk_page(ctx):
    names, chosen, d = _pick(ctx, "disk", r"E[0-9]{3}-disk-[0-9]{3}\.json")
    if d is None:
        return ok(ctx, "Disk explorer", [f"<p>No disk analysis yet. {ADD_HINT.format(page=link(ctx.curl('analyze'), 'Analyze'))}</p>"],
                  current="disk", limits=DISK_LIMITS)
    res, checks = d.get("result") or {}, d.get("checks") or {}
    body = [file_picker(ctx, "disk", names, chosen)] + _head(d)
    body += [f"<h2>{esc(checks.get('headline') or 'Disk image')}</h2>",
             f"<p>Scheme: {esc(res.get('scheme'))}; size {esc(res.get('size'))} bytes; sector size {esc(res.get('sector_size'))}.</p>",
             "<h3>Partitions</h3>", render(res.get("partitions") or []),
             section("Gaps, overlaps and space outside the partitions",
                     {k: res.get(k) for k in ("gaps", "overlaps", "beyond_end", "outside_usable") if res.get(k)}),
             section("Indicators and what was not checked", checks, open_=True)]
    vols = [("fat", v) for v in d.get("fat_volumes") or []] + [("ntfs", v) for v in d.get("ntfs_volumes") or []] + \
           [("ext", v) for v in d.get("ext_volumes") or []]
    body.append("<h3>Volumes</h3>")
    body.append(table(["Where", "Kind", "Read", "Listing", "Incomplete steps"],
                      [[v.get("where"), v.get("type") or k.upper(), "yes" if v.get("ok", v.get("read")) else f"no: {v.get('error')}",
                        v.get("listing_file") or "-", "; ".join(map(str, v.get("incomplete_steps") or [])) or "none"]
                       for k, v in vols]))
    listings = [(k, v.get("listing_file"), v.get("where")) for k, v in vols if v.get("listing_file")]
    if listings:
        lf_names = [x[1] for x in listings]
        lf = ctx.q("v") if ctx.q("v") in lf_names else lf_names[0]
        kind = next(k for k, n, _ in listings if n == lf)
        q, only_deleted, start = ctx.q("q").strip()[:200], ctx.q("deleted") == "on", start_of(ctx)
        rows = _volume_rows(ctx, kind, load_json(ctx.case, lf))
        shown = [r for r in rows if (not q or q.lower() in str(r[0]).lower()) and (not only_deleted or r[3])]
        body += ["<h3>Files and folders</h3>",
                 f'<form method="get" action="{ctx.curl("disk")}"><input type="hidden" name="w" value="{attr(chosen)}">'
                 f'<label>Volume: <select name="v">{options([(n, f"{w} ({n})") for _, n, w in listings], lf)}</select></label>'
                 f'<label>Path contains: <input type="text" name="q" value="{attr(q)}"></label>'
                 f'<label><input type="checkbox" name="deleted" value="on"{" checked" if only_deleted else ""}> deleted only</label>'
                 '<button type="submit">Show</button></form>',
                 _nav(ctx, "disk", start, len(shown), {"w": chosen, "v": lf, "q": q, "deleted": "on" if only_deleted else ""}),
                 table(["Path", "Type", "Size", "Deleted", "Times / record"],
                       [[r[0], r[1], r[2] if r[2] is not None else "-", "yes" if r[3] else "no", r[4]] for r in shown[start:start + ROWS]])]
    extracted = [e for _, v in vols for e in (v.get("extracted") or [])]
    if extracted:
        body += [f"<h3>Files whose content was read and saved ({len(extracted)})</h3>",
                 f"<p>Add one as evidence on the {link(ctx.curl('evidence'), 'Evidence')} page (search by its path).</p>",
                 render(extracted[:ROWS])]
    body += [section("Carving (unused space)", d.get("carving")),
             section("Encrypted-files check", d.get("encrypted_files")),
             section("Possible exfiltration traces", d.get("exfil_traces")),
             section("Read and time limits", d.get("limits"))]
    return ok(ctx, "Disk explorer", body, current="disk", limits=DISK_LIMITS)


DISK_LIMITS = ("Shows the disk analysis that run.py made (partitions, FAT, NTFS, ext volumes, deleted entries, carving). "
               "NTFS: the first records only (see the limit), compressed and encrypted content not read; ext: the journal "
               "is not read, so deleted ext files are mostly not found; carving finds whole files only (no fragments). "
               "200 rows at a time.")


# ---------------------------------------------------------------------------------------------------------- timeline
def timeline_page(ctx):
    names = work_files(ctx.case, r"timeline-[0-9]{3}\.csv")
    body = [ctx.post(ctx.curl("do/timeline"),
                     '<label>Local time offset for times stored without a zone (optional, +HH:MM): '
                     '<input type="text" name="local_offset" maxlength="6" pattern="[+-][0-9]{2}:[0-9]{2}"></label>',
                     "Make the timeline (run.py timeline)")]
    if not names:
        body.append("<p>No timeline yet. Analyze disk images or pictures first, then make one.</p>")
        return ok(ctx, "Timeline", body, current="timeline", limits=TIMELINE_LIMITS)
    chosen = ctx.q("w") if ctx.q("w") in names else names[-1]
    from ..core.case import is_link
    p = ctx.case.dir / "work" / chosen
    if is_link(p):
        return None
    rows = list(csv.DictReader(io.StringIO(p.read_text(encoding="utf-8-sig"))))
    sources = sorted({r.get("source", "") for r in rows})
    q, src, start = ctx.q("q").strip()[:200], ctx.q("source"), start_of(ctx)
    since, until, only_deleted = ctx.q("since").strip()[:30], ctx.q("until").strip()[:30], ctx.q("deleted") == "on"
    shown = [r for r in rows if (not q or q.lower() in (r.get("item", "") + " " + r.get("event", "")).lower())
             and (not src or r.get("source") == src) and (not since or r.get("sort_time", "") >= since)
             and (not until or r.get("sort_time", "") <= until + "\uffff") and (not only_deleted or r.get("deleted") == "yes")]
    body += [file_picker(ctx, "timeline", names, chosen),
             f'<form method="get" action="{ctx.curl("timeline")}"><input type="hidden" name="w" value="{attr(chosen)}"><fieldset><legend>Filter</legend>'
             f'<label>Item or event contains: <input type="text" name="q" value="{attr(q)}"></label>'
             f'<label>Source: <select name="source">{options([("", "any")] + [(s, s) for s in sources], src)}</select></label>'
             f'<label>From (YYYY-MM-DD ...): <input type="text" name="since" value="{attr(since)}"></label>'
             f'<label>To: <input type="text" name="until" value="{attr(until)}"></label>'
             f'<label><input type="checkbox" name="deleted" value="on"{" checked" if only_deleted else ""}> deleted only</label>'
             '<button type="submit">Show</button></fieldset></form>',
             f"<p>{len(shown)} of {len(rows)} events. {link(ctx.curl(f'file/work/{chosen}'), 'Download the CSV')} "
             f"(the whole timeline, as run.py wrote it).</p>",
             _nav(ctx, "timeline", start, len(shown), {"w": chosen, "q": q, "source": src, "since": since, "until": until,
                                                         "deleted": "on" if only_deleted else ""}),
             table(["Time (sort)", "Zone", "Event", "Item", "Deleted", "Source", "Evidence", "Volume", "Findings"],
                   [[r.get("sort_time"), r.get("zone"), r.get("event"), r.get("item"), r.get("deleted"), r.get("source"),
                     r.get("evidence"), r.get("volume"), r.get("findings")] for r in shown[start:start + ROWS]])]
    meta = chosen[:-4] + ".json"
    if meta in work_files(ctx.case, re.escape(meta)):
        body.append(section("About this timeline (sources, zones, not checked)", load_json(ctx.case, meta), open_=False))
    return ok(ctx, "Timeline", body, current="timeline", limits=TIMELINE_LIMITS)


TIMELINE_LIMITS = ("Times from the disk and picture work files only (FAT, NTFS, ext, EXIF), each with its source and zone. "
                   "Times stored without a zone are sorted as written unless an offset is given. File system times can be "
                   "changed by programs; Windows traces and browser times are not in this timeline yet.")


def timeline(ctx, fields):
    argv = ["timeline", "--case", ctx.case.case_id]
    off = field(fields, "local_offset").strip()
    if off:
        if not re.fullmatch(r"[+-][0-9]{2}:[0-9]{2}", off):
            raise Refused("The offset looks like +05:00 or -08:00.")
        argv.append(f"--local-offset={off}")
    return ctx.gui.start_job(ctx, "Make the timeline", argv, ctx.case.case_id)


# ------------------------------------------------------------------------------------------------ pictures, windows, web
def _simple(ctx, page_name, title, pattern, sections, limits, extra_skip=()):
    names, chosen, d = _pick(ctx, page_name, pattern)
    if d is None:
        return ok(ctx, title, [f"<p>Nothing analyzed for this page yet. {ADD_HINT.format(page=link(ctx.curl('analyze'), 'Analyze'))}</p>"],
                  current=page_name, limits=limits)
    body = [file_picker(ctx, page_name, names, chosen)] + _head(d)
    if d.get("problem"):
        body.append(f'<p class="bad">Problem: {esc(d["problem"])}</p>')
    for i, (key, label) in enumerate(sections):
        body.append(section(label, d.get(key), open_=i == 0))
    skip = {"tool", "addon", "packs", "analyzed_at", "evidence", "findings", "problem", "static_only", *dict(sections), *extra_skip}
    for k in d:
        if k not in skip:
            body.append(section(k.replace("_", " "), d.get(k)))
    body.append(f"<p>{link(ctx.curl(f'file/work/{chosen}'), f'Download {chosen}')}</p>")
    return ok(ctx, title, body, current=page_name, limits=limits)


def pictures_page(ctx):
    return _simple(ctx, "pictures", "Pictures", r"E[0-9]{3}-pictures-[0-9]{3}\.json",
                   [("checks", "Indicators, AI-image estimate and what was not checked"), ("parsed", "Structure and metadata (EXIF, XMP, comments)"),
                    ("summary", "Summary")],
                   "The picture readers are our own (JPEG, PNG, GIF, BMP, WebP, TIFF/EXIF, XMP). The AI-image estimate comes "
                   "from metadata only: an indicator score, not a probability; no pixel checks are made. Metadata can be "
                   "removed or faked; \"no indicators found\" does not mean the picture is authentic.")


def windows_page(ctx):
    return _simple(ctx, "windows", "Windows traces", r"E[0-9]{3}-windows_activity-[0-9]{3}\.json",
                   [("usb", "USB storage history (SYSTEM hive)"), ("event_log", "Event log (\"log cleared\")"),
                    ("prefetch", "Prefetch file"), ("shortcut", "Shortcut (.lnk)"), ("notes", "Notes")],
                   "Single files only: a SYSTEM hive (without its log files, no deleted keys), an event log (only \"log "
                   "cleared\" is interpreted), Prefetch files and shortcuts (checked on Windows 10). Pick each work "
                   "file in the list; every evidence item has its own.")


def browser_page(ctx):
    return _simple(ctx, "browser", "Browser history", r"E[0-9]{3}-web_activity-[0-9]{3}\.json",
                   [("history", "Visits, downloads and searches")],
                   "The History file of Chrome and Edge only, read in memory. Times are as stored by the browser; a "
                   "deleted or cleared history is not recovered; other browsers, cookies and caches are not read.")


register(pages={"disk": disk_page, "timeline": timeline_page, "pictures": pictures_page, "windows": windows_page,
                "browser": browser_page},
         actions={"timeline": timeline},
         built={"disk": "Disk explorer", "timeline": "Timeline", "pictures": "Pictures", "windows": "Windows traces",
                "browser": "Browser history"})
