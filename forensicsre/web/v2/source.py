"""GUI v2 step 2: the Add Data Source wizard and Choose analyses.

* Add Data Source: a disk image (.dd, .img, .raw, .001, .E01), a folder (each regular file inside becomes its own
  evidence item), a file, or a network recording (pcap, pcapng). The type is detected by content (first bytes, read
  only), never by the name. Each item is added by `run.py evidence add` (a job; the fingerprint is made there, with
  progress while hashing).
* Choose analyses: one tick box per add-on with code, for each data source. Pre-ticked: the rule table's suggestions
  for the evidence type (helper/rules.py, the same as run.py ask), else the add-on run.py analyze chooses by content. Start runs
  `run.py analyze --addon ...` once per tick, one after another (v2/batch.py).
"""
from __future__ import annotations

import html as _html
import os
import re
from pathlib import Path

from ...core.case import is_link
from ..gui import Refused, attr, check_evidence_path, esc
from ..gui_case import RUNNABLE, _int, suggestion
from . import batch as batches
from . import route
from .layout import as_json, empty, icon, page
from .start import field, open_case

CASE = r"c/([A-Za-z0-9][A-Za-z0-9_-]{1,63})"
KINDS = {"image": "Disk image", "folder": "Folder", "file": "File", "pcap": "Network recording"}
MAX_FOLDER_FILES = 500
MAX_PICKS = 40
HEAD = 2048

# One line each: what the add-on does and what it does not check (from the add-on manifests and docs/GAPS.md).
ADDON_LINES = {
    "disk": ("Disk images (raw/dd and E01)", "Partitions, FAT, NTFS and ext file lists, deleted entries, file hashes and "
             "extraction; carving if ticked below.",
             "Compressed or encrypted NTFS content, the ext journal, fragmented carving, BitLocker volumes."),
    "pictures": ("Pictures", "Structure and metadata (EXIF, XMP, thumbnails), edit and AI-generator indicators from metadata.",
                 "No pixel checks (ELA, noise); the indicator score is not a probability."),
    "programs_malware": ("Programs and Malware", "PE and ELF structure, strings, capability rules, packers (UPX), hidden "
                         "texts, archives, macros and documents. The file is read, never run.",
                         "No real malware test set yet (G7); \"nothing found\" never means safe."),
    "code_viewer": ("Code Viewer", "Listings, rebuilt C#/Java/Python source, Android instructions, simple pseudo-C.",
                    "No full decompiler: complex native code stays assembly."),
    "windows_activity": ("Windows Activity", "Registry hives (SYSTEM, SOFTWARE, NTUSER.DAT, UsrClass.dat, Amcache.hve; ShimCache, "
                         "AmCache, shellbags) with the log files next to them, event logs, Prefetch, shortcuts, jump lists, Recycle Bin "
                         "records.", "Deleted registry keys, most event meanings; none of it proves that a person did something."),
    "web_activity": ("Web Activity", "Chrome and Edge History files: visits, downloads, search terms.",
                     "Firefox, cookies, cache, bookmarks, the History-wal file, deleted entries."),
    "network": ("Network", "pcap and pcapng recordings: who talked to whom, DNS, HTTP hosts, TLS names.",
                "Encrypted content, HTTP/2 and QUIC, files inside the traffic; nothing is recorded live."),
    "anti_cover_up": ("Anti-Cover-up Checks", "Changed dates, cleared logs, trace-removing programs, hidden data, each "
                      "with its ordinary causes.", "One evidence item at a time; a sign is never proof of intent."),
    "vulnerability_check": ("Vulnerability Check (file)", "Nmap XML and scanner reports: CVE ids by version match.",
                            "Nothing is tested on a target; \"possible\" is not \"vulnerable\"."),
}


# ---------------------------------------------------------------------------------------------------- detection
# gui2-27: the types helper/rules.py artifact_kind finds by content, with the add-on whose reader checks the same bytes.
ARTIFACT_LABELS = {
    "registry_hive": "Windows registry hive (regf; read by Windows Activity)",
    "event_log": "Windows event log (EVTX; read by Windows Activity)",
    "prefetch_file": "Windows Prefetch file (read by Windows Activity)",
    "shortcut_file": "Windows shortcut (LNK; read by Windows Activity)",
    "jump_list": "Windows jump list (recent files of a program; read by Windows Activity)",
    "recycle_bin": "Recycle Bin record ($I file; read by Windows Activity)",
    "browser_history": "Chrome or Edge History database (SQLite with urls and visits; read by Web Activity)",
    "nmap_xml": "Nmap XML scan (read by Vulnerability Check)",
    "dotnet_program": ".NET program (PE with a valid CLR header; read by Code Viewer and Programs and Malware)",
}


def detect(path) -> dict:
    """The type of a file by its first bytes (read only). {"type", "label"}."""
    from ...engines.disk.ewf import kind as ewf_kind
    from ...engines.disk.partitions import disk_kind
    from ...engines.image import detect as image_detect
    from ...engines.net.capture import kind as capture_kind
    try:
        with open(path, "rb") as fh:
            head = fh.read(HEAD)
    except OSError as exc:
        raise Refused(f"The file could not be read: {exc.strerror or type(exc).__name__}.")
    pic = image_detect.detect(head[:64])
    if image_detect.category(pic) == "image":
        return {"type": "picture", "label": f"picture ({pic})"}
    cap = capture_kind(head)
    if cap:
        return {"type": "pcap", "label": f"network recording ({cap})"}
    ewf = ewf_kind(head[:8])
    if ewf == "E01":
        return {"type": "disk_image", "label": "E01 (EWF) disk image"}
    if ewf:
        return {"type": "disk_image", "label": f"{ewf} container (refused by the disk add-on)"}
    dk = disk_kind(head)
    if dk == "disk_image":
        return {"type": "disk_image", "label": "disk image (partition table: MBR or GPT)"}
    if dk == "volume_image":
        return {"type": "volume_image", "label": "volume image (a file system without a partition table)"}
    from ...helper.rules import artifact_kind
    art = artifact_kind(path, head)
    if art:
        return {"type": art, "label": ARTIFACT_LABELS[art]}
    if head[:2] == b"MZ":
        return {"type": "program", "label": "Windows program or library (PE)"}
    if head[:4] == b"\x7fELF":
        return {"type": "program", "label": "Linux program or library (ELF)"}
    if head[:4] == b"PK\x03\x04":
        return {"type": "other", "label": "ZIP archive or Office document (read by Programs and Malware)"}
    if head[:5] == b"%PDF-":
        return {"type": "other", "label": "PDF document (read by Programs and Malware)"}
    return {"type": "other", "label": "other file (read by Programs and Malware)"}


def check_folder(root, text) -> Path:
    if not isinstance(text, str) or not text.strip():
        raise Refused("Type the full path of the folder.")
    text = text.strip().strip('"')
    if len(text) > 1024 or any(ord(c) < 32 for c in text):
        raise Refused("This path is not accepted (too long or with control characters).")
    if text.startswith(("\\\\.\\", "\\\\?\\", "//./", "/dev/", "/proc/", "/sys/")):
        raise Refused("Devices and special paths are not accepted here.")
    p = Path(text)
    if not p.is_absolute():
        raise Refused("Give the full path (for example D:\\evidence\\export), not a relative one.")
    try:
        if any(is_link(q) for q in [p, *p.parents]):
            raise Refused("The path goes through a link; give the real path of the folder.")
        if not p.is_dir():
            raise Refused("This path is not a folder." if p.exists() else "No folder at this path.")
        real = p.resolve(strict=True)
    except OSError as exc:
        raise Refused(f"The path could not be checked: {exc.strerror or type(exc).__name__}.")
    if real.is_relative_to((Path(root) / "cases").resolve()):
        raise Refused("Folders inside the cases folder are not accepted; add the files of a case's work folder one by one.")
    return p


def folder_files(folder) -> list:
    """Regular files under the folder (sub-folders too), no links, sorted, at most MAX_FOLDER_FILES (+1 to tell)."""
    out = []
    for dirpath, dirnames, filenames in os.walk(folder, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not is_link(Path(dirpath) / d))
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if not is_link(p) and p.is_file():
                out.append(p)
                if len(out) > MAX_FOLDER_FILES:
                    return out
    return out


def checked_source(ctx, kind, text):
    """(kind, list of file paths as text, detection of the first file, warning)."""
    if kind not in KINDS:
        raise Refused("Choose the kind of data source: disk image, folder, file or network recording.")
    if kind == "folder":
        folder = check_folder(ctx.gui.root, text)
        files = folder_files(folder)
        if not files:
            raise Refused("This folder holds no regular files (links are skipped).")
        if len(files) > MAX_FOLDER_FILES:
            raise Refused(f"This folder holds more than {MAX_FOLDER_FILES} files; add a smaller folder or a disk image.")
        return kind, [str(f) for f in files], None, ""
    path = check_evidence_path(ctx.gui.root, ctx.case.case_id, text)
    if Path(path).is_dir():
        raise Refused("This is a folder: choose Folder as the kind.")
    det = detect(path)
    warn = ""
    if kind == "image" and det["type"] not in ("disk_image", "volume_image"):
        warn = (f"This file is not a disk image by its content (detected: {det['label']}). It can still be added; "
                "the analyses are chosen by content, not by the kind you picked.")
    if kind == "pcap" and det["type"] != "pcap":
        warn = (f"This file is not a network recording by its content (detected: {det['label']}). It can still be added; "
                "the analyses are chosen by content.")
    return kind, [path], det, warn


# ------------------------------------------------------------------------------------------------- wizard pages
@route("GET", CASE + r"/add")
def add_page(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    base = ctx.url(f"v2/c/{case.case_id}/")
    radios = []
    for value, label, hint, ic in (("image", "Disk image", ".dd, .img, .raw, .001 or .E01 (the first segment of an E01 set)", "disk"),
                                   ("folder", "Folder", "every regular file inside (sub-folders too) becomes its own item; links are skipped", "folder"),
                                   ("file", "File", "one file: a program, a picture, a document, a registry hive, a log ...", "file"),
                                   ("pcap", "Network recording", ".pcap or .pcapng, recorded earlier (nothing is recorded here)", "network")):
        radios.append(f'<label class="check"><input type="radio" name="kind" value="{value}" required'
                      f'{" checked" if value == "image" else ""}><span>{icon(ic)} <strong>{label}</strong><br>'
                      f'<span class="hint">{_html.escape(hint)}</span></span></label>')
    body = [f'<h1>{icon("plus", size=22)} Add Data Source</h1>',
            '<ol class="steps"><li class="cur">Step 1: kind</li><li>Step 2: path and check</li><li>Step 3: add and hash</li></ol>',
            f'<form class="card wizard" id="add-form" method="post" action="{base}sources/add" '
            f'data-probe="{attr("c/" + case.case_id + "/api/probe")}">', ctx.csrf_field(),
            '<fieldset class="step"><legend>Step 1: what kind of data source?</legend>', *radios,
            '<div class="row" style="margin-top:12px"><button class="btn primary" data-step="next">Next</button></div></fieldset>',
            '<fieldset class="step"><legend>Step 2: where is it?</legend>',
            '<label class="f" for="src-path">Full path</label>'
            '<div class="row"><input type="text" id="src-path" name="path" required maxlength="1024" autocomplete="off" '
            'placeholder="For example D:\\evidence\\laptop.E01" style="flex:1">'
            f'<button type="button" class="btn" id="probe-btn">{icon("search")} Check</button></div>'
            '<div class="hint">Type or paste the full path: a browser page cannot see the paths of your files, so there is no '
            'file picker. Nothing is opened for writing.</div>',
            '<div id="probe-out" class="notice" hidden aria-live="polite"></div>',
            '<label class="f" for="src-note">Note (optional)</label>'
            '<input type="text" id="src-note" name="note" maxlength="300" placeholder="For example: seized laptop, bag 12">',
            '<div class="row" style="margin-top:12px"><button class="btn" data-step="back">Back</button>'
            '<button class="btn primary" data-step="next">Next</button></div></fieldset>',
            '<fieldset class="step"><legend>Step 3: add and fingerprint</legend>',
            '<p>The data source is registered with run.py evidence add: its SHA-256 and MD5 are made (with progress) and '
            'written to the custody log. Then you choose the analyses.</p>',
            '<div class="row"><button class="btn" data-step="back">Back</button>'
            f'<button class="btn primary" type="submit">{icon("hash")} Add and hash</button>'
            f'<a class="btn" href="{base}">Cancel</a></div></fieldset></form>',
            '<p class="limits">The type is found from the first bytes of the file, never from its name. For an E01 set the '
            'first segment is registered and fingerprinted; the disk add-on reads the other segments next to it and checks '
            'the set\'s own hashes. Devices (\\\\.\\PhysicalDrive0, /dev/sda) are refused here: copy the disk first.</p>']
    return page(ctx, "Add Data Source", body, case=case)


@route("GET", CASE + r"/api/probe")
def probe(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    try:
        kind, paths, det, warn = checked_source(ctx, ctx.q("kind"), ctx.q("path"))
    except Refused as exc:
        return as_json({"ok": False, "error": str(exc)}, 400)
    if kind == "folder":
        size = sum(Path(p).stat().st_size for p in paths)
        return as_json({"ok": True, "type": "folder", "label": f"folder with {len(paths)} files", "files": len(paths),
                        "size": size, "warning": ""})
    return as_json({"ok": True, "type": det["type"], "label": det["label"], "size": Path(paths[0]).stat().st_size,
                    "files": 1, "warning": warn})


@route("POST", CASE + r"/sources/add")
def add(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    kind, paths, det, warn = checked_source(ctx, field(ctx, "kind"), field(ctx, "path"))
    note = field(ctx, "note").strip()
    if len(note) > 300 or any(ord(c) < 32 for c in note):
        raise Refused("The note is too long or has control characters.")
    steps = []
    for p in paths:
        argv = ["evidence", "add", p, "--case", case.case_id] + ([f"--note={note}"] if note else [])
        steps.append((f"Add data source {Path(p).name}", argv))
    label = f"Add {KINDS[kind].lower()} {Path(field(ctx, 'path').strip().strip(chr(34))).name}"
    b = batches.start(ctx.gui, label, case.case_id, steps)
    nxt = ctx.url(f"v2/c/{case.case_id}/analyses?batch={b.id}")
    if field(ctx, "fmt") == "json":
        return as_json({"batch": b.id, "next": nxt, "warning": warn})
    return ("redirect", nxt)


# ----------------------------------------------------------------------------------------------- choose analyses
def plan(ctx) -> list:
    """For every evidence item: detection, the add-on by content, the rule table's suggestions, the ticked set."""
    case = ctx.case
    from ...helper import rules
    by_content, m = suggestion(ctx)
    table = rules.load_addons(ctx.gui.root)
    found, _ = case.findings.read()
    finding_ev = {f.id: f.evidence_id for f in found}
    ran = {(f.evidence_id, f.source) for f in found}
    out = []
    for e in case.evidence.all():
        eid = e["id"]
        try:
            det = detect(e["path"])
        except Refused:
            det = {"type": "unreadable", "label": "could not be read now (moved or locked?)"}
        aid = by_content.get(eid, (None, None))[0]
        sugg = []
        for s in m["suggestions"]:
            if s["addon"] not in RUNNABLE:
                continue
            target = s.get("evidence_id") or finding_ev.get(s.get("finding_id"))
            if target in (None, eid):
                sugg.append({"addon": s["addon"], "trigger": s["trigger"], "via": s["via"]})
        # gui2-27: what the rule table suggests for this evidence type comes first; the add-on run.py analyze takes by
        # content (Programs and Malware when nothing else is recognised) is pre-ticked only when the table has none.
        kind = by_content.get(eid, (None, None))[1]
        by_type = [a for a in rules.addons_for_type(kind, table) if a in RUNNABLE]
        for a in by_type:                       # the table names each add-on once per case; here, for each item
            if not any(s["addon"] == a for s in sugg) and (eid, a) not in ran:
                sugg.append({"addon": a, "trigger": f"evidence type {kind}", "via": f"suggests_for {kind}"})
        ticked = []
        for a in (by_type or [aid]) + [s["addon"] for s in sugg if s["addon"] not in by_type]:
            if a and a in RUNNABLE and a not in ticked and (eid, a) not in ran:
                ticked.append(a)
        out.append({"id": eid, "name": Path(e["path"]).name, "path": e["path"], "sha256": e.get("sha256", ""),
                    "size": e.get("size"), "type": det["type"], "label": det["label"], "by_content": aid,
                    "suggested": sugg, "ticked": ticked, "by_type": by_type, "already_run": sorted(a for (ev, a) in ran if ev == eid),
                    "choices": list(RUNNABLE)})
    return out


@route("GET", CASE + r"/api/analyses")
def api_analyses(ctx, m):
    if open_case(ctx, m.group(1)) is None:
        return None
    return as_json({"evidence": plan(ctx)})


def batch_card(ctx, b, offer_timeline=True) -> str:
    rows = b.row(ctx.gui.jobs)
    items = []
    for i, label in enumerate(rows["steps"]):
        jid = rows["jobs"][i] if i < len(rows["jobs"]) else None
        state = rows["job_status"][i] if jid else ("not started" if b.finished else "waiting")
        link = f'<a href="{ctx.url("v2/jobs/" + jid)}" class="mono">{jid}</a>' if jid else '<span class="muted">-</span>'
        items.append(f'<tr data-job="{attr(jid or "")}"><td class="js-link">{link}</td><td>{esc(label)}</td>'
                     f'<td class="js-state">{esc(state)}</td><td class="js-progress"></td></tr>')
    cancel = ("" if b.finished else
              f'<button class="btn small danger js-cancel-batch" data-batch="{b.id}">{icon("stop")} Cancel</button>')
    offer = ""
    if offer_timeline and b.finished and not any(s[1][:1] == ["timeline"] for s in b.steps):
        from .home import timeline_offer
        case = ctx.gui.case(b.case_id) if b.case_id else None
        offer = timeline_offer(ctx, case) if case is not None else ""
    return (f'<div class="card" id="batch-card" data-batch="{b.id}" data-finished="{str(b.finished).lower()}" '
            f'data-case="{attr(b.case_id or "")}">'
            f'<div class="row" style="justify-content:space-between"><strong>{esc(b.label)}</strong>'
            f'<span><span class="js-count">{rows["started"]} of {rows["total"]} started</span> · '
            f'<span class="js-time">{rows["seconds"]:.0f} s</span> '
            f'<span class="pill js-batch-state">{esc(b.status)}</span> {cancel}</span></div>'
            f'<table class="grid"><thead><tr><th>Job</th><th>Step</th><th>State</th><th>Progress</th></tr></thead>'
            f'<tbody>{"".join(items)}</tbody></table>'
            + f'<p class="muted js-note"{"" if b.note else " hidden"}>{esc(b.note)}</p>' + f'<div class="js-offer">{offer}</div>'
            + "</div>")


@route("GET", CASE + r"/analyses")
def analyses_page(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    base = ctx.url(f"v2/c/{case.case_id}/")
    body = [f'<h1>{icon("play", size=22)} Choose analyses</h1>']
    bid = ctx.q("batch")
    b = batches.get(ctx.gui, bid) if re.fullmatch(r"B[0-9]{4,6}", bid or "") else None
    if b is not None:
        body.append(batch_card(ctx, b))
    rows = plan(ctx)
    tick = _ticks(ctx, rows)
    if tick is not None:
        for r in rows:
            r["ticked"] = [a for (e, a) in tick if e == r["id"]]
        body.append('<p class="notice">Ticked by the assistant: ' + esc(", ".join(f"{a} on {e}" for e, a in tick)) +
                    '. The usual suggestions are marked "suggested" but not ticked. Nothing runs until you press Start.</p>')
    if not rows:
        body.append('<div class="card">' + empty("disk", "No data source yet: click Add Data Source",
                                                 "Analyses run on data sources of this case." +
                                                 (" The data source above is still being added; this page fills in when "
                                                  "it has finished." if b is not None and not b.finished else ""),
                                                 f'<a class="btn primary" href="{base}add">{icon("plus")} Add Data Source</a>')
                    + "</div>")
        return page(ctx, "Choose analyses", body, case=case)
    body.append(f'<form method="post" action="{base}analyses/start">{ctx.csrf_field()}')
    for r in rows:
        boxes = []
        for a in RUNNABLE:
            name, does, doesnt = ADDON_LINES.get(a, (a, "", ""))
            tags = []
            if a == r["by_content"] and (a in r["ticked"] or a in r["already_run"] or not r["by_type"]):
                tags.append('<span class="pill">chosen by content</span>')
            elif a == r["by_content"]:
                tags.append('<span class="pill" title="run.py analyze without --addon takes this add-on; the rule '
                            'table suggests another one for this type">default of run.py analyze</span>')
            for s in r["suggested"]:
                if s["addon"] == a:
                    tags.append(f'<span class="pill" title="{attr(s["via"])}">suggested: {esc(s["trigger"])}</span>')
            if a in r["already_run"]:
                tags.append('<span class="pill">already run</span>')
            checked = " checked" if a in r["ticked"] else ""
            boxes.append(f'<label class="check"><input type="checkbox" name="pick" value="{attr(r["id"])}:{a}"{checked}>'
                         f'<span><strong>{esc(name)}</strong> <span class="mono muted">{a}</span> {" ".join(tags)}<br>'
                         f'<span class="hint">Does: {esc(does)}</span><br><span class="hint">Does not check: {esc(doesnt)}</span>'
                         '</span></label>')
        body.append(f'<div class="card" style="margin:12px 0"><h2 style="margin-top:0">{icon("disk")} {esc(r["id"])} '
                    f'{esc(r["name"])}</h2><p class="muted">{esc(r["label"])} · SHA-256 '
                    f'<span class="mono">{esc(r["sha256"][:16])}...</span></p>{"".join(boxes)}</div>')
    body += ['<details class="card"><summary><strong>Options</strong> (disk and programs add-ons)</summary>',
             '<label class="check"><input type="checkbox" name="carve" value="on"><span>Carve unused space too (--carve, disk)</span></label>',
             '<label class="check"><input type="checkbox" name="demo_limits" value="on"><span>Demo limits: 8192 MiB, 1800 s, '
             '100000 NTFS records (disk)</span></label>',
             '<div class="row"><label>Read budget MiB <input type="number" name="max_read_mib" min="1" max="1048576"></label>'
             '<label>Time budget s <input type="number" name="max_seconds" min="1" max="86400"></label>'
             '<label>NTFS records <input type="number" name="ntfs_records" min="1" max="10000000"></label></div>',
             '<label class="check"><input type="checkbox" name="extract_resources" value="on"><span>Save PE resources '
             '(--extract-resources, programs)</span></label>',
             '<label class="check"><input type="checkbox" name="extract_unpacked" value="on"><span>Save the unpacked program '
             'of a UPX file (--extract-unpacked, programs)</span></label></details>',
             '<input type="hidden" name="timeline_choice" value="1">'
             '<label class="check" id="start"><input type="checkbox" name="timeline" value="on" checked><span>Make the timeline afterwards '
             '(run.py timeline, when a disk, pictures or Windows Activity analysis is ticked: it puts their times in one order)</span></label>',
             f'<p class="row"><button class="btn primary" type="submit" data-key="s">{icon("play")} Start</button>'
             f'<a class="btn" href="{base}">Not now</a></p></form>',
             '<p class="limits">Pre-ticked: the add-ons the rule table (the same as run.py ask) suggests for the type of '
             'each data source, found by its content, never by its name; when the table has none, the add-on run.py '
             'analyze chooses by content. Nothing runs until you press Start. Each tick is one run.py analyze job; they run one '
             'after another. Known passwords for encrypted archives: use the classic GUI\'s Analyze page.</p>']
    return page(ctx, "Choose analyses", body, case=case)


PICK = re.compile(r"(E[0-9]{3,6}):([a-z_]{2,40})")


def _ticks(ctx, rows):
    """?tick=E002:programs_malware[,E001:disk] (from an assistant suggestion): the only pre-ticked pairs, or None."""
    text = ctx.q("tick") or ""
    if not text:
        return None
    ids = {r["id"] for r in rows}
    out = []
    for part in text.split(",")[:MAX_PICKS]:
        mm = PICK.fullmatch(part.strip())
        if not mm:
            raise Refused("This choice is not an evidence and add-on pair. Nothing was ticked.")
        eid, addon = mm.groups()
        if addon not in RUNNABLE:
            raise Refused(f"{addon} has no code yet, so it cannot be chosen. Nothing was ticked.")
        if eid not in ids:
            raise Refused(f"{eid} is not evidence of this case. Nothing was ticked.")
        if (eid, addon) not in out:
            out.append((eid, addon))
    return out


@route("POST", CASE + r"/analyses/start")
def start_analyses(ctx, m):
    case = open_case(ctx, m.group(1))
    if case is None:
        return None
    picks = (ctx.fields or {}).get("pick") or []
    if not picks:
        raise Refused("Tick at least one analysis. Nothing was started.")
    if len(picks) > MAX_PICKS:
        raise Refused(f"At most {MAX_PICKS} analyses at once.")
    ids = {e["id"] for e in case.evidence.all()}
    pairs = []
    for p in picks:
        mm = PICK.fullmatch(p or "")
        if not mm:
            raise Refused("This choice is not an evidence and add-on pair. Nothing was started.")
        eid, addon = mm.groups()
        if addon not in RUNNABLE:
            raise Refused(f"Choose an add-on with code: {addon} is not one. Nothing was started.")
        if eid not in ids:
            raise Refused(f"{eid} is not evidence of this case. Nothing was started.")
        if (eid, addon) not in pairs:
            pairs.append((eid, addon))
    fields = ctx.fields or {}
    limits = []
    if field(ctx, "demo_limits") == "on":
        limits = ["--max-read-mib", "8192", "--max-seconds", "1800", "--ntfs-records", "100000"]
    else:
        for name, flag, low, high in (("max_read_mib", "--max-read-mib", 1, 1048576), ("max_seconds", "--max-seconds", 1, 86400),
                                      ("ntfs_records", "--ntfs-records", 1, 10000000)):
            v = _int(fields, name, low, high)
            if v:
                limits += [flag, v]
    steps = []
    for eid, addon in pairs:
        argv = ["analyze", "--case", case.case_id, "--evidence", eid, "--addon", addon]
        if addon == "disk":
            argv += (["--carve"] if field(ctx, "carve") == "on" else []) + limits
        if addon == "programs_malware":
            argv += (["--extract-resources"] if field(ctx, "extract_resources") == "on" else [])
            argv += (["--extract-unpacked"] if field(ctx, "extract_unpacked") == "on" else [])
        steps.append((f"Analyze {eid} with {addon}", argv))
    label = f"{len(steps)} analys{'is' if len(steps) == 1 else 'es'} in {case.case_id}"
    from .home import TIMELINE_ADDONS
    if field(ctx, "timeline_choice") == "1" and field(ctx, "timeline") == "on" and any(a in TIMELINE_ADDONS for _, a in pairs):
        steps.append(("Make timeline", ["timeline", "--case", case.case_id]))
        label += " and the timeline"
    b = batches.start(ctx.gui, label, case.case_id, steps)
    if field(ctx, "fmt") == "json":
        return as_json({"batch": b.id, "jobs_page": ctx.url("v2/jobs")})
    return ("redirect", ctx.url(f"v2/jobs?batch={b.id}"))
