"""The case report (report round, gui2-24): one self-contained HTML file, laid out like a professional forensic report.

Analogy: the same file box as before, now with a cover, a table of contents and tabs between the sections. Nothing
new is put into the box: every number and every sentence comes from the case records (report data from model.py,
custody log and checked work files from records.py, guide packs for the "what to do next" lines). The report maker
still analyzes nothing.

Rules kept from html.py: honesty.enforce() runs first on the same segments as before, and a dishonest report raises
HonestyError, so nothing is made; every text is escaped and invisible characters show as [U+XXXX] codes; no scripts,
no links outside the file, no images (charts are inline SVG); a strict Content-Security-Policy says so. The report
maker's own sentences go through tool(), which refuses verdict words ("safe", "clean", "malicious", "proof" ...).
Print: A4, a page break before each main section, table headers repeated, rows never cut, case and report number at
the top and "page N of M" at the bottom where the browser supports CSS page margin boxes.
Standard library only."""
from __future__ import annotations

import html as _html
import re
from datetime import datetime
from pathlib import Path

from . import document, honesty, records, scanpart
from .codes import code_text
from .html import CSP
from .share import PATH_MARK, leave_out, looks_like_path

TITLE = "Digital Forensic Examination Report"
SEVS = ("critical", "high", "medium", "low", "info")
FIRST_ROWS = 25
SECTIONS = (("cover", "Cover"), ("toc", "Contents"), ("summary", "Executive summary"),
            ("scope", "Scope and authorization"), ("evidence", "Evidence"), ("method", "Method"),
            ("key", "Key findings"), ("details", "Findings in detail"),
            ("files", "Deleted, recovered and carved files"), ("exports", "Exports made in this case"),
            ("timeline", "Timeline excerpt"), ("limits", "Limitations (not checked)"),
            ("custody", "Chain of custody"), ("appendix", "Appendix"))
TOPICS = (("deleted", "Deleted data", r"delet|recover|carv|overwrit|fragment|unallocat|slack|free cluster"),
          ("times", "Times", r"\btime|date|clock|zone|timestamp"),
          ("filesystems", "File systems", r"ntfs|\bfat|ext[234]?\b|partition|file system|volume|mft|journal|cluster|"
                                          r"inode|\$[a-z]"),
          ("contents", "Contents", r"content|compress|encrypt|picture|document|archive|macro|extract"),
          ("programs", "Programs", r"program|\bpe\b|\belf\b|import|pack|signature|rule|capabilit|\bcode\b|string|"
                                   r"disassembl|\.net|java"),
          ("network", "Network", r"network|\bip\b|domain|url|scan|port|service|cve|tls|ssh|http|dns"),
          ("general", "General", r""))
ORACLE_NOTES = {
    "disk": "In the lab, the partition, FAT, NTFS and ext readers were compared with Sleuth Kit (docs/ORACLE_CHECKS.md).",
    "programs_malware": "In the lab, the PE and ELF readers were compared with pefile and readelf "
                        "(docs/ORACLE_CHECKS.md).",
    "recovery": "In the lab, recovery was compared with Sleuth Kit icat on two demo images: 11 of 11 recovered files "
                "had the same SHA-256 (docs/oracle/recover-2026-12-23).",
    "timeline": "In the lab, the timeline was compared with Sleuth Kit fls -m on one demo image (docs/oracle).",
}
ORACLE_NOTE_LIMIT = "An oracle note describes a lab check of the code, not a check of this case."
GLOSSARY = (
    ("Carving", "Finding files in raw bytes by their start and end markers, without help from the file system. A "
                "carved file has no name and no dates."),
    ("Chain of custody", "The diary of every step taken with the evidence: who, what and when. Here it is a log in "
                         "which each entry holds the fingerprint of the one before, so a change shows."),
    ("Cluster", "The smallest unit a FAT or NTFS volume stores data in (often 4 KiB)."),
    ("Confidence", "How strongly the module that wrote a finding trusts it: low, medium or high. It is not a "
                   "probability."),
    ("ext4 and inode", "The usual Linux file system. Each file has an inode that holds its size, times and the place "
                       "of its data."),
    ("FAT", "File Allocation Table: an older file system of USB sticks and memory cards (FAT12, FAT16, FAT32). It "
            "stores local clock times without a zone."),
    ("Indicator", "A sign worth a closer look. An indicator is not proof."),
    ("MD5", "An older fingerprint, kept next to SHA-256 for comparison with other tools."),
    ("MFT", "Master File Table: the NTFS list of files; each file has at least one record of usually 1 KiB."),
    ("NTFS", "The usual Windows file system."),
    ("Oracle", "A trusted outside tool used only in the lab to check this tool's results."),
    ("Recovered, possibly overwritten", "Bytes read from the place a deleted file last used. Other data may have "
                                        "been written there since; it is not shown to be the original file."),
    ("SHA-256", "A fingerprint of a file: 64 hexadecimal characters that change completely when even one byte "
                "changes."),
    ("$STANDARD_INFORMATION and $FILE_NAME", "Two NTFS attributes that each keep a file's times. Programs can change "
                                             "the first easily; Windows sets the second. When they disagree, the dates "
                                             "may have been changed, or an ordinary copy or move happened."),
    ("Unallocated space", "Parts of a disk that no file uses now. Deleted data can remain there until it is "
                          "overwritten."),
    ("Work file", "A file the tool wrote into the case folder while analysing (listings, extracted copies). Its "
                  "SHA-256 is in the custody log."),
)
SHARE_PATH = re.compile(r'(?:\b[A-Za-z]:[\\/]|\\\\|//|/(?:home|Users)/)[^;\s"]*')

STYLE = """
:root { --ink: #1d2433; --muted: #5b6472; --line: #d9dee7; --soft: #f5f7fa; --navy: #1f3a5f; --teal: #0f766e; }
* { box-sizing: border-box; }
body { font-family: "Segoe UI", "Noto Sans", "DejaVu Sans", Arial, sans-serif; color: var(--ink); background: #eef1f5;
       margin: 0; line-height: 1.45; font-size: 14px; }
section { background: #fff; max-width: 250mm; margin: 18px auto; padding: 14mm 15mm; box-shadow: 0 1px 4px rgba(0,0,0,.12); }
h1, h2, h3, h4, p, dd, li { overflow-wrap: anywhere; unicode-bidi: plaintext; }
td, th { overflow-wrap: break-word; word-break: normal; unicode-bidi: plaintext; }
th, td.nw { white-space: nowrap; } td.mono { word-break: break-all; }
tbody.pair { break-inside: avoid; } tbody.pair tr.sub td { border-top: 0; padding-top: 0; font-size: 11.5px; color: var(--muted); }
tbody.pair tr.main td { border-bottom: 0; } tbody.pair:nth-of-type(even) td { background: #fbfcfd; }
h2 { font-size: 20px; color: var(--navy); border-bottom: 2px solid var(--navy); padding-bottom: 4px; margin: 0 0 12px; }
h2 .num { color: var(--teal); margin-right: 8px; }
h3 { font-size: 15.5px; color: var(--navy); margin: 18px 0 6px; }
h4 { font-size: 13px; text-transform: uppercase; letter-spacing: .4px; color: var(--muted); margin: 12px 0 4px; }
p { margin: 5px 0; } .pre { white-space: pre-wrap; } .muted { color: var(--muted); } .small { font-size: 12px; }
.mono, td.mono { font-family: Consolas, "DejaVu Sans Mono", monospace; font-size: 12px; }
table { width: 100%; border-collapse: collapse; margin: 6px 0 12px; font-size: 12.5px; }
th { background: var(--soft); color: var(--navy); text-align: left; font-weight: 600; border-bottom: 2px solid var(--line); }
th, td { padding: 5px 7px; vertical-align: top; border-bottom: 1px solid var(--line); }
th.sort::after { content: " \\2195"; color: #9aa4b2; font-weight: 400; }
tr:nth-child(even) td { background: #fbfcfd; }
td.group { background: #eef3f8 !important; color: var(--navy); font-weight: 600; }
dl.kv { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 6px 0 12px; }
dl.kv dt { color: var(--muted); } dl.kv dd { margin: 0; }
.cover { min-height: 270mm; display: flex; flex-direction: column; }
.cover .brand { color: var(--teal); font-weight: 600; letter-spacing: 1px; text-transform: uppercase; font-size: 12px; }
.cover h1 { font-size: 30px; color: var(--navy); margin: 30mm 0 4mm; line-height: 1.15; }
.cover .sub { font-size: 17px; color: var(--muted); margin-bottom: 14mm; }
.cover .honesty { margin-top: auto; border: 1px solid var(--line); border-left: 4px solid var(--teal); padding: 10px 14px;
                  background: var(--soft); }
.badge { display: inline-block; border-radius: 10px; padding: 0 9px; font-size: 11.5px; font-weight: 600;
         text-transform: uppercase; letter-spacing: .3px; }
.sev-critical { background: #fde2e2; color: #7f1d1d; } .sev-high { background: #fee4e2; color: #b42318; }
.sev-medium { background: #fef0c7; color: #93370d; } .sev-low { background: #e0f2fe; color: #075985; }
.sev-info { background: #eef2f6; color: #475467; }
.card { border: 1px solid var(--line); border-radius: 8px; padding: 10px 14px; margin: 10px 0; break-inside: avoid; }
.card h3 { margin: 2px 0 6px; } .card .meta { font-size: 12px; color: var(--muted); }
.card dl.kv { grid-template-columns: 11em 1fr; }
.finding { border-top: 1px solid var(--line); padding-top: 6px; margin-top: 14px; }
.finding .meta { font-size: 12px; color: var(--muted); }
.note { border-left: 4px solid #f2b705; background: #fffbea; padding: 6px 10px; margin: 8px 0; }
.ok { color: #067647; } .bad { color: #b42318; font-weight: 600; }
ol.toc { columns: 2; padding-left: 20px; } ol.toc li { margin: 3px 0; break-inside: avoid; }
a { color: var(--navy); }
details summary { cursor: pointer; color: var(--navy); margin: 4px 0; }
.chart text { font-size: 12px; fill: #1d2433; }
.sign { display: grid; grid-template-columns: 1fr 1fr; gap: 18px 30px; margin-top: 18px; }
.sign div { border-top: 1px solid var(--ink); padding-top: 4px; font-size: 12px; color: var(--muted); min-height: 16mm; }
.runhead { display: none; }
@page { size: A4; margin: 16mm 13mm 16mm 13mm; @top-left { content: var(--head); font-size: 9pt; color: #5b6472; }
        @bottom-right { content: "Page " counter(page) " of " counter(pages); font-size: 9pt; color: #5b6472; } }
@media print {
  body { background: #fff; font-size: 10.5pt; }
  section { box-shadow: none; margin: 0; padding: 0; max-width: none; }
  section.main { break-before: page; }
  .cover { min-height: 255mm; break-after: page; }
  thead { display: table-header-group; } tr, .card, dl.kv, .sign { break-inside: avoid; }
  h2, h3, h4 { break-after: avoid; }
  details > summary { list-style: none; }
  a { color: inherit; text-decoration: none; }
}
"""


class WordingError(ValueError):
    """The report maker's own sentence contains a verdict word (a bug in this file, never caused by evidence)."""


def tool(text) -> str:
    """The report maker's own words, escaped; verdict words are refused."""
    bad = honesty.verdict_words(text)
    if bad:
        raise WordingError(f"verdict word {bad} in the report maker's own text: {text[:80]}")
    return _html.escape(text, quote=True)


def val(text, multi=False) -> str:
    """A value from the records (evidence, modules, examiner): coded and escaped, never judged."""
    if text is None:
        return "-"
    return _html.escape(code_text(str(text), single_line=not multi), quote=True)


def _plural(n, word):
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _size(n) -> str:
    if not isinstance(n, int):
        return "-" if n is None else val(n)
    for unit, k in (("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)):
        if n >= k:
            return f"{n} bytes ({n / k:.1f} {unit})"
    return f"{n} bytes"


def _bytes(n) -> str:
    return f"{n} bytes" if isinstance(n, int) else ("-" if n is None else val(n))


def _badge(sev) -> str:
    s = sev if sev in SEVS else "info"
    return f'<span class="badge sev-{s}">{val(sev)}</span>'


def _cells(r) -> str:
    return "".join(f"<td{c[1] if isinstance(c, tuple) else ''}>{c[0] if isinstance(c, tuple) else c}</td>" for c in r)


def _table(head, rows, cls="", sort=True) -> str:
    """A table; a row given as {"cells": [...], "sub": html} gets a second, full-width line under it, and the two
    lines stay together on a printed page."""
    th = "".join(f'<th{" class=\"sort\"" if sort else ""} scope="col">{tool(h)}</th>' for h in head)
    if any(isinstance(r, dict) for r in rows):
        body = "".join(f'<tbody class="pair"><tr class="main">{_cells(r["cells"])}</tr>'
                       f'<tr class="sub"><td colspan="{len(head)}">{r["sub"]}</td></tr></tbody>'
                       if isinstance(r, dict) else f"<tbody><tr>{_cells(r)}</tr></tbody>" for r in rows)
        return f'<table class="{cls}"><thead><tr>{th}</tr></thead>{body}</table>'
    body = "".join(f"<tr>{_cells(r)}</tr>" for r in rows)
    return f'<table class="{cls}"><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>'


def _local(iso) -> str:
    try:
        t = datetime.fromisoformat(iso).astimezone()
    except (TypeError, ValueError):
        return "not recorded"
    return f"{t.isoformat(timespec='seconds')} ({t.tzname() or 'local'}, the clock zone of the computer that made it)"


# ------------------------------------------------------------------------------------------------ what is shown
def _guides(root):
    from ..helper.guides import finding_matches, load_all
    try:
        packs, _ = load_all(root)
    except Exception:  # noqa: BLE001 - a broken guide pack only removes the guide lines
        return lambda f: []

    def match(f):
        view = {"tags": [x for x in (f.get("tags") or []) if isinstance(x, str)], "title": f.get("title") or ""}
        hits = [(pk, g) for pk in packs for g in pk["guides"] if finding_matches(g["trigger"], view)]
        replaced = {r for _, g in hits for r in g.get("replaces", [])}
        return [{"id": g["id"], "title": g["title"], "meaning": g["meaning"], "next_steps": g["next_steps"],
                 "limits": g["limits"], "pack": f"{pk['id']} {pk['version']}"} for pk, g in hits
                if g["id"] not in replaced]
    return match


def _items(f):
    from ..core import detail_items
    return detail_items.parse(f.get("detail"))


def _first_sentence(f, s) -> str:
    text = " ".join(s["intro"]) if s and s["intro"] else (f.get("detail") or "")
    text = text.strip().split("\n")[0]
    m = re.match(r"(.{20,320}?[.!?])(\s|$)", text)
    return m.group(1) if m else text[:320]


def _category(f) -> tuple:
    src = f.get("source")
    if src == "recovery":
        return "deleted", "Deleted and recovered files"
    if src == "timeline":
        return "timeline", "Timeline"
    try:
        from ..web.v2.workbench import CATS, categories
        labels = {c: lbl for c, lbl, _ in CATS}
        c = categories(f)[0]
        return c, labels.get(c, "Other findings")
    except Exception:  # noqa: BLE001 - without the GUI module every finding is grouped by its source
        return src or "other", f"From {src or 'unknown source'}"


LEAD_PATH = re.compile(r"(/[^:\n]{1,400}): ")


def _item_key(r) -> str:
    """What an item line is about: its path (also a path that starts the detail, as in "partition MBR 1: /a/b: ..."),
    else its record, else the line."""
    m = LEAD_PATH.match(r.get("detail") or "")
    return r.get("path") or (m.group(1) if m else "") or \
        (f"record {r['record']}" if r.get("record") is not None else "") or r.get("item") or r.get("text") or ""


def _topic(text) -> str:
    low = text.lower()
    for key, _, pat in TOPICS:
        if pat and re.search(pat, low):
            return key
    return "general"


def _key_findings(findings, parsed):
    main = [f for f in findings if f["severity"] != "info"]
    infos = sorted((f for f in findings if f["severity"] == "info" and parsed.get(f["id"])
                    and parsed[f["id"]]["items"]), key=lambda f: -len(parsed[f["id"]]["items"]))[:4]
    order = {s: i for i, s in enumerate(SEVS)}
    keep = {f["id"] for f in main + infos}
    return sorted((f for f in findings if f["id"] in keep), key=lambda f: (order.get(f["severity"], 9), f["id"]))


# ------------------------------------------------------------------------------------------------------ render
def render_case_report(data, case=None, root=None, recs=None) -> tuple:
    """Return (html_text, honesty_result). Raises honesty.HonestyError for a dishonest report. Writes nothing.
    `case` (an open Case) gives the custody log and work files; without it those sections say they were not read."""
    segments = document.build_segments(data)
    result = honesty.enforce(data, segments)
    if recs is None:
        recs = records.collect(case, data) if case is not None else {"analyses": [], "files": [], "exports": [],
                                                                     "timeline": None, "custody": []}
    root = Path(root) if root is not None else (Path(case.root) if case is not None else None)
    guides = _guides(root) if root is not None else (lambda f: [])
    shared = bool((data.get("share") or {}).get("enabled"))
    gen, case_d, counts, custody = data["generated"], data["case"], data["counts"], data["custody"]
    findings, evidence, warnings = data["findings"], data["evidence"], data["warnings"]
    rid = gen.get("report_id")
    parsed = {f["id"]: _items(f) for f in findings}
    by_id = {f["id"]: f for f in findings}

    # join-04: the paths this case knows go first and in full; the pattern below ends at a space and does not know /mnt or /tmp
    known = {str(case.dir), *(e["path"] for e in case.evidence.all() if looks_like_path(e.get("path")))} if shared and case is not None else set()

    def unpath(text):
        return SHARE_PATH.sub(PATH_MARK, leave_out(text, known)) if shared and isinstance(text, str) else text

    # limitations: one numbered list, grouped by topic, each text once with its finding ids
    lim_items = []
    for n in data["not_checked"]:
        lim_items.append({"text": n["text"], "ids": list(n["finding_ids"]), "topic": _topic(n["text"])})
    order = [k for k, _, _ in TOPICS]
    lim_items.sort(key=lambda x: order.index(x["topic"]))
    for i, it in enumerate(lim_items, 1):
        it["n"] = i
    lim_of = {}
    for it in lim_items:
        for fid in it["ids"]:
            lim_of.setdefault(fid, []).append(it["n"])

    # findings that list the same items
    keysets = {fid: {_item_key(r) for r in (s["items"] if s else []) if _item_key(r)} for fid, s in parsed.items()}
    same = {}
    ids = [f["id"] for f in findings]
    for i, a in enumerate(ids):
        for b in ids[i + 1:]:
            ka, kb = keysets[a], keysets[b]
            if len(ka) >= 3 and len(kb) >= 3:
                common = len(ka & kb)
                if common / max(len(ka), len(kb)) >= 0.8:      # nearly the same list, not one inside the other
                    same.setdefault(a, []).append((b, common))
                    same.setdefault(b, []).append((a, common))
    work_of = {}
    for a in recs["analyses"]:
        for fid in a["findings"]:
            work_of[fid] = (a["seq"], [w for w in a["work_files"] if w.endswith((".json", ".csv"))])

    out = ["<!DOCTYPE html>", '<html lang="en">', "<head>", '<meta charset="utf-8">',
           f'<meta http-equiv="Content-Security-Policy" content="{CSP}">',
           '<meta name="referrer" content="no-referrer">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           f"<title>{tool(TITLE)} - {val(case_d.get('id'))} - {val(rid or 'preview')}</title>"]
    head = re.sub(r"[^A-Za-z0-9 ._:-]", "?", f"Case {case_d.get('id')} - Report {rid or 'preview'}")
    out.append(f'<style>:root {{ --head: "{head}"; }}{STYLE}</style></head><body>')

    def section(key, num=None):
        title = dict(SECTIONS)[key]
        cls = "main" if key not in ("cover",) else "cover"
        n = f'<span class="num">{num}</span>' if num else ""
        return f'<section id="{key}" class="{cls}" data-section="{key}"><h2>{n}{tool(title)}</h2>'

    # 1 cover -----------------------------------------------------------------------------------------------------
    packs = ", ".join(f"{k} {v}" for k, v in sorted(gen["packs"].items())) or "none installed"
    report_line = f"Report {rid}" if rid is not None else document.PREVIEW_LINE
    own_hash = (f"The SHA-256 of this file cannot be printed inside it, because printing it would change the file. "
                f"It is recorded in the custody log entry \"report_created\" for {rid}; compare it with any SHA-256 "
                f"tool." if rid else "This is a preview that is not saved, so no fingerprint of it is recorded.")
    out.append('<section id="cover" class="cover" data-section="cover">')
    out.append(f'<div class="brand">{tool("ForensicsRE case report")}</div>')
    out.append(f"<h1>{tool(TITLE)}</h1>")
    out.append(f'<div class="sub">{val(case_d.get("title") or case_d.get("id"))}</div>')
    out.append('<dl class="kv">')
    rows = [("Case name", val(case_d.get("title") or "not recorded")), ("Case ID", val(case_d.get("id"))),
            ("Report ID", tool(report_line)), ("Examiner", val(case_d.get("examiner") or "not recorded")),
            ("Report time (UTC)", val(gen["time"])), ("Report time (local)", val(_local(gen["time"]))),
            ("Tool", val(f"{gen['tool']['name']} {gen['tool']['version']}")), ("Packs", val(packs)),
            ("Fingerprint of this report", tool(own_hash))]
    out += [f"<dt>{tool(k)}</dt><dd>{v}</dd>" for k, v in rows]
    out.append("</dl>")
    out.append(f'<div class="honesty">{tool("Findings are indicators with a confidence level, not proof. This report only repeats what is recorded in this case; it adds no analysis of its own. ")}'
               f'{tool("Not found never means not there: every finding lists what was not checked (section 12).")}</div>')
    out.append("</section>")

    # 2 contents --------------------------------------------------------------------------------------------------
    out.append(section("toc", 2) + '<ol class="toc" start="1">')
    out += [f'<li><a href="#{k}">{tool(t)}</a></li>' for k, t in SECTIONS]
    out.append("</ol></section>")

    # key findings are used by the summary
    keys = _key_findings(findings, parsed)

    # 3 summary ---------------------------------------------------------------------------------------------------
    sev = counts["by_severity"]
    out.append(section("summary", 3))
    names = [f"{ev['id']} ({Path(str(ev.get('path') or '')).name or 'no name'})" for ev in evidence]
    out.append("<h4>What was examined</h4>")
    out.append(f"<p>{tool(_plural(counts['evidence'], 'evidence item') + ': ')}{val(', '.join(names) or 'none')}. "
               f"{tool('The analyses that ran, and how each read the evidence, are listed in section 6.')}</p>")
    out.append(f"<p>{tool(f'{_plural(counts['evidence'], 'evidence item')}, {_plural(counts['findings'], 'finding')} (critical {sev.get('critical', 0)}, high {sev.get('high', 0)}, medium {sev.get('medium', 0)}, low {sev.get('low', 0)}, info {sev.get('info', 0)}), {_plural(counts['warnings'], 'warning')}.')}</p>")
    out.append("<h4>What was found</h4>")
    points = keys[:6]
    if points:
        out.append("<ul>" + "".join(f'<li><a href="#{val(f["id"])}">{val(f["id"])}</a> {_badge(f["severity"])} '
                                    f"{val(f['title'])} <span class=\"muted\">({tool('confidence ' + (f['confidence'] if f.get('confidence_recorded') else 'not recorded'))})</span></li>"
                                    for f in points) + "</ul>")
        out.append(f'<p class="small muted">{tool("These points are the titles of the findings in section 7, as the modules wrote them; nothing is added.")}</p>')
    else:
        out.append(f"<p>{tool('No findings are recorded in this case.')}</p>")
    top = max([sev.get(s, 0) for s in SEVS] + [1])
    bars = []
    for i, s in enumerate(SEVS):
        n = sev.get(s, 0)
        w = round(300 * n / top)
        bars.append(f'<g class="bar" data-severity="{s}" data-count="{n}" transform="translate(0,{i * 26})">'
                    f'<text x="0" y="16">{s}</text><rect x="80" y="4" width="{max(w, 1)}" height="16" rx="3" '
                    f'class="sev-{s}" fill="{ {"critical": "#b91c1c", "high": "#dc2626", "medium": "#d97706", "low": "#0284c7", "info": "#94a3b8"}[s] }"/>'
                    f'<text x="{86 + w}" y="16">{n}</text></g>')
    out.append(f'<h4>Findings by severity</h4><svg class="chart" role="img" width="440" height="{26 * 5}" '
               f'viewBox="0 0 440 {26 * 5}" aria-label="{tool("Findings by severity")}">'
               f'<title>{tool("Findings by severity")}</title>{"".join(bars)}</svg>')
    out.append("<h4>Evidence integrity</h4><ul>")
    words = {"unchanged": ("ok", "fingerprint unchanged since it was registered"),
             "changed": ("bad", "fingerprint CHANGED since it was registered (see Warnings)"),
             "could_not_read": ("bad", "could not be read for the re-check (see Warnings)"),
             "not_rechecked": ("muted", "not re-checked for this report (see Warnings)")}
    for ev in evidence:
        cls, w = words.get((ev.get("recheck") or {}).get("status"), ("muted", "re-check status unknown"))
        n = len(data["findings_by_evidence"].get(ev["id"], []))
        out.append(f'<li class="{cls}">{tool(f"Evidence {ev['id']}: {w}; {_plural(n, 'finding')}.")}</li>')
    out.append("</ul><h4>Chain of custody</h4>")
    out.append(f'<p class="{"ok" if custody["intact"] else "bad"}">' + tool(
        "Custody log: chain intact." if custody["intact"]
        else "Custody log: the chain is NOT intact (see Warnings and Chain of custody).") + "</p>")
    out.append("<h4>Main limits</h4>")
    out.append(f"<p>{tool(data['general_limits'][0] + ' ' + data['general_limits'][1])} "
               f"{tool(f'Section 12 lists {_plural(len(lim_items), 'item')} the modules recorded as not checked, and {_plural(counts['warnings'], 'warning')}.')}</p>")
    out.append("</section>")

    # 4 scope -----------------------------------------------------------------------------------------------------
    out.append(section("scope", 4))
    auth = case_d.get("authorization") or {}
    out.append('<dl class="kv">')
    out.append(f"<dt>{tool('Case created')}</dt><dd>{val(case_d.get('created') or 'not recorded')}</dd>")
    out.append(f"<dt>{tool('Examiner')}</dt><dd>{val(case_d.get('examiner') or 'not recorded')}</dd>")
    folder = document.CASE_FOLDER_LINE.split(": ", 1)[1] if shared else case_d.get("folder")
    out.append(f"<dt>{tool('Case folder')}</dt><dd>{val(folder)}</dd>")
    if auth.get("confirmed"):
        out.append(f"<dt>{tool('Authorization')}</dt><dd>{tool('confirmed by the examiner at ')}"
                   f"{val(auth.get('time') or 'an unrecorded time')}.</dd>")
        if auth.get("statement"):
            out.append(f"<dt>{tool('Statement')}</dt><dd>{val(auth['statement'], multi=True)}</dd>")
    else:
        out.append(f"<dt>{tool('Authorization')}</dt><dd class=\"bad\">{tool('not recorded in case.json (see Warnings).')}</dd>")
    out.append("</dl><h4>What was asked</h4>")
    out.append(f"<p>{tool('The case records hold no request text beyond the authorization statement. The examiner chose the following analyses; each row is a custody entry.')}</p>")
    ran = [a for a in recs["analyses"] if a["kind"] == "analysis"]
    out.append(_table(["Add-on", "Version", "Evidence", "Chosen by", "Finished"],
                      [[val(a["what"]), val(a["version"]), val(a["evidence_id"]), val(a["chosen_by"]),
                        val(a["finished"])] for a in ran]) if ran else
               f"<p>{tool('No analysis is recorded in the custody log.')}</p>")
    out.append("</section>")

    # 5 evidence --------------------------------------------------------------------------------------------------
    out.append(section("evidence", 5))
    if not evidence:
        out.append(f"<p>{tool('No evidence is registered in this case.')}</p>")
    recheck = {"unchanged": "the SHA-256 and MD5 computed now match the register",
               "changed": "CHANGED", "could_not_read": "could not be read (see Warnings)",
               "not_rechecked": "not done; the fingerprint shown is the registered one"}
    out.append(_table(["ID", "File", "Size", "SHA-256", "MD5", "Registered", "Re-check"],
                      [[val(ev["id"]), val(ev.get("path")), _size(ev.get("size")), (val(ev.get("sha256")), ' class="mono"'),
                        (val(ev.get("md5")), ' class="mono"'), val(ev.get("added")),
                        tool(recheck.get((ev.get("recheck") or {}).get("status"), "status unknown"))
                        + (f"<br>{tool('SHA-256 now: ')}<span class=\"mono\">{val((ev.get('recheck') or {}).get('sha256_now'))}</span>"
                           if (ev.get("recheck") or {}).get("status") == "changed" else "")] for ev in evidence]))
    for ev in evidence:
        if ev.get("note"):
            out.append(f"<p>{tool(f'Note on {ev['id']}: ')}{val(ev['note'], multi=True)}</p>")
        for a in ev.get("attention") or []:
            level = a.get("level")
            if level == "none found":
                out.append(f"<p>{tool(f'Attention (finding {a['finding_id']}): none found. {document.NOT_SAFE_SENTENCE}')}</p>")
            elif level in document.KNOWN_ATTENTION:
                out.append(f"<p>{tool(f'Attention (finding {a['finding_id']}): {level}. These are warning signs to review, not proof.')}</p>")
            else:
                out.append(f"<p>{tool(f'Attention level recorded by finding {a['finding_id']}: ')}{val(level)}</p>")
    out.append("</section>")

    # 6 method ----------------------------------------------------------------------------------------------------
    out.append(section("method", 6))
    out.append(f"<p>{tool('Every step below is a custody entry. Limits are the read and time limits the step used; work files are what it wrote into the case folder.')}</p>")
    mrows = []
    for a in recs["analyses"]:
        wf = a["work_files"]
        shown = ", ".join(wf[:4]) + (f", ... {len(wf) - 4} more" if len(wf) > 4 else "")
        note = ORACLE_NOTES.get(a["what"])
        what = "files written" if a["kind"] != "export" else "files exported"
        mrows.append({"cells": [val(f"{a['kind']}: {a['what']}"), (val(a["version"] or "not recorded"), ' class="nw"'),
                                val(a["evidence_id"] or "case-wide"),
                                val(f"{a['started'] + ' to ' if a['started'] else ''}{a['finished']} (custody #{a['seq']})"),
                                val("; ".join(a["limits"]) or "none recorded")],
                      "sub": f"{tool(what.capitalize() + ': ')}<span class=\"mono\">{val(shown or 'none')}</span>"
                             + (f"<br>{tool('Oracle note: ' + note)}" if note else "")})
    out.append(_table(["Step", "Version", "Evidence", "Time", "Limits used"], mrows)
               if mrows else f"<p>{tool('No analysis is recorded in the custody log.')}</p>")
    out.append(f'<p class="small muted">{tool(ORACLE_NOTE_LIMIT)}</p>')
    for u in custody.get("pack_versions_used") or []:
        used = ", ".join(f"{k} {v}" for k, v in sorted(u["packs"].items()))
        out.append(f"<p>{tool(f'Analyses at custody line(s) {', '.join(map(str, u['lines']))} used: ')}{val(used)}</p>")
    if not custody["intact"] and custody.get("pack_versions_used"):
        out.append(f'<p class="bad">{tool(document.CAVEAT_PACKS)}</p>')
    out.append("</section>")

    # 7 key findings ----------------------------------------------------------------------------------------------
    out.append(section("key", 7))
    out.append(f"<p>{tool('One card per finding of severity low or higher, and the information findings that list the most items. The lines on meaning, ordinary causes and next steps come from the installed guide packs, as named; a finding no guide covers says so.')}</p>")
    if not keys:
        out.append(f"<p>{tool('No findings are recorded in this case.')}</p>")
    for f in keys:
        s = parsed.get(f["id"])
        g = guides(f)
        conf = f["confidence"] if f.get("confidence_recorded") else "not recorded"
        out.append(f'<div class="card" data-finding="{val(f["id"])}"><div class="meta">{val(f["id"])} &middot; '
                   f'{_badge(f["severity"])} &middot; {tool("confidence " + conf)} &middot; {val(f["source"])}</div>'
                   f"<h3>{val(f['title'])}</h3><dl class=\"kv\">")
        found = val(_first_sentence(f, s), multi=True)
        if s and s["items"]:
            found += (f" {tool(f'{len(s['items'])} items are listed; the first: ')}"
                      f"<span class=\"mono\">{val(s['items'][0]['text'])}</span>")
        out.append(f"<dt>{tool('What was found')}</dt><dd>{found}</dd>")
        rest = " ".join(s["intro"])[len(_first_sentence(f, s)):].strip() if s and s["intro"] else ""
        if rest:
            out.append(f"<dt>{tool('The module explains')}</dt><dd>{val(rest, multi=True)}</dd>")
        if g:
            gd = g[0]
            out.append(f"<dt>{tool('Why it can matter')}</dt><dd>{val(gd['meaning'])} "
                       f"<span class=\"muted small\">({tool('guide ')}{val(gd['id'])}, {val(gd['pack'])})</span></dd>")
            out.append(f"<dt>{tool('Ordinary causes')}</dt><dd>{'<br>'.join(val(x) for x in gd['limits']) or '-'}</dd>")
            out.append(f"<dt>{tool('What to do next')}</dt><dd><ol>{''.join(f'<li>{val(x)}</li>' for x in gd['next_steps'])}</ol></dd>")
        else:
            out.append(f"<dt>{tool('Why it can matter')}</dt><dd class=\"muted\">{tool('No installed guide covers this finding; read its details and what was not checked.')}</dd>")
        out.append(f'<dt>{tool("Details")}</dt><dd><a href="#{val(f["id"])}">{tool("Section 8, ")}{val(f["id"])}</a></dd></dl></div>')
    out.append("</section>")

    # 8 findings in detail ----------------------------------------------------------------------------------------
    out.append(section("details", 8))
    for top_f, rows_ in scanpart.runs(findings):
        out.append(f'<div class="scan" data-part="scan"><h3>{tool("Vulnerability scan")}</h3>'
                   f"<p>{val(top_f['title'])} ({val(top_f['id'])})</p>")
        out.append(f"<p>{tool('The results of this run, the most severe first. They are indicators with a source, and nothing was tried out on the target.')}</p><ul>")
        out += [f"<li>{val(scanpart.line(r))}</li>" for r in rows_]
        out.append(f"</ul><p>{tool('Not checked in this run:')}</p><ul>")
        out += [f"<li>{val(t)}</li>" for t in top_f.get("not_checked") or []]
        out.append("</ul></div>")
    if not findings:
        out.append(f"<p>{tool('No findings are recorded in this case.')}</p>")
    groups = {}
    for f in findings:
        groups.setdefault(_category(f), []).append(f)
    for (gkey, glabel), fs in groups.items():
        out.append(f'<h3 class="group" data-group="{val(gkey)}">{val(glabel)} ({len(fs)})</h3>')
        for f in fs:
            out.append(_finding_block(f, parsed.get(f["id"]), lim_of.get(f["id"]), same.get(f["id"]),
                                      work_of.get(f["id"]), shared, unpath))
    out.append("</section>")

    # 9 deleted, recovered, carved --------------------------------------------------------------------------------
    out.append(section("files", 9))
    fl = recs["files"]
    counts_f = {}
    for x in fl:
        counts_f[x["status"]] = counts_f.get(x["status"], 0) + 1
    if fl:
        out.append(f"<p>{tool(', '.join(f'{v} {k}' for k, v in sorted(counts_f.items())) + '.')} "
                   f"{tool('Recovered means: recovered, possibly overwritten. The bytes come from the place the deleted file last used and are not shown to be the original file.')}</p>")
        out.append(_table(["Name or place", "File system", "Size", "Status", "Confidence", "Saved as"],
                          [{"cells": [val(x["name"]) + f'<br><span class="muted small">{val(x["volume"])}</span>',
                                      val(x["fs"]), (_bytes(x["size"]), ' class="nw"'),
                                      f"<strong>{val(x['status'])}</strong>", val(x["confidence"] or "-"),
                                      (val(x["saved_as"] or "-"), ' class="mono"')],
                            "sub": (f"{tool('SHA-256: ')}<span class=\"mono\">{val(x['sha256'])}</span>"
                                    if x.get("sha256") else "")
                                   + (" &middot; " if x.get("sha256") and x.get("why") else "")
                                   + (f"{tool('Why: ')}{val(x['why'])}" if x.get("why") else "")} for x in fl]))
        if len(fl) >= records.MAX_FILES:
            out.append(f'<p class="note">{tool(f"Only the first {records.MAX_FILES} entries are shown; the volume listings in the work folder hold the rest.")}</p>')
    else:
        out.append(f"<p>{tool('No deleted entries, recovered files or carved files are recorded in checked work files of this case.')}</p>")
    out.append("</section>")

    # 10 exports --------------------------------------------------------------------------------------------------
    out.append(section("exports", 10))
    ex = recs["exports"]
    out.append(_table(["Time", "Folder", "Files", "Manifest SHA-256", "Custody"],
                      [[val(e["time"]), (val(e["folder"]), ' class="mono"'), val(e["files"]),
                        (val(e["manifest_sha256"]), ' class="mono"'), val(f"#{e['seq']}")] for e in ex])
               if ex else f"<p>{tool('No exports are recorded in the custody log.')}</p>")
    out.append("</section>")

    # 11 timeline -------------------------------------------------------------------------------------------------
    out.append(section("timeline", 11))
    tl = recs["timeline"]
    if tl:
        out.append(f"<p>{tool(f'The first {len(tl['rows'])} of {tl['total']} times of the timeline work file ')}"
                   f"<span class=\"mono\">{val(tl['work_file'])}</span> {tool(f'(custody #{tl['seq']}), oldest first.')}</p>")
        out.append(_table(["Time", "Zone", "Event", "Item", "Source", "Evidence"],
                          [[(val(r.get("time")), ' class="mono"'), val(r.get("zone")), val(r.get("event")),
                            val(unpath(r.get("item"))) + (' <span class="badge sev-info">deleted</span>' if r.get("deleted") == "yes" else ""),
                            val(r.get("source")), val(r.get("evidence"))] for r in tl["rows"]]))
        zones = ", ".join(f"{k}: {v}" for k, v in sorted(tl["zones"].items()))
        srcs = ", ".join(f"{k}: {v}" for k, v in sorted(tl["sources"].items()))
        out.append(f"<p>{tool('Zones: ')}{val(zones or 'not recorded')}. {tool('Sources: ')}{val(srcs or 'not recorded')}.</p>")
        out.append(f'<p class="note">{tool("Note on local times: FAT stores the local clock time of the computer that wrote it, without a zone. Such times are shown as stored (zone: local, no zone stored) and are not converted, so they cannot be ordered exactly against UTC times. Local offset given for this timeline: ")}{val(tl["local_offset"] or "none")}.</p>')
    else:
        out.append(f"<p>{tool('No checked timeline is recorded in this case (run.py timeline makes one).')}</p>")
    out.append("</section>")

    # 12 limitations ----------------------------------------------------------------------------------------------
    out.append(section("limits", 12))
    if lim_items:
        out.append(f"<p>{tool('What the modules and the examiner recorded as not checked, for the whole case. Each item is listed once, with the findings it came from.')}</p>")
        for key, label, _ in TOPICS:
            items = [x for x in lim_items if x["topic"] == key]
            if not items:
                continue
            out.append(f'<h3 data-topic="{key}">{tool(label)}</h3><ol class="limits" start="{items[0]["n"]}">')
            for x in items:
                links = ", ".join(f'<a href="#{val(i)}">{val(i)}</a>' for i in x["ids"])
                out.append(f'<li id="limit-{x["n"]}" data-ids="{val(" ".join(x["ids"]))}">{val(x["text"], multi=True)} '
                           f'<span class="muted small">{tool("(from ")}{links})</span></li>')
            out.append("</ol>")
    else:
        out.append(f"<p>{tool('No finding records a not checked list. This does not mean everything was checked.')}</p>")
    out.append(f"<h3>{tool('Limits of this report (they apply to every finding)')}</h3><ul class=\"general\">")
    out += [f"<li>{tool(t)}</li>" for t in data["general_limits"]]
    out.append(f"<li>{_html.escape(document.CODE_LEGEND)}</li>")
    if shared:
        out += [f"<li>{tool(t)}</li>" for t in document.SHARE_NOTES]
        out.append(f"<li>{tool('Paths inside the custody details and the timeline excerpt are left out for sharing.')}</li>")
    out.append("</ul>")
    out.append(f'<h3 id="warnings">{tool("Warnings")}</h3>')
    if warnings:
        out.append("<ul>" + "".join(f'<li class="bad">{val(w["text"], multi=True)}</li>' for w in warnings) + "</ul>")
    else:
        out.append(f"<p>{tool('Warnings: none')}</p>")
    out.append("</section>")

    # 13 custody --------------------------------------------------------------------------------------------------
    out.append(section("custody", 13))
    if custody["intact"]:
        out.append(f'<p class="ok">{tool(f"Custody check: chain intact ({_plural(custody['lines'], 'line')}, first entry {custody.get('first_time')}, last entry {custody.get('last_time')}).")}</p>')
        out.append(f"<p>{tool(f'Final fingerprint of the custody log (SHA-256 of its last entry) {document.FINGERPRINT_PHRASE}: ')}"
                   f"<span class=\"mono\">{val(custody['final_fingerprint'])}</span>. "
                   f"{tool('Saving this report adds a \"report_created\" entry after it, so the log' + chr(39) + 's current final fingerprint is different; that entry records this value.')}</p>")
    else:
        out.append(f'<p class="bad">{tool("Custody check: the chain is NOT intact: ")}{val(custody["message"])}{tool(". The log file was not changed.")}</p>')
        if custody.get("last_readable_fingerprint"):
            out.append(f"<p>{tool('Fingerprint of the last readable entry (not a valid final fingerprint): ')}"
                       f"<span class=\"mono\">{val(custody['last_readable_fingerprint'])}</span></p>")
        for d in custody.get("damaged_lines") or []:
            out.append(f"<p>{tool(f'Custody line {d['line']} could not be read: ')}{val(d['reason'])}</p>")
    out.append(f"<p>{tool('The custody log is tamper-evident, not tamper-proof.')}</p>")
    out.append(_table(["Seq", "Time", "Actor", "Action", "Detail"],
                      [[(val(c["seq"]), ' class="nw"'), (val(c["time"]), ' class="nw"'), val(c["actor"]),
                        (val(c["action"]), ' class="nw"'),
                        (val(unpath(c["detail"])), ' class="small"')] for c in recs["custody"]])
               if recs["custody"] else f"<p>{tool('The custody log was not read for this report.')}</p>")
    out.append("</section>")

    # 14 appendix -------------------------------------------------------------------------------------------------
    out.append(section("appendix", 14))
    out.append(f"<h3>{tool('Work files')}</h3>")
    status_text = {"matches": "fingerprint matches the custody log", "changed": "CHANGED since it was recorded",
                   "missing": "MISSING", "could_not_read": "could not be read",
                   "unsafe_name": "not opened (not a plain file name)"}
    if data["work_files"]:
        out.append(_table(["Work file", "Evidence", "Custody line", "SHA-256 recorded", "Check"],
                          [[(val(w["name"]), ' class="mono"'), val(w.get("evidence_id")), val(w.get("custody_line")),
                            (val(w.get("sha256_recorded")), ' class="mono"'),
                            tool(status_text.get(w.get("status"), "unknown status"))] for w in data["work_files"]]))
    else:
        out.append(f"<p>{tool('No work files are recorded in the custody log.')}</p>")
    if not custody["intact"] and data["work_files"]:
        out.append(f'<p class="bad">{tool(document.CAVEAT_WORK_FILES)}</p>')
    out.append(f"<h3>{tool('Glossary')}</h3><dl class=\"kv\">")
    out += [f"<dt>{tool(t)}</dt><dd>{tool(m)}</dd>" for t, m in GLOSSARY]
    out.append(f"</dl><h3>{tool('Examiner sign-off')}</h3>")
    out.append(f"<p>{tool('I have reviewed this report. The findings are indicators recorded by the tool and the examiner; they are not proof on their own.')}</p>")
    out.append(f'<div class="sign"><div>{tool("Name: ")}{val(case_d.get("examiner") or "")}</div><div>{tool("Signature")}</div>'
               f'<div>{tool("Date")}</div><div>{tool("Place")}</div></div>')
    out.append("</section></body></html>\n")
    return "\n".join(out), result


def _finding_block(f, s, lims, same, work, shared, unpath) -> str:
    out = [f'<div class="finding" id="{val(f["id"])}" data-finding="{val(f["id"])}">'
           f"<h4 style=\"text-transform:none;letter-spacing:0;color:#1f3a5f;font-size:14.5px\">{val(f['title'])}</h4>"
           f'<div class="meta">{val(f["id"])} &middot; {_badge(f["severity"])} &middot; '
           f'{tool("confidence " + (f["confidence"] if f.get("confidence_recorded") else "not recorded"))} &middot; '
           f'{tool("source ")}{val(f["source"])} &middot; {tool("evidence ")}{val(f.get("evidence_id") or "none (case-wide finding)")}'
           f' &middot; {tool("recorded ")}{val(f.get("created"))}</div>']
    if f.get("location"):
        out.append(f"<p>{tool('Location: ')}{val(f['location'])}</p>")
    if f.get("event_time"):
        out.append(f"<p>{tool('Event time: ')}{val(f['event_time'])}</p>")
    for other, n in same or []:
        out.append(f'<p class="note">{tool(f"This finding lists {n} of the same items as ")}<a href="#{val(other)}">{val(other)}</a>'
                   f"{tool('; the two findings come from different checks and point to each other.')}</p>")
    if s is None:
        if f.get("detail"):
            out.append(f'<p class="pre">{val(unpath(f["detail"]) if shared else f["detail"], multi=True)}</p>')
    else:
        for line in s["intro"]:
            out.append(f'<p class="pre">{val(line, multi=True)}</p>')
        if s["fields"]:
            out.append('<dl class="kv">' + "".join(f"<dt>{val(a)}</dt><dd>{val(b)}</dd>" for a, b in s["fields"]) + "</dl>")
        items = s["items"]
        if items:
            out.append(_items_table(f, items, work))
        if s["more"]:
            out.append(f"<p class=\"muted\">{val(s['more'])}</p>")
        for line in s["outro"]:
            out.append(f'<p class="pre">{val(line, multi=True)}</p>')
    if lims:
        out.append(f'<p class="small">{tool("Not checked: see Limitations, items ")}'
                   + ", ".join(f'<a href="#limit-{n}">{n}</a>' for n in lims) + "</p>")
    elif f.get("not_checked_recorded"):
        out.append(f'<p class="small">{tool("Not checked: none recorded by the module.")}</p>')
    else:
        out.append(f'<p class="small muted">{tool("Not checked: not recorded (this does not mean everything was checked)")}</p>')
    if f.get("tags"):
        out.append(f'<p class="small muted">{tool("Tags: ")}{val(", ".join(f["tags"]))}</p>')
    if f.get("corrects"):
        out.append(f"<p>{tool(f'Corrects: {f['corrects']} (this finding corrects an earlier one, which stays listed)')}</p>")
    if f.get("corrected_by"):
        out.append(f"<p>{tool(f'Corrected by: {', '.join(f['corrected_by'])} (read the correction too)')}</p>")
    out.append("</div>")
    return "".join(out)


def _items_table(f, items, work) -> str:
    has_vals = any(r["values"] for r in items)
    has_when = any(r.get("when") for r in items)
    head = (["When"] if has_when else []) + ["Item"] + (["Values compared", "Why"] if has_vals else ["Detail"])

    def row(r):
        name = r.get("path") or (f"record {r['record']}" if r.get("record") is not None else None) or r.get("item") \
            or r.get("text")
        cells = [(val(r.get("when") or ""), ' class="mono"')] if has_when else []
        cells.append(val(name) + (' <span class="badge sev-info">deleted</span>' if r.get("deleted") else ""))
        if has_vals:
            cells += ["<br>".join(val(v) for v in r["values"]) or "-", val(r.get("why") or r.get("detail") or "")]
        else:
            cells.append(val(r.get("detail") or r.get("why") or ("" if name == r.get("text") else r.get("text"))))
        return cells
    first, rest = items[:FIRST_ROWS], items[FIRST_ROWS:]

    def rows(part, group=None):
        out_rows = []
        for r in part:
            if r.get("group") and r["group"] != group:     # a line between items heads the items below it
                group = r["group"]
                out_rows.append([(val(group), f' colspan="{len(head)}" class="group"')])
            out_rows.append(row(r))
        return out_rows
    out = [_table(head, rows(first), cls="items")]
    if rest:
        where = ""
        if work:
            seq, names = work
            where = (f" The full list is also in findings.jsonl ({f['id']})"
                     + (f" and in the work file(s) {', '.join(names)} (custody #{seq})." if names else "."))
        out.append(f"<details><summary>{tool(f'{len(rest)} more rows (the first {FIRST_ROWS} of {len(items)} are shown).')}</summary>"
                   f"{_table(head, rows(rest, first[-1].get('group')), cls='items')}</details>"
                   f'<p class="small muted" data-screen="1">{tool(f"{len(rest)} more rows are kept in the expandable list above; a printed copy shows only the first {FIRST_ROWS}." + where)}</p>')
    return "".join(out)
