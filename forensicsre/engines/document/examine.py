"""One door for documents and scripts: what it is, its signs, its macro or script text, and the files inside (G8, re-09)."""
from __future__ import annotations

import re
import struct

from ..binary import installers
from . import locked_office, old_text, ole, pcode, pdf, script, vba, xlm

ORDER = ("info", "low", "medium", "high", "critical")
MAX_CODE = 200_000


def _native(raw: bytes) -> tuple | None:
    """The file in an "Ole10Native" stream (an object put into a document): (name, bytes)."""
    try:
        p, names = 6, []
        for _ in range(2):
            end = raw.index(b"\0", p)
            names.append(raw[p:end].decode("latin-1"))
            p = end + 1
        p += 4
        n, = struct.unpack_from("<I", raw, p)
        p += 4 + n
        size, = struct.unpack_from("<I", raw, p)
        blob = raw[p + 4:p + 4 + size]
        return (names[0] or names[1] or "embedded object", blob) if size and len(blob) == size else None
    except (ValueError, struct.error):
        return None


def _sheets(raw: bytes) -> list:
    """Macro sheets of an old Excel file (Excel 4 macros), from the BOUNDSHEET records."""
    out, p = [], 0
    while p + 4 <= len(raw):
        kind, size = struct.unpack_from("<HH", raw, p)
        if kind == 0x85 and size >= 8 and raw[p + 9] == 1:
            n, wide = raw[p + 10], raw[p + 11] & 1
            name = raw[p + 12:p + 12 + n * (1 + wide)].decode("utf-16-le" if wide else "latin-1", "replace")
            out.append({"name": name, "hidden": raw[p + 8] & 3 != 0})
        elif kind == 10 and out or kind == 10 and p > 4:
            break                                                       # the end of the workbook part
        p += 4 + size
    return out


def _unlocked(got: dict, res: dict, secrets) -> bytes:
    """Say how a locked document was opened; a document with Excel's built-in password opens without asking."""
    known = got["how"].startswith("Excel's")
    if not known and secrets is not None and hasattr(secrets, "opened"):
        secrets.opened += 1
    res["signs"].append({"id": "built_in_password" if known else "encrypted", "severity": "medium" if known else "info", "where": [got["lock"]],
                         "title": "The document is locked with Excel's built-in password: Excel opens it without asking, while many scanners cannot look inside" if known
                         else "The document is encrypted; it was read with a password that was given"})
    return got["data"]


def _shut(exc, res: dict) -> None:
    res["signs"].append({"id": "encrypted", "title": "The document is encrypted: its content was not read", "severity": "low", "where": [str(exc)]})


def _excel4(stream: bytes, res: dict, secrets=None) -> None:
    """Excel 4 macro sheets of an old Excel file: their formulas as text (xlm.py; Excel 97 and, since rx-28, Excel 5/95); only their names
    when the book is of another version or encrypted."""
    try:
        got = locked_office.workbook(stream, secrets)
        stream = _unlocked(got, res, secrets) if got else stream
    except (ValueError, struct.error, IndexError) as exc:
        _shut(exc, res)
    try:
        book = xlm.read(stream)
    except (xlm.NotRead, struct.error, IndexError, ValueError) as exc:
        book = {"sheets": [], "names": [], "notes": [f"the Excel 4 reader stopped: {exc}"], "biff": None}
    res["notes"] += book["notes"]
    if book["biff"] in (5, 8) and not book.get("encrypted"):
        found = xlm.signs(book["sheets"], book["names"])
        res["signs"] += found
        if found:
            res["code"].append({"name": "Excel 4 macro sheets", "text": xlm.listing(book["sheets"], book["names"])[:MAX_CODE]})
            res["what"] += " with Excel 4 macro sheets"
        return
    sheets = _sheets(stream)
    if sheets:
        res["signs"].append({"id": "excel4", "title": "Excel 4 macro sheets (an old kind of macro; their formulas were not read)",
                             "severity": "medium" if any(s["hidden"] for s in sheets) else "low",
                             "where": [s["name"] + (" (hidden)" if s["hidden"] else "") for s in sheets]})


def _ole(data: bytes, secrets=None) -> dict:
    doc = ole.Ole(data)
    paths = {e["path"].lower() for e in doc.entries}
    what = ("Word document" if "worddocument" in paths else "Excel workbook" if paths & {"workbook", "book"} else
            "PowerPoint file" if "powerpoint document" in paths else "Outlook message" if "__properties_version1.0" in paths else
            "encrypted Office document" if "encryptedpackage" in paths else "VBA project" if "vba/dir" in paths else "OLE file")
    res = {"what": what, "signs": [], "code": [], "members": [], "notes": list(doc.notes)}
    if "encryptedpackage" in paths:
        try:
            info, raw = (doc.stream(next(e for e in doc.entries if e["path"].lower() == n)) for n in ("encryptioninfo", "encryptedpackage"))
            res["members"].append(("the document without its lock", _unlocked(locked_office.package(info, raw, secrets), res, secrets)))
        except (ValueError, struct.error, IndexError, StopIteration, AttributeError, TypeError, ole.NotRead, SyntaxError) as exc:       # ParseError is a SyntaxError
            _shut(exc or "damaged", res)
    if paths & {"worddocument", "powerpoint document"}:
        _old_locked(doc, res, secrets)
    project = vba.read(doc)
    if project:
        with_code = [m for m in project["modules"] if vba.own_lines(m["code"])]
        res["signs"] += vba.signs(project["modules"])
        res["code"] = [{"name": m["name"], "text": m["code"][:MAX_CODE]} for m in with_code]
        res["notes"] += project["notes"] + [f"macro module {m['name']}: {m['problem']}" for m in project["modules"] if m["problem"]]
        if any("source text is missing" in (m["problem"] or "") for m in project["modules"]):
            res["signs"].append({"id": "no_source", "title": "Macro source is missing while the compiled form is there", "severity": "medium", "where": []})
        res["compiled"] = _compiled(project["modules"], res)
        res["what"] += f" with macros: {len(with_code)} of {len(project['modules'])} modules hold code"
    book = installers.msi(doc)
    if book:
        _msi(book, res)
    for e in doc.entries:
        if e["is_storage"]:
            continue
        last = e["path"].rsplit("/", 1)[-1].lower()
        try:
            if last == "\x01ole10native":
                found = _native(doc.stream(e))
                if found:
                    res["members"].append(found)
            elif e["path"].lower() in ("workbook", "book"):
                _excel4(doc.stream(e), res, secrets)
        except ole.NotRead as exc:
            res["notes"].append(f"stream {e['path']!r}: {exc}")
    return res


LINK = re.compile(r"(?:https?|ftp)://[^\s\"'<>|{}]{3,300}", re.I)


def web_addresses(text: str) -> list:
    """Web addresses in a text, without the full stop or bracket that ends the sentence around them."""
    return list(dict.fromkeys(u.rstrip(".,;:)!?") for u in LINK.findall(text)))


def _old_locked(doc, res: dict, secrets) -> None:
    """Old Word and PowerPoint files locked with a password (reva-more-07, G71): the lock is taken off with a password that was given;
    the text of the document is shown (marked as text, not code) and the web addresses in it become a sign."""
    top = {e["path"].lower(): e for e in doc.entries if not e["is_storage"] and "/" not in e["path"]}
    is_word = "worddocument" in top
    try:
        streams = {n: doc.stream(top[n]) for n in (("worddocument", "0table", "1table", "data") if is_word else ("current user", "powerpoint document")) if n in top}
        got = locked_office.word(streams, secrets) if is_word else locked_office.slides(streams, secrets)
        if not got:
            return
        s = got["streams"]
        text = (old_text.word(s["worddocument"], next((s[n] for n in ("1table", "0table") if n in s), b"")) if is_word
                else old_text.slides(s["powerpoint document"]))
        _unlocked({"how": got["how"], "lock": got["lock"], "data": b""}, res, secrets)
        res["notes"] += [f"the locked {'document' if is_word else 'presentation'} was opened ({got['lock']}): {len(text):,} characters of text"] + got.get("notes", [])
        if text.strip():
            res["code"].append({"name": "Text of the locked document (text, not code)", "text": text[:MAX_CODE]})
            links = web_addresses(text)
            if links:
                res["signs"].append({"id": "links", "title": "Web addresses in the text of the locked document", "severity": "info", "where": links[:10]})
    except (ValueError, struct.error, IndexError, ole.NotRead) as exc:
        _shut(exc, res)


def _pdf(data: bytes) -> dict:
    r = pdf.read(data)
    if not r["ok"]:
        raise ole.NotRead(r["error"])
    res = {"what": f"PDF document, version {r['version']}, {r['objects']} objects", "signs": [], "code": [], "members": [], "notes": r["notes"],
           "links": r["links"], "names": r["names"]}

    def sign(i, title, severity, where=()):
        res["signs"].append({"id": i, "title": title, "severity": severity, "where": list(where)[:10]})

    if r["encrypted"]:
        sign("encrypted", "The PDF is encrypted: texts, scripts and files inside were not read", "low")
    if r["scripts"] or r["names"].get("JavaScript"):
        sign("javascript", "The PDF holds JavaScript", "medium", (f"object {s['object']}" for s in r["scripts"]))
        res["code"] = [{"name": f"JavaScript of object {s['object']}", "text": s["code"][:MAX_CODE]} for s in r["scripts"] if s["code"]]
        res["notes"] += [f"JavaScript of object {s['object']} was not read: {s['problem']}" for s in r["scripts"] if s["code"] is None]
    launch = [a for a in r["actions"] if a["kind"] == "launch"]
    if launch:
        sign("launch", "The PDF can ask to start a program or open a file (launch action)", "high", (str(a["target"]) for a in launch))
    own = [a for a in r["actions"] if a["kind"] != "launch" and a["target"] in ("JavaScript", "Launch", "SubmitForm", "ImportData", "GoToR", "URI")]
    if own:
        sign("starts_by_itself", "An action starts when the PDF or a page is opened", "medium", (a["target"] for a in own))
    if r["files"]:
        sign("files", "The PDF carries other files", "low", (f["name"] or f"object {f['object']}" for f in r["files"]))
        for f in r["files"]:
            if f["data"] is None:
                res["notes"].append(f"embedded file {f['name'] or f['object']}: not read ({f['problem']})")
            else:
                res["members"].append((f["name"] or f"embedded file {f['object']}", f["data"]))
    if r["names"].get("SubmitForm"):
        sign("submits", "A form that sends its content to an address", "low")
    if r["names"].get("XFA"):
        sign("xfa", "An XFA form (its scripts were not read)", "low")
    if r["names"].get("RichMedia"):
        sign("media", "Embedded media (Flash or 3D; not read)", "low")
    return res


def examine(data: bytes, kind: str | None, name: str = "", secrets=None) -> dict | None:
    """None when it is neither a document nor a script this reader knows."""
    try:
        if kind == "ole":
            return _ole(data, secrets)
        if kind == "pdf":
            return _pdf(data)
    except (ole.NotRead, struct.error, IndexError, ValueError) as exc:
        return {"what": f"{'OLE' if kind == 'ole' else 'PDF'} file that could not be read ({exc})", "signs": [], "code": [], "members": [], "notes": []}
    s = script.read(data, name)
    if s is None:
        return None
    return {"what": f"{s['language']} script, {s['lines']} lines", "signs": s["signs"], "members": [], "notes": [],
            "code": [{"name": "command given as base64", "text": t} for t in s["decoded"]]}


RUNS = {1: "a library inside the file", 17: "an installed library", 2: "a program inside the file", 18: "an installed program", 34: "a command line", 50: "a program named by a property",
        5: "a script inside the file", 6: "a script inside the file", 21: "an installed script", 22: "an installed script", 37: "a script", 38: "a script", 53: "a script", 54: "a script"}


def _msi(book: dict, res: dict) -> None:
    """Windows Installer: the files it writes and the commands of its own that it runs."""
    runs = [(a, RUNS[(a["type"] or 0) & 0x3F]) for a in book["actions"] if (a["type"] or 0) & 0x3F in RUNS]
    p = book["properties"]
    res["what"] = "Windows Installer file (MSI)" + (f" of {p['ProductName']!r}" if p.get("ProductName") else "")
    res["installer"] = {"files": book["files"][:20000], "actions": book["actions"][:2000], "properties": dict(list(p.items())[:500]), "tables": book["tables"]}
    res["members"] += book["members"]
    if runs:
        res["signs"].append({"id": "custom_actions", "title": "The installer runs commands of its own (custom actions)", "severity": "low",
                             "where": [f"{a['name']}: {how}" + (f", {a['target'][:120]}" if a["target"] else "") for a, how in runs]})
    res["notes"].append(f"{len(book['files'])} files are written by it" + (": " + ", ".join(f["name"] for f in book["files"][:15]) + (" ..." if len(book["files"]) > 15 else "")
                                                                          if book["files"] else ""))


def _compiled(modules: list, res: dict) -> list:
    """The compiled form (P-code) next to the source: listed, compared, and looked at by itself where the source does not show the same."""
    out, other, differs, unread = [], [], [], sum(m["compiled"]["unread"] for m in modules if m["compiled"])
    for m in modules:
        p = m["compiled"]
        if not p or not any(p["steps"]):
            continue
        source = bool(vba.own_lines(m["code"]))
        more = pcode.only_compiled(p, m["code"]) if source else []
        out.append({"name": m["name"], "source": source, "lines": len(p["steps"]), "unread": p["unread"], "numbering": p["numbering"],
                    "only_compiled": more[:100], "text": pcode.listing(p)[:MAX_CODE]})
        if more:
            differs.append(f"{m['name']}: {', '.join(x[:60] for x in more[:6])}" + (f" and {len(more) - 6} more" if len(more) > 6 else ""))
        if more or not source:
            other.append({"name": m["name"], "code": pcode.words(p)})
    if differs:
        res["signs"].append({"id": "compiled_differs", "title": "The compiled form of a macro holds words that are not in its source", "severity": "medium", "where": differs})
    have = {s["id"] for s in res["signs"]}
    res["signs"] += [{**s, "title": s["title"] + " (in the compiled form)"} for s in vba.signs(other) if s["id"] not in have]
    if unread:
        res["notes"].append(f"{unread} compiled macro lines could not be read: the table of this reader does not know them")
    missed = sorted({m["compiled_problem"] for m in modules if m["compiled_problem"]})
    if missed:
        res["notes"].append("the compiled form of some macros was not read: " + "; ".join(missed[:3]))
    return out


def office_part(name: str, blob: bytes) -> dict | None:
    """Signs in one part of a new Office file (docx, xlsx, pptx are ZIP archives): templates and objects loaded from elsewhere."""
    low, signs = name.lower(), []
    if low.endswith(".rels"):
        for tag in re.findall(rb"<Relationship\b[^>]*>", blob):
            if not re.search(rb"TargetMode\s*=\s*[\"']External", tag, re.I):
                continue
            kind, target = re.search(rb"Type\s*=\s*[\"'][^\"']*/(\w+)[\"']", tag), re.search(rb"Target\s*=\s*[\"']([^\"']*)", tag)
            word = kind[1].decode("latin-1") if kind else ""
            where = target[1].decode("utf-8", "replace")[:200] if target else ""
            if word in ("attachedTemplate", "oleObject", "frame", "externalLinkPath") and not (word != "oleObject" and where.lower().startswith("file:")):
                signs.append({"id": "external_" + word.lower(), "severity": "medium" if word != "externalLinkPath" else "info", "where": [where],
                              "title": {"attachedTemplate": "The document loads its template from another place",
                                        "oleObject": "The document loads an object from another place",
                                        "frame": "The document loads a frame from another place"}.get(word, "The workbook links to another workbook")})
    elif low.startswith("xl/macrosheets/") and low.endswith(".xml"):
        cells = xlm.xml_sheet(blob)
        sheet = {"name": name.rsplit("/", 1)[-1], "state": "visible", "kind": "macro sheet", "cells": cells, "problems": 0}
        xlm.finish([sheet])
        signs += xlm.signs([sheet], [])
        code = [{"name": f"Excel 4 macro sheet {name}", "text": xlm.listing([sheet], [])[:MAX_CODE]}] if cells else []
        return {"what": "Excel 4 macro sheet of a new Excel file", "signs": signs, "code": code, "members": [],
                "notes": ["whether this sheet is hidden is written in xl/workbook.xml; texts of shared strings were not joined in"]}
    elif low.startswith("xl/macrosheets/") and low.endswith(".bin") and not low.rsplit("/", 1)[-1].startswith("binaryindex"):
        cells = xlm.bin_sheet(blob)
        sheet = {"name": name.rsplit("/", 1)[-1], "state": "visible", "kind": "macro sheet", "cells": cells,
                 "problems": sum(1 for c in cells if c.get("problem"))}
        xlm.finish([sheet])
        signs += xlm.signs([sheet], [])
        code = [{"name": f"Excel 4 macro sheet {name}", "text": xlm.listing([sheet], [])[:MAX_CODE]}] if cells else []
        return {"what": "Excel 4 macro sheet of a binary Excel file (.xlsb)", "signs": signs, "code": code, "members": [],
                "notes": ["whether this sheet is hidden, its name and the defined names are written in xl/workbook.bin: sheets are shown "
                          "here by number ([sheet ref N]) and names as NAME#N; texts of shared strings were not joined in"]}
    elif low in ("xl/workbook.xml", "xl/workbook.bin"):
        if low.endswith(".xml"):
            sheets, names = xlm.xml_workbook(blob)
        else:
            sheets, names = xlm.bin_workbook(blob)
        very = [s["name"] for s in sheets if s["state"] == "very hidden"]
        if very:
            signs.append({"id": "very_hidden_sheet", "severity": "medium", "where": very,
                          "title": "A sheet is very hidden (it cannot be shown from Excel's menus)"})
        starts = [n for n in names if xlm.AUTO.match(n["name"])]
        if starts:
            signs.append({"id": "starts_by_itself", "severity": "medium", "where": [f"{n['name']} -> {n['points_to']}" for n in starts],
                          "title": "A defined name starts a macro when the workbook opens or closes (Auto_Open, Auto_Close)"})
    return {"what": "part of an Office file", "signs": signs, "code": [], "members": [], "notes": []} if signs else None


WORKBOOK_PARTS = re.compile(r"^xl/(workbook\.(xml|bin)|_rels/workbook\.(xml|bin)\.rels|sharedstrings\.(xml|bin)|(macrosheets|worksheets)/[^/]+\.(xml|bin))$")


def office_workbook(parts: dict) -> dict | None:
    """The Excel 4 macro sheets of a whole .xlsm or .xlsb, read together (xlm-03): parts {name: bytes} that match
    WORKBOOK_PARTS. None when the workbook has no macro sheet."""
    book = xlm.ooxml_book(parts)
    if not book["sheets"]:
        return None
    binary = any(k.lower() == "xl/workbook.bin" for k in parts)
    found = xlm.signs(book["sheets"], book["names"])
    return {"what": f"Excel 4 macro sheets of a {'binary Excel file (.xlsb)' if binary else 'new Excel file (.xlsm)'}, read with its workbook part",
            "signs": found, "members": [], "notes": book["notes"],
            "code": [{"name": "Excel 4 macro sheets", "text": xlm.listing(book["sheets"], book["names"])[:MAX_CODE]}]}


XLM_NOT_CHECKED = ["Excel 4 formulas: what they do when run. Nothing was run: text built from pieces (CHAR, &, MID, FORMULA, "
                   "SET.VALUE ...) is joined as written and labelled rebuilt text, not run; IF, GOTO, RUN, loops, EVALUATE and "
                   "values Excel asks the computer for (GET.WORKSPACE, NOW ...) are not followed or worked out; the stored values "
                   "are what Excel saved, not checked",
                   "Excel 4 macro sheets in encrypted Excel 97 or 5/95 books and in Excel 4.0 files: found or not read, formulas "
                   "not read (Excel 5/95 books checked only as Excel 16 saves them); table formulas (data tables) show "
                   "only their place; cells of other sheets are not used for the rebuilt text"]


def lines(res: dict) -> list:
    return [f"{s['title']} [{s['severity']}]" + (f": {'; '.join(s['where'][:6])}" if s["where"] else "") for s in res["signs"]]


def severity(res: dict) -> str:
    """A macro that starts by itself and starts programs, loads or writes something is worth more than its parts."""
    found = {s["id"] for s in res["signs"]}
    top = max([s["severity"] for s in res["signs"]] or ["info"], key=ORDER.index)
    if "starts_by_itself" in found and found & {"runs_program", "downloads", "command_line", "memory", "launch", "xlm_runs_program", "xlm_calls_library", "xlm_downloads"}:
        top = max(top, "high", key=ORDER.index)
    return top


def finding(res: dict) -> dict:
    shown = lines(res) or ["None of the signs this reader looks for were found."]
    text = [f"- {x}" for x in shown]
    for c in res["code"][:5]:
        body = [x for x in c["text"].split("\n") if x.strip() and not x.startswith("Attribute ")]
        text += ["", f"{c['name']} (first lines):"] + [f"    {x[:160]}" for x in body[:12]]
    for c in [c for c in res.get("compiled", []) if c["only_compiled"] or not c["source"]][:3]:
        text += ["", f"{c['name']}, compiled form (first lines):"] + [f"    {x[:160]}" for x in [x for x in c["text"].split("\n") if x][:12]]
    if len(res["code"]) > 5:
        text.append(f"... {len(res['code']) - 5} more in the work file")
    text += [f"Note: {n}." for n in res["notes"][:10]]
    text.append("Many ordinary documents and scripts hold such signs. Indicators, not proof.")
    return {"title": res["what"][0].upper() + res["what"][1:] + (f": {len(shown)} sign{'s' if len(shown) != 1 else ''} to look at" if res["signs"] else ""),
            "detail": "\n".join(text), "severity": severity(res), "confidence": "medium", "tags": ["document"] + sorted({s["id"] for s in res["signs"]}),
            "not_checked": ["what the document or script does when it is opened: nothing was run",
                            "text that is built while it runs, and names that are split or hidden",
                            "the compiled form of macros beyond a comparison of names and texts with the source: changed numbers or steps are not noticed",
                            "exploits against the program that opens the file; the visible text and pictures"]
                           + (XLM_NOT_CHECKED if res["signs"] and any(s["id"] == "excel4" for s in res["signs"]) else [])}
