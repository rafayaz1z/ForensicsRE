"""VBA macros in Office files: the source text of every module, unpacked, and the words in it that deserve a look.

The source is kept packed in its own simple way (Microsoft publishes it as MS-OVBA). Next to the source, Office keeps a
compiled form (P-code) that it may run instead: pcode.py lists it, and both are compared.
Nothing is run.
"""
from __future__ import annotations

import re
import struct

from . import ole, pcode

MAX_SOURCE = 16 * 1024 * 1024
CODEPAGES = {10000: "mac_roman", 932: "cp932", 936: "gbk", 949: "cp949", 950: "cp950", 65001: "utf-8"}

START = {"autoopen": "when the document is opened", "autoexec": "when Word starts", "autoclose": "when the document is closed",
         "autonew": "when a new document is made", "autoexit": "when Word ends", "document_open": "when the document is opened",
         "document_close": "when the document is closed", "document_new": "when a new document is made",
         "documentopen": "when a document is opened", "workbook_open": "when the workbook is opened", "auto_open": "when the workbook is opened",
         "auto_close": "when the workbook is closed", "workbook_beforeclose": "when the workbook is closed",
         "workbook_activate": "when the workbook is shown", "auto_add": "when the add-in is added",
         "document_contentcontrolonenter": "when a field is entered", "presentation_open": "when the presentation is opened"}
# (id, what it means, severity, pattern)
WORDS = (
    ("runs_program", "starts other programs", "medium", r"(?<![\w.])Shell\s*\(?|\bShellExecute\b|\bWScript\.Shell\b|\bWin32_Process\b|\.Exec\s*\("),
    ("downloads", "gets data from the network", "medium", r"\bURLDownloadToFile\w*|\bMSXML2\.(?:Server)?XMLHTTP|\bMicrosoft\.XMLHTTP|\bWinHttp\w*|\bInternetOpen\w*"),
    ("command_line", "names a command line program", "medium", r"\bpowershell\b|\bcmd(?:\.exe)?\s+/c|\bmshta\b|\bwscript\b(?!\.shell)|\bcscript\b|\bregsvr32\b|\brundll32\b|\bcertutil\b|\bbitsadmin\b"),
    ("writes_files", "writes files", "low", r"\bADODB\.Stream\b|\.SaveToFile\b|\bFor\s+(?:Binary|Output|Append)\b|\bCreateTextFile\b|\bFileCopy\b"),
    ("registry", "reads or writes the registry", "low", r"\bRegWrite\b|\bRegRead\b|\bSaveSetting\b|\bRegSetValue\w*|\bRegCreateKey\w*"),
    ("windows_functions", "calls Windows functions directly", "low", r"\bDeclare\s+(?:PtrSafe\s+)?(?:Function|Sub)\b"),
    ("memory", "works with memory of programs", "medium", r"\bVirtualAlloc\w*|\bWriteProcessMemory\b|\bRtlMoveMemory\b|\bCreateThread\b|\bCreateRemoteThread\b|\bEnumSystemLocales\w*"),
    ("late_objects", "makes objects by their name", "info", r"\bCreateObject\b|\bGetObject\b"),
    ("changes_macros", "reads or changes macro code", "low", r"\bVBProject\b|\bVBComponents\b|\bCodeModule\b"),
    ("hides_text", "builds text from numbers or turns it around", "low", r"(?:\bChrW?\$?[ \t]{0,3}\([ \t]{0,3}\d{1,7}[ \t]{0,3}\)[ \t]{0,3}&[ \t]{0,3}){4,}|\bStrReverse\b"),
)
COMPILED = [(i, text, sev, re.compile(p, re.I)) for i, text, sev, p in WORDS]


def decompress(data: bytes) -> bytes:
    """MS-OVBA 2.4.1. ValueError when the container is damaged."""
    if data[:1] != b"\x01":
        raise ValueError("the packed source has no signature byte")
    out, p = bytearray(), 1
    while p + 2 <= len(data) and len(out) < MAX_SOURCE:
        head, = struct.unpack_from("<H", data, p)
        if head >> 12 & 7 != 3:
            raise ValueError("a packed block is damaged")
        end, p, start = min(len(data), p + (head & 0xFFF) + 3), p + 2, len(out)
        if not head & 0x8000:
            out += data[p:p + 4096]
            p = end
            continue
        while p < end:
            flags, p = data[p], p + 1
            for bit in range(8):
                if p >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[p])
                    p += 1
                    continue
                if p + 2 > end:
                    raise ValueError("a packed block is cut short")
                token, p = data[p] | data[p + 1] << 8, p + 2
                done = len(out) - start
                bits = max(4, (done - 1).bit_length()) if done > 0 else 4
                length, back = (token & (0xFFFF >> bits)) + 3, (token >> (16 - bits)) + 1
                if back > done:
                    raise ValueError("a packed block points before its start")
                if back >= length:
                    out += out[-back:len(out) - back + length]
                else:
                    piece = bytes(out[-back:])
                    out += (piece * (length // back + 1))[:length]
    return bytes(out)


def _modules(raw: bytes) -> tuple:
    """Codepage and [(name, stream name, offset of the source, type)] from the unpacked "dir" stream."""
    p, page, out, now = 0, 1252, [], None
    while p + 6 <= len(raw):
        kind, size = struct.unpack_from("<HI", raw, p)
        p += 6
        if kind == 9:                                                   # the version record is 2 bytes longer than it says
            size = 6
        part = raw[p:p + size]
        p += size
        if kind == 3 and size == 2:
            page = struct.unpack("<H", part)[0]
        elif kind == 0x19:
            now = {"name": part, "stream": part, "wide": None, "offset": None, "type": "module"}
            out.append(now)
        elif now and kind == 0x1A:
            now["stream"] = part
        elif now and kind == 0x32:
            now["wide"] = part.decode("utf-16-le", "replace")
        elif now and kind == 0x31 and size == 4:
            now["offset"] = struct.unpack("<I", part)[0]
        elif now and kind == 0x22:
            now["type"] = "document or class"
    return page, out


def read(doc: ole.Ole) -> dict | None:
    """{"modules": [{"name", "type", "code", "problem"}], "notes"} or None when there is no VBA project."""
    found = [e for e in doc.entries if not e["is_storage"] and e["path"].lower().split("/")[-2:] == ["vba", "dir"] or
             not e["is_storage"] and e["path"].lower() == "vba/dir"]
    if not found:
        return None
    res = {"modules": [], "notes": []}
    for e in found[:20]:
        folder = e["path"][:-4]
        try:
            page, modules = _modules(decompress(doc.stream(e)))
        except (ValueError, struct.error) as exc:
            res["notes"].append(f"the list of modules could not be read: {exc}")
            continue
        codec = CODEPAGES.get(page, f"cp{page}")
        try:
            "".encode(codec)
        except LookupError:
            codec = "latin-1"
        names, why = None, "the project stream is missing"
        project = doc.find(f"{folder}/_VBA_PROJECT")
        if project is not None:
            try:
                names = pcode.Names(doc.stream(project), codec)
            except ValueError as exc:
                why = str(exc)
        for m in modules[:2000]:
            name = m["name"].decode(codec, "replace")
            item = {"name": name, "type": m["type"], "code": "", "problem": None, "compiled": None, "compiled_problem": None if names else why}
            res["modules"].append(item)
            stream = doc.find(f"{folder}/{m['wide'] or m['stream'].decode(codec, 'replace')}")
            try:
                if stream is None or m["offset"] is None:
                    raise ValueError("its stream is missing")
                raw = doc.stream(stream)
                if names:
                    try:
                        item["compiled"] = pcode.module(raw[:m["offset"]], names, codec)
                    except ValueError as exc:
                        item["compiled_problem"] = str(exc)
                if m["offset"] >= len(raw):
                    raise ValueError("the source text is missing; only the compiled form may be there")
                item["code"] = decompress(raw[m["offset"]:]).decode(codec, "replace").replace("\r\n", "\n")
            except ValueError as exc:
                item["problem"] = str(exc)
    return res


def own_lines(code: str) -> str:
    """Without the "Attribute" lines that Office writes by itself."""
    return "\n".join(line for line in code.split("\n") if not line.startswith("Attribute ")).strip()


def without_comments(code: str) -> str:
    """Comment text does nothing. A quote inside a text in quotes does not start a comment."""
    out = []
    for line in code.split("\n"):
        quoted = False
        for i, c in enumerate(line):
            if c == '"':
                quoted = not quoted
            elif c == "'" and not quoted:
                line = line[:i]
                break
        out.append("" if re.match(r"\s*Rem\b", line, re.I) else line)
    return "\n".join(out)


def signs(modules: list) -> list:
    """Words in the macro source. Each is a sign to look at, not a verdict."""
    out = []
    for m in modules:
        code = without_comments(own_lines(m["code"]))
        for name in re.findall(r"^[ \t]*(?:(?:Public|Private|Friend|Static)[ \t]+){0,3}(?:Sub|Function)[ \t]+(\w+)", code, re.M | re.I):
            if name.lower() in START:
                out.append({"id": "starts_by_itself", "title": f"Macro {name} starts by itself {START[name.lower()]}", "severity": "low",
                            "where": m["name"]})
        for i, text, severity, pattern in COMPILED:
            hits = sorted({" ".join(h.group().split())[:60] for h in pattern.finditer(code)}, key=str.lower)
            if hits:
                out.append({"id": i, "title": f"Macro {text}", "severity": severity, "where": f"{m['name']}: {', '.join(hits[:6])}"})
    merged = {}
    for s in out:
        merged.setdefault((s["id"], s["title"]), {**s, "where": []})["where"].append(s["where"])
    return list(merged.values())
