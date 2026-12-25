"""Files inside a program get their own analysis (gap G14, re-08): Windows resources, .NET resources and archive members.

Analogy: a suitcase with another suitcase in it. Every one is opened on the same table, with the same questions, and the
opening stops after a few layers. Everything happens in memory; nothing is run and nothing is written.
"""
from __future__ import annotations

import hashlib
import struct
import time

from .. import image
from ..document import examine as documents
from ..document import script
from ..image import checks, detect
from . import archives, capabilities, dotnet, elf, pe, resources, strings, summary

MAX_DEPTH = 3
MAX_FILES = 60
MAX_MEMBER = 64 * 1024 * 1024
MAX_TOTAL = 256 * 1024 * 1024
TIME_LIMIT = 60.0
WORDS = {"executable": ("program", "programs"), "archive": ("archive", "archives"), "image": ("picture", "pictures"),
         "document": ("document", "documents"), "script": ("script", "scripts")}
ORDER = ("info", "low", "medium", "high", "critical")


class _Run:
    def __init__(self, ruleset, secrets=None):
        self.secrets = secrets                                            # passwords that were given (locked.Secrets)
        self.ruleset, self.seen, self.notes = ruleset, {}, []
        self.files = self.total = 0
        self.deadline = time.monotonic() + TIME_LIMIT

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    def allowed(self, size: int) -> bool:
        if self.files >= MAX_FILES:
            self.note(f"only the first {MAX_FILES} files inside were analyzed")
        elif self.total + size > MAX_TOTAL:
            self.note(f"the limit of {MAX_TOTAL >> 20} MiB for files inside was reached")
        elif time.monotonic() > self.deadline:
            self.note(f"the time limit of {TIME_LIMIT:.0f} s for files inside was reached")
        else:
            return True
        return False


def dotnet_members(data: bytes, parsed: dict) -> list:
    """[(name, bytes)] of the resources embedded in a .NET program. Programs inside a .resources store are cut out."""
    place = (parsed.get("clr") or {}).get("resources")
    if not place:
        return []
    out = []
    try:
        program = dotnet.read(data, parsed, time_limit=5.0, names=False)
        for i in range(1, program.rows[0x28] + 1):
            offset, _flags, name, (_table, owner) = program._row(0x28, i)
            at = place["offset"] + offset
            if owner or at + 4 > place["offset"] + place["size"]:
                continue                                                  # kept in another file
            size, = struct.unpack_from("<I", data, at)
            blob = data[at + 4:at + 4 + size]
            if len(blob) != size:
                continue
            name = program._string(name)
            out.append((name, blob))
            if blob[:4] == b"\xce\xca\xef\xbe":                           # a .resources store: look for whole programs
                start = blob.find(b"MZ")
                while start >= 0 and len(out) < MAX_FILES:
                    if pe.is_pe(blob[start:start + 4096]):
                        out.append((f"{name} at byte {start}", blob[start:]))
                        start = blob.find(b"MZ", start + 1024)
                    else:
                        start = blob.find(b"MZ", start + 1)
    except (dotnet.NotReadable, struct.error, TypeError, ValueError, IndexError):
        pass
    return out


def look(blob: bytes, where: str, run: _Run, depth: int = 0, named: bool = False) -> dict | None:
    """One file: what it is and what its own analysis says. None when there is nothing to analyze or a limit is reached."""
    kind = resources.content_kind(blob)
    category = detect.category(kind)
    part = None
    if named:                                                           # a real file name: its last letters name a script
        part = documents.office_part(where, blob)
        if part:
            category = "document"
        elif category in ("text", "unknown") and kind not in ("padding", "empty") and script.language(where):
            kind = category = "script"
    if category not in WORDS or kind == "html" and not part:
        return None
    digest = hashlib.sha256(blob).hexdigest()
    node = {"where": where, "kind": kind, "category": category, "size": len(blob), "sha256": digest, "children": []}
    if digest in run.seen:
        return {**node, "same_as": run.seen[digest], "headline": "", "abilities": []}
    if depth > MAX_DEPTH:
        run.note(f"files deeper than {MAX_DEPTH + 1} layers were not opened")
        return None
    if not run.allowed(len(blob)):
        return None
    run.files += 1
    run.total += len(blob)
    run.seen[digest] = where
    node.update(headline=f"{kind} file", abilities=[], attention=None)
    if kind in ("pe", "elf"):
        parsed = pe.parse(blob) if kind == "pe" else elf.parse(blob)
        found = strings.extract(blob)
        caps = capabilities.analyze(blob, parsed, found, ruleset=run.ruleset)
        summ = summary.summarize(parsed, found, caps)
        node.update(headline=summ["headline"], attention=summ["attention"],
                    abilities=[{k: c[k] for k in ("id", "title", "severity")} for c in caps["capabilities"]],
                    warnings=[a["text"] for a in parsed.get("anomalies", []) if a["severity"] in ("medium", "high")],
                    indicators=[{"type": t, "value": v} for t, vs in strings.indicators(found["strings"]).items()
                                if t in ("url", "ip", "domain", "email") for v in vs[:50]])
        node["children"] = _children(blob, parsed, resources.examine(blob, parsed) if kind == "pe" else None, run, depth + 1)
    elif category == "image":
        result = checks.checks(image.parse(blob, name=None), None)
        node.update(headline=result["headline"], attention=result["attention"],
                    warnings=[i["title"] for i in result["indicators"] if i["severity"] in ("medium", "high")])
    elif part or category in ("document", "script"):
        doc = part or documents.examine(blob, kind, where if named else "", run.secrets)
        if doc:
            node.update(headline=doc["what"], severity=documents.severity(doc), notes=doc["notes"][:20], code=doc["code"], compiled=doc.get("compiled", []),
                        abilities=[{"id": s["id"], "severity": s["severity"],
                                    "title": s["title"] + (f": {'; '.join(s['where'][:4])}" if s["where"] else "")} for s in doc["signs"]])
            node["children"] = _given(doc["members"], run, depth + 1)
    elif kind in archives.KINDS:
        listed = archives.read(blob, kind, secrets=run.secrets)
        names = [e["name"] for e in listed["entries"]]
        node["headline"] = (f"{listed['kind']} archive with {len(names)} " + ("entry: " if len(names) == 1 else "entries: ")
                            + ", ".join(names[:8]) + (", ..." if len(names) > 8 else "")
                            if listed["ok"] else f"{listed['kind']} archive that could not be listed ({listed['error']})")
        node["children"] = _members(blob, listed, run, depth + 1)
    return node


def _given(members: list, run: _Run, depth: int) -> list:
    """Files that a document carries: [(name, bytes)]."""
    return [n for name, blob in members if len(blob) <= MAX_MEMBER and (n := look(blob, name, run, depth, named=True))]


def _workbook(data: bytes, listed: dict, run: _Run) -> tuple:
    """(node or None, names of the parts it covers): the Excel 4 macro sheets of a .xlsm or .xlsb read together with the
    workbook part, its links and the shared strings (xlm-03), so that sheet names, hidden state and shared texts are joined in."""
    wanted = [e for e in listed.get("entries", []) if not e.get("is_folder") and documents.WORKBOOK_PARTS.match(e["name"].lower())]
    if not (any("/macrosheets/" in e["name"].lower() for e in wanted) and any(e["name"].lower().startswith("xl/workbook.") for e in wanted)):
        return None, set()
    parts = {e["name"]: blob for e, blob, _why in archives.members(data, {**listed, "entries": wanted}, MAX_MEMBER) if blob is not None}
    doc = documents.office_workbook(parts)
    if not doc:
        return None, set()
    whole = hashlib.sha256()
    for name in sorted(parts):
        whole.update(parts[name])
    run.files += 1
    node = {"where": "Excel 4 macro sheets with their workbook (" + ", ".join(sorted(n for n in parts if "/macrosheets/" in n.lower() and "binaryindex" not in n.lower())) + ")",
            "kind": "excel4", "category": "document", "size": sum(len(b) for b in parts.values()), "sha256": whole.hexdigest(), "children": [],
            "headline": doc["what"], "attention": None, "severity": documents.severity(doc), "notes": doc["notes"][:20], "code": doc["code"],
            "compiled": [], "abilities": [{"id": s["id"], "severity": s["severity"],
                                           "title": s["title"] + (f": {'; '.join(s['where'][:4])}" if s["where"] else "")} for s in doc["signs"]]}
    return node, {n for n in parts if "/macrosheets/" in n.lower()}


def _members(data: bytes, listed: dict, run: _Run, depth: int) -> list:
    """The files of an archive; what cannot be opened is counted by its reason."""
    out, failed = [], {}
    book, covered = _workbook(data, listed, run) if listed["ok"] else (None, set())
    if book:
        out.append(book)
    for e, blob, why in archives.members(data, listed, MAX_MEMBER) if listed["ok"] else ():
        if e["name"] in covered:
            continue
        if blob is None:
            failed.setdefault(why, []).append(e["name"])
            continue
        node = look(blob, e["name"], run, depth, named=True)
        if node:
            out.append(node)
        if time.monotonic() > run.deadline:
            run.note(f"the time limit of {TIME_LIMIT:.0f} s for files inside was reached")
            break
    for why, names in failed.items():
        run.note(f"not opened, {why}: " + ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else ""))
    return out


def _children(data: bytes, parsed: dict, held: dict | None, run: _Run, depth: int) -> list:
    members = [(f"resource {resources.label(i)}", data[i["offset"]:i["offset"] + i["stored"]])
               for i in (held or {}).get("items", []) if i["stored"] and i["category"] in WORDS and i["content"] != "html"]
    members += [(f".NET resource {name}", blob) for name, blob in dotnet_members(data, parsed)]
    # Programs, archives, scripts and documents first: hundreds of pictures must not use up the limits before them.
    members.sort(key=lambda m: detect.category(resources.content_kind(m[1])) == "image")
    out = []
    for where, blob in members:
        node = look(blob, where, run, depth)
        if node:
            out.append(node)
    return out


def examine(data: bytes, parsed: dict, held: dict | None, ruleset, secrets=None) -> dict:
    run = _Run(ruleset, secrets)
    return {"nodes": _children(data, parsed, held, run, 0), "notes": run.notes, "files": run.files}


def examine_archive(data: bytes, listed: dict, ruleset, secrets=None) -> dict:
    run = _Run(ruleset, secrets)
    whole = hashlib.sha256()
    for at in range(0, len(data), 1 << 23):                              # the parts of a split archive need not be in memory together
        whole.update(data[at:at + (1 << 23)])
    run.seen[whole.hexdigest()] = "the archive itself"
    return {"nodes": _members(data, listed, run, 0), "notes": run.notes, "files": run.files}


def examine_members(data: bytes, members: list, ruleset, secrets=None) -> dict:
    run = _Run(ruleset, secrets)
    run.seen[hashlib.sha256(data).hexdigest()] = "the document itself"
    return {"nodes": _given(members, run, 0), "notes": run.notes, "files": run.files}


def walk(nodes: list, depth: int = 0):
    for n in nodes:
        yield depth, n
        yield from walk(n["children"], depth + 1)


def finding(res: dict | None, what: str = "this program") -> dict | None:
    flat = list(walk((res or {}).get("nodes", [])))
    opened = [(d, n) for d, n in flat if "same_as" not in n]
    if not any(n["category"] != "image" or n.get("warnings") for _d, n in opened):
        return None
    shown = [(d, n) for d, n in flat if n["category"] != "image" or n.get("warnings")]
    lines, severity = [], "info"
    for depth, n in shown[:40]:
        pad = "  " * depth
        if "same_as" in n:
            lines.append(f"{pad}- {n['where']}: the same file as {n['same_as']}")
            continue
        lines.append(f"{pad}- {n['where']}: {n['headline']} ({n['size']} bytes, SHA-256 {n['sha256'][:16]}...)")
        lines += [f"{pad}    ability: {a['title']} [{a['severity']}] ({a['id']})" for a in n["abilities"][:15]]
        lines += [f"{pad}    warning sign: {w}" for w in n.get("warnings", [])[:8]]
        for c in [c for c in n.get("code", []) if c["name"].startswith("Excel 4 macro")][:3]:    # the formulas themselves (xlm-03)
            body = [x for x in c["text"].split("\n") if x.strip()]
            lines += [f"{pad}    {c['name']} (first lines):"] + [f"{pad}      {x[:160]}" for x in body[:40]]
            if len(body) > 40:
                lines.append(f"{pad}      ... {len(body) - 40} more lines in the work file")
        severity = max([severity, n.get("severity") or "info"] + [a["severity"] for a in n["abilities"]], key=ORDER.index)
    if len(shown) > 40:
        lines.append(f"and {len(shown) - 40} more (work file)")
    lines += [f"Note: {n}." for n in res["notes"][:10]]
    lines.append("Installers and many ordinary programs carry other files. Indicators, not proof.")
    counts = {c: sum(1 for _d, n in opened if n["category"] == c) for c in WORDS}
    return {"title": f"Files inside {what} analyzed: " + ", ".join(f"{n} {WORDS[c][n != 1]}" for c, n in counts.items() if n),
            "detail": "\n".join(lines), "severity": severity, "confidence": "medium", "tags": ["nested-file", "embedded-file"],
            "not_checked": ["the files inside were read, not run; whether the outer program uses them is not known",
                            "files that are encrypted, encoded, or start in the middle of a resource",
                            f"layers deeper than {MAX_DEPTH + 1}, files over {MAX_MEMBER >> 20} MiB"] + res["notes"][:10]}
