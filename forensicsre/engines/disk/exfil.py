"""Possible exfiltration traces in a disk image (owner request 2026-12-14, gap G54 point 2).

Analogy: a packed suitcase by the back door and a note saying "taxi at 9". Neither proves a theft; together they are
worth a look. Two kinds of sign, both read from what the disk analysis already listed (nothing new is read here):
  A. archives (zip, 7z, tar, rar):
     - in-use archives, found by content (first bytes), in a staging or temporary folder or at the root of a volume;
     - deleted archives, by name only (their content is not read);
     - archives found by carving in unused space;
  B. lines in log, script or shell-history files that name an upload tool or the word "upload"
     (curl, rclone, scp, sftp, ftp, upload).
The finding always says "possible": archives and upload commands have many ordinary uses, and the check cannot see
whether anything left the computer (that needs a network recording or the far side).
Standard library only.
"""
from __future__ import annotations

import re

MAX_LISTED = 40
MAX_LINES = 200
MAX_TEXT = 200
STAGING = {"tmp", "temp", "stage", "staging", "staged", "upload", "uploads", "outbox", "export", "exports", "exfil",
           "transfer", "transfers", "$recycle.bin", "recycler", "shm", "public"}
ARCHIVE_EXT = (".zip", ".7z", ".tar", ".tgz", ".tar.gz", ".rar")
CARVED_ARCHIVES = {"zip", "7z", "tar", "rar"}
LOG_EXT = {".log", ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".vbs"}
HISTORY_NAMES = {".bash_history", ".zsh_history", ".sh_history", "consolehost_history.txt", ".history"}
LOG_FOLDERS = {"log", "logs"}
TOOL = re.compile(rb"\b(curl|rclone|scp|sftp|ftp|upload(?:ed|ing|s)?)\b", re.I)
NOT_CHECKED = [
    "only files whose content was extracted were read for lines, and only their first 64 KiB",
    "the tool list is fixed (curl, rclone, scp, sftp, ftp, the word upload); other tools, cloud sync clients, "
    "browsers and e-mail are not checked",
    "whether anything actually left the computer (no network recording, no logs of the receiving side)",
    "archives in ordinary folders are not listed, even if they were copied away",
]


def archive_kind(head: bytes | None) -> str | None:
    if not head:
        return None
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if head[:6] == b"Rar!\x1a\x07":
        return "rar"
    if len(head) >= 263 and head[257:262] == b"ustar":
        return "tar"
    return None


def _parts(path: str) -> list[str]:
    return [p for p in str(path).split("/") if p]


def _staging(path: str) -> str | None:
    parts = _parts(path)
    if len(parts) == 1:
        return "at the root of the volume"
    hit = next((p for p in parts[:-1] if p.lower() in STAGING), None)
    return f"in a {hit!r} folder" if hit else None


def _is_logscript(path: str) -> bool:
    parts = _parts(path)
    if not parts:
        return False
    name = parts[-1].lower()
    ext = name[name.rfind("."):] if "." in name else ""
    return ext in LOG_EXT or name in HISTORY_NAMES or any(p.lower() in LOG_FOLDERS for p in parts[:-1])


def _clean(line: bytes) -> str:
    text = line.decode("utf-8", "replace").strip()
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + "..."


def assess(files, deleted=(), carved=(), unused_note: str | None = None) -> dict:
    """files: in-use files [{path, size, head (bytes or None), volume}]; deleted: [{path, volume, size}];
    carved: [{offset, type, length}]; unused_note: what carving covered in this run, for the not-checked list.
    Returns {"archives", "lines", "logs_read", "indicator" (or None)}."""
    r = {"archives": [], "lines": [], "logs_read": 0, "indicator": None}
    for f in files:
        kind = archive_kind(f.get("head"))
        where = _staging(f.get("path") or "")
        if kind and where:
            r["archives"].append({"path": f["path"], "volume": f.get("volume"), "size": f.get("size"), "kind": kind,
                                  "how": f"in use, {where}"})
        head = f.get("head")
        if head and _is_logscript(f.get("path") or "") and b"\x00" not in head[:8192]:
            r["logs_read"] += 1
            for n, line in enumerate(head.splitlines(), 1):
                if len(r["lines"]) >= MAX_LINES:
                    break
                m = TOOL.search(line)
                if m:
                    r["lines"].append({"path": f["path"], "volume": f.get("volume"), "line": n,
                                       "word": m.group(1).decode().lower(), "text": _clean(line)})
    carved_left = [c for c in carved if c.get("type") in CARVED_ARCHIVES]
    for d in deleted:
        p = str(d.get("path") or "")
        if not p.lower().endswith(ARCHIVE_EXT):
            continue
        row = {"path": p, "volume": d.get("volume"), "size": d.get("size"), "kind": p.rsplit(".", 1)[-1].lower(),
               "how": "deleted, by name", "sources": ["deleted entry"]}
        same = _same_carved(d, carved_left)
        if same is not None:
            c, why = same
            carved_left.remove(c)
            row.update(how=f"deleted, by name; also carved at byte {c.get('offset'):,} ({why})",
                       sources=["deleted entry", "carving"], offset=c.get("offset"), sha256=c.get("sha256"))
        r["archives"].append(row)
    for c in carved_left:
        r["archives"].append({"path": None, "offset": c.get("offset"), "size": c.get("length"), "kind": c["type"],
                              "how": "carved", "sources": ["carving"], "sha256": c.get("sha256")})
    if r["archives"] or r["lines"]:
        r["indicator"] = _indicator(r, unused_note)
    return r


def _same_carved(d, carved):
    """The carved file that is the same as deleted entry d: equal SHA-256, or the same start byte and size."""
    for c in carved:
        if d.get("sha256") and c.get("sha256") and d["sha256"] == c["sha256"]:
            return c, "same SHA-256"
    for c in carved:
        if isinstance(d.get("start"), int) and d["start"] == c.get("offset") and d.get("size") == c.get("length"):
            return c, "same start and size"
    return None


def _arch_row(a) -> str:
    where = a["path"] if a.get("path") else f"carved at byte {a.get('offset'):,}"
    vol = f" ({a['volume']})" if a.get("volume") else ""
    size = f", {a['size']:,} bytes" if isinstance(a.get("size"), int) else ""
    return f"  {where}{vol}: {a['kind']}{size}, {a['how']}"


def _deleted_note(r) -> str:
    n = sum(1 for a in r["archives"] if a.get("sources") == ["deleted entry", "carving"])
    return ("deleted archives are judged by their name" + (f" (carving also found {n} of them)"
                                                           if n else " only")
            + "; the files inside them were not listed")


def _indicator(r, unused_note=None) -> dict:
    both = bool(r["archives"]) and bool(r["lines"])
    parts = []
    if r["archives"]:
        n = len(r["archives"])
        parts.append(f"{n} archive{'s' if n != 1 else ''} in a staging place, deleted or carved")
    if r["lines"]:
        n = len(r["lines"])
        parts.append(f"{n} log or script line{'s' if n != 1 else ''} naming an upload tool")
    detail = ("Possible signs that data was gathered and sent away. This is not proof: archives, temporary folders "
              "and upload commands have many ordinary uses, and nothing here shows that data left the computer.\n")
    if r["archives"]:
        detail += "Archives:\n" + "\n".join(_arch_row(a) for a in r["archives"][:MAX_LISTED])
        if len(r["archives"]) > MAX_LISTED:
            detail += f"\n  ... and {len(r['archives']) - MAX_LISTED} more (all in the work file)"
        detail += "\n"
    if r["lines"]:
        detail += "Lines naming an upload tool (file, line number: text):\n" + "\n".join(
            f"  {l['path']} ({l['volume']}), line {l['line']}: {l['text']}" for l in r["lines"][:MAX_LISTED])
        if len(r["lines"]) > MAX_LISTED:
            detail += f"\n  ... and {len(r['lines']) - MAX_LISTED} more (all in the work file)"
    return {"id": "exfil_traces", "title": "Possible exfiltration traces: " + "; ".join(parts),
            "severity": "medium" if both else "low", "confidence": "medium" if both else "low",
            "detail": detail.rstrip("\n"), "tags": ["disk", "exfiltration", "possible_exfiltration"],
            "not_checked": [NOT_CHECKED[0], _deleted_note(r)] + ([unused_note] if unused_note else [])
            + NOT_CHECKED[1:]}


def summary_line(r) -> str:
    head = (f"Exfiltration-traces check (extracted files, deleted names, carved files): {r['logs_read']} log or "
            "script files read; ")
    if not r["indicator"]:
        return head + "no signs found (this does not mean nothing was taken)."
    return head + f"{len(r['archives'])} archives and {len(r['lines'])} lines; see the finding \"Possible exfiltration traces\"."


def public(r) -> dict:
    return {k: r[k] for k in ("archives", "lines", "logs_read")} | {"indicator": bool(r["indicator"])}
