"""The resources of a Windows program: hash each one and say what its content is (gap G14). Standard library only.

Analogy: a program carries a suitcase with icons, texts and a version label. The labels on the items are written by the
packer of the suitcase, so every item is opened and looked at: an item labelled "data" can be another program.

The type comes from the first bytes, never from the label (menus, dialogs and text tables have no sign of their own: there the label says
which form to try, and the whole content must fit it, restext.py). A file that starts in the middle of a resource, or that is
encoded or encrypted, is not seen. Nothing is run.
"""
from __future__ import annotations

import hashlib
import re
import time

from ..image import detect
from . import pe, restext

MAX_TOTAL = 1024 * 1024 * 1024      # bytes hashed for one file: damaged files can point at the same bytes many times
MAX_SAVED = 512 * 1024 * 1024
TIME_LIMIT = 20.0
DIB_HEADERS = (12, 40, 52, 56, 64, 108, 124)
NAMES = {"executable": ("program", "programs"), "archive": ("archive", "archives"), "script": ("script", "scripts"),
         "document": ("document", "documents")}


def content_kind(blob: bytes) -> str:
    """What the bytes are. "unknown" when no known beginning fits; nothing is guessed."""
    if not blob:
        return "empty"
    if blob.count(blob[:1]) == len(blob):
        return "padding"
    head = blob[:64]
    if head[:2] == b"MZ":
        return "pe" if pe.is_pe(blob) else "mz-start"
    if head[:2] == b"\x1f\x8b" and head[2:3] != b"\x08":
        return "unknown"
    if head[:3] == b"BZh" and head[4:10] != b"1AY&SY":
        return "unknown"
    if head[6:36] == "VS_VERSION_INFO".encode("utf-16-le"):
        return "version-info"
    if head[:4] == b"RIFF" and head[8:12] in (b"WAVE", b"AVI ", b"ACON"):
        return {b"WAVE": "wave", b"AVI ": "avi", b"ACON": "animated-cursor"}[head[8:12]]
    if head[:4] in (b"MSFT", b"SLTG"):
        return "typelib"
    if head[:4] == b"\xcd\xfe\xcd\xfe":
        return "mui-config"
    if head[:4] == b"FOMB":
        return "wmi-classes"
    if head[:4] in (b"XBF\0", b"duib"):
        return {b"XBF\0": "xaml", b"duib": "window-layout"}[head[:4]]
    if head[:4] == b"CRIM":
        return "event-template"
    count = int.from_bytes(head[4:6], "little")
    if head[:4] in (b"\0\0\x01\0", b"\0\0\x02\0") and count and len(blob) == 6 + 14 * count:
        return "icon-group" if head[2] == 1 else "cursor-group"
    for at in (0, 4):                                            # a cursor has its 4-byte hot spot before the header
        if int.from_bytes(head[at:at + 4], "little") in DIB_HEADERS and len(blob) > at + 12:
            planes = 8 if head[at] == 12 else 12
            if head[at + planes:at + planes + 2] == b"\x01\0" and head[at + planes + 2] in (1, 4, 8, 16, 24, 32):
                return "dib"
    start = (head[3:] if head[:3] == b"\xef\xbb\xbf" else head).lstrip()
    if start[:5].lower() == b"<?xml" or start[:9].lower() == b"<assembly":
        return "xml"
    if head[:2] in (b"\xff\xfe", b"\xfe\xff") and len(blob) % 2 == 0:
        return "text"
    kind = detect.detect(blob)
    if kind == "ico" and not (len(blob) >= 22 and int.from_bytes(blob[18:22], "little") == 6 + 16 * count):
        return "unknown"                     # its four-byte beginning is common: the first picture must follow the table
    return kind


def _bounds(parsed: dict, rva: int) -> int | None:
    """How many bytes the file really stores from this address to the end of its section (None: not in a section)."""
    for s in parsed.get("sections", []):
        if s["virtual_address"] <= rva < s["virtual_address"] + max(s["virtual_size"], s["raw_size"]):
            return max(0, s["raw_size"] - (rva - s["virtual_address"]))
    return None


def examine(data: bytes, parsed: dict) -> dict:
    """{"items": [...], "not_examined": count, "reason"}; one item for each resource of a parsed PE file."""
    listed = parsed.get("resources") or [] if parsed.get("ok") and parsed.get("format") == "pe" else []
    items, total, deadline, reason = [], 0, time.monotonic() + TIME_LIMIT, None
    for number, r in enumerate(listed, 1):
        offset, size = r["offset"], r["size"]
        stored = 0
        if offset is not None:
            limit = _bounds(parsed, r["rva"])
            stored = min(size, len(data) - offset, size if limit is None else limit)
        if total + stored > MAX_TOTAL or time.monotonic() > deadline:
            reason = "time limit" if time.monotonic() > deadline else "size limit"
            break
        total += stored
        item = {"number": number, "type": r["type"], "name": r["name"], "lang": r["lang"], "offset": offset, "size": size,
                "stored": stored, "cut": stored < size, "sha256": None, "content": "not readable", "category": "unknown",
                "notable": False}
        if stored or (size == 0 and offset is not None):
            blob = data[offset:offset + stored]
            kind = content_kind(blob)
            if kind in ("unknown", "padding") and (form := restext.read(blob, r["type"])):       # menus, dialogs, text tables ... (G14)
                kind, texts = form
                item["texts"] = [t[:300] for t in texts[:200]]
                item["texts_total"] = len(texts)
            category = detect.category(kind)
            item.update(sha256=hashlib.sha256(blob).hexdigest(), content=kind, category=category,
                        notable=category in NAMES and kind != "html")
        items.append(item)
    return {"items": items, "not_examined": len(listed) - len(items), "reason": reason}


def label(item: dict) -> str:
    return f"{item['type']} {item['name']}"


def file_name(item: dict) -> str:
    """Letters, digits, "_" and "-" only: names come from the evidence and are not trusted. The work file keeps the
    original name next to "saved_as"."""
    parts = [re.sub(r"[^A-Za-z0-9_-]+", "_", str(v))[:40] for v in (item["type"], item["name"], item["lang"])]
    return f"{item['number']:05d}-{'-'.join(parts)}.bin"


def save(data: bytes, found: dict, folder) -> dict:
    """Write each different content once as .bin (a name that does not start anything). Adds "saved_as" to each item."""
    written, size, problems = {}, 0, []
    folder.mkdir()
    for item in found["items"]:
        item["saved_as"] = None
        if not item["stored"]:
            continue
        if item["sha256"] not in written:
            if size + item["stored"] > MAX_SAVED:
                problems.append(f"{label(item)}: not saved, the limit of {MAX_SAVED >> 20} MiB is reached")
                continue
            path = folder / file_name(item)
            try:
                with open(path, "xb") as handle:
                    handle.write(data[item["offset"]:item["offset"] + item["stored"]])
            except OSError as exc:                   # for example, an antivirus program refuses the file
                problems.append(f"{label(item)}: could not be saved ({exc.strerror or exc})")
                continue
            size += item["stored"]
            written[item["sha256"]] = path.name
        item["saved_as"] = written[item["sha256"]]
    return {"files": len(written), "bytes": size, "problems": problems}


def count_text(found: dict) -> str:
    """For example "1 program, 2 archives"; empty when nothing notable was found."""
    counts = {c: sum(1 for x in found["items"] if x["notable"] and x["category"] == c) for c in NAMES}
    return ", ".join(f"{n} {NAMES[c][n != 1]}" for c, n in counts.items() if n)


def finding(found: dict, saved: dict | None, folder_name: str) -> dict | None:
    notable = [x for x in found["items"] if x["notable"]]
    if not notable:
        return None
    lines = [f"{label(x)} (language {x['lang']}): content {x['content']}, {x['size']} bytes"
             + (f", only {x['stored']} stored in the file" if x["cut"] else "") + f"\n  SHA-256 {x['sha256']}"
             for x in notable[:20]]
    if len(notable) > 20:
        lines.append(f"and {len(notable) - 20} more (work file)")
    lines.append(f"Saved in the work folder {folder_name}. To look inside one, add the saved file as evidence." if saved else
                 "Not saved. To save every resource in the case's work folder: analyze again with --extract-resources.")
    lines.append("Installers, drivers and many ordinary programs carry other files in this way.")
    return {"title": f"Program resources hold other files: {count_text(found)}", "severity": "info", "confidence": "high",
            "detail": "\n".join(lines), "tags": ["resources", "embedded-file"],
            "not_checked": ["what the files inside do when they are used: they were read, not run (their analysis is a finding of its own)",
                            "files that start in the middle of a resource, or that are encoded or encrypted",
                            "whether and when the program uses them"]}
