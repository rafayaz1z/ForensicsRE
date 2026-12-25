"""Own reader for Windows jump lists (.automaticDestinations-ms and .customDestinations-ms). Read only, standard library only.

Analogy: right-click a program in the task bar and Windows shows what was opened with it lately. That menu is kept in a file
for each program. The automatic file is a small filing box (an OLE file): one shortcut for each item, and a list card
("DestList") with the path, the time and the computer name. The custom file is a row of shortcuts that the program chose itself.

The file name starts with a number that stands for the program; names come from a published list (data/app_ids.json).
Layout: libyal/dtformats, "Jump lists format". Versions 1 (Windows 7) and 3 and 4 (10) of the list card are described there.
"""
from __future__ import annotations

import json
import re
import struct
from functools import lru_cache
from pathlib import Path

from forensicsre.engines.document.ole import MAGIC, NotRead, Ole

from . import lnk
from .regf import NotReadable, iso

MAX_ENTRIES = 20_000
FOOTER = b"\xab\xfb\xbf\xba"
GROUPS = {1: "frequent", 2: "recent"}


@lru_cache(maxsize=1)
def app_names() -> dict:
    return json.loads((Path(__file__).resolve().parents[2] / "data/app_ids.json").read_text(encoding="utf-8"))["names"]


def looks_like(data: bytes) -> bool:
    """A custom jump list? (An automatic one is an OLE file and is recognised by its DestList.)"""
    if len(data) < 12 or data[:4] != b"\2\0\0\0" or data[8:12] != bytes(4):
        return False
    count = int.from_bytes(data[4:8], "little")
    return len(data) == 12 if not count else count < 1000 and data[-4:] == FOOTER


def _link(data: bytes, where: str, notes: list) -> lnk.Shortcut | None:
    try:
        found = lnk.read(data)
    except (NotReadable, struct.error) as exc:
        notes.append(f"the shortcut {where} could not be read: {exc}")
        return None
    notes += [f"shortcut {where}: {n}" for n in found.notes if len(notes) < 50]
    return found


def _entries(card: bytes, notes: list) -> tuple:
    """(version, entries, pinned count) of a DestList."""
    if not card:
        return None, [], 0
    if len(card) < 32:
        raise NotReadable("the list card (DestList) is cut short")
    version, count, pinned = struct.unpack_from("<3I", card)
    if version not in (1, 3, 4):
        notes.append(f"the list card has version {version}, which is not described; it was read like version 4 and can be wrong")
    old, out, at = version == 1, [], 32
    lead = 112 if old else 128
    while at < len(card) and len(out) < MAX_ENTRIES:
        if at + lead + 2 > len(card):
            notes.append("the last entry of the list card is cut short")
            break
        host, number = card[at + 72:at + 88].split(b"\0")[0], struct.unpack_from("<I", card, at + 88)[0]
        time, pin = struct.unpack_from("<Qi", card, at + 100)
        length = 2 * struct.unpack_from("<H", card, at + lead)[0]
        end = at + lead + 2 + length
        if end > len(card):
            notes.append("the last entry of the list card is cut short")
            break
        out.append({"path": card[at + lead + 2:end].decode("utf-16-le", "replace").rstrip("\0"), "time": iso(time), "host": host.decode("latin-1") or None,
                    "number": number, "count": None if old else struct.unpack_from("<I", card, at + 116)[0], "pinned": pin >= 0, "group": None})
        at = end + (0 if old else 4)
    if count != len(out):
        notes.append(f"the list card states {count} entries, {len(out)} were read")
    return version, out, pinned


def automatic(data: bytes) -> dict:
    notes = []
    try:
        box = Ole(data)
        card = box.find("DestList")
        if card is None or card["is_storage"]:
            raise NotReadable("this OLE file holds no jump list (no DestList)")
        version, entries, _ = _entries(box.stream(card), notes)
    except (NotRead, struct.error) as exc:
        raise NotReadable(f"the jump list is damaged: {exc}") from exc
    notes += box.notes
    links = {}
    for e in box.entries:
        if not e["is_storage"] and re.fullmatch(r"[0-9a-fA-F]{1,8}", e["path"]) and len(links) < MAX_ENTRIES:
            try:
                raw = box.stream(e)
            except NotRead as exc:
                notes.append(f"the shortcut {e['path']} could not be read: {exc}")
                continue
            found = _link(raw, e["path"], notes)
            if found:
                links[int(e["path"], 16)] = found.as_dict()
    for e in entries:
        e["link"] = links.pop(e["number"], None)
    if links:
        notes.append(f"{len(links)} shortcut{'' if len(links) == 1 else 's'} in the file {'is' if len(links) == 1 else 'are'} not in the list card "
                     "(for example removed from the menu)")
    return {"kind": "automatic", "version": version, "entries": entries, "links_only": list(links.values()), "notes": notes}


def custom(data: bytes) -> dict:
    notes, entries, at = [], [], 12
    try:
        for _ in range(struct.unpack_from("<I", data, 4)[0]):
            kind, name = struct.unpack_from("<I", data, at)[0], "tasks"
            at += 4
            if kind == 1:                                                  # Windows fills this group itself; nothing is stored
                at += 4
            elif kind in (0, 2):
                if not kind:
                    size = 2 * struct.unpack_from("<H", data, at)[0]
                    name = data[at + 2:at + 2 + size].decode("utf-16-le", "replace")
                    at += 2 + size
                count = struct.unpack_from("<I", data, at)[0]
                at += 4
                for _ in range(count):
                    if data[at:at + 16] != lnk.LNK_ID:
                        raise ValueError("an item of an unknown kind follows")
                    found = _link(data[at + 16:], str(len(entries) + 1), notes)
                    if found is None or found.end is None:
                        raise ValueError("a shortcut in it is damaged")
                    entries.append({"path": found.target, "time": None, "host": found.machine, "number": len(entries) + 1, "count": None,
                                    "pinned": False, "group": name, "link": found.as_dict()})
                    at += 16 + found.end
                    if len(entries) >= MAX_ENTRIES:
                        raise ValueError("it holds too many items")
            else:
                raise ValueError(f"a group of the unknown kind {kind} follows")
            if data[at:at + 4] != FOOTER:
                raise ValueError("a group does not end where it should")
            at += 4
    except (ValueError, struct.error) as exc:
        notes.append(f"the rest of the jump list was not read: {exc if isinstance(exc, ValueError) else 'it is cut short'}")
    return {"kind": "custom", "version": 2, "entries": entries, "links_only": [], "notes": notes}


def read(data: bytes, file_name: str = "") -> dict:
    """file_name: the name of the evidence file; its first 16 characters stand for the program."""
    if data[:8] == MAGIC:
        out = automatic(data)
    elif looks_like(data):
        out = custom(data)
    else:
        raise NotReadable("this is not a jump list")
    number = re.match(r"([0-9a-fA-F]{1,16})\.(?:automatic|custom)Destinations-ms", file_name, re.I)
    out["app_id"] = number and number[1].lower()
    out["app_name"] = app_names().get(out["app_id"].rjust(16, "0")) if number else None
    return out
