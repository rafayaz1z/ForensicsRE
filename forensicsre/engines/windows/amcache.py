"""AmCache (Amcache.hve): the list Windows keeps of program files and installed programs. Reads the hive with regf.py.

Analogy: a caretaker's stock list. From time to time a task of Windows walks through the computer and writes down program
files, with a fingerprint (SHA-1) and the maker's name. The list says that a file was there, not that anybody used it.

Read: Root\\InventoryApplicationFile and Root\\InventoryApplication (Windows 10 from 2017, Windows 11). The older layout
(Root\\File, Root\\Programs; Windows 8 and early 10) is named in a note and not read. Drivers and devices are not read.
"""
from __future__ import annotations

import re

from .regf import iso

MAX_ROWS = 50_000


def _text(values: dict, name: str) -> str | None:
    found = values.get(name.lower())
    return found.strip("\0 ") or None if isinstance(found, str) else None


def _size(values: dict) -> int | None:
    found = values.get("size")
    if isinstance(found, str) and re.fullmatch(r"0x[0-9a-fA-F]{1,16}|\d{1,20}", found):
        return int(found, 0) if found.startswith("0x") else int(found)
    return found if isinstance(found, int) else None


def looks_like(root) -> bool:
    top = root.subkey("Root")
    return bool(top and {k.name for k in top.subkeys()} & {"InventoryApplicationFile", "InventoryApplication", "File"})


def read(root) -> dict:
    top, notes, files, programs, names, nameless = root.subkey("Root"), [], [], [], {}, 0
    listed = top.subkey("InventoryApplication")
    for k in (listed.subkeys() if listed else [])[:MAX_ROWS]:
        v = {x.name.lower(): x.value() for x in k.values()}
        row = {"name": _text(v, "Name"), "version": _text(v, "Version"), "publisher": _text(v, "Publisher"), "installed": _text(v, "InstallDate"),
               "folder": _text(v, "RootDirPath"), "source": _text(v, "Source"), "noted": iso(k.written)}
        programs.append(row)
        names[(_text(v, "ProgramId") or k.name).lower()] = row["name"]
    listed = top.subkey("InventoryApplicationFile")
    for k in (listed.subkeys() if listed else [])[:MAX_ROWS]:
        v = {x.name.lower(): x.value() for x in k.values()}
        path, number = _text(v, "LowerCaseLongPath"), _text(v, "FileId") or ""
        if not path:
            nameless += 1
            continue
        files.append({"path": path, "sha1": number[4:].lower() if re.fullmatch(r"0000[0-9a-fA-F]{40}", number) else None, "noted": iso(k.written),
                      "size": _size(v), "linked": _text(v, "LinkDate"), "publisher": _text(v, "Publisher"), "product": _text(v, "ProductName"),
                      "version": _text(v, "Version"), "program": names.get((_text(v, "ProgramId") or "").lower())})
    if nameless:
        notes.append(f"{nameless} file {'entry' if nameless == 1 else 'entries'} without a path in AmCache")
    old = top.subkey("File")
    count = sum(len(k.subkeys()) for k in old.subkeys()) if old else 0
    if old:
        notes.append(f"this AmCache also has the older layout of Windows 8 and early Windows 10 ({count} files), which is not read")
    order = lambda r: r["noted"] or ""
    return {"files": sorted(files, key=order, reverse=True), "programs": sorted(programs, key=order, reverse=True), "notes": notes}
