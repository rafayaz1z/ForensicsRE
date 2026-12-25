"""Shellbags: the folders a user looked at in Windows Explorer (registry key BagMRU in UsrClass.dat and NTUSER.DAT).

Analogy: a hotel that remembers how each guest likes a room arranged. The note about the room stays, even if the room is
gone. Windows keeps such a note for each folder (its window size and view), also for USB sticks and network shares.

Times: a registry key has only one time, the last change. "last opened" is given only for the folder that is first in the
list of the folder above it, because then the change of that list belongs to it. For the others there is no such time.
"""
from __future__ import annotations

import re

from . import shellitem
from .regf import iso
from .traces import below

PLACES = tuple(f"{base}Software\\Microsoft\\Windows\\{shell}\\BagMRU" for base in ("", "Local Settings\\", "Wow6432Node\\Local Settings\\") for shell in ("Shell", "ShellNoRoam"))
MAX_DEPTH, MAX_FOLDERS = 64, 50_000


def place(path: str) -> str | None:
    """Another drive than C:, or the network. A phone cannot be seen from the path."""
    if path.startswith("\\\\") or path.lower().startswith("ftp:"):
        return "network"
    drive = re.match(r"([A-Za-z]):", path)
    return f"drive {drive[1].upper()}:" if drive and drive[1].upper() != "C" else None


def _order(key) -> list:
    value = key.value("MRUListEx")
    raw = value.data if value else b""
    numbers = [int.from_bytes(raw[i:i + 4], "little") for i in range(0, len(raw) - 3, 4)]
    return numbers[:numbers.index(0xFFFFFFFF)] if 0xFFFFFFFF in numbers else numbers


def read(root) -> dict | None:
    folders, notes, unknown, cut, found = [], [], 0, False, False

    def walk(key, number, path, kinds, depth):
        nonlocal unknown, cut
        keys = {k.name: k for k in key.subkeys()}
        stored = {int(v.name): v.data for v in key.values() if re.fullmatch(r"\d{1,9}", v.name)}
        order = [n for n in dict.fromkeys(_order(key)) if n in stored]
        for n in order + sorted(set(stored) - set(order)):
            if depth > MAX_DEPTH or len(folders) >= MAX_FOLDERS:
                cut = True
                return
            item = shellitem.decode(stored[n], kinds[-1] if kinds else None)
            unknown += not item["known"]
            here, chain = shellitem.join(path or ("Desktop" if item["kind"] in ("folder", "file") else None), item), kinds + [item["kind"]]
            child = keys.get(str(n))
            folders.append({"path": here, "kind": item["kind"], "place": place(here) or ("phone" if "phone" in chain or "phone folder" in chain else
                                                                                           "removable drive" if item["removable"] else None),
                            "key_written": iso(child.written) if child else None, "last_opened": iso(key.written) if order and n == order[0] else None,
                            **{f: item[f] for f in shellitem.FIELDS if f != "size"}, "bag": f"{number}\\{n}"})
            if child:
                walk(child, f"{number}\\{n}", here, chain, depth + 1)

    for name in PLACES:
        key = below(root, name)
        if key:
            found = True
            walk(key, "BagMRU", None, [], 0)
    if not found:
        return None
    if unknown:
        notes.append(f"{unknown:,} folder item{' has' if unknown == 1 else 's have'} a form this tool does not know; the name is shown as unknown")
    if cut:
        notes.append("the list of shellbags is very long or very deep; it was not read to the end")
    return {"folders": folders, "notes": notes}

