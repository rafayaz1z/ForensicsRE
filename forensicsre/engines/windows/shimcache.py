"""Own reader for ShimCache, the value AppCompatCache of a SYSTEM hive (Windows 8.0, 8.1, 10 and 11). Read only.

Analogy: a doorman's notebook. Windows writes down program files it looked at, to know whether an old program needs help to
run. The note has the path and the date of the FILE. It has no time of the look, and being in the notebook does not mean that
the program came in: showing a folder in a window can be enough. The newest note stands first; Windows saves the notebook
when it shuts down.

Layout: libyal/winreg-kb, "Application compatibility cache"; Windows 8.0 differs from that text (it has the package name too, seen in a
public file on 2026-12-23). Older layouts (Windows 7 and before) are refused by name.
"""
from __future__ import annotations

import struct

from .regf import NotReadable, iso
from .traces import below, control_set

MAX_ENTRIES = 20_000
OLD = {0xBADC0FEE: "Windows 7 or Server 2008 R2", 0xBADC0FFE: "Windows Vista or Server 2003/2008", 0xDEADBEEF: "Windows XP"}


def _layout(data: bytes) -> tuple:
    if len(data) < 48:
        raise NotReadable("the ShimCache value is too short")
    first = struct.unpack_from("<I", data)[0]
    if first in OLD:
        raise NotReadable(f"the ShimCache has the layout of {OLD[first]}, which is not supported")
    for start, names in ((first if first in (48, 52) else None, {b"10ts": "Windows 10 or 11"}), (128, {b"00ts": "Windows 8.0", b"10ts": "Windows 8.1"})):
        if start is None:
            continue
        mark = data[start:start + 4]
        if mark in names or not mark and first == start:
            return start, names.get(mark, "no entries")
    raise NotReadable("the ShimCache has a layout that is not known")


def read(data: bytes) -> dict:
    at, layout = _layout(data)
    out, notes = [], []
    while at < len(data):
        if len(out) >= MAX_ENTRIES:
            notes.append(f"only the first {MAX_ENTRIES:,} ShimCache entries were read")
            break
        if at + 14 > len(data):
            notes.append("the last ShimCache entry is cut short")
            break
        if not any(data[at:]):                                             # unused space at the end
            break
        size = struct.unpack_from("<I", data, at + 8)[0]
        body = data[at + 12:at + 12 + size]
        if data[at:at + 4] not in (b"10ts", b"00ts") or len(body) < size:
            notes.append("the last ShimCache entry is cut short" if data[at:at + 4] in (b"10ts", b"00ts") else "a ShimCache entry is damaged; the rest was not read")
            break
        try:
            length = struct.unpack_from("<H", body)[0]
            p = 2 + length
            if layout != "Windows 10 or 11":                               # the name of an app package, then two groups of flags
                p += 2 + struct.unpack_from("<H", body, p)[0] + 8
            time = struct.unpack_from("<Q", body, p)[0]
            out.append({"place": len(out) + 1, "path": body[2:2 + length].decode("utf-16-le", "replace").removeprefix("\\??\\"), "file_modified": iso(time)})
        except struct.error:
            notes.append(f"ShimCache entry {len(out) + 1} is damaged; the rest was not read")
            break
        at += 12 + size
    return {"layout": layout, "entries": out, "notes": notes}


def from_system(root) -> dict | None:
    """The ShimCache of the control set in use; None when the hive has none. "problem" says why one could not be read."""
    now = control_set(root)
    found = below(now, "Control\\Session Manager\\AppCompatCache") if now else None
    value = found.value("AppCompatCache") if found else None
    if value is None:
        return None
    others = [k.name for k in root.subkeys() if k.name.lower().startswith("controlset") and k.name != now.name
              and below(k, "Control\\Session Manager\\AppCompatCache")]
    head = {"control_set": now.name, "other_sets": others, "key_written": iso(found.written), "problem": None}
    try:
        return head | read(value.data)
    except NotReadable as exc:
        return head | {"problem": str(exc), "layout": None, "entries": [], "notes": []}
