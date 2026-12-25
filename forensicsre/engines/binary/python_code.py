"""Compiled Python in a file: a .pyc module, or a program made with PyInstaller (rx-12, gap G4 and G8).

Analogy: a PyInstaller program is a lunch box. It holds a small Python, many standard parts, and somewhere the few scripts the author wrote.
This file takes the box apart in memory and sorts what is in it: written for this program, or only a standard part.
Nothing is run and nothing is loaded with Python's own marshal module, which is not made for foreign data.
"""
from __future__ import annotations

import json
import struct
import time
from pathlib import Path

from . import packages, pycode, pysource
from .pymarshal import NotRead

SUPPORTED = "3.8 to 3.14"
MAX_MODULES, SECONDS, MAX_OUT = 20000, 120.0, 60_000_000
STANDARD = frozenset(json.loads((Path(__file__).resolve().parents[2] / "data" / "python_modules.json").read_text("utf-8"))["names"])      # fixed, so every PC gives the same result


class NotReadable(ValueError):
    pass


def is_pyc(data: bytes) -> bool:
    """The first four bytes of a .pyc of any Python 3 (also versions that are not read): a number and a line end."""
    return len(data) > 16 and data[2:4] == b"\r\n" and 3000 <= int.from_bytes(data[:2], "little") < 3900 and data[16] & 0x7F == ord("c")


def is_packed(data: bytes) -> bool:
    return data[:2] == b"MZ" or data[:4] in (b"\x7fELF", b"\xcf\xfa\xed\xfe") if data.rfind(packages.PYI_MAGIC) > 0 else False


def _pyz(blob: bytes) -> tuple:
    """([(name, packed code)], reasons) of the library of modules."""
    rows, notes = [], []
    try:
        toc = packages._Marshal(blob[struct.unpack(">I", blob[8:12])[0]:]).value()
    except (ValueError, struct.error, IndexError, TypeError):
        return [], ["the list of the module library is damaged"]
    for row in toc if isinstance(toc, list) else []:
        try:
            name, (kind, at, size) = row
        except (TypeError, ValueError):
            notes.append("an entry of the module library is damaged")
            continue
        if kind == 3 or not size:                                         # a folder without code of its own
            continue
        if len(rows) >= MAX_MODULES or not (type(at) is type(size) is int and 0 <= at <= at + size <= len(blob)):
            notes.append("an entry of the module library leads outside the file")
            continue
        rows.append((str(name), blob[at:at + size]))
    return rows, notes


def open_file(data: bytes) -> dict:
    """{"kind", "version", "modules": [(name, "script" | "module", code bytes, place)], "standard": names, "problems"}"""
    if is_pyc(data):
        found = pycode.version_of(data)
        if found is None:
            raise NotReadable(f"this is compiled Python, but not of a version that is read ({SUPPORTED}); its number is {int.from_bytes(data[:2], 'little')}")
        return {"kind": "a compiled Python module (.pyc)", "version": found[0], "modules": [("(module)", "module", data, found[1])], "standard": [], "problems": []}
    box = packages._pyinstaller(data)
    if box is None:
        raise NotReadable("there is no compiled Python in it")
    version = tuple(int(x) for x in box["about"].split()[-1].split("."))
    if version not in pycode.VERSIONS:
        raise NotReadable(f"the program holds {box['about']}; its bytecode is read for versions {SUPPORTED} only")
    kinds = {e["name"]: e["kind"] for e in box["entries"]}
    out = {"kind": "a program made with PyInstaller", "version": version, "modules": [], "standard": [], "problems": list(box["notes"])}

    def put(name, kind, blob):
        top = name.split(".")[0]
        if top in STANDARD or top.startswith(("_sysconfigdata", "pyi_", "pyimod", "pyiboot", "_pyi", "PyInstaller")):
            out["standard"].append(name)
            return
        found = pycode.version_of(blob)
        out["modules"].append((name, kind, blob, found[1] if found else 0))
    for name, blob in box["members"]:
        kind = kinds.get(name)
        if kind == "start script" or kind in ("Python package", "Python module"):
            put(name, "script" if kind == "start script" else "module", blob)
        elif kind == "library of modules":
            rows, notes = _pyz(blob)
            out["problems"] += notes
            locked = 0
            for inner, packed in rows:
                code = packages._inflate(packed, packages.MAX_ENTRY)
                if code is None:
                    locked += 1
                    continue
                put(inner, "module", code)
            if locked:
                out["problems"].append(f"{locked} of {len(rows)} modules could not be unpacked: damaged, or encrypted with the --key option of PyInstaller before 6.0")
    out["modules"].sort(key=lambda m: (m[1] != "script", m[0].count("."), m[0]))
    return out


def source(box: dict, seconds: float = SECONDS) -> tuple:
    """(listing lines, source lines, numbers, texts). Scripts first; modules that did not fit into the time are named."""
    end, version = time.monotonic() + seconds, box["version"]
    listing, text, texts = [], [], []
    n = {"modules": 0, "functions": 0, "not_rebuilt": 0, "not_read": 0, "reasons": {}, "left_out": []}
    size = 0
    for name, kind, data, at in box["modules"]:
        left = end - time.monotonic()
        if left <= 0 or size > MAX_OUT:
            n["left_out"].append(name)
            continue
        title = f"# ===== {kind} {name} " + "=" * 20
        try:
            code = pycode.load(data, version, at)
            lines = list(pycode.listing(code, version))
            body, count, failed = pysource.rebuild(code, version, min(left, 30.0))
        except (NotRead, RecursionError) as exc:
            why = "it is nested too deeply" if isinstance(exc, RecursionError) else str(exc)
            n["not_read"] += 1
            n["reasons"][why] = n["reasons"].get(why, 0) + 1
            listing += [title, f"could not be read: {why}", ""]
            text += [title, f"# could not be read: {why}", ""]
            continue
        n["modules"] += 1
        n["functions"] += count
        n["not_rebuilt"] += len(failed)
        for _, why in failed:
            n["reasons"][why] = n["reasons"].get(why, 0) + 1
        listing += [title, *lines]
        text += [title, *body.split("\n")]
        size += len(body) + sum(map(len, lines))
        todo = [code]
        while todo:
            c = todo.pop()
            for v in c.consts:
                if type(v) is str and len(v.strip()) > 3:
                    texts.append(v)
                elif type(v) is type(code):
                    todo.append(v)
    return listing, text, n, list(dict.fromkeys(texts))
