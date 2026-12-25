"""Programs that are a package around something else (re-23, gap G4): recognised by their own structure, opened where it is simple.

Opened in memory, never run: PyInstaller (a Python program in one file), gzexe and makeself (shell scripts with packed data at the end).
NSIS, Inno Setup and WiX bundles: installers.py. AutoIt: autoit.py, only recognised unless it is a test file of our own. Analogy: some boxes have a lid that lifts off; of the others only the maker's label is read.
Being a package says nothing about what is inside: most of them are ordinary installers.
"""
from __future__ import annotations

import re
import struct
import zlib

from . import autoit, installers

PYI_MAGIC = b"MEI\014\013\012\013\016"
PYI_KINDS = {"s": "start script", "M": "Python package", "m": "Python module", "z": "library of modules", "Z": "library of modules", "b": "program library",
             "x": "data file", "d": "dependency", "o": "option", "l": "splash screen", "n": "link"}
MAX_ENTRIES, MAX_ENTRY, MAX_TOTAL = 20000, 64 << 20, 256 << 20
AUTOIT = bytes.fromhex("a3484bbe986c4aa9994c530a86d6487d") + b"AU3!EA0"


def _inflate(raw: bytes, limit: int) -> bytes | None:
    try:
        job = zlib.decompressobj()
        out = job.decompress(raw, limit + 1)
        return out if len(out) <= limit and job.eof else None
    except zlib.error:
        return None


class _Marshal:
    """Only the few kinds of values that a table of contents needs; everything else is refused (marshal.loads is not made for foreign data)."""

    def __init__(self, data: bytes):
        self.data, self.at, self.refs, self.steps = data, 0, [], 0

    def _take(self, n: int) -> bytes:
        if n < 0 or self.at + n > len(self.data):
            raise ValueError("cut short")
        self.at += n
        return self.data[self.at - n:self.at]

    def value(self, depth: int = 0):
        self.steps += 1
        if depth > 6 or self.steps > 400000:
            raise ValueError("too deep or too long")
        code = self._take(1)[0]
        kind, slot = chr(code & 0x7F), None
        if code & 0x80:
            slot = len(self.refs)
            self.refs.append(None)
        if kind == "i":
            out = struct.unpack("<i", self._take(4))[0]
        elif kind in "zZ":
            out = self._take(self._take(1)[0]).decode("latin-1")
        elif kind in "uaA":
            out = self._take(struct.unpack("<i", self._take(4))[0]).decode("utf-8", "replace")
        elif kind in ")([":
            size = self._take(1)[0] if kind == ")" else struct.unpack("<i", self._take(4))[0]
            if not 0 <= size <= MAX_ENTRIES:
                raise ValueError("too long")
            out = [self.value(depth + 1) for _ in range(size)]
        elif kind == "r":
            out = self.refs[struct.unpack("<i", self._take(4))[0]]
        else:
            raise ValueError("a kind of value that is not expected here")
        if slot is not None:
            self.refs[slot] = out
        return out


def _modules(blob: bytes) -> list:
    """Names in a PYZ library."""
    try:
        if blob[:4] != b"PYZ\0":
            return []
        toc = _Marshal(blob[struct.unpack(">I", blob[8:12])[0]:]).value()
        return [str(row[0]) for row in toc if isinstance(row, list) and row]
    except (ValueError, struct.error, IndexError, TypeError):
        return []


def _pyinstaller(data: bytes) -> dict | None:
    at = data.rfind(PYI_MAGIC)
    while at >= 0:
        if at + 88 <= len(data):
            _, size, toc, toc_size, version, library = struct.unpack("!8sIIII64s", data[at:at + 88])
            start = at + 88 - size
            if 0 <= start and 0 < toc and toc + toc_size <= size and 100 < version < 10000:
                break
        at = data.rfind(PYI_MAGIC, 0, at)
    else:
        return None
    res = {"kind": "PyInstaller", "opened": True, "entries": [], "members": [], "modules": [], "notes": [],
           "about": f"Python {version // 100}.{version % 100}" if version >= 300 else f"Python {version // 10}.{version % 10}",
           "library": library.split(b"\0")[0].decode("latin-1")}
    pos, end, total = start + toc, start + toc + toc_size, 0
    while pos + 18 <= end:
        step, offset, packed, full, flag, kind = struct.unpack("!IIIIBc", data[pos:pos + 18])
        if step < 18 or pos + step > end or len(res["entries"]) >= MAX_ENTRIES:
            res["notes"].append("the table of contents is damaged or too long; the rest was not read")
            break
        name, kind = data[pos + 18:pos + step].split(b"\0")[0].decode("utf-8", "replace"), kind.decode("latin-1")
        pos += step
        entry = {"name": name, "kind": PYI_KINDS.get(kind, f"kind {kind!r}"), "size": full}
        res["entries"].append(entry)
        if kind in "on":
            continue
        if not start <= start + offset <= start + offset + packed <= at or full > MAX_ENTRY or total + full > MAX_TOTAL:
            res["notes"].append(f"not opened: {name} (damaged place or over the size limit)")
            continue
        blob = bytes(data[start + offset:start + offset + packed])
        blob = _inflate(blob, full) if flag else blob
        if blob is None or len(blob) != full:
            res["notes"].append(f"not opened: {name} (its data does not unpack to the stated size)")
            continue
        total += full
        if kind in "zZ":
            res["modules"] += _modules(blob)
        res["members"].append((name, blob))
    return res


def _script(data: bytes) -> dict | None:
    if data[:2] != b"#!":
        return None
    head = bytes(data[:65536])
    if b"generated using Makeself" in head:
        kind, skip = "makeself", re.search(rb'^skip="(\d{1,5})"', head, re.M) or re.search(rb'head -n (\d{1,5}) "\$0"', head)
    elif b"gzip -cd" in head and b"gztmp" in head:
        kind, skip = "gzexe", re.search(rb"^skip=(\d{1,5})\s*$", head, re.M)
    else:
        return None
    res = {"kind": kind, "opened": False, "entries": [], "members": [], "modules": [], "notes": [], "about": "a shell script with packed data at its end", "library": ""}
    if not skip:
        res["notes"].append("the line that says where the data starts was not found")
        return res
    lines, at = int(skip[1]) - (kind == "gzexe"), 0
    for _ in range(lines):
        at = data.find(b"\n", at) + 1
        if not at:
            res["notes"].append("the script is shorter than it says")
            return res
    blob = bytes(data[at:at + MAX_ENTRY])
    res["entries"].append({"name": "packed data", "kind": "data after the script", "size": len(data) - at})
    if blob[:2] in (b"\x1f\x8b", b"BZ") or blob[:6] == b"\xfd7zXZ\0" or blob[257:262] == b"ustar":
        res["members"].append(("packed data", blob))
        res["opened"] = True
    else:
        res["notes"].append("the data after the script is of a kind that is not opened (for example encrypted, or a packing method of its own)")
    return res


def _label(data: bytes, parsed: dict, slices: dict | None = None, secrets=None) -> dict | None:
    """Signs only. Each one must stand where that tool puts it: after the sections, or in a section of its own."""
    ends = [s["raw_offset"] + s["raw_size"] for s in parsed.get("sections", [])]
    tail = max(ends, default=0)
    found = None
    at = data.find(b"\xef\xbe\xad\xdeNullsoftInst", tail)
    if at >= 4 and (at - 4) % 512 == 0:
        return installers.nsis(data, at - 4)
    inner = installers.inno(data, slices, secrets) or installers.burn(data, parsed)
    if inner:
        return inner
    if (at := data.find(b"Inno Setup Setup Data (", tail)) >= 0:
        found = "Inno Setup", "its data header: " + data[at:at + 64].split(b"\0")[0].decode("latin-1")
    elif (at := data.find(AUTOIT)) >= 0:
        return _autoit(data, f"the header of a compiled script stands at byte {at}")
    return found and {"kind": found[0], "opened": False, "entries": [], "members": [], "modules": [], "notes": [], "about": found[1], "library": ""}


def _autoit(data: bytes, about: str) -> dict:
    res = {"kind": "AutoIt", "opened": False, "entries": [], "members": [], "modules": [], "notes": [], "about": about, "library": ""}
    if autoit.own(data):
        res |= autoit.read(data)
        res["opened"] = bool(res["members"])
        res["entries"] = [{"name": n, "kind": "script" if n == "script.au3" else "file", "size": len(b)} for n, b in res["members"]]
        res["notes"].append("the script was taken out because this is a test file of our own; names of functions are in capitals, comments are not stored")
    return res


def read(data: bytes, parsed: dict | None, slices: dict | None = None, secrets=None) -> dict | None:
    program = bool(parsed and parsed.get("ok") and parsed.get("format") in ("pe", "elf"))
    if not program:
        if data[:len(AUTOIT)] == AUTOIT:                                    # a big file is a memory map, which has no startswith
            return _autoit(data, "the file is a compiled script without the program that runs it (.a3x)")
        return _script(data)
    return _pyinstaller(data) or (_label(data, parsed, slices, secrets) if parsed["format"] == "pe" else None)


def finding(res: dict | None) -> dict | None:
    if not res:
        return None
    lines = [f"Recognised by its own structure: {res['about']}." + (f" Python library: {res['library']}." if res["library"] else "")]
    own = [e["name"] for e in res["entries"] if e["kind"] == "start script" and not e["name"].startswith(("pyi", "_pyi"))]
    if own:
        lines.append("Scripts it starts: " + ", ".join(own[:20]) + ".")
    if res["entries"]:
        lines.append(f"Entries: {len(res['entries'])}, read: {len(res['members'])}.")
        lines += [f"- {e['name']} ({e['kind']}" + (f", {e['size']} bytes)" if e["kind"] != "path in the header" else ")") for e in res["entries"][:40]]
        if len(res["entries"]) > 40:
            lines.append(f"and {len(res['entries']) - 40} more (work file)")
    if res["modules"]:
        lines.append(f"Python modules in its library: {len(res['modules'])} (names in the work file).")
    lines += [f"Note: {n}." for n in res["notes"][:10]]
    if res["kind"] == "AutoIt" and not res["about"].endswith("(.a3x)"):
        lines.append("Most abilities listed for this file belong to AutoIt itself: every compiled script carries them (key presses, clipboard, network, files). Which of them this script uses is not known.")
    lines.append("Many ordinary programs and installers are made this way. This says nothing about what the content does.")
    return {"title": f"{'An' if res['kind'][0] in 'AI' else 'A'} {res['kind']} package: " + (f"opened, {len(res['entries'])} entr{'y' if len(res['entries']) == 1 else 'ies'}" if res["opened"] else "recognised, not opened"),
            "detail": "\n".join(lines), "severity": "info", "confidence": "high" if res["opened"] else "medium", "tags": ["package", "packer"],
            "not_checked": ["Python code inside is compiled: its texts were read, its meaning was not (the Code Viewer add-on rebuilds Python 3.8 to 3.14 as source)" if res["kind"] == "PyInstaller" else
                            "files that its own commands or plug-ins make, and the uninstaller" if res["kind"] == "NSIS" else
                            ("packed files whose check value does not fit or that stand in other files, and the installer's own script" if res["members"] else "the packed files: only the header was opened") if res["kind"] == "Inno Setup" and res["opened"] else
                            "the packages inside beyond the files in its cabinets" if res["kind"] == "WiX bundle" and res["opened"] else
                            "the script itself was not run; what it does with the data is not known" if res["opened"] else autoit.WHY_NOT if res["kind"] == "AutoIt" else "the packed content: this kind is not opened",
                            "packages whose markers were changed or removed"]}
