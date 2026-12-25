"""Flatpak apps and runtimes installed on a Linux system under a folder (vx-14, gap G58). Only files are read: for each installed ref
(app or runtime, id, architecture, branch) the active deployment and its "deploy" file, which flatpak writes when it installs: the remote
it came from, the commit, and a small dictionary with the name, version and licence from the remote's AppStream data, the runtime it
needs and, when its maker said so, that it is end of life.

Analogy: the receipt flatpak keeps in each box it unpacked; we read the receipts, we do not open the boxes or ask the shop.
The deploy file is GVariant data of type (ssasta{sv}); our own small reader decodes only that (and gives up on anything else).
"""
from __future__ import annotations

import configparser
import os
import re
from pathlib import Path

MAX_DEPLOY = 1 << 20
MAX_REFS = 5000
PLACES = [("system", "var/lib/flatpak")]                                 # and each person's ~/.local/share/flatpak


class Bad(ValueError):
    """Not GVariant data of the form we know."""


def _size(n: int) -> int:
    return 1 if n < 0x100 else 2 if n < 0x10000 else 4 if n < 0x100000000 else 8


def _offsets(data: bytes, count: int) -> list:
    """The last `count` framing offsets of a container, first member first."""
    w = _size(len(data))
    if count * w > len(data):
        raise Bad("framing offsets do not fit")
    raw = data[len(data) - count * w:]
    return [int.from_bytes(raw[i:i + w], "little") for i in range(0, len(raw), w)]


def _string(data: bytes) -> str:
    if not data or data[-1] != 0:
        raise Bad("a string does not end with a zero byte")
    return data[:-1].decode("utf-8", "replace")


def _align(n: int, a: int) -> int:
    return -(-n // a) * a


def _strings(data: bytes) -> list:
    """as: an array of strings."""
    if not data:
        return []
    w = _size(len(data))
    end = int.from_bytes(data[-w:], "little")
    if end > len(data) or (len(data) - end) % w:
        raise Bad("array of strings")
    ends = [int.from_bytes(data[i:i + w], "little") for i in range(end, len(data), w)]
    out, start = [], 0
    for e in ends:
        if not start <= e <= end:
            raise Bad("array of strings")
        out.append(_string(data[start:e]))
        start = e
    return out


def _variant(data: bytes):
    """v: the value, then a zero byte, then its type. Only the types a deploy file uses are decoded."""
    cut = data.rfind(b"\0")
    if cut < 0:
        raise Bad("variant without a type")
    kind, value = data[cut + 1:].decode("ascii", "replace"), data[:cut]
    if kind == "s":
        return _string(value)
    if kind in ("i", "u"):
        return int.from_bytes(value[:4], "little", signed=kind == "i")
    if kind in ("t", "x"):
        return int.from_bytes(value[:8], "little", signed=kind == "x")
    if kind == "b":
        return bool(value[:1] == b"\1")
    if kind == "as":
        return _strings(value)
    return f"(type {kind})"


def _dictionary(data: bytes) -> dict:
    """a{sv}: entries of a string key and a variant value, each aligned to 8."""
    if not data:
        return {}
    w = _size(len(data))
    end = int.from_bytes(data[-w:], "little")
    if end > len(data) or (len(data) - end) % w:
        raise Bad("dictionary")
    ends = [int.from_bytes(data[i:i + w], "little") for i in range(end, len(data), w)]
    out, start = {}, 0
    for e in ends:
        start = _align(start, 8)
        if not start <= e <= end:
            raise Bad("dictionary entry")
        entry = data[start:e]
        ew = _size(len(entry))
        if len(entry) < ew:
            raise Bad("dictionary entry")
        key_end = int.from_bytes(entry[-ew:], "little")
        if key_end > len(entry) - ew:
            raise Bad("dictionary key")
        key = _string(entry[:key_end])
        out[key] = _variant(entry[_align(key_end, 8):len(entry) - ew])
        start = e
    return out


def deploy(data: bytes) -> dict:
    """{"origin", "commit", "subpaths", "installed_size", "metadata": {...}} from a flatpak deploy file."""
    if not data or len(data) > MAX_DEPLOY:
        raise Bad("empty or too large")
    first, second, third = _offsets(data, 3)[::-1]
    if not 0 < first <= second <= third <= len(data):
        raise Bad("framing offsets out of order")
    size_at = _align(third, 8)
    meta_start = size_at + 8
    meta_end = len(data) - 3 * _size(len(data))
    if meta_start > meta_end:
        raise Bad("too short")
    return {"origin": _string(data[:first]), "commit": _string(data[first:second]), "subpaths": _strings(data[second:third]),
            "installed_size": int.from_bytes(data[size_at:meta_start], "little"), "metadata": _dictionary(data[meta_start:meta_end])}


def _installations(system: Path) -> list:
    out = [(label, system / place) for label, place in PLACES]
    homes = [system / "root"]
    try:
        homes += sorted(p for p in (system / "home").iterdir() if p.is_dir())
    except OSError:
        pass
    out += [(f"user {h.name}", h / ".local/share/flatpak") for h in homes]
    return [(label, p) for label, p in out if p.is_dir()]


def _active(folder: Path) -> Path | None:
    """The active deployment of one ref: the link 'active', or (on a copy without links) the only deployment there is."""
    link = folder / "active"
    try:
        if link.is_symlink():
            target = folder / os.readlink(link)
            return target if (target / "deploy").is_file() else None
        if link.is_file():                                              # a copy that turned the link into a text file
            target = folder / link.read_text(encoding="utf-8", errors="replace").strip()
            return target if (target / "deploy").is_file() else None
        found = [p for p in folder.iterdir() if p.is_dir() and re.fullmatch(r"[0-9a-f]{64}", p.name) and (p / "deploy").is_file()]
    except OSError:
        return None
    return found[0] if len(found) == 1 else None


def _remotes(top: Path) -> dict:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string((top / "repo/config").read_text(encoding="utf-8", errors="replace"))
    except (OSError, configparser.Error):
        return {}
    return {m[1]: parser[s].get("url", "") for s in parser.sections() if (m := re.fullmatch(r'remote "(.+)"', s))}


def read(system) -> tuple:
    """([{kind, id, arch, branch, commit, origin, url, name, version, license, runtime, eol, installation, installed_size}], notes)"""
    rows, notes, system = [], [], Path(system)
    for label, top in _installations(system):
        remotes = _remotes(top)
        for kind in ("app", "runtime"):
            try:
                ids = sorted(p for p in (top / kind).iterdir() if p.is_dir())
            except OSError:
                continue
            for ident in ids:
                for arch in sorted(p for p in ident.iterdir() if p.is_dir() and not p.is_symlink() and p.name != "current"):   # current: a link to the default branch
                    for branch in sorted(p for p in arch.iterdir() if p.is_dir() and not p.is_symlink()):
                        if len(rows) >= MAX_REFS:
                            notes.append(f"more than {MAX_REFS} flatpak refs: the rest were not read")
                            return rows, notes
                        place = _active(branch)
                        ref = f"{kind}/{ident.name}/{arch.name}/{branch.name}"
                        if place is None:
                            notes.append(f"{label}: {ref} has no active deployment that could be read")
                            continue
                        try:
                            got = deploy((place / "deploy").read_bytes())
                        except (OSError, Bad, UnicodeDecodeError) as exc:
                            notes.append(f"{label}: {ref}: the deploy file could not be read ({exc})")
                            continue
                        meta = got["metadata"]
                        rows.append({"kind": kind, "id": ident.name, "arch": arch.name, "branch": branch.name, "commit": got["commit"], "origin": got["origin"],
                                     "url": remotes.get(got["origin"], ""), "name": meta.get("appdata-name", ""), "version": meta.get("appdata-version", ""),
                                     "license": meta.get("appdata-license", ""), "runtime": meta.get("runtime", ""), "eol": meta.get("eol", ""), "eol_rebase": meta.get("eolr", ""),
                                     "installation": label, "installed_size": got["installed_size"]})
    return rows, notes
