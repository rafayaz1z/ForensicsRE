"""Libraries that were built into programs (reva-final-11, gap G58): Go writes the list of its modules into every program, Rust does so when it was built with
"cargo auditable" (section .dep-v0). Only files are read, no program is started.

Analogy: the list of ingredients on the packet. The packet stands in no store list of its own, so nobody recalls it when one ingredient is bad.
"""
from __future__ import annotations

import json
import mmap
import os
import re
import struct
import time
import zlib
from pathlib import Path

from ..binary import elf

GO, RUST = b"\xff Go buildinf:", b".dep-v0\0"
FOLDERS = ("usr/bin", "usr/sbin", "bin", "sbin", "usr/local", "usr/libexec", "usr/lib", "usr/lib64", "opt", "srv", "var/lib/snapd/snap", "snap", "root/go/bin", "home/*/go/bin", "root/.cargo/bin", "home/*/.cargo/bin",
           "home/*/.local/bin")
MAX_FILES, MAX_LIST, SECONDS = 200_000, 8 << 20, 180.0


def _number(data, at: int) -> tuple:
    value = shift = 0
    while True:
        b = data[at]
        value, at, shift = value | (b & 0x7F) << shift, at + 1, shift + 7
        if b < 0x80:
            return value, at
        if shift > 63:
            raise ValueError("a length that is too long")


def _go_lines(text: str) -> tuple:
    main, deps = None, []
    for line in text.split("\n"):
        cells = line.split("\t")
        if cells[0] in ("mod", "dep", "=>") and len(cells) >= 3:
            row = {"name": cells[1], "version": cells[2]}
            if cells[0] == "mod":
                main = row
            elif cells[0] == "dep":
                deps.append(row)
            elif deps or main:                                             # built from another copy than the name says
                last = deps[-1] if deps else main
                row["instead_of"] = f"{last['name']} {last['version']}"
                if deps:
                    deps[-1] = row
                else:
                    main = row
    return main, deps


def go(data, parsed: dict | None = None) -> dict | None:
    """{"go", "main", "modules"} of a Go program; None when it is none or its list cannot be read."""
    at = data.find(GO)
    while at >= 0:
        try:
            size, flags = data[at + 14], data[at + 15]
            if flags & 2:
                n, p = _number(data, at + 32)
                version, p = bytes(data[p:p + n]), p + n
                n, p = _number(data, p)
                text = bytes(data[p:p + n]) if n <= MAX_LIST else b""
            elif size in (4, 8):
                e = ">" if flags & 1 else "<"
                word = "Q" if size == 8 else "I"
                parsed = parsed or elf.parse(bytes(data))
                places = [(s["vaddr"], s["filesz"], s["offset"]) for s in parsed.get("segments", []) if s["type"] == 1]

                def text_at(address: int) -> bytes:
                    spot = _spot(places, address)
                    start, n = struct.unpack_from(e + 2 * word, data, spot)
                    spot = _spot(places, start) if n else 0
                    return bytes(data[spot:spot + n]) if n <= MAX_LIST else b""
                version, text = (text_at(a) for a in struct.unpack_from(e + 2 * word, data, at + 16))
            else:
                raise ValueError("no such form")
            if re.match(rb"go\d|devel", version):
                text = text[16:-16] if len(text) >= 33 and text[-17:-16] == b"\n" else text
                main, deps = _go_lines(text.decode("utf-8", "replace"))
                return {"go": version.decode("utf-8", "replace"), "main": main, "modules": deps}
        except (ValueError, struct.error, IndexError):
            pass
        at = data.find(GO, at + 1)
    return None


def _spot(places: list, address: int) -> int:
    for start, size, offset in places:
        if start <= address < start + size:
            return offset + address - start
    raise ValueError("an address outside the file")


def standard(version: str) -> str:
    """go1.21rc2 -> 1.21.0-rc.2, go1.24.4 X:nodwarf5 -> 1.24.4: the way OSV writes the version of Go's own library."""
    m = re.match(r"go(\d+)\.(\d+)(?:\.(\d+))?(?:(rc|beta)(\d+))?", version)
    return f"{m[1]}.{m[2]}.{m[3] or 0}" + (f"-{m[4]}.{m[5]}" if m[4] else "") if m else ""


def rust(data, parsed: dict | None = None) -> list | None:
    """[{"name", "version", "source", "kind"}] from the section .dep-v0 of cargo auditable."""
    if data.find(RUST) < 0:
        return None
    parsed = parsed or elf.parse(bytes(data))
    for s in parsed.get("sections", []):
        if s["name"] == ".dep-v0":
            try:
                raw = zlib.decompressobj().decompress(bytes(data[s["offset"]:s["offset"] + s["size"]]), MAX_LIST)
                return [{"name": str(p["name"]), "version": str(p["version"]), "source": str(p.get("source", "")), "kind": str(p.get("kind", "runtime")), "root": bool(p.get("root"))}
                        for p in json.loads(raw)["packages"]]
            except (zlib.error, ValueError, KeyError, TypeError, RecursionError):
                return None
    return None


def read(system) -> tuple:
    """([{"file", "kind", "go"/"packages"...}], notes) of all programs in the usual folders of a system tree."""
    base, out, notes, seen, count = Path(system), [], [], set(), 0
    end = time.monotonic() + SECONDS
    for folder in [f for pattern in FOLDERS for f in sorted(base.glob(pattern))]:
        if folder.is_symlink() or not folder.is_dir():
            continue
        for here, folders, files in os.walk(folder):
            folders.sort()
            for name in sorted(files):
                path = Path(here) / name
                if time.monotonic() > end or count > MAX_FILES:
                    return out, [*notes[:50], f"libraries inside programs: stopped after {count} files, the rest was not looked into"]
                try:
                    facts = path.lstat()
                    if (facts.st_mode & 0o170000) != 0o100000 or facts.st_size < 4096 or (facts.st_dev, facts.st_ino) in seen and facts.st_ino:
                        continue
                    seen.add((facts.st_dev, facts.st_ino))
                    count += 1
                    with open(path, "rb") as handle:
                        if handle.read(4) != b"\x7fELF":
                            continue
                        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
                            where = "/" + path.relative_to(base).as_posix()
                            if found := go(data):
                                out.append({"file": where, "kind": "Go", **found})
                            if found := rust(data):
                                out.append({"file": where, "kind": "Rust", "modules": found})
                except (OSError, ValueError) as exc:
                    if len(notes) < 50:
                        notes.append(f"{path.name}: not looked into ({type(exc).__name__})")
    return out, notes[:50]


def rows(programs: list, kind: str) -> list:
    """[{"name", "version", "where"}]: each library once, with the programs it was found in."""
    got = {}
    for p in programs:
        if p["kind"] != kind:
            continue
        parts = [*p["modules"], *([p["main"]] if p.get("main") else [])]
        if kind == "Go":
            parts.append({"name": "stdlib", "version": standard(p["go"])})
        for m in parts:
            if kind == "Rust" and (m["kind"] != "runtime" or not m["source"].startswith(("crates.io", "registry"))) or m["version"] in ("", "(devel)"):
                continue                                                   # used while building only, or the maker's own copy
            got.setdefault((m["name"], m["version"]), []).append(p["file"])
    return [{"name": n, "version": v, "where": ", ".join(w[:3]) + (f" and {len(w) - 3} more" if len(w) > 3 else ""), "programs": w} for (n, v), w in sorted(got.items())]


def once(entries: list) -> list:
    """OSV names one weakness under several numbers (GO-..., GHSA-..., RUSTSEC-...); one of them is kept."""
    out, names = [], set()
    for e in sorted(entries, key=lambda e: (e["id"].startswith("GHSA"), e["id"])):
        if e["id"] not in names and not names.intersection(e["aliases"]):
            out.append(e)
        names |= {e["id"], *e["aliases"]}
    return out
