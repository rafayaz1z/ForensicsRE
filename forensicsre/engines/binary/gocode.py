"""Go programs: the table of functions every Go program carries, and what its builder wrote down (gap G23, rx-06).

Analogy: a Go program always packs its own index, because it needs it to print a readable error when it crashes. Removing the symbol names
("stripping") leaves that index inside. So the functions need not be guessed: start, length and name are read.

Read are the four forms of the table (Go 1.2, 1.16, 1.18, 1.20 and later) and both forms of the build information. Nothing is run.
"""
from __future__ import annotations

import re
import struct

MAGICS = {0xFFFFFFFB: "1.2", 0xFFFFFFFA: "1.16", 0xFFFFFFF0: "1.18", 0xFFFFFFF1: "1.20"}
BUILD = b"\xff Go buildinf:"
MAX_FUNCTIONS = 300_000
MAX_NAME = 500


def _heads(image):
    """Places in the file where the table can begin, with the forms to try."""
    data, order = image.data, "big" if image.big else "little"
    tail = bytes([0, 0]), image.bits // 8
    for s in image.parsed.get("sections", []):                            # a changed first number: the section's name still says it
        if s["name"].endswith(".gopclntab") and s.get("offset"):
            first = int.from_bytes(data[s["offset"]:s["offset"] + 4], order)
            yield s["offset"], [MAGICS[first]] if first in MAGICS else ["1.20", "1.16", "1.2"]
    for magic, form in MAGICS.items():
        for m in re.finditer(re.escape(magic.to_bytes(4, order) + tail[0]) + b"[\x01\x02\x04]" + re.escape(bytes([tail[1]])), data):
            yield m.start(), [form]


def _text_start(image, at: int, order: str, word: int, first: int) -> int | None:
    """Since Go 1.26 the table does not say where the code begins; the program's own description of itself does (it points to the table)."""
    here = image.address(at) if hasattr(image, "address") else _address(image, at)
    if here is None:
        return None
    want, data, kind = here.to_bytes(word, "big" if order == ">" else "little"), image.data, "Q" if word == 8 else "I"
    place = data.find(want)
    while place >= 0:
        if place % 4 == 0 and place + 23 * word <= len(data):
            words = struct.unpack_from(f"{order}23{kind}", data, place)
            if words[20] == words[22] + first and words[21] > words[20] and _inside(image, words[22]):
                return words[22]
        place = data.find(want, place + 1)
    text = next((s for s in image.parsed.get("sections", []) if s["name"] == ".text"), None)
    if text is None:
        return None
    return text["addr"] if "addr" in text else image.base + text["virtual_address"]


def _address(image, at: int) -> int | None:
    for s in image.parsed.get("sections", []):
        if "virtual_address" in s:
            if s["raw_offset"] <= at < s["raw_offset"] + s["raw_size"]:
                return image.base + s["virtual_address"] + at - s["raw_offset"]
        elif s.get("addr") and s["type"] != 8 and s["offset"] <= at < s["offset"] + s["size"]:
            return s["addr"] + at - s["offset"]
    for s in image.parsed.get("segments", []):
        if s["type"] == 1 and s["offset"] <= at < s["offset"] + s["filesz"]:
            return s["vaddr"] + at - s["offset"]
    return None


def _inside(image, address: int) -> bool:
    return any(a <= address < a + len(c) for a, _o, c in image.code)


def _changed_heads(image):
    """rx-19: tables whose first number was replaced on purpose (garble does it): found by their shape. After the 8 bytes of the head come
    the count of functions and of files, the start of the code, and five places inside the table that must grow in this order."""
    data, order = image.data, ">" if image.big else "<"
    word = image.bits // 8
    kind = "Q" if word == 8 else "I"
    for m in re.finditer(rb"\x00\x00[\x01\x02\x04]" + re.escape(bytes([word])), data):
        at = m.start() - 4
        if at < 0 or at + 8 + 8 * word > len(data) or int.from_bytes(data[at:at + 4], "little") in MAGICS:
            continue
        n, files, _text, *places = struct.unpack_from(f"{order}8{kind}", data, at + 8)
        if 0 < n <= MAX_FUNCTIONS and 0 < files < 1 << 20 and 8 + 8 * word <= places[0] < places[1] < places[2] < places[3] < places[4] < len(data) - at:
            yield at


def _read(image, at: int, form: str) -> dict | None:
    """{start: (length, name)}; None when the table does not hold together."""
    data, order, word = image.data, ">" if image.big else "<", image.bits // 8
    kind = "Q" if word == 8 else "I"
    count = {"1.2": 1, "1.16": 7}.get(form, 8)
    if at + 8 + count * word > len(data):
        return None
    head = struct.unpack_from(f"{order}{count}{kind}", data, at + 8)
    n = head[0]
    if not 0 < n <= MAX_FUNCTIONS:
        return None
    if form == "1.2":
        rows, names, funcs, text = at + 8 + word, at, at, 0
    else:
        names, funcs = at + head[-5], at + head[-1]
        rows, text = funcs, 0
    small = form in ("1.18", "1.20")
    size = 4 if small else word
    if rows + (2 * n + 1) * size > len(data) or names > len(data):
        return None
    table = struct.unpack_from(f"{order}{2 * n + 1}{'I' if small else kind}", data, rows)
    if small:
        text = head[2] or _text_start(image, at, order, word, table[0]) or 0
    starts = [text + x for x in table[0::2]]
    if any(b < a for a, b in zip(starts, starts[1:])) or not _inside(image, starts[0]) or not _inside(image, starts[-1] - 1):
        return None
    out, skip = {}, 4 if small else word
    for i in range(n):
        place = funcs + table[2 * i + 1] + skip
        if place + 4 > len(data):
            return None
        name = names + int.from_bytes(data[place:place + 4], "big" if image.big else "little", signed=True)
        end = data.find(b"\0", name, name + MAX_NAME) if 0 <= name < len(data) else -1
        if starts[i + 1] > starts[i]:
            out.setdefault(starts[i], (starts[i + 1] - starts[i], data[name:end].decode("utf-8", "replace") if end > name else ""))
    return out


def _string(data: bytes, at: int) -> tuple:
    """(text, next place) of a text with its length before it, 7 bits a byte."""
    size = shift = 0
    while at < len(data) and shift < 35:
        size |= (data[at] & 127) << shift
        at += 1
        shift += 7
        if not data[at - 1] & 128:
            break
    return data[at:at + size], at + size


def build_info(image) -> dict:
    """{"version", "path", "module", "needs": [...], "settings": {...}} as the Go tool wrote it; empty when there is none."""
    data = image.data
    at = data.find(BUILD)
    while at >= 0 and at + 32 <= len(data):
        word, flags = data[at + 14], data[at + 15]
        if flags & 2:
            version, after = _string(data, at + 32)
            text, _ = _string(data, after)
        elif word in (4, 8):
            order = "big" if flags & 1 else "little"
            parts = []
            for i in (0, 1):
                place = image.offset(int.from_bytes(data[at + 16 + i * word:at + 16 + (i + 1) * word], order))
                if place is None:
                    parts.append(b"")
                    continue
                start, size = (int.from_bytes(data[place + j * word:place + (j + 1) * word], order) for j in (0, 1))
                start = image.offset(start) if size else None
                parts.append(data[start:start + min(size, 1 << 20)] if start is not None else b"")
            version, text = parts
        else:
            version = text = b""
        if version.startswith((b"go1", b"devel")):
            out = {"version": version.decode("utf-8", "replace"), "path": "", "module": "", "needs": [], "settings": {}}
            for line in (text[16:-16] if len(text) >= 33 and text[-17:-16] == b"\n" else text).decode("utf-8", "replace").split("\n"):
                part = line.split("\t")
                if part[0] == "path" and len(part) > 1:
                    out["path"] = part[1]
                elif part[0] == "mod" and len(part) > 1:
                    out["module"] = " ".join(part[1:3]).strip()
                elif part[0] == "dep" and len(part) > 1:
                    out["needs"].append(" ".join(part[1:3]))
                elif part[0] == "build" and "=" in line:
                    key, _, value = part[1].partition("=")
                    out["settings"][key] = value
            return out
        at = data.find(BUILD, at + 1)
    return {}


def read(image) -> dict | None:
    """{"functions": {start: (length, name)}, "form", "version", ...} of a Go program; None for every other program."""
    info = build_info(image)
    done = set()
    for at, forms in _heads(image):
        if at in done:
            continue
        done.add(at)
        for form in forms:
            got = _read(image, at, form)
            if got:
                return {"functions": got, "form": form, "table_at": at, **({"version": "", "path": "", "module": "", "needs": [], "settings": {}} | info)}
    # rx-24: find, not "in": on a memory map "in" walks byte by byte (40 times slower on a big file)
    hint = info or image.data.find(b"runtime.morestack") >= 0 or image.data.find(b"runtime.goexit") >= 0
    for at in _changed_heads(image) if hint else ():                     # rx-19: the first number was replaced (only where Go's runtime is named)
        got = _read(image, at, "1.20")
        if got:
            return {"functions": got, "form": "1.20", "table_at": at, "first_number_changed": True,
                    **({"version": "", "path": "", "module": "", "needs": [], "settings": {}} | info)}
    return {"functions": {}, "form": "", "table_at": None, **info} if info else None


_HASHED = re.compile(r"[A-Za-z0-9_]{4,16}")
_VERSION = re.compile(rb"go1\.\d{1,2}(?:\.\d{1,2})?(?:rc\d|beta\d)?(?![\w.])")


def replaced(res: dict | None, data: bytes = b"") -> dict | None:
    """rx-19: are the names replaced on purpose (as garble does)? Go's own packages are written in small letters; a package name of 4 to 16
    letters and digits with a capital letter or a digit, without a slash or a dot, is a made-up one. {"replaced", "kept", "share", "version"}."""
    if not res or not res.get("functions"):
        return None
    made_up = kept = 0
    for _length, name in res["functions"].values():
        plain = name.split("[")[0]
        if "." not in plain:
            continue                                                      # assembly functions without a package
        package = plain[plain.rfind("/") + 1:].split(".")[0] if "/" in plain.split(".")[0] else plain.split(".")[0]
        if "/" not in plain.split(".")[0] and _HASHED.fullmatch(package) and package != package.lower():
            made_up += 1
        else:
            kept += 1
    share = made_up / (made_up + kept)
    found = _VERSION.search(data) if data and not res.get("version") else None
    return {"replaced": made_up, "kept": kept, "share": round(share, 3), "likely": share >= 0.05 and made_up >= 20,
            "version": found.group().decode() if found else ""}


def names(res: dict | None) -> dict:
    """{start: name} for the listing."""
    return {a: name for a, (_length, name) in (res or {}).get("functions", {}).items() if name}


def finding(res: dict | None, data: bytes = b"") -> dict | None:
    if not res:
        return None
    swap = replaced(res, data)
    version, count = res.get("version") or "version not written down", len(res["functions"])
    lines = [f"Compiler: {version}. Program: {res.get('path') or 'not written down'}" + (f" (module {res['module']})" if res.get("module") else "") + "."]
    if count:
        own = sorted(own_parts(res).items(), key=lambda x: (x[0] != "main", -x[1], x[0]))
        lines.append(f"Functions: {count}, read with their names from the table that every Go program carries (form of Go {res['form']}). It stays when the symbol names are removed.")
        mine = sorted(n for _l, n in res["functions"].values() if n.startswith("main."))
        if mine:
            lines.append("Functions of the main part: " + ", ".join(mine[:40]) + (f" ... and {len(mine) - 40} more" if len(mine) > 40 else ""))
        if own:
            lines.append("Parts that are not Go's own library: " + ", ".join(f"{name} ({n})" for name, n in own[:40]) + (" ..." if len(own) > 40 else ""))
    else:
        lines.append("Its table of functions was not found.")
    if swap and swap["likely"]:
        lines.append(f"Names replaced on purpose, it seems: {swap['replaced']} of {swap['replaced'] + swap['kept']} functions are in packages with made-up names "
                     "(capital letters or digits, no path), as tools like garble write them; the names of the program's own functions are not its real ones. "
                     "The functions of Go's own runtime keep their names.")
        if res.get("first_number_changed"):
            lines.append("The first number of the table of functions was replaced too (it is not one of Go's own); the table was found by its shape.")
        if swap["version"]:
            lines.append(f"Compiler version found as text inside the program (the build information is missing): {swap['version']}.")
    if res.get("needs"):
        lines.append("Used modules: " + ", ".join(res["needs"][:60]) + (f" ... and {len(res['needs']) - 60} more" if len(res["needs"]) > 60 else ""))
    told = {k: v for k, v in (res.get("settings") or {}).items() if k in ("GOOS", "GOARCH", "-ldflags", "-tags", "vcs", "vcs.revision", "vcs.time", "vcs.modified", "CGO_ENABLED")}
    if told:
        lines.append("Settings of the build: " + ", ".join(f"{k}={v}" for k, v in told.items()))
    title = f"Go program ({version})" + (f": {count} functions with names" if count else "") + (", names replaced on purpose" if swap and swap["likely"] else "")
    return {"title": title, "detail": "\n".join(lines), "severity": "info", "confidence": "high" if count else "medium", "tags": ["go", "functions"],
            "not_checked": ["whether the names and the build information are true: they can be changed, and some tools replace the names on purpose"
                            + (" (seen here; the real names are not found again)" if swap and swap["likely"] else ""),
                            "what the functions do; they are not given to the capability rules, because Go's own library is always inside",
                            "known weaknesses of the used modules"]}


def own_parts(res: dict) -> dict:
    """{package: number of functions}, without Go's own library: packages of the library have no dot before the first slash."""
    out = {}
    for _length, name in res["functions"].values():
        plain = name.split("[")[0]
        cut = plain.rfind("/") + 1
        package = plain[:cut] + plain[cut:].split(".")[0]
        if package == "main" or "." in package.split("/")[0] and not package.startswith(("vendor/", "go.", "type:", "type..", "go:")):
            out[package] = out.get(package, 0) + 1
    return out
