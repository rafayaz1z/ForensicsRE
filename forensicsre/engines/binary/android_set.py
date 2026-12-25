"""Android apps in several pieces, and the machine code inside an app (rx-10, gap G67).

Analogy: a piece of furniture in several parcels. The base parcel names the others; here we look whether all parcels belong together, came from the same sender and what machine parts are inside.
Reads .apk (also pieces without code), sets of them (.apks, .xapk, .apkm: ZIP files with .apk files inside) and bundles (.aab). Nothing is installed or run.
"""
from __future__ import annotations

import io
import re
import struct
import zipfile
import zlib
from collections import Counter

from . import android, apksig
from .java import NotReadable

SPACE = "http://schemas.android.com/apk/res/android"

MAX_MEMBER, MAX_TOTAL, MAX_PIECES = 128 << 20, 512 << 20, 200
ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86", "armeabi", "mips64", "mips", "riscv64")
MACHINES = {183: "arm64-v8a", 40: "armeabi-v7a", 62: "x86_64", 3: "x86", 8: "mips", 243: "riscv64"}
MAX_ITEMS = 1_000_000
BROKEN = (zipfile.BadZipFile, ValueError, OSError, NotImplementedError, RuntimeError, EOFError, zlib.error, struct.error)
RELATIVE = {183: 1027, 40: 23, 62: 8, 3: 8, 8: 3, 243: 3}                 # a pointer to a place of the library itself, by processor
DIRECT = {183: 257, 40: 2, 62: 1, 3: 1, 243: 2}                          # a pointer to a named function or thing
MAX_SLOTS = 2_000_000


def kind(data: bytes) -> str | None:
    """"apk", "set" (several .apk files in one ZIP file), "bundle" (.aab), or None."""
    if data[:2] != b"PK":
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as box:
            names = set(box.namelist())
    except BROKEN:
        return None
    if "AndroidManifest.xml" in names:
        return "apk"
    if "BundleConfig.pb" in names and any(n.endswith("/manifest/AndroidManifest.xml") for n in names):
        return "bundle"
    return "set" if any(n.lower().endswith(".apk") for n in names) and not any(n.endswith(".class") for n in names) else None


# ------------------------------------------------------------------------------------------------ the manifest of a bundle (protocol buffers)
def _number(d: bytes, p: int) -> tuple:
    value = shift = 0
    while True:
        b = d[p]
        p += 1
        value |= (b & 127) << shift
        if b < 128:
            return value, p
        shift += 7
        if shift > 63:
            raise ValueError("a number is too long")


def _fields(d: bytes):
    """(number, value) of every entry of a message; value: a number or bytes."""
    p = 0
    while p < len(d):
        tag, p = _number(d, p)
        form = tag & 7
        if form == 0:
            value, p = _number(d, p)
        elif form == 2:
            size, p = _number(d, p)
            if p + size > len(d):
                raise ValueError("an entry is too long")
            value, p = d[p:p + size], p + size
        elif form in (1, 5):
            size = 8 if form == 1 else 4
            value, p = int.from_bytes(d[p:p + size], "little"), p + size
        else:
            raise ValueError("an entry of an unknown form")
        yield tag >> 3, value


def xml(d: bytes) -> list:
    """The rows of android.xml() from the protobuf form of a manifest (aapt2: Resources.proto, XmlNode)."""
    rows = []

    def look(node: bytes, depth: int):
        if depth > 200 or len(rows) > 200_000:
            raise ValueError("the manifest is nested too deeply")
        for number, value in _fields(node):
            if number == 2 and value.strip():
                rows.append((depth, "#text", {"": value.decode("utf-8", "replace")}, 0))
            if number != 1:
                continue
            name, spaces, row, children = "", {}, {}, []
            for n, v in _fields(value):
                if n == 1:
                    part = {a: b for a, b in _fields(v)}
                    spaces[part.get(2, b"")] = part.get(1, b"").decode("utf-8", "replace")
                elif n == 3:
                    name = v.decode("utf-8", "replace")
                elif n == 4:
                    part = {a: b for a, b in _fields(v)}
                    space = part.get(1, b"")
                    short = "android" if space == SPACE.encode() else space.decode("utf-8", "replace")
                    row[(f"{short}:" if short else "") + part.get(2, b"").decode("utf-8", "replace")] = _value(part)
                elif n == 5:
                    children.append(v)
            rows.append((depth, name, row, 0))
            for c in children:
                look(c, depth + 1)
    look(d, 0)
    return rows


def _value(part: dict) -> str:
    """An attribute: its text, or the name or number of what it points to."""
    item = part.get(6)
    if item is not None:
        for n, v in _fields(item):
            if n == 1:                                                    # a reference: its name, or its number
                ref = {a: b for a, b in _fields(v)}
                return "@" + (ref[3].decode("utf-8", "replace") if 3 in ref else f"0x{ref.get(2, 0):08x}")
            if n == 7:                                                    # a plain number, yes or no
                for a, b in _fields(v):
                    if a == 8:
                        return "true" if b else "false"
                    if a in (6, 7, 13):
                        return str(b - (1 << 64) if b >> 63 else b)
    return part.get(3, b"").decode("utf-8", "replace")


# ------------------------------------------------------------------------------------------------ the resource table of a bundle (reva-final-07)
_DENSITY = {120: "ldpi", 160: "mdpi", 213: "tvdpi", 240: "hdpi", 320: "xhdpi", 480: "xxhdpi", 640: "xxxhdpi", 0xFFFE: "anydpi", 0xFFFF: "nodpi"}
_MANY = {0: 5, 1: 6, 2: 7, 3: 8, 4: 9, 5: 4}                               # zero, one, two, few, many, other: their numbers in the table of a phone


def _signed(v: int) -> int:
    v &= 0xFFFFFFFF
    return (v ^ 0x80000000) - 0x80000000


def _item(d: bytes) -> str:
    """One value in the words of android.value()."""
    for n, v in _fields(d):
        if n == 1:
            ref = dict(_fields(v))
            sign = "?" if ref.get(1) else "@"
            return f"{sign}0x{ref[2]:08x}" if ref.get(2) else sign + ref[3].decode("utf-8", "replace") if ref.get(3) else "@null"
        if n in (2, 3, 4, 5):                                             # a text, a raw text, a text with styles, a file name
            return dict(_fields(v)).get(1, b"").decode("utf-8", "replace")
        if n == 6:
            return "false"                                                # only a number for a name; the table of a phone says "false"
        if n == 7:
            for a, b in _fields(v):
                if a in (1, 2):
                    return ""
                kind = {3: 4, 13: 5, 14: 6, 6: 0x10, 7: 0x11, 8: 0x12, 9: 0x1C, 10: 0x1D, 11: 0x1E, 12: 0x1F}.get(a)
                if kind:
                    return android.value(kind, b & 0xFFFFFFFF, [])
    return ""


def _variant(d: bytes) -> str:
    """The short name of a variant like android._config()."""
    c = {n: v for n, v in _fields(d) if v}
    out = [f"{word}{c[n]}" for n, word in ((1, "mcc"), (2, "mnc")) if n in c]
    out += [("r" if i and len(x) < 4 else "") + x for i, x in enumerate(c.get(3, b"").decode("ascii", "replace").split("-")) if x]
    out += [{1: "port", 2: "land", 3: "square"}.get(c.get(15), "")] if 15 in c else []
    if 18 in c:
        out.append(_DENSITY.get(c[18], f"{c[18]}dpi"))
    if 24 in c:
        out.append(f"v{c[24]}")
    return "-".join(out + ["other"] * bool(set(c) - {1, 2, 3, 15, 18, 24})) or "default"


def _group(d: bytes) -> list:
    """The entries of a style, a list, a choice by number, an attribute."""
    out = []
    for kind, v in _fields(d):
        parts = [(n, x) for n, x in _fields(v)]
        if kind == 1:                                                     # an attribute: its form, limits and named values
            one = dict(parts)
            out.append(("0x01000000", f"{one.get(1, 0)}"))
            out += [(key, str(_signed(one[n]))) for n, key in ((2, "0x01000001"), (3, "0x01000002")) if n in one and abs(_signed(one[n]) * 2 + 1) != 0xFFFFFFFF]     # the largest and smallest number mean: no limit
        for i, x in enumerate(x for n, x in parts if n == {1: 4, 2: 3, 3: 1, 4: 1, 5: 1}.get(kind)):
            row = dict(_fields(x))
            if kind in (1, 2, 3):
                ref = dict(_fields(row.get(3, b"")))
                key = f"0x{ref[2]:08x}" if ref.get(2) else ref.get(3, b"?").decode("utf-8", "replace")
                out.append((key, android.value(row.get(5, 0x10) or 0x10, row.get(4, 0), []) if kind == 1 else _item(row.get(4, b"")) if kind == 2 else ""))
            elif kind == 4:
                out.append((f"0x{0x02000000 + i:08x}", _item(row.get(3, b""))))
            else:
                out.append((f"0x{0x01000000 + _MANY.get(row.get(3, 0), 4):08x}", _item(row.get(4, b""))))
    return out


def table(d: bytes) -> dict:
    """The resource table of a bundle (resources.pb; aapt2: Resources.proto, ResourceTable) in the form of android.resources()."""
    out = {"packages": [], "items": []}
    for n, package in _fields(d):
        if n != 2:
            continue
        rows = list(_fields(package))
        number = next((dict(_fields(v)).get(1, 0) for a, v in rows if a == 1), 0)
        out["packages"].append({"id": number, "name": next((v.decode("utf-8", "replace") for a, v in rows if a == 2), "")})
        for kind in (v for a, v in rows if a == 3):
            entries = list(_fields(kind))
            which = next((dict(_fields(v)).get(1, 0) for a, v in entries if a == 1), 0)
            name = next((v.decode("utf-8", "replace") for a, v in entries if a == 2), "?")
            for entry in (v for a, v in entries if a == 3):
                parts = list(_fields(entry))
                index = next((dict(_fields(v)).get(1, 0) for a, v in parts if a == 1), 0)
                title = next((v.decode("utf-8", "replace") for a, v in parts if a == 2), "?")
                for variant in (dict(_fields(v)) for a, v in parts if a == 6):
                    held, one, many = dict(_fields(variant.get(2, b""))), None, []
                    if 4 in held:
                        one = _item(held[4])
                    elif 5 in held:
                        many = _group(held[5])
                    out["items"].append((number << 24 | which << 16 | index, f"{name}/{title}", _variant(variant.get(1, b"")), one, many))
                    if len(out["items"]) > MAX_ITEMS:
                        raise ValueError("too many resources")
    return out


# ------------------------------------------------------------------------------------------------ one piece
def _facts(rows: list) -> dict:
    out = {"package": None, "split": None, "for": None, "code": None, "feature": False, "needs_splits": False}
    for _, name, row, _ in rows:
        get = {k.split(":")[-1]: v for k, v in row.items()}.get
        if name == "manifest":
            out.update(package=get("package"), split=get("split"), code=get("versionCode"), feature=get("isFeatureSplit") == "true")
            out["for"] = get("configForSplit")
            out["needs_splits"] = get("isSplitRequired") == "true" or bool(get("requiredSplitTypes"))
        elif name == "meta-data" and get("name") == "com.android.vending.splits.required" and get("value") == "true":
            out["needs_splits"] = True
    return out


def _libraries(box, prefix: str = "") -> list:
    """[{"abi", "name", "path", "size"}] of the machine code in lib/; programs at other places are named as well ("abi" from the file itself)."""
    out = []
    for info in box.infolist():
        if m := re.fullmatch(re.escape(prefix) + r"(?:lib|root/lib)/([^/]+)/([^/]+)", info.filename):
            out.append({"abi": m[1], "name": m[2], "path": info.filename, "size": info.file_size, "odd": not m[2].endswith(".so")})
        elif info.file_size > 64 and not info.filename.endswith((".dex", ".png", ".xml", ".arsc", ".jpg", ".webp", ".ttf", ".ogg", ".mp3")):
            try:
                with box.open(info) as handle:
                    start = handle.read(20)
            except BROKEN:
                continue
            if start[:4] == b"\x7fELF":
                out.append({"abi": MACHINES.get(int.from_bytes(start[18:20], "big" if start[5] == 2 else "little"), "?"), "name": info.filename.rpartition("/")[2], "path": info.filename, "size": info.file_size,
                            "odd": True})
    return out


def _piece(name: str, data: bytes, beside: bytes | None) -> dict:
    row = {"name": name, "data": data, "facts": _facts([]), "libraries": [], "dex": False, "signature": None, "problem": None}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as box:
            names = box.namelist()
            row["dex"] = any("/" not in n and n.startswith("classes") and n.endswith(".dex") for n in names)
            row["libraries"] = _libraries(box)
            raw = box.read("AndroidManifest.xml") if "AndroidManifest.xml" in names and box.getinfo("AndroidManifest.xml").file_size <= android.MAX_PART else b""
        row["facts"] = _facts(android.xml(raw)) if raw else row["facts"]
    except (*BROKEN, NotReadable, IndexError, KeyError) as exc:
        row["problem"] = f"could not parse ({type(exc).__name__})"
    row["signature"] = apksig.read(data, beside)
    return row


def read(data: bytes, beside: bytes | None = None) -> dict | None:
    """{"kind", "pieces", "problems", "modules"}. beside: the .idsig file of a single .apk."""
    what = kind(data)
    if not what:
        return None
    out = {"kind": what, "pieces": [], "problems": [], "modules": []}
    if what == "apk":
        out["pieces"] = [_piece("", data, beside)]
        return out
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as box:
            infos, total = {i.filename: i for i in box.infolist()}, 0
            if what == "bundle":
                out["modules"] = _bundle(box, infos, out["problems"])
                return out
            for name, info in infos.items():
                if not name.lower().endswith(".apk"):
                    continue
                total += info.file_size
                if info.file_size > MAX_MEMBER or total > MAX_TOTAL or len(out["pieces"]) >= MAX_PIECES:
                    out["problems"].append(f"{name}: not read (size limit)")
                    continue
                try:
                    side = infos.get(name + ".idsig")
                    out["pieces"].append(_piece(name, box.read(info), box.read(side) if side and side.file_size <= MAX_MEMBER else None))
                except BROKEN as exc:
                    out["problems"].append(f"{name}: could not be unpacked ({exc or type(exc).__name__})")
    except BROKEN as exc:
        out["problems"].append(f"could not be opened ({exc or type(exc).__name__})")
    return out


def _bundle(box, infos: dict, problems: list) -> list:
    out = []
    for name in infos:
        if not (m := re.fullmatch(r"([^/]+)/manifest/AndroidManifest\.xml", name)):
            continue
        row = {"name": m[1], "rows": [], "facts": _facts([]), "libraries": _libraries(box, m[1] + "/"), "dex": sorted(n for n in infos if re.fullmatch(re.escape(m[1]) + r"/dex/classes\d*\.dex", n))}
        try:
            row["rows"] = xml(box.read(name)) if infos[name].file_size <= android.MAX_PART else []
            row["facts"] = _facts(row["rows"])
            held = infos.get(m[1] + "/resources.pb")
            if held is not None and held.file_size > android.MAX_PART:
                problems.append(f"{held.filename}: not read (size limit)")
            elif held is not None:
                row["resources"] = table(box.read(held))
        except (*BROKEN, IndexError, KeyError, TypeError) as exc:
            problems.append(f"{name}: could not be read ({type(exc).__name__})")
        out.append(row)
    return out


def together(found: dict) -> list:
    """What does not fit between the pieces of a set: [(severity, text)]."""
    out, pieces = [], found["pieces"]
    bases = [p for p in pieces if not p["facts"]["split"] and not p["problem"]]
    main = bases[0] if bases else None
    if not main:
        return [("info" if found["kind"] == "apk" else "low", "the base package (the piece without the word \"split\" in its manifest) is not in this file")] if pieces else []
    if len({p["facts"]["code"] for p in bases}) == 1 and len(bases) > 1:
        out.append(("info", f"{len(bases)} pieces are complete packages (no split): variants for older devices, or different apps"))
    signers = {p["name"]: {s["certificate"]["thumbprint_sha256"] for s in p["signature"]["signers"] if s["certificate"]} for p in pieces}
    for p in pieces:
        f, m = p["facts"], main["facts"]
        if p is main or p["problem"]:
            continue
        if f["package"] != m["package"]:
            out.append(("low", f"{p['name']}: belongs to another package ({f['package']})"))
        elif f["code"] != m["code"]:
            out.append(("low", f"{p['name']}: version code {f['code']}, the base has {m['code']}; Android refuses such a mixture"))
        if signers[p["name"]] and signers[main["name"]] and not signers[p["name"]] & signers[main["name"]]:
            out.append(("medium", f"{p['name']}: signed with another certificate than the base; Android refuses such a mixture"))
    for p in pieces:
        bad = [s["scheme"] for s in p["signature"]["signers"] if False in [x["fits"] for x in s["content"] + s["signature"]] + [s["key_fits"]]]
        if bad:
            out.append(("medium", f"{p['name']}: its signature does not fit ({', '.join(bad)})"))
        elif not p["signature"]["signers"]:
            out.append(("low", f"{p['name']}: no signature was read"))
    if main["facts"]["needs_splits"] and len(pieces) == len(bases):
        out.append(("info" if found["kind"] == "apk" else "low", "the base says that it needs further pieces, but none is here"))
    return out


def missing_pieces(found: dict) -> bool:
    """A single .apk whose manifest says that it cannot work alone."""
    p = found["pieces"][0] if found["kind"] == "apk" and found["pieces"] else None
    return bool(p and (p["facts"]["needs_splits"] or p["facts"]["split"]))


# ------------------------------------------------------------------------------------------------ machine code and the Java methods that call it
def _escaped(text: str) -> str:
    """The way JNI writes a name (Java Native Interface specification, chapter 2)."""
    out = []
    for ch in text:
        out.append({"/": "_", ".": "_", "_": "_1", ";": "_2", "[": "_3"}.get(ch) or (ch if ch.isascii() and ch.isalnum() else "".join(f"_0{u:04x}" for u in struct.unpack(f">{len(ch.encode('utf-16-be')) // 2}H", ch.encode("utf-16-be")))))
    return "".join(out)


def entry_names(owner: str, method: str, proto: str) -> tuple:
    """The short and the long name of the machine code for a native method. owner: "Lorg/lab/Calc;", proto: "(ILjava/lang/String;)I"."""
    short = f"Java_{_escaped(owner.removeprefix('L').removesuffix(';'))}_{_escaped(method)}"
    return short, f"{short}__{_escaped(proto[1:proto.rfind(')')])}"


def _sleb(d: bytes, p: int) -> tuple:
    value = shift = 0
    while True:
        b = d[p]
        p += 1
        value |= (b & 127) << shift
        shift += 7
        if b < 128:
            return value - (1 << shift) if b & 64 else value, p
        if shift > 70:
            raise ValueError("a number is too long")


def _packed(d: bytes, rela: bool, wide: bool):
    """(place, info, addend) of Android's packed list of pointers ("APS2")."""
    if d[:4] != b"APS2":
        return
    count, p = _sleb(d, 4)
    place, p = _sleb(d, p)
    addend = 0
    while count > 0:
        size, p = _sleb(d, p)
        flags, p = _sleb(d, p)
        if not 0 < size <= count:
            raise ValueError("damaged list")
        if flags & 2:
            step, p = _sleb(d, p)
        if flags & 1:
            info, p = _sleb(d, p)
        if flags & 8 and flags & 4 and rela:
            more, p = _sleb(d, p)
            addend += more
        elif not flags & 8:
            addend = 0
        for _ in range(size):
            if not flags & 2:
                step, p = _sleb(d, p)
            place += step
            if not flags & 1:
                info, p = _sleb(d, p)
            if flags & 8 and not flags & 4 and rela:
                more, p = _sleb(d, p)
                addend += more
            yield place & (1 << 64) - 1, info, addend
        count -= size


def pointers(data: bytes, parsed: dict) -> tuple:
    """({place: the address that stands there after loading}, function: address to place in the file or None) of an ELF library."""
    wide, little = data[4] == 2, data[5] != 2
    machine = int.from_bytes(data[18:20], "little" if little else "big")
    end, w = "<" if little else ">", 8 if wide else 4
    parts = [(s["vaddr"], s["vaddr"] + s["filesz"], s["offset"]) for s in parsed.get("segments", []) if s["type"] == 1]
    sections, out = parsed.get("sections", []), {}

    def where(a: int):
        return next((a - x + at for x, y, at in parts if x <= a < y), None)

    def stored(a: int) -> int:
        at = where(a)
        return int.from_bytes(data[at:at + w], "little" if little else "big") if at is not None else 0

    def add(place: int, info: int, addend, symbols):
        form, number = (info & 0xFFFFFFFF, info >> 32) if wide else (info & 0xFF, info >> 8)
        if len(out) >= MAX_SLOTS:
            return
        if form == RELATIVE.get(machine) and not number:
            out[place] = stored(place) if addend is None else addend
        elif form == DIRECT.get(machine) and number and symbols:
            at = symbols + number * (24 if wide else 16) + (8 if wide else 4)
            if value := int.from_bytes(data[at:at + w], "little" if little else "big"):
                out[place] = value + (stored(place) if addend is None else addend)
    for s in sections:
        body = data[s["offset"]:s["offset"] + s["size"]]
        symbols = sections[s["link"]]["offset"] if s["type"] in (4, 9, 0x60000001, 0x60000002) and 0 < s["link"] < len(sections) else 0
        if s["type"] in (4, 9):
            rela = s["type"] == 4
            form = struct.Struct(end + (("QQq" if rela else "QQ") if wide else ("IIi" if rela else "II")))
            for row in form.iter_unpack(body[:len(body) // form.size * form.size]):
                add(row[0], row[1], row[2] if rela else None, symbols)
        elif s["type"] in (0x60000001, 0x60000002):
            try:
                for place, info, addend in _packed(body, s["type"] == 0x60000002, wide):
                    add(place, info, addend if s["type"] == 0x60000002 else None, symbols)
            except (ValueError, IndexError):
                continue
        elif s["type"] in (19, 0x6FFFFF00):                               # RELR: a place, then bit maps for the places behind it
            place = 0
            for (word,) in struct.iter_unpack(end + ("Q" if wide else "I"), body[:len(body) // w * w]):
                if not word & 1:
                    out[word], place = stored(word), word + w
                else:
                    for bit in range(1, 8 * w):
                        if word >> bit & 1:
                            out[place + (bit - 1) * w] = stored(place + (bit - 1) * w)
                    place += (8 * w - 1) * w
                if len(out) >= MAX_SLOTS:
                    break
    return out, where


def registered(data: bytes, parsed: dict) -> list:
    """[(method, kinds, address)]: lists of names for RegisterNatives that lie ready in the library (a name, its kinds such as "(II)I", the address of its code)."""
    w, (slots, where) = 8 if data[4] == 2 else 4, pointers(data, parsed)

    def text(a: int) -> str | None:
        at = where(a)
        if at is None or (end := data.find(b"\0", at, at + 400)) < 0:
            return None
        raw = data[at:end]
        return raw.decode() if raw and all(32 < b < 127 for b in raw) else None
    out = []
    for place, value in sorted(slots.items()):
        if place + w not in slots or place + 2 * w not in slots:
            continue
        kinds = text(slots[place + w])
        if kinds and PROTO.fullmatch(kinds) and (name := text(value)) and re.fullmatch(r"[\w$]+", name):
            out.append((name, kinds.lstrip("!"), slots[place + 2 * w]))
    return out


PROTO = re.compile(r"!?\((?:\[*(?:[ZBCSIJFD]|L[^;()\[]+;))*\)\[*(?:[VZBCSIJFD]|L[^;()\[]+;)")


def matches(natives: list, exports: dict, tables: dict | None = None) -> dict:
    """natives: [(owner, method, proto)]; exports: {library: {names}}; tables: {library: registered()}.
    {"found": [(native, name, [libraries])], "listed": [(native, address, library, how many methods of the app fit)], "open": [natives], "unused": [(library, name)]}"""
    out, used = {"found": [], "listed": [], "open": [], "unused": []}, set()
    same = Counter((n[1], n[2]) for n in natives)
    ready = {(name, kinds): (address, lib) for lib, rows in (tables or {}).items() for name, kinds, address in rows}
    for n in natives:
        for name in reversed(entry_names(*n)):
            if places := [lib for lib, names in exports.items() if name in names]:
                out["found"].append((n, name, places))
                used.add(name)
                break
        else:
            if n[1:] in ready:
                out["listed"].append((n, *ready[n[1:]], same[n[1:]]))
            else:
                out["open"].append(n)
    out["unused"] = [(lib, name) for lib, names in exports.items() for name in sorted(names) if name.startswith("Java_") and name not in used]
    return out


def chosen(libraries: list) -> list:
    """The libraries of one processor, the same code is usually there for each: the most common kind of phone first."""
    kinds = {x["abi"] for x in libraries}
    best = next((a for a in ABIS if a in kinds), next(iter(sorted(kinds)), None))
    return [x for x in libraries if x["abi"] == best]
