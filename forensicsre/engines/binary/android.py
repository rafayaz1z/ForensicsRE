"""Binary XML (the manifest) and the resource table of an Android app (re-28, gap G67). Own reader, nothing is run.

Analogy: the manifest is the app's registration form. It is stored in a short form where every word is a number in a word list; here the words
are put back. The resource table is the list of all texts, colours and file names with their numbers.
"""
from __future__ import annotations

import io
import struct
import zipfile

from .java import NotReadable

MAX_PART = 64 << 20
UNITS = ("px", "dip", "sp", "pt", "in", "mm")
RADIX = (1 / 256, 1 / 32768, 1 / 8388608, 1 / 2147483648)
# a few numbers of the system's own attributes, for files that leave the words out
KNOWN = {0x01010001: "label", 0x01010002: "icon", 0x01010003: "name", 0x01010006: "permission", 0x0101000F: "debuggable", 0x01010010: "exported", 0x01010018: "authorities",
         0x0101020C: "minSdkVersion", 0x0101021B: "versionCode", 0x0101021C: "versionName", 0x01010270: "targetSdkVersion", 0x01010280: "allowBackup", 0x010104EC: "usesCleartextTraffic"}
# permissions that let an app reach private data, money or other apps; a list to look at, not a verdict
SENSITIVE = {"READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_CONTACTS", "READ_CALL_LOG", "PROCESS_OUTGOING_CALLS", "CALL_PHONE", "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION",
             "ACCESS_BACKGROUND_LOCATION", "READ_PHONE_STATE", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN",
             "QUERY_ALL_PACKAGES", "MANAGE_EXTERNAL_STORAGE", "RECEIVE_BOOT_COMPLETED", "READ_EXTERNAL_STORAGE", "PACKAGE_USAGE_STATS", "BIND_NOTIFICATION_LISTENER_SERVICE"}


def _chunks(d: bytes, p: int, end: int):
    while p + 8 <= end:
        kind, head, size = struct.unpack_from("<HHI", d, p)
        if head < 8 or size < head or p + size > end:
            raise NotReadable(f"a part at byte {p} is damaged")
        yield kind, p, p + head, p + size
        p += size


def _pool(d: bytes, p: int) -> list:
    """Word list."""
    count, _styles, flags, start, _ = struct.unpack_from("<5I", d, p + 8)
    if count > 1 << 20 or p + 28 + 4 * count > len(d):
        raise NotReadable("the word list is damaged")
    out = []
    for at in struct.unpack_from(f"<{count}I", d, p + 28):
        q = p + start + at
        if flags & 0x100:
            for _ in range(2):                                        # number of letters, then number of bytes
                n = d[q]
                q += 1
                if n & 0x80:
                    n, q = (n & 0x7F) << 8 | d[q], q + 1
            out.append(d[q:q + n].decode("utf-8", "replace"))
        else:
            n, = struct.unpack_from("<H", d, q)
            q += 2
            if n & 0x8000:
                n, q = (n & 0x7FFF) << 16 | struct.unpack_from("<H", d, q)[0], q + 2
            out.append(d[q:q + 2 * n].decode("utf-16-le", "replace"))
    return out


def value(kind: int, data: int, words: list) -> str:
    if kind == 3:
        return words[data] if data < len(words) else f"(text {data} does not exist)"
    if kind in (1, 7):
        return f"@0x{data:08x}" if data else "@null"
    if kind in (2, 8):
        return f"?0x{data:08x}"
    if kind == 4:
        return repr(round(struct.unpack("<f", struct.pack("<I", data))[0], 6))
    if kind in (5, 6):
        number, unit = ((data & 0xFFFFFF00 ^ 0x80000000) - 0x80000000) * RADIX[data >> 4 & 3], data & 15
        if kind == 5:
            return f"{round(number, 6):.10g}" + (UNITS[unit] if unit < 6 else "?")
        return f"{round(number * 100, 5):.10g}%" + ("p" if unit else "")
    if kind == 0x10:
        return str((data ^ 0x80000000) - 0x80000000)
    if kind == 0x12:
        return "true" if data else "false"
    if 0x1C <= kind <= 0x1F:
        return f"#{data:08x}"
    return "" if kind == 0 else f"0x{data:x}"


def xml(d: bytes) -> list:
    """[(depth, name, {attribute: value}, line)] in the order of the file; text between marks has the name "#text"."""
    if len(d) < 8 or struct.unpack_from("<H", d, 0)[0] not in (3, 0):
        raise NotReadable("not a binary XML file")
    words, ids, spaces, out, depth = [], (), {}, [], 0
    for kind, p, body, end in _chunks(d, 8, min(len(d), struct.unpack_from("<I", d, 4)[0])):
        if kind == 1:
            words = _pool(d, p)
        elif kind == 0x180:
            ids = struct.unpack_from(f"<{(end - body) // 4}I", d, body)
        elif kind == 0x100:
            prefix, uri = struct.unpack_from("<II", d, body)
            spaces[uri] = words[prefix]
        elif kind == 0x102:
            line, = struct.unpack_from("<I", d, p + 8)
            _space, name, start, width, count = struct.unpack_from("<IIHHH", d, body)
            row = {}
            for i in range(count):
                space, key, raw, _, _, form, data = struct.unpack_from("<IIIHBBI", d, body + start + i * width)
                label = words[key] if key < len(words) else ""
                label = label or (KNOWN.get(ids[key], f"0x{ids[key]:08x}") if key < len(ids) else "?")
                if space != 0xFFFFFFFF or not words[key:key + 1] or not words[key]:
                    label = spaces.get(space, "android") + ":" + label
                row[label] = words[raw] if form == 3 and raw < len(words) else value(form, data, words)
            out.append((depth, words[name], row, line))
            depth += 1
        elif kind == 0x103:
            depth -= 1
        elif kind == 0x104:
            out.append((depth, "#text", {"": words[struct.unpack_from("<I", d, body)[0]]}, 0))
    return out


def xml_text(rows: list) -> str:
    """As ordinary XML."""
    def safe(s: str) -> str:
        return s.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;").replace("\n", "&#10;")
    out, opened = [], []
    for i, (depth, name, row, _) in enumerate(rows):
        while len(opened) > depth:
            out.append("  " * (len(opened) - 1) + f"</{opened.pop()}>")
        if name == "#text":
            out.append("  " * depth + safe(row[""]))
            continue
        inner = i + 1 < len(rows) and rows[i + 1][0] > depth
        out.append("  " * depth + f"<{name}" + "".join(f' {k}="{safe(v)}"' for k, v in row.items()) + (">" if inner else "/>"))
        if inner:
            opened.append(name)
    while opened:
        out.append("  " * (len(opened) - 1) + f"</{opened.pop()}>")
    return "\n".join(out)


def _config(d: bytes, p: int) -> str:
    """The short name of a variant: language, screen, version. Others are shown as "other"."""
    size, mcc, mnc, lang, region, orientation, touch, density = struct.unpack_from("<IHH2s2sBBH", d, p)
    sdk = struct.unpack_from("<H", d, p + 24)[0] if size >= 28 else 0

    def code(raw: bytes, base: int) -> str:
        if not raw[0]:
            return ""
        if raw[0] & 0x80:                                              # three letters in 15 bits
            n = raw[1] << 8 | raw[0]
            return "".join(chr(base + (x & 31)) for x in (raw[1] & 31, (raw[1] & 0xE0) >> 5 | (raw[0] & 3) << 3, (raw[0] & 0x7C) >> 2)) if n else ""
        return raw.decode("latin-1").rstrip("\0")
    parts = [f"mcc{mcc}"] * bool(mcc) + [f"mnc{mnc}"] * bool(mnc) + [x for x in (code(lang, 0x61), code(region, 0x30) and "r" + code(region, 0x30)) if x]
    parts += [{1: "port", 2: "land", 3: "square"}.get(orientation, "")] if orientation else []
    if density:
        parts.append({120: "ldpi", 160: "mdpi", 213: "tvdpi", 240: "hdpi", 320: "xhdpi", 480: "xxhdpi", 640: "xxxhdpi", 0xFFFE: "anydpi", 0xFFFF: "nodpi"}.get(density, f"{density}dpi"))
    if sdk:
        parts.append(f"v{sdk}")
    rest = any(d[p + 16:p + 24]) or touch or (size > 28 and any(d[p + 28:p + min(size, 64)]))
    return "-".join(parts + ["other"] * bool(rest)) or "default"


def resources(d: bytes) -> dict:
    """{"packages": [{"id", "name"}], "items": [(number, "type/name", variant, value or None for a group, [(key, value)])]}"""
    if len(d) < 12 or struct.unpack_from("<H", d, 0)[0] != 2:
        raise NotReadable("not a resource table")
    words, out = [], {"packages": [], "items": []}
    for kind, p, body, end in _chunks(d, 12, min(len(d), struct.unpack_from("<I", d, 4)[0])):
        if kind == 1:
            words = _pool(d, p)
        if kind != 0x200:
            continue
        number, = struct.unpack_from("<I", d, p + 8)
        out["packages"].append({"id": number, "name": d[p + 12:p + 268].decode("utf-16-le", "replace").split("\0")[0]})
        types, _, keys, _ = struct.unpack_from("<4I", d, p + 268)
        types, keys = _pool(d, p + types), _pool(d, p + keys)
        for kind2, q, body2, end2 in _chunks(d, body, end):
            if kind2 != 0x201:
                continue
            which, flags, _, count, start = struct.unpack_from("<BBHII", d, q + 8)
            variant, table = _config(d, q + 20), body2
            if table + count * (2 if flags & 2 else 4) > end2 or not 0 < which <= len(types):
                raise NotReadable("a list of resources is damaged")
            if flags & 1:
                places = [(n, 4 * at) for n, at in struct.iter_unpack("<HH", d[table:table + 4 * count])]
            elif flags & 2:
                places = [(i, 4 * at) for i, (at,) in enumerate(struct.iter_unpack("<H", d[table:table + 2 * count])) if at != 0xFFFF]
            else:
                places = [(i, at) for i, (at,) in enumerate(struct.iter_unpack("<I", d[table:table + 4 * count])) if at != 0xFFFFFFFF]
            for index, at in places:
                e = q + start + at
                size, marks, key = struct.unpack_from("<HHI", d, e)
                if marks & 8:                                           # the short form: the key comes first, the kind stands in the marks
                    key, one, many = size, value(marks >> 8, key, words), []
                elif marks & 1:
                    _parent, n = struct.unpack_from("<II", d, e + 8)
                    if n > 1 << 16:
                        raise NotReadable("a group of resources is damaged")
                    rows = [struct.unpack_from("<IHBBI", d, e + size + 12 * i) for i in range(n)]
                    one, many = None, [(f"0x{r[0]:08x}", value(r[3], r[4], words)) for r in rows]
                else:
                    _, _, form, data = struct.unpack_from("<HBBI", d, e + size)
                    one, many = value(form, data, words), []
                out["items"].append((number << 24 | which << 16 | index, f"{types[which - 1]}/{keys[key] if key < len(keys) else '?'}", variant, one, many))
    return out


def read(data: bytes) -> dict | None:
    """Manifest, resources and what the manifest says, from an .apk. None when there is no binary manifest inside."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as box:
            sizes = {i.filename: i.file_size for i in box.infolist()}
            if "AndroidManifest.xml" not in sizes or sizes["AndroidManifest.xml"] > MAX_PART:
                return None
            raw = box.read("AndroidManifest.xml")
            table = box.read("resources.arsc") if 0 < sizes.get("resources.arsc", 0) <= MAX_PART else b""
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError, RuntimeError):
        return None
    res = {"manifest": None, "resources": None, "problems": [], "facts": {}}
    damage = (NotReadable, struct.error, IndexError, KeyError, RecursionError)
    try:
        if table:
            res["resources"] = resources(table)
    except damage as exc:
        res["problems"].append(f"the resource table could not be read: {exc if type(exc) is NotReadable else type(exc).__name__}")
    try:
        rows = xml(raw)
        res["manifest"] = rows
    except damage as exc:
        res["problems"].append(f"the manifest could not be read: {exc if type(exc) is NotReadable else type(exc).__name__}")
        return res
    res["facts"] = about(rows, res["resources"])
    return res


def about(rows: list, resources: dict | None = None) -> dict:
    """What the manifest says, from the rows of xml()."""
    texts = {}
    for number, name, variant, one, _ in (resources or {"items": []})["items"]:
        if one is not None and (variant == "default" or number not in texts):
            texts[number] = texts["@" + name] = one                       # a bundle names them, an app numbers them

    def plain(v: str | None) -> str | None:
        for _ in range(5):
            if v and v.startswith("@0x"):
                v = texts.get(int(v[1:], 16), v) if int(v[1:], 16) in texts else v
            elif v and v.startswith("@"):
                v = texts.get(v, v)
        return v
    facts = {"package": None, "version": None, "label": None, "min_sdk": None, "target_sdk": None, "debuggable": False, "permissions": [], "parts": []}
    part = None
    for _, name, row, _ in rows:
        get = {k.split(":")[-1]: v for k, v in row.items()}.get
        if name == "manifest":
            facts.update(package=get("package"), version=plain(get("versionName")))
        elif name == "uses-sdk":
            facts.update(min_sdk=get("minSdkVersion"), target_sdk=get("targetSdkVersion"))
        elif name in ("uses-permission", "uses-permission-sdk-23"):
            facts["permissions"].append(get("name") or "?")
        elif name == "application":
            facts.update(label=plain(get("label")), debuggable=get("debuggable") == "true")
        elif name in ("activity", "activity-alias", "service", "receiver", "provider"):
            part = {"kind": name, "name": get("name") or "?", "exported": get("exported"), "permission": get("permission"), "actions": []}
            facts["parts"].append(part)
        elif name == "action" and part:
            part["actions"].append(get("name") or "?")
    return facts
