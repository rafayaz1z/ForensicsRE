"""What the Kotlin compiler writes about a class for itself (reva-final-07, gap G67): the annotation kotlin.Metadata in Android and Java programs.

Analogy: a tool renames all the people in a story, but forgets the list of actors at the end. When an app is made smaller, classes and methods get names
like a.b; the notes of the Kotlin compiler often still hold the old names, the names of the parameters, and what kind of class it was.
The notes can be changed or left out; nothing here is run. Written from the public description of the format (metadata.proto, jvm_metadata.proto).
"""
from __future__ import annotations

import struct

from .android_set import _fields, _number

ANNOTATION = "Lkotlin/Metadata;"
MAX_NOTES = 1 << 22
DAMAGE = (ValueError, IndexError, KeyError, TypeError, struct.error, RecursionError, OverflowError)
READY = """Any Nothing Unit Throwable Number Byte Double Float Int Long Short Boolean Char CharSequence String Comparable Enum Array ByteArray DoubleArray FloatArray IntArray
LongArray ShortArray BooleanArray CharArray Cloneable Annotation collections/Iterable collections/MutableIterable collections/Collection collections/MutableCollection collections/List
collections/MutableList collections/Set collections/MutableSet collections/Map collections/MutableMap collections/Map.Entry collections/MutableMap.MutableEntry collections/Iterator
collections/MutableIterator collections/ListIterator collections/MutableListIterator""".split()
SEEN = ("internal ", "private ", "protected ", "", "private ", "local ")
KINDS = ("class", "interface", "enum class", "enum entry", "annotation class", "object", "companion object")
FORM = ("", "open ", "abstract ", "sealed ")


def dex_value(dex, at: int, depth: int = 0) -> tuple:
    """One encoded value of an annotation: (value, place behind it)."""
    if depth > 8:
        raise ValueError("an annotation is nested too deeply")
    head = dex.data[at]
    kind, size, at = head & 31, (head >> 5) + 1, at + 1
    if kind == 0x1C:
        count, at = dex.leb(at)
        out = []
        for _ in range(count):
            value, at = dex_value(dex, at, depth + 1)
            out.append(value)
        return out, at
    if kind == 0x1D:
        _, at = dex.leb(at)
        count, at = dex.leb(at)
        for _ in range(count):
            _, at = dex.leb(at)
            _, at = dex_value(dex, at, depth + 1)
        return None, at
    if kind in (0x1E, 0x1F):
        return (None if kind == 0x1E else bool(head >> 5)), at
    raw = dex.data[at:at + size]
    if len(raw) != size:
        raise ValueError("an annotation is cut short")
    number = int.from_bytes(raw, "little", signed=kind in (0, 2, 4, 6))
    return (dex.string(number) if kind == 0x17 else dex.type(number) if kind == 0x18 else number), at + size


def of_dex(dex):
    """Yields (present name of the class, {"k", "mv", "d1", "d2", "xs", "pn", "xi"})."""
    for i in range(dex.tables["class"][0]):
        try:
            kind, place = dex._row("class", i, "<I16xI")
            if not place:
                continue
            rows, = struct.unpack_from("<I", dex.data, place)
            if not rows:
                continue
            count, = struct.unpack_from("<I", dex.data, rows)
            if rows + 4 + 4 * count > len(dex.data):
                continue
            for at in struct.unpack_from(f"<{count}I", dex.data, rows + 4):
                which, at = dex.leb(at + 1)
                if dex.type(which) != ANNOTATION:
                    continue
                size, at = dex.leb(at)
                out = {}
                for _ in range(size):
                    name, at = dex.leb(at)
                    out[dex.string(name)], at = dex_value(dex, at)
                yield dex.type(kind), out
        except DAMAGE:
            continue


def of_java(java_class):
    """The same of one .class file: (present name, notes) or None."""
    raw = java_class.attributes.get("RuntimeVisibleAnnotations", b"")
    if not raw:
        return None
    text = java_class.text

    def value(at: int, depth: int = 0) -> tuple:
        if depth > 8:
            raise ValueError("an annotation is nested too deeply")
        tag = chr(raw[at])
        at += 1
        if tag == "[":
            count, at, out = int.from_bytes(raw[at:at + 2], "big"), at + 2, []
            for _ in range(count):
                v, at = value(at, depth + 1)
                out.append(v)
            return out, at
        if tag == "@":
            return None, one(at, {}, depth + 1)[1]
        if tag == "e":
            return None, at + 4
        index = int.from_bytes(raw[at:at + 2], "big")
        return (text(index) if tag == "s" else java_class.pool[index][1] if tag in "BCISZ" else None), at + 2

    def one(at: int, out: dict, depth: int = 0) -> tuple:
        name, count = text(int.from_bytes(raw[at:at + 2], "big")), int.from_bytes(raw[at + 2:at + 4], "big")
        at += 4
        for _ in range(count):
            key = text(int.from_bytes(raw[at:at + 2], "big"))
            out[key], at = value(at + 2, depth)
        return name, at
    at = 2
    try:
        for _ in range(int.from_bytes(raw[:2], "big")):
            out = {}
            name, at = one(at, out)
            if name == ANNOTATION:
                return f"L{java_class.name};", out
    except DAMAGE:
        pass
    return None


def _bytes(d1: list) -> bytes:
    """The texts of d1 are bytes in disguise: one byte in every letter, or 7 bits in every letter in older programs."""
    if d1 and d1[0][:1] == "\0":
        return "".join(d1)[1:].encode("latin-1", "replace")
    text = "".join(d1)
    raw = bytes((ord(c) - 1) & 0x7F for c in text.removeprefix("\uffff"))
    out, at, bit = bytearray(), 0, 0
    for _ in range(7 * len(raw) // 8):
        out.append(raw[at] >> bit | (raw[at + 1] & (1 << bit + 1) - 1) << 7 - bit)
        at, bit = (at + 2, 0) if bit == 6 else (at + 1, bit + 1)
    return bytes(out)


def _many(v) -> list:
    """A row of numbers, packed in one entry or alone."""
    if isinstance(v, int):
        return [v]
    out, at = [], 0
    while at < len(v):
        n, at = _number(v, at)
        out.append(n)
    return out


class _Names:
    """The word list: the texts of d2, changed by a list of small steps."""
    def __init__(self, raw: bytes, texts: list):
        self.texts, self.steps, self.local = texts, [], set()
        for n, v in _fields(raw):
            if n == 5:
                self.local.update(_many(v))
            if n != 1:
                continue
            row = {"range": 1, "ready": None, "text": None, "how": 0, "cut": [], "swap": []}
            for a, b in _fields(v):
                if a == 1:
                    row["range"] = b
                elif a == 2:
                    row["ready"] = b
                elif a == 3:
                    row["how"] = b
                elif a in (4, 5):
                    row["cut" if a == 4 else "swap"] += _many(b)
                elif a == 6:
                    row["text"] = b.decode("utf-8", "replace")
            if row["range"] > 1 << 20 or len(self.steps) > 1 << 20:
                raise ValueError("the word list is damaged")
            self.steps += [row] * row["range"]

    def __call__(self, index: int) -> str:
        row = self.steps[index]
        if row["text"] is not None:
            text = row["text"]
        elif row["ready"] is not None and row["ready"] < len(READY):
            text = "kotlin/" + READY[row["ready"]]
        else:
            text = self.texts[index]
        if len(row["cut"]) >= 2 and 0 <= row["cut"][0] <= row["cut"][1] <= len(text):
            text = text[row["cut"][0]:row["cut"][1]]
        if len(row["swap"]) >= 2:
            text = text.replace(chr(row["swap"][0]), chr(row["swap"][1]))
        if row["how"] == 1:
            text = text.replace("$", ".")
        elif row["how"] == 2:
            text = (text[1:-1] if len(text) >= 2 else text).replace("$", ".")
        return text


def _all(d: bytes, number: int) -> list:
    return [v for n, v in _fields(d) if n == number]


class _Reader:
    def __init__(self, names: _Names, message: bytes):
        self.names, self.letters = names, {}
        held = _all(message, 30)
        self.types = _all(held[0], 1) if held else []
        first = _all(held[0], 2) if held else []
        self.nullable = first[0] if first and first[0] < 1 << 31 else 1 << 31

    def letters_of(self, rows: list) -> list:
        out = []
        for raw in rows:
            one = dict(_fields(raw))
            self.letters[one.get(1, 0)] = self.names(one.get(2, 0))
            out.append(self.names(one.get(2, 0)))
        return out

    def type(self, raw: bytes | None, index: int | None = None, depth: int = 0) -> str:
        if depth > 40:
            raise ValueError("a type is nested too deeply")
        absent = index is not None and index >= self.nullable
        if index is not None:
            raw = self.types[index]
        one, inside = {}, []
        for n, v in _fields(raw):
            if n == 2:
                part = dict(_fields(v))
                way = part.get(1, 2)
                inside.append("*" if way == 3 else ("in ", "out ", "")[way] + self.type(part.get(2), part.get(3), depth + 1))
            else:
                one[n] = v
        if 6 in one:
            name = self.names(one[6]).replace("/", ".")
        elif 7 in one:
            name = self.letters.get(one[7], f"type parameter {one[7]}")
        elif 9 in one:
            name = self.names(one[9])
        elif 12 in one:
            name = self.names(one[12]).replace("/", ".")
        else:
            name = "?"
        return name + (f"<{', '.join(inside)}>" if inside else "") + "?" * bool(one.get(3) or absent)

    def parameters(self, rows: list) -> list:
        out = []
        for raw in rows:
            one = dict(_fields(raw))
            many = one.get(4) is not None or one.get(6) is not None
            kind = self.type(one.get(4), one.get(6)) if many else self.type(one.get(3), one.get(5))
            out.append({"name": self.names(one.get(2, 0)), "type": kind, "vararg": many, "default": bool(one.get(1, 0) & 2)})
        return out

    def _jvm(self, raw: bytes | None) -> str | None:
        """The name the method had in the program when it was compiled, when it is written down."""
        return self.names(dict(_fields(raw))[1]) if raw and 1 in dict(_fields(raw)) else None

    def function(self, raw: bytes) -> dict:
        one, kept = dict(_fields(raw)), dict(self.letters)
        letters = self.letters_of(_all(raw, 4))
        flags = one.get(9, 6)
        out = {"name": self.names(one.get(2, 0)), "letters": letters, "receiver": self.type(one.get(5), one.get(8)) if 5 in one or 8 in one else None,
               "parameters": self.parameters(_all(raw, 6)), "type": self.type(one.get(3), one.get(7)), "suspend": bool(flags >> 13 & 1), "seen": SEEN[min(flags >> 1 & 7, 5)],
               "words": "".join(w for bit, w in ((8, "operator "), (9, "infix "), (10, "inline "), (11, "tailrec "), (12, "external "), (13, "suspend ")) if flags >> bit & 1), "jvm": self._jvm(one.get(100)),
               "made": flags >> 6 & 3}
        self.letters = kept
        return out

    def property(self, raw: bytes) -> dict:
        one, kept = dict(_fields(raw)), dict(self.letters)
        self.letters_of(_all(raw, 4))
        flags = one.get(11, 518)
        out = {"name": self.names(one.get(2, 0)), "receiver": self.type(one.get(5), one.get(10)) if 5 in one or 10 in one else None, "type": self.type(one.get(3), one.get(9)), "var": bool(flags >> 8 & 1),
               "seen": SEEN[min(flags >> 1 & 7, 5)], "words": "".join(w for bit, w in ((11, "const "), (12, "lateinit ")) if flags >> bit & 1)}
        self.letters = kept
        return out


def read(notes: dict) -> dict | None:
    """{"kind", "name", "words", "letters", "above", "constructors", "functions", "properties", "entries", "nested"} of one class; None when the notes say nothing that we read."""
    k = notes.get("k", 1)
    d1, d2 = notes.get("d1") or [], notes.get("d2") or []
    if not all(isinstance(x, str) for row in (d1, d2) for x in (row if isinstance(row, list) else [0])):
        return None
    if k == 4:
        return {"kind": "file", "name": None, "parts": [x for x in d1 if isinstance(x, str)], "words": "", "letters": [], "above": [], "constructors": [], "functions": [], "properties": [], "entries": [], "nested": []}
    if k not in (1, 2, 3, 5) or not d1 or sum(map(len, d1)) > MAX_NOTES:
        return None
    raw = _bytes(d1)
    size, at = _number(raw, 0)
    names, body = _Names(raw[at:at + size], d2), raw[at + size:]
    r = _Reader(names, body)
    out = {"kind": "file", "name": None, "words": "", "letters": [], "above": [], "constructors": [], "functions": [], "properties": [], "entries": [], "nested": []}
    if k == 3:                                                            # a piece of code handed over (lambda)
        out.update(kind="lambda", functions=[r.function(body)])
        return out
    if k == 1:
        one = dict(_fields(body))
        flags = one.get(1, 6)
        out.update(kind=KINDS[min(flags >> 6 & 7, 6)], name=names(one.get(3, 0)).replace("/", "."), letters=r.letters_of(_all(body, 5)),
                   words=SEEN[min(flags >> 1 & 7, 5)] + FORM[flags >> 4 & 3] + "".join(w for bit, w in ((9, "inner "), (10, "data "), (11, "external "), (12, "expect "), (13, "value "), (14, "fun ")) if flags >> bit & 1))
        out["above"] = [r.type(v) for v in _all(body, 6)] + [r.type(None, i) for v in _all(body, 2) for i in _many(v)]
        out["constructors"] = [r.parameters(_all(v, 2)) for v in _all(body, 8)]
        out["entries"] = [names(dict(_fields(v)).get(1, 0)) for v in _all(body, 13)]
        out["nested"] = [names(i) for v in _all(body, 7) for i in _many(v)]
        out["functions"], out["properties"] = [r.function(v) for v in _all(body, 9)], [r.property(v) for v in _all(body, 10)]
    else:
        out["functions"], out["properties"] = [r.function(v) for v in _all(body, 3)], [r.property(v) for v in _all(body, 4)]
        out["name"] = notes["xs"].replace("/", ".") if k == 5 and notes.get("xs") else None
    return out


def _short(kind: str) -> str:
    """kotlin.collections.List and kotlin.Int without the part everybody knows."""
    return kind.replace("kotlin.collections.", "").replace("kotlin.", "")


def _listed(rows: list) -> str:
    return ", ".join(("vararg " if p["vararg"] else "") + f"{p['name']}: {_short(p['type'])}" + " = ..." * p["default"] for p in rows)


def lines(now: str, one: dict) -> list:
    """The notes in the words of Kotlin. now: the present name (java_name)."""
    letters = f"<{', '.join(one['letters'])}>" if one["letters"] else ""
    if one["kind"] == "file":
        out = [f"// {now}: functions and properties outside of classes" + (f", part of {one['name']}" if one.get("name") else "") + (f"; made of {', '.join(p.replace('/', '.') for p in one['parts'])}" if one.get("parts") else "")]
    elif one["kind"] == "lambda":
        out = [f"// {now}: a piece of code that is handed over"]
    else:
        first = f"({_listed(one['constructors'][0])})" if one["constructors"] else ""
        above = [_short(x) for x in one["above"] if x != "kotlin.Any"]
        out = [f"// {now}" + ("" if now.replace("$", ".") == one["name"] else "  <- the present name is another one"), f"{one['words']}{one['kind']} {one['name']}{letters}{first}" + (f" : {', '.join(above)}" if above else "")]
        out += [f"    constructor({_listed(c)})" for c in one["constructors"][1:]] + ([f"    entries: {', '.join(one['entries'])}"] if one["entries"] else [])
    out += [f"    {p['seen']}{p['words']}{'var' if p['var'] else 'val'} " + (f"{_short(p['receiver'])}." if p["receiver"] else "") + f"{p['name']}: {_short(p['type'])}" for p in one["properties"]]
    for f in one["functions"]:
        if f["made"] == 3 and one["kind"] != "lambda":                    # written by the compiler: component1, copy
            continue
        own = f"<{', '.join(f['letters'])}> " if f["letters"] else ""
        out.append(f"    {f['seen']}{f['words']}fun {own}" + (f"{_short(f['receiver'])}." if f["receiver"] else "") + f"{f['name']}({_listed(f['parameters'])}): {_short(f['type'])}" + (f"    // as a method: {f['jvm']}" if f["jvm"] and f["jvm"] != f["name"] else ""))
    return out


def collect(pairs) -> dict:
    """{"classes": n, "renamed": [(present name, old name)], "lines": [...], "unread": n} from of_dex() or of_java() results."""
    from .dex import java_name
    out = {"classes": 0, "renamed": [], "lines": [], "unread": 0}
    for now, notes in pairs:
        out["classes"] += 1
        now = java_name(now)
        try:
            one = read(notes)
        except DAMAGE:
            one = None
        if one is None:
            out["unread"] += notes.get("k") != 3 or bool(notes.get("d1"))
            continue
        if one["kind"] not in ("file", "lambda") and now.replace("$", ".") != one["name"] and not one["words"].startswith("local"):
            out["renamed"].append((now, one["name"]))
        out["lines"] += [*lines(now, one), ""]
    return out
