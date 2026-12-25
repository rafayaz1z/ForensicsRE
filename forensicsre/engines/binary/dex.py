"""Android DEX reader: classes, methods and instructions of .dex files and of the classes*.dex in an .apk (re-17, G67). Nothing is run.

Analogy: a .dex file is one book made from many Java classes: one shared word list, one list of types, one list of methods, and the
chapters (the code) refer to them by number. The listing puts the words back. The steps are Dalvik instructions, not Java source.

Format: "Dalvik executable format" and "Dalvik bytecode" of the Android Open Source Project, versions 035 to 040. Damaged data gives
NotReadable or a line that says so. Not here: source, the manifest and the signature of an .apk.
"""
from __future__ import annotations

import io
import struct
import zipfile
import zlib
from hashlib import sha1

from .java import NotReadable, _escape, utf8, words

MAX_DEX = 128 << 20
MAX_TOTAL = 256 << 20
MAX_LINES = 3_000_000


def _table() -> dict:
    """{opcode: (name, format, kind of the number in it)}"""
    out, at = {}, 0

    def add(start: int, form: str, names: str, what: str = ""):
        for i, n in enumerate(names.split()):
            out[start + i] = (n, form, what)

    add(0x00, "10x", "nop")
    for i, n in enumerate(("move", "move-wide", "move-object")):
        out[1 + 3 * i], out[2 + 3 * i], out[3 + 3 * i] = (n, "12x", ""), (n + "/from16", "22x", ""), (n + "/16", "32x", "")
    add(0x0A, "11x", "move-result move-result-wide move-result-object move-exception")
    add(0x0E, "10x", "return-void")
    add(0x0F, "11x", "return return-wide return-object")
    add(0x12, "11n", "const/4")
    add(0x13, "21s", "const/16")
    add(0x14, "31i", "const")
    add(0x15, "21h", "const/high16")
    add(0x16, "21s", "const-wide/16")
    add(0x17, "31i", "const-wide/32")
    add(0x18, "51l", "const-wide")
    add(0x19, "21h", "const-wide/high16")
    add(0x1A, "21c", "const-string", "string")
    add(0x1B, "31c", "const-string/jumbo", "string")
    add(0x1C, "21c", "const-class", "type")
    add(0x1D, "11x", "monitor-enter monitor-exit")
    add(0x1F, "21c", "check-cast", "type")
    add(0x20, "22c", "instance-of", "type")
    add(0x21, "12x", "array-length")
    add(0x22, "21c", "new-instance", "type")
    add(0x23, "22c", "new-array", "type")
    add(0x24, "35c", "filled-new-array", "type")
    add(0x25, "3rc", "filled-new-array/range", "type")
    add(0x26, "31t", "fill-array-data")
    add(0x27, "11x", "throw")
    add(0x28, "10t", "goto")
    add(0x29, "20t", "goto/16")
    add(0x2A, "30t", "goto/32")
    add(0x2B, "31t", "packed-switch sparse-switch")
    add(0x2D, "23x", "cmpl-float cmpg-float cmpl-double cmpg-double cmp-long")
    add(0x32, "22t", "if-eq if-ne if-lt if-ge if-gt if-le")
    add(0x38, "21t", "if-eqz if-nez if-ltz if-gez if-gtz if-lez")
    kinds = ["", "-wide", "-object", "-boolean", "-byte", "-char", "-short"]
    for at, form, word, what in ((0x44, "23x", "aget", ""), (0x4B, "23x", "aput", ""), (0x52, "22c", "iget", "field"), (0x59, "22c", "iput", "field"),
                                 (0x60, "21c", "sget", "field"), (0x67, "21c", "sput", "field")):
        add(at, form, " ".join(word + k for k in kinds), what)
    calls = ["invoke-" + k for k in ("virtual", "super", "direct", "static", "interface")]
    add(0x6E, "35c", " ".join(calls), "method")
    add(0x74, "3rc", " ".join(c + "/range" for c in calls), "method")
    add(0x7B, "12x", "neg-int not-int neg-long not-long neg-float neg-double int-to-long int-to-float int-to-double long-to-int long-to-float "
                     "long-to-double float-to-int float-to-long float-to-double double-to-int double-to-long double-to-float int-to-byte int-to-char "
                     "int-to-short")
    math = [f"{n}-{t}" for t in ("int", "long") for n in "add sub mul div rem and or xor shl shr ushr".split()]
    math += [f"{n}-{t}" for t in ("float", "double") for n in "add sub mul div rem".split()]
    add(0x90, "23x", " ".join(math))
    add(0xB0, "12x", " ".join(m + "/2addr" for m in math))
    add(0xD0, "22s", "add-int/lit16 rsub-int mul-int/lit16 div-int/lit16 rem-int/lit16 and-int/lit16 or-int/lit16 xor-int/lit16")
    add(0xD8, "22b", " ".join(n + "-int/lit8" for n in "add rsub mul div rem and or xor shl shr ushr".split()))
    add(0xFA, "45cc", "invoke-polymorphic", "method")
    add(0xFB, "4rcc", "invoke-polymorphic/range", "method")
    add(0xFC, "35c", "invoke-custom", "call_site")
    add(0xFD, "3rc", "invoke-custom/range", "call_site")
    add(0xFE, "21c", "const-method-handle", "method_handle")
    add(0xFF, "21c", "const-method-type", "proto")
    return out


OPS = _table()


class Dex:
    def __init__(self, data: bytes):
        if data[:4] != b"dex\n" or data[7:8] != b"\0" or len(data) < 112:
            raise NotReadable("this is not a DEX file")
        self.data = self.rows = data                                       # rows: where the tables stand; another place in a compact DEX file (oatdex.py)
        self.version, self.ops = data[4:7].decode("ascii", "replace"), OPS
        try:
            head = struct.unpack_from("<20I", data, 32)
        except struct.error:
            raise NotReadable("the DEX file is cut short") from None
        self.size, _, endian = head[:3]
        if endian != 0x12345678:
            raise NotReadable("the DEX file has an unknown byte order")
        counts = head[6:18]                                                # strings, types, protos, fields, methods, classes: (number, place)
        self.tables = {}
        for i, (name, width) in enumerate((("string", 4), ("type", 4), ("proto", 12), ("field", 8), ("method", 8), ("class", 32))):
            count, place = counts[2 * i], counts[2 * i + 1]
            if count and place + count * width > len(data):
                raise NotReadable(f"the DEX file is cut short (table of {name})")
            self.tables[name] = count, place, width
        self.checks = {"adler32": zlib.adler32(data[12:self.size]) == struct.unpack_from("<I", data, 8)[0] if self.size <= len(data) else False,
                       "sha1": sha1(data[32:self.size], usedforsecurity=False).digest() == data[12:32] if self.size <= len(data) else False}
        self._strings = {}
        self.problems = []

    def _row(self, table: str, index: int, form: str) -> tuple:
        count, place, width = self.tables[table]
        if not 0 <= index < count:
            raise NotReadable(f"{table} {index} does not exist")
        return struct.unpack_from(form, self.rows, place + index * width)

    def leb(self, at: int, signed: bool = False) -> tuple:
        value = shift = 0
        while True:
            if at >= len(self.data) or shift > 35:
                raise NotReadable("a number is cut short")
            b = self.data[at]
            at += 1
            value |= (b & 127) << shift
            shift += 7
            if not b & 128:
                break
        return (value - (1 << shift) if signed and b & 64 else value), at

    # --- the shared lists
    def string(self, index: int) -> str:
        if index not in self._strings:
            at, = self._row("string", index, "<I")
            _, at = self.leb(at)
            end = self.data.find(b"\0", at)
            if end < 0:
                raise NotReadable("a text is cut short")
            try:
                self._strings[index] = utf8(self.data[at:end])
            except UnicodeError:                                            # damaged: the readable part stays, the rest is marked
                self._strings[index] = self.data[at:end].decode("utf-8", "replace")
        return self._strings[index]

    def type(self, index: int) -> str:
        return self.string(self._row("type", index, "<I")[0])

    def types(self, at: int) -> list:
        if not at:
            return []
        if at + 4 > len(self.data):
            raise NotReadable("a list of types is cut short")
        count, = struct.unpack_from("<I", self.data, at)
        if at + 4 + 2 * count > len(self.data):
            raise NotReadable("a list of types is cut short")
        return [self.type(i) for i in struct.unpack_from(f"<{count}H", self.data, at + 4)]

    def proto(self, index: int) -> str:
        _, result, params = self._row("proto", index, "<III")
        return f"({''.join(self.types(params))}){self.type(result)}"

    def field(self, index: int) -> tuple:
        owner, kind, name = self._row("field", index, "<HHI")
        return self.type(owner), self.string(name), self.type(kind)

    def method(self, index: int) -> tuple:
        owner, proto, name = self._row("method", index, "<HHI")
        return self.type(owner), self.string(name), self.proto(proto)

    def say(self, what: str, index: int) -> str:
        """A number of the code in words, the way dexdump writes it."""
        try:
            if what == "string":
                return f'"{_escape(self.string(index))}"'
            if what == "type":
                return self.type(index)
            if what == "proto":
                return self.proto(index)
            if what == "field":
                return "{}.{}:{}".format(*self.field(index))
            if what == "method":
                return "{}.{}:{}".format(*self.method(index))
            return f"{what}@{index:04x}"
        except (NotReadable, struct.error):
            return f"<{what} {index} could not be read>"

    # --- classes
    def classes(self):
        """Yields {"name", "flags", "above", "interfaces", "source", "fields": [(flags, name, type)], "methods": [...]}; a problem is a line of text."""
        for i in range(self.tables["class"][0]):
            try:
                kind, flags, above, faces, source, _, body, _ = self._row("class", i, "<8I")
                out = {"name": self.type(kind), "flags": flags, "above": None if above == 0xFFFFFFFF else self.type(above), "interfaces": self.types(faces),
                       "source": None if source == 0xFFFFFFFF else self.string(source), "fields": [], "methods": []}
                if body:
                    counts, at = [], body
                    for _ in range(4):
                        n, at = self.leb(at)
                        counts.append(n)
                    for part, count in enumerate(counts):
                        index = 0
                        for _ in range(count):
                            step, at = self.leb(at)
                            index += step
                            bits, at = self.leb(at)
                            if part < 2:
                                out["fields"].append((bits, *self.field(index)[1:]))
                            else:
                                code, at = self.leb(at)
                                out["methods"].append({"flags": bits, "name": self.method(index)[1], "type": self.method(index)[2], "code": code, "index": index})
                yield out
            except (NotReadable, struct.error) as exc:
                yield f"class {i} could not be read: {exc}"

    def code(self, at: int) -> dict:
        """{"registers", "in", "out", "units", "catches": [(start, end, type or None, goal)]}."""
        if at + 16 > len(self.data):
            raise NotReadable("the code is cut short")
        registers, ins, outs, tries, _debug, size = struct.unpack_from("<4HII", self.data, at)
        if at + 16 + 2 * size > len(self.data):
            raise NotReadable("the code is cut short")
        return self._code(registers, ins, outs, tries, at + 16, size, at + 16 + 2 * size + (2 if size & 1 and tries else 0))

    def _code(self, registers: int, ins: int, outs: int, tries: int, first: int, size: int, p: int) -> dict:
        if first + 2 * size > len(self.data):
            raise NotReadable("the code is cut short")
        units, catches = struct.unpack_from(f"<{size}H", self.data, first), []
        if p + 8 * tries > len(self.data):
            raise NotReadable("the list of try blocks is cut short")
        lists = p + 8 * tries
        for i in range(tries):
            start, count, place = struct.unpack_from("<IHH", self.data, p + 8 * i)
            number, q = self.leb(lists + place, True)
            for _ in range(min(abs(number), 1000)):
                kind, q = self.leb(q)
                goal, q = self.leb(q)
                catches.append((start, start + count, self.type(kind), goal))
            if number <= 0:
                goal, q = self.leb(q)
                catches.append((start, start + count, None, goal))
        return {"registers": registers, "in": ins, "out": outs, "units": units, "catches": catches}

    def instructions(self, units: tuple):
        """Yields (offset in units of 2 bytes, name, operands as text, jump target or None)."""
        at, end = 0, len(units)
        while at < end:
            u, start = units[at], at
            op, a = u & 255, u >> 8
            if op == 0 and a in (1, 2, 3):
                count = units[at + 1] if at + 1 < end else 0
                size = {1: 4 + 2 * count, 2: 2 + 4 * count, 3: 0}[a]
                if a == 3 and at + 3 < end:
                    size = 4 + (units[at + 1] * (units[at + 2] | units[at + 3] << 16) + 1) // 2
                if not 0 < size <= end - at:
                    raise NotReadable(f"a table at {at:04x} is cut short")
                yield start, {1: "packed-switch-data", 2: "sparse-switch-data", 3: "array-data"}[a], f"({size} units)", None
                at += size
                continue
            name, form, what = self.ops.get(op, (None, "", ""))
            if name is None:
                raise NotReadable(f"unknown instruction {op:02x} at {at:04x}")
            size = int(form[0])
            if at + size > end:
                raise NotReadable(f"the instruction at {at:04x} is cut short")
            b = units[at + 1] if size > 1 else 0
            wide = b | units[at + 2] << 16 if size > 2 else b
            s16, s32 = (b ^ 0x8000) - 0x8000, (wide ^ 0x80000000) - 0x80000000
            low, high, goal, text = a & 15, a >> 4, None, ""
            if form == "12x":
                text = f"v{low}, v{high}"
            elif form == "11n":
                n = (high ^ 8) - 8
                text = f"v{low}, #int {n} // #{n & 255 if n < 0 else n:x}"
            elif form == "11x":
                text = f"v{a}"
            elif form in ("10t", "20t", "30t"):
                goal = start + ((a ^ 128) - 128 if form == "10t" else s16 if form == "20t" else s32)
            elif form == "22x":
                text = f"v{a}, v{b}"
            elif form == "32x":
                text = f"v{b}, v{units[at + 2]}"
            elif form == "21t":
                goal, text = start + s16, f"v{a}, "
            elif form == "22t":
                goal, text = start + s16, f"v{low}, v{high}, "
            elif form == "21s":
                text = f"v{a}, #int {s16} // #{b:x}"
            elif form == "21h":
                text = f"v{a}, #int {s16 << 16} // #{b:x}" if op == 0x15 else f"v{a}, #long {s16 << 48} // #{b:x}"
            elif form == "31i":
                text = f"v{a}, #int {s32} // #{wide:08x}"
            elif form == "51l":
                value = sum(x << 16 * i for i, x in enumerate(units[at + 1:at + 5]))
                text = f"v{a}, #long {(value ^ 1 << 63) - (1 << 63)} // #{value:016x}"
            elif form in ("21c", "31c"):
                text = f"v{a}, {self.say(what, wide)} // {what}@{wide:0{4 if form == '21c' else 8}x}"
            elif form == "22c":
                text = f"v{low}, v{high}, {self.say(what, b)} // {what}@{b:04x}"
            elif form == "22s":
                text = f"v{low}, v{high}, #int {s16} // #{b:04x}"
            elif form == "22b":
                n = ((b >> 8) ^ 128) - 128
                text = f"v{a}, v{b & 255}, #int {n} // #{b >> 8:02x}"
            elif form == "23x":
                text = f"v{a}, v{b & 255}, v{b >> 8}"
            elif form == "31t":
                goal, text = start + s32, f"v{a}, "
            elif form in ("35c", "45cc"):
                last = units[at + 2]
                regs = [last & 15, last >> 4 & 15, last >> 8 & 15, last >> 12, low][:high]
                text = f"{{{', '.join(f'v{r}' for r in regs)}}}, {self.say(what, b)}" + (f", {self.say('proto', units[at + 3])}" if form == "45cc" else "") + \
                    (f" // {what}@{b:04x}" if what != "call_site" else "") + (f", proto@{units[at + 3]:04x}" if form == "45cc" else "")
            elif form in ("3rc", "4rcc"):
                first = units[at + 2]
                regs = ", ".join(f"v{r}" for r in range(first, first + a))
                text = f"{{{regs}}}, {self.say(what, b)}" + (f", {self.say('proto', units[at + 3])}" if form == "4rcc" else "") + \
                    (f" // {what}@{b:04x}" if what != "call_site" else "") + (f", proto@{units[at + 3]:04x}" if form == "4rcc" else "")
            elif form == "20bc":
                text = f"kind {a}, reference {b}"
            if goal is not None:
                text += f"{goal:0{8 if form in ('31t', '30t') else 4}x} // {'-' if goal < start else '+'}{abs(goal - start):0{8 if form in ('31t', '30t') else 4}x}" if goal >= 0 else \
                    "a place in front of the method"
            yield start, name, text, goal
            at += size


def java_name(kind: str) -> str:
    """Lcom/example/Main; is com.example.Main, [I is int[]."""
    depth = len(kind) - len(kind.lstrip("["))
    base = kind[depth:]
    base = base[1:-1].replace("/", ".") if base[:1] == "L" else {"B": "byte", "C": "char", "D": "double", "F": "float", "I": "int", "J": "long",
                                                                  "S": "short", "Z": "boolean", "V": "void"}.get(base, base or "?")
    return base + "[]" * depth


def declaration(m: dict) -> str:
    inside, _, result = m["type"][1:].partition(")")
    params, at = [], 0
    while at < len(inside):
        end = at
        while inside[end:end + 1] == "[":
            end += 1
        end = inside.find(";", end) + 1 if inside[end:end + 1] == "L" else end + 1
        if end <= at:
            break
        params.append(java_name(inside[at:end]))
        at = end
    return f"{words(m['flags'] & 0xFFFF)}{java_name(result)} {m['name']}({', '.join(params)})"


def listing(dex: Dex, counts: dict):
    """Yields the lines of all classes; counts gets classes, methods, instructions, not_decoded."""
    c = counts
    for key in ("classes", "methods", "with_code", "instructions", "not_decoded"):
        c.setdefault(key, 0)
    native = c.setdefault("native", [])
    for item in dex.classes():
        if type(item) is str:
            c["not_decoded"] += 1
            yield f"// {item}"
            continue
        c["classes"] += 1
        what = "interface" if item["flags"] & 0x200 else "class"
        above = f" extends {java_name(item['above'])}" if item["above"] and item["above"] != "Ljava/lang/Object;" else ""
        also = f" implements {', '.join(map(java_name, item['interfaces']))}" if item["interfaces"] else ""
        yield f"{words(item['flags'] & 0xFFFF, 'class')}{what} {java_name(item['name'])}{above}{also}" + (f"    // source file {item['source']}" if item["source"] else "")
        for flags, name, kind in item["fields"]:
            yield f"  {words(flags, 'field')}{java_name(kind)} {name}"
        for m in item["methods"]:
            c["methods"] += 1
            yield f"  {declaration(m)}"
            if m["flags"] & 0x100:
                native.append(f"{java_name(item['name'])}.{m['name']}")
                c.setdefault("native_parts", []).append((item["name"], m["name"], m["type"]))
            if not m["code"]:
                continue
            c["with_code"] += 1
            try:
                body = dex.code(m["code"])
                for at, name, text, _ in dex.instructions(body["units"]):
                    c["instructions"] += 1
                    yield f"    {at:04x}: {name}{' ' if text else ''}{text}"
                for start, end, kind, goal in body["catches"]:
                    yield f"    // try {start:04x} to {end:04x}, catch {java_name(kind) if kind else 'everything'} at {goal:04x}"
            except (NotReadable, struct.error) as exc:
                c["not_decoded"] += 1
                yield f"    // could not be decoded further: {exc}"
            if c["instructions"] > MAX_LINES:
                yield f"// the limit of {MAX_LINES} instructions was reached; the rest is not listed"
                c["limit"] = True
                return
        yield ""


def is_apk(data: bytes) -> bool:
    if data[:2] != b"PK":
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as box:
            return "classes.dex" in box.namelist()
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError):
        return False


def open_file(data: bytes) -> dict:
    """{"files": [(name, Dex)], "problems": [...]} of a .dex or .apk file."""
    if data[:4] == b"dex\n":
        return {"files": [("", Dex(data))], "problems": []}
    out, total = {"files": [], "problems": []}, 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as box:
            for info in box.infolist():
                if "/" in info.filename or not (info.filename.startswith("classes") and info.filename.endswith(".dex")):
                    continue
                total += info.file_size
                if info.file_size > MAX_DEX or total > MAX_TOTAL:
                    out["problems"].append(f"{info.filename}: not read (size limit)")
                    continue
                try:
                    with box.open(info) as handle:
                        out["files"].append((info.filename, Dex(handle.read(MAX_DEX + 1))))
                except Exception as exc:  # noqa: BLE001  a damaged archive can raise many kinds
                    out["problems"].append(f"{info.filename}: {exc or type(exc).__name__}")
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError) as exc:
        raise NotReadable(f"the .apk file could not be opened ({exc})") from None
    if not out["files"]:
        raise NotReadable("no DEX file could be read" + (f": {out['problems'][0]}" if out["problems"] else ""))
    return out
