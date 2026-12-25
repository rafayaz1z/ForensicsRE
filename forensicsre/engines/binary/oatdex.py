"""Android files made by the system from an app: .vdex (DEX files, with some instructions exchanged for faster ones), .odex of Android 5 and later (an ELF file with compiled code, called
OAT) and .odex of Android 4.4 and older (a DEX file with a header, called DEY). Read only, in memory; the instructions that were exchanged are put back where the file says how (G67).
Written from the format descriptions in the Android sources (art/runtime/vdex_file.h, quicken_info.h, oat.h, libdexfile/dex/compact_dex_file.h); nothing copied."""
import re
import struct
import zlib

from .dex import MAX_DEX, OPS, Dex, NotReadable

VOID = 0x73                                                                # return-void-no-barrier
# exchanged instruction: the one that stood there before
BACK = {0xE3: 0x52, 0xE4: 0x53, 0xE5: 0x54, 0xE6: 0x59, 0xE7: 0x5A, 0xE8: 0x5B, 0xE9: 0x6E, 0xEA: 0x74, 0xEB: 0x5C, 0xEC: 0x5D, 0xED: 0x5E, 0xEE: 0x5F,
        0xEF: 0x55, 0xF0: 0x56, 0xF1: 0x57, 0xF2: 0x58}
QUICK = OPS | {VOID: ("return-void-no-barrier", "10x", "")} | {
    q: (OPS[o][0].split("/")[0] + "-quick" + ("/range" if o == 0x74 else ""), OPS[o][1], "vtable" if o in (0x6E, 0x74) else "offset") for q, o in BACK.items()}
# the same for the older machine (Dalvik): these say which field or method, only written for another way to reach it
OLD_BACK = {0xE3: 0x52, 0xE4: 0x59, 0xE5: 0x60, 0xE6: 0x67, 0xE7: 0x54, 0xE8: 0x53, 0xE9: 0x5A, 0xEA: 0x61, 0xEB: 0x68, 0xF1: 0x0E, 0xFC: 0x5B, 0xFD: 0x62, 0xFE: 0x69}
OLD = {k: v for k, v in OPS.items() if k < 0xE3} | {
    0xEC: ("breakpoint", "10x", ""), 0xED: ("throw-verification-error", "20bc", ""), 0xEE: ("execute-inline", "35c", "inline"), 0xEF: ("execute-inline/range", "3rc", "inline"),
    0xF2: ("iget-quick", "22c", "offset"), 0xF3: ("iget-wide-quick", "22c", "offset"), 0xF4: ("iget-object-quick", "22c", "offset"), 0xF5: ("iput-quick", "22c", "offset"),
    0xF6: ("iput-wide-quick", "22c", "offset"), 0xF7: ("iput-object-quick", "22c", "offset"), 0xF8: ("invoke-virtual-quick", "35c", "vtable"),
    0xF9: ("invoke-virtual-quick/range", "3rc", "vtable"), 0xFA: ("invoke-super-quick", "35c", "vtable"), 0xFB: ("invoke-super-quick/range", "3rc", "vtable")}
KNOWN = {"006": "Android 8.0", "010": "Android 8.1", "019": "Android 9", "021": "Android 10 or 11", "027": "Android 12 or later"}
MAX_FILES = 200


class CompactDex(Dex):
    """The compact form of Android 9 to 11 ("cdex"): the tables stand in the file, texts and code in a part that several files share."""

    def __init__(self, whole: bytes, at: int):
        head = whole[at:at + 136]
        if head[:8] != b"cdex001\0" or len(head) < 136:
            raise NotReadable("this is not a compact DEX file of a known version")
        fields = struct.unpack_from("<20I", head, 32)
        size, below, begin = fields[0], fields[18], at + fields[19]
        if fields[2] != 0x12345678 or size < 136 or at + size > len(whole) or begin + below > len(whole):
            raise NotReadable("the compact DEX file is cut short")
        self.rows, self.data, self.size, self.version, self.ops = whole[at:at + size], whole[begin:begin + below], size, "compact 001", OPS
        self.tables = {}
        for i, (name, width) in enumerate((("string", 4), ("type", 4), ("proto", 12), ("field", 8), ("method", 8), ("class", 32))):
            count, place = fields[6 + 2 * i], fields[7 + 2 * i]
            if count and place + count * width > size:
                raise NotReadable(f"the compact DEX file is cut short (table of {name})")
            self.tables[name] = count, place, width
        self.odd = begin & 3
        bare = head[:8] + bytes(4) + head[12:104] + bytes(8) + head[112:]
        total = (zlib.adler32(bare) * 31 & 0xFFFFFFFF) ^ zlib.adler32(self.rows[136:])
        total = (total * 31 & 0xFFFFFFFF) ^ zlib.adler32(self.data)
        self.checks = {"checksum": total == struct.unpack_from("<I", head, 8)[0]}
        self._strings, self.problems = {}, []

    def body(self, at: int) -> tuple:
        """(registers, in, out, tries, place of the instructions, their number)."""
        if at < 0 or at + 4 > len(self.data):
            raise NotReadable("the code is cut short")
        fields, more = struct.unpack_from("<HH", self.data, at)
        size, p = more >> 5, at

        def step():
            nonlocal p
            p -= 2
            if p < 0:
                raise NotReadable("the code is cut short")
            return struct.unpack_from("<H", self.data, p)[0]
        if more & 16:
            size += step()
            size += step() << 16
        registers, ins, outs, tries = (fields >> s & 15 for s in (12, 8, 4, 0))
        registers += step() if more & 1 else 0
        ins += step() if more & 2 else 0
        outs += step() if more & 4 else 0
        tries += step() if more & 8 else 0
        return registers + ins, ins, outs, tries, at + 4, size

    def code(self, at: int) -> dict:
        registers, ins, outs, tries, first, size = self.body(at)
        end = first + 2 * size
        return self._code(registers, ins, outs, tries, first, size, end + (-(end + self.odd) & 3) if tries else end)


def _body(d: Dex, at: int) -> tuple:
    """(place of the instructions in d.data, their number)."""
    if isinstance(d, CompactDex):
        return d.body(at)[4:]
    if at + 16 > len(d.data):
        raise NotReadable("the code is cut short")
    return at + 16, struct.unpack_from("<I", d.data, at + 12)[0]


def bodies(d: Dex):
    """Yields (number of the method, place of its code) in the order of the classes."""
    for i in range(d.tables["class"][0]):
        at = d._row("class", i, "<8I")[6]
        if not at:
            continue
        counts = []
        for _ in range(4):
            n, at = d.leb(at)
            counts.append(n)
        for _ in range(2 * (counts[0] + counts[1])):
            _, at = d.leb(at)
        for count in counts[2:]:
            index = 0
            for _ in range(count):
                step, at = d.leb(at)
                _, at = d.leb(at)
                code, at = d.leb(at)
                index += step
                if code:
                    yield index, code


def _places(units: tuple, ops: dict):
    """Yields (place, instruction) and jumps over the tables between the instructions."""
    at, end = 0, len(units)
    while at < end:
        u = units[at]
        yield at, u & 255
        if u in (0x100, 0x200, 0x300):
            if at + 1 >= end or u == 0x300 and at + 3 >= end:
                raise NotReadable("a table in the code is cut short")
            n = units[at + 1]
            at += 4 + 2 * n if u == 0x100 else 2 + 4 * n if u == 0x200 else 4 + (n * (units[at + 2] | units[at + 3] << 16) + 1) // 2
        elif u & 255 in ops:
            at += int(ops[u & 255][1][0])
        else:
            raise NotReadable(f"unknown instruction {u & 255:02x}")


def _put_back(units: list, info) -> int:
    """Exchanges the fast instructions of one method; info: numbers in the order of the instructions, or (place, number) pairs. Returns how many."""
    done, pairs, new = 0, info is not None and info[0], []
    values = list(info[1]) if info is not None else []
    k, over = 0, -1

    def value(at: int) -> int:
        nonlocal k
        if k >= len(values) or pairs and values[k][0] != at:
            raise NotReadable("the list of exchanged instructions does not fit the code")
        k += 1
        return values[k - 1][1] if pairs else values[k - 1]
    for at, op in _places(units, QUICK):
        if at == over:                                                     # the second half of the instruction in front of it
            continue
        if op == VOID:
            new.append((at, 0x0E | units[at] & 0xFF00))
        elif op in BACK and info is not None:
            new += [(at, units[at] & 0xFF00 | BACK[op]), (at + 1, value(at))]
        elif op == 0 and values and (not pairs or k < len(values) and values[k][0] == at):
            register = value(at)
            if pairs or register != 0xFFFF:                                # a check-cast that was found needless; 0xFFFF: an ordinary nop, or a table
                new += [(at, 0x1F | (register & 255) << 8), (at + 1, value(at))]
                over = at + 1
        else:
            continue
        done += 1
    if k != len(values):
        raise NotReadable("the list of exchanged instructions does not fit the code")
    for at, v in new:
        if at >= len(units):
            raise NotReadable("the code is cut short")
        units[at] = v
    return done


def _leb(b: bytes, at: int) -> tuple:
    value = shift = 0
    while at < len(b) and shift < 35:
        value |= (b[at] & 127) << shift
        shift += 7
        at += 1
        if not b[at - 1] & 128:
            return value, at
    raise NotReadable("a number is cut short")


def _u32(b: bytes, at: int) -> int:
    if not 0 <= at <= len(b) - 4:
        raise NotReadable("a list is cut short")
    return struct.unpack_from("<I", b, at)[0]


class Lists:
    """The lists of exchanged instructions; every version of the file keeps them in another way."""

    def __init__(self, version: str, quick: bytes, number: int):
        self.version, self.quick, self.number, self.next = version, quick, number, 0

    def of(self, which: int, d: Dex, table: int):
        """Returns a function (method number, place of the code) -> list for _put_back, or None. It must be asked in the order of the methods."""
        q = self.quick
        if not q:
            return lambda method, code: None
        if self.version == "006":
            def ordered(method, code):
                size = _u32(q, self.next)
                at, end, out = self.next + 4, self.next + 4 + size, []
                self.next = end
                while at < end:
                    place, at = _leb(q, at)
                    value, at = _leb(q, at)
                    out.append((place, value & 0xFFFF))
                return (True, out) if out else None
            return ordered
        if self.version == "010":
            tail = len(q) - 4 * self.number
            at, end = _u32(q, tail + 4 * which), _u32(q, tail + 4 * which + 4) if which + 1 < self.number else tail
            rows = {_u32(q, p): _u32(q, p + 4) for p in range(at, end - 7, 8)}

            def by_code(method, code):
                if code not in rows:
                    return None
                p = rows[code]
                size = _u32(q, p)
                if p + 4 + size > len(q):
                    raise NotReadable("a list is cut short")
                return False, struct.unpack_from(f"<{size // 2}H", q, p + 4)
            return by_code
        least, rows, first = _u32(q, table), _u32(q, table + 4), table + 8

        def by_method(method, code):
            p = first + _u32(q, first + rows + method // 16 * 4)
            if p + 2 > len(q):
                raise NotReadable("a list is cut short")
            mask, bit = q[p] << 8 | q[p + 1], method % 16
            if not mask >> bit & 1:
                return None
            p, place = p + 2, least
            for _ in range(bin(mask & (2 << bit) - 1).count("1")):
                more, p = _leb(q, p)
                place = place + more & 0xFFFFFFFF                          # the steps may go backwards
            count, p = _leb(q, place - 1)
            if p + 2 * count > len(q):
                raise NotReadable("a list is cut short")
            return False, struct.unpack_from(f"<{count}H", q, p)
        return by_method


def _restored(whole: bytes, at: int, lists: Lists | None, which: int, table: int) -> tuple:
    """(Dex or CompactDex with the exchanged instructions put back, how many, methods where it was not possible)."""
    make = (lambda w: CompactDex(w, at)) if whole[at:at + 4] == b"cdex" else (lambda w: Dex(bytes(w[at:at + size])))
    size = _u32(whole, at + 32)
    d = make(whole)
    base = at if type(d) is Dex else at + struct.unpack_from("<I", whole, at + 108)[0]
    ask = lists.of(which, d, table) if lists else (lambda method, code: None)
    done, left, seen, new = 0, 0, set(), {}
    try:
        for method, code in bodies(d):
            info = ask(method, code)
            if code in seen:
                continue
            seen.add(code)
            try:
                first, count = _body(d, code)
                if first + 2 * count > len(d.data):
                    raise NotReadable("the code is cut short")
                if info is None and not re.search(rb"[\x73\xe3-\xf2]", d.data[first:first + 2 * count]):
                    continue
                units = list(struct.unpack_from(f"<{count}H", d.data, first))
                n = _put_back(units, info)
                if n:
                    new[first], done = units, done + n
                if info is None and any(op in BACK for _, op in _places(units, QUICK)):
                    left += 1
            except NotReadable:
                left += 1
    except (NotReadable, struct.error):
        left += 1
    if new:
        whole = bytearray(whole)
        for first, units in new.items():
            struct.pack_into(f"<{len(units)}H", whole, base + first, *units)
        d = make(bytes(whole))
    if left:
        d.ops = QUICK
    return d, done, left


def read_vdex(data: bytes) -> dict:
    """{"kind", "version", "system", "files": [(name, Dex)], "restored", "left", "sums", "problems", "facts"}."""
    if data[:4] != b"vdex" or len(data) < 28:
        raise NotReadable("this is not a .vdex file")
    version = data[4:7].decode("latin-1")
    out = {"kind": "vdex", "version": version, "system": KNOWN.get(version, "not known to this tool"), "files": [], "restored": 0, "left": 0, "sums": [], "problems": [], "facts": []}
    number, begin, size, quick, tables = 0, 0, 0, b"", False
    if version in ("006", "010"):
        number, size, deps, fast = struct.unpack_from("<4I", data, 8)
        begin = 24 + 4 * number
        first = 24
        quick = data[begin + size + deps:begin + size + deps + fast]
        whole = begin + size + deps + fast
    elif version in ("019", "021"):
        section, number, deps = struct.unpack_from("<3I", data, 8)
        first = 20 if version == "019" else 28
        texts = sum(struct.unpack_from("<2I", data, 20)) if version == "021" else 0
        begin, fast, whole = first + 4 * number, 0, first + 4 * number + deps + texts
        if section == 0x323030:                                            # "002"
            size, shared, fast = struct.unpack_from("<3I", data, begin) if begin + 12 <= len(data) else (0, 0, 0)
            begin, tables = begin + 12, True
            quick = data[begin + size + shared + deps:begin + size + shared + deps + fast]
            whole += 12 + size + shared + fast
        elif section != 0x303030:
            out["problems"].append("the part with the DEX files has a version this tool does not know")
        if texts:
            near = data[whole - texts:whole].decode("utf-8", "replace")
            out["facts"].append("Made for these system files (their check numbers) and this way of loading: " + near[:600])
    elif version >= "027" and version.isdigit():
        kinds, = struct.unpack_from("<I", data, 8)
        parts = {k: (o, s) for k, o, s in (struct.unpack_from("<3I", data, 12 + 12 * i) for i in range(min(kinds, 8)) if 24 + 12 * i <= len(data))}
        first, n = parts.get(0, (0, 0))
        number, (begin, size) = n // 4, parts.get(1, (0, 0))
        whole = max([12] + [o + s for o, s in parts.values()])
        if version not in KNOWN:
            out["problems"].append(f"version {version} is newer than the one this tool was checked with")
    else:
        raise NotReadable(f"the .vdex file has version {version!r}, which this tool does not know")
    if whole > len(data):
        out["problems"].append("the file is cut short, or damaged")
    if number > MAX_FILES:
        raise NotReadable(f"the .vdex file says it holds {number} DEX files, more than this tool reads")
    if first + 4 * number <= len(data):
        out["sums"] = list(struct.unpack_from(f"<{number}I", data, first))
    lists, at = Lists(version, quick, number), begin
    for i in range(number if size else 0):
        name = "classes.dex" if i == 0 else f"classes{i + 1}.dex"
        try:
            table = _u32(data, at) if tables else 0
            at += 4 * tables
            if data[at:at + 4] not in (b"dex\n", b"cdex"):
                raise NotReadable("no DEX file stands where one should be")
            one = _u32(data, at + 32)
            if one > MAX_DEX:
                raise NotReadable("size limit")
            d, done, left = _restored(data, at, lists, i, table)
            out["files"].append((name, d))
            out["restored"], out["left"] = out["restored"] + done, out["left"] + left
            at += one + (-one & 3)
        except (NotReadable, struct.error) as exc:
            out["problems"].append(f"{name}: {exc}")
            break
    return out


# --- .odex of Android 5 and later
def _oat_place(data: bytes) -> int:
    if data[:4] != b"\x7fELF":
        return -1
    m = re.compile(rb"oat\n\d\d\d\0").search(data, 0, 1 << 20)
    return m.start() if m and not m.start() & 3 else -1


def is_oat(data: bytes) -> bool:
    return _oat_place(data) >= 0


def _entry(data: bytes, at: int):
    """(place of the app file, its check number, place behind them) or None."""
    if at < 0 or at + 8 > len(data):
        return None
    size, = struct.unpack_from("<I", data, at)
    if not 3 <= size <= 4096 or at + 8 + size > len(data):
        return None
    name = data[at + 4:at + 4 + size]
    if not re.fullmatch(rb"[\x21-\x7e][\x20-\x7e]*", name) or not re.search(rb"\.(?:jar|apk|dex|zip)\b|/", name):
        return None
    return name.decode("ascii"), struct.unpack_from("<I", data, at + 4 + size)[0], at + 8 + size


def read_oat(data: bytes) -> dict:
    """Like read_vdex; DEX files stand in the file itself up to Android 7."""
    top = _oat_place(data)
    if top < 0:
        raise NotReadable("this is not an .odex file")
    version, count = data[top + 4:top + 7].decode("ascii"), _u32(data, top + 20)
    out = {"kind": "oat", "version": version, "system": "Android 5 or later", "files": [], "restored": 0, "left": 0, "sums": [], "problems": [], "facts": [], "apps": []}
    behind = None
    for at in range(top + 28, top + 104, 4):
        size = _u32(data, at)
        block = data[at + 4:at + 4 + size] if 4 <= size <= 1 << 20 else b""
        words = block[:-1].split(b"\0") if block[-1:] == b"\0" else []
        if len(words) >= 2 and len(words) % 2 == 0 and all(re.fullmatch(rb"[a-z0-9-]{3,60}", w) for w in words[::2]):
            behind = at + 4 + size
            for k, v in zip(words[::2], words[1::2]):
                if v:
                    out["facts"].append(f"{k.decode()}: {v.decode('utf-8', 'replace')[:600]}")
            break
    found = next((e for e in (_entry(data, top + _u32(data, top + 24)), _entry(data, behind) if behind else None) if e), None)
    while found and len(out["apps"]) < min(count, MAX_FILES):
        name, total, at = found
        out["apps"].append((name, total))
        out["sums"].append(total)
        place = top + _u32(data, at) if at + 4 <= len(data) else 0
        if data[place:place + 4] == b"dex\n" and place > top:
            try:
                if _u32(data, place + 32) > MAX_DEX:
                    raise NotReadable("size limit")
                d, done, left = _restored(data, place, None, 0, 0)
                out["files"].append((name, d))
                out["restored"], out["left"] = out["restored"] + done, out["left"] + left
            except (NotReadable, struct.error) as exc:
                out["problems"].append(f"{name}: {exc}")
        found = next((e for e in (_entry(data, p) for p in range(at, min(at + (1 << 18), len(data)))) if e), None) if len(out["apps"]) < count else None
    if len(out["apps"]) < count:
        out["problems"].append(f"the file speaks of {count} DEX files; only {len(out['apps'])} of their entries could be read")
    return out


# --- .odex of Android 4.4 and older
def read_dey(data: bytes) -> dict:
    if data[:4] != b"dey\n" or len(data) < 40:
        raise NotReadable("this is not an .odex file")
    at, size, deps, more, opt, last = struct.unpack_from("<6I", data, 8)
    out = {"kind": "dey", "version": data[4:7].decode("latin-1"), "system": "Android 4.4 or older", "files": [], "restored": 0, "left": 0, "sums": [], "problems": [], "facts": []}
    if at + size > len(data):
        raise NotReadable("the .odex file is cut short")
    d = Dex(data[at:at + size])
    whole, touched = bytearray(d.data), False
    for method, code in bodies(d):
        try:
            first, count = _body(d, code)
            units = list(struct.unpack_from(f"<{count}H", d.data, first))
            left = False
            for p, op in _places(units, OLD_ALL):
                if op in OLD_BACK:
                    units[p] = units[p] & 0xFF00 | OLD_BACK[op]
                elif op == 0xF0:                                           # the start of an object of the class Object; the upper half still shows which form it was
                    units[p] = units[p] & 0xFF00 | (0x70 if units[p] >> 8 == 0x10 else 0x76)
                else:
                    left |= op >= 0xE3
                    continue
                out["restored"], touched = out["restored"] + 1, True
            out["left"] += left
            struct.pack_into(f"<{count}H", whole, first, *units)
        except (NotReadable, struct.error):
            out["left"] += 1
    if touched:
        d = Dex(bytes(whole))
    d.ops = OLD
    out["files"].append(("classes.dex", d))
    if deps + more <= len(data) and more >= 16:
        built, number = struct.unpack_from("<II", data, deps + 8)
        p, names = deps + 16, []
        for _ in range(min(number, MAX_FILES)):
            if p + 4 > deps + more:
                break
            n = _u32(data, p)
            names.append(data[p + 4:p + 4 + n].split(b"\0")[0].decode("utf-8", "replace")[:200])
            p += 4 + n + 20
        out["facts"] += [f"Made by build {built} of the virtual machine", *([f"Made for these system files: {', '.join(names)}"] if names else [])]
        if opt + last <= len(data) and zlib.adler32(data[deps:opt + last]) != struct.unpack_from("<I", data, 36)[0]:
            out["problems"].append("the check number of the lists behind the DEX file does not fit")
    return out


OLD_ALL = OLD | {k: (OPS[v][0], OPS[v][1], "") for k, v in OLD_BACK.items()} | {0xF0: ("invoke-object-init/range", "3rc", "")}


def is_one(data: bytes) -> bool:
    return data[:4] in (b"vdex", b"dey\n") or is_oat(data)


def read(data: bytes) -> dict:
    try:
        return (read_vdex if data[:4] == b"vdex" else read_dey if data[:4] == b"dey\n" else read_oat)(data)
    except struct.error:
        raise NotReadable("the file is cut short") from None


def about(got: dict) -> tuple:
    """(lines for the finding, what was not checked)."""
    kind = {"vdex": f"vdex {got['version']} ({got['system']})", "oat": f"OAT {got['version']}, the compiled form of an app ({got['system']})",
            "dey": f"optimized DEX {got['version']} ({got['system']})"}[got["kind"]]
    lines = [f"Made by the Android system from an app: {kind}"]
    if got.get("apps"):
        lines += ["App files it was made from, with their check numbers:"] + [f"  - {name}, {total:08x}" for name, total in got["apps"][:20]]
    elif got["sums"]:
        lines.append("Check numbers of the DEX files it was made from: " + ", ".join(f"{x:08x}" for x in got["sums"][:20]))
    lines += got["facts"][:20]
    if got["restored"]:
        lines.append(f"Instructions the system had exchanged for faster ones, put back: {got['restored']}")
    not_checked = ["whether the app file it was made from is the one on the device: compare the check numbers"]
    if got["left"]:
        not_checked.append(f"{got['left']} methods still hold instructions of the system (\"-quick\"): the file does not say which field or method they mean")
    if not got["files"]:
        not_checked.append("the code of the app: it is not in this file; look for " + ("the .vdex file of the same name, or the .apk file" if got["kind"] == "oat" else "the .apk or .jar file"))
    return lines, not_checked + got["problems"][:5]
