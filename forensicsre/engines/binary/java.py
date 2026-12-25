"""Java .class and .jar reader: constants, fields, methods and bytecode (plan Stage 1b, re-14). Own code, nothing is run.

Analogy: a .class file starts with a numbered word list (the constant pool); everything after it only says "word 17".
This reads the list and puts the words back. The steps are bytecode, not Java source.

Format: Java Virtual Machine Specification, chapters 4 and 6. Damaged data gives NotReadable; nothing is guessed.
"""
from __future__ import annotations

import io
import struct
import zipfile

MAX_CLASSES = 20_000
MAX_ENTRY = 16 << 20
MAX_TOTAL = 256 << 20


class NotReadable(ValueError):
    """This is not a Java class, or it is damaged."""


_PLAIN = ("nop aconst_null iconst_m1 iconst_0 iconst_1 iconst_2 iconst_3 iconst_4 iconst_5 lconst_0 lconst_1 fconst_0 fconst_1 fconst_2 dconst_0 "
          "dconst_1 bipush sipush ldc ldc_w ldc2_w iload lload fload dload aload iload_0 iload_1 iload_2 iload_3 lload_0 lload_1 lload_2 lload_3 "
          "fload_0 fload_1 fload_2 fload_3 dload_0 dload_1 dload_2 dload_3 aload_0 aload_1 aload_2 aload_3 iaload laload faload daload aaload "
          "baload caload saload istore lstore fstore dstore astore istore_0 istore_1 istore_2 istore_3 lstore_0 lstore_1 lstore_2 lstore_3 "
          "fstore_0 fstore_1 fstore_2 fstore_3 dstore_0 dstore_1 dstore_2 dstore_3 astore_0 astore_1 astore_2 astore_3 iastore lastore fastore "
          "dastore aastore bastore castore sastore pop pop2 dup dup_x1 dup_x2 dup2 dup2_x1 dup2_x2 swap iadd ladd fadd dadd isub lsub fsub dsub "
          "imul lmul fmul dmul idiv ldiv fdiv ddiv irem lrem frem drem ineg lneg fneg dneg ishl lshl ishr lshr iushr lushr iand land ior lor "
          "ixor lxor iinc i2l i2f i2d l2i l2f l2d f2i f2l f2d d2i d2l d2f i2b i2c i2s lcmp fcmpl fcmpg dcmpl dcmpg ifeq ifne iflt ifge ifgt "
          "ifle if_icmpeq if_icmpne if_icmplt if_icmpge if_icmpgt if_icmple if_acmpeq if_acmpne goto jsr ret tableswitch lookupswitch ireturn "
          "lreturn freturn dreturn areturn return getstatic putstatic getfield putfield invokevirtual invokespecial invokestatic "
          "invokeinterface invokedynamic new newarray anewarray arraylength athrow checkcast instanceof monitorenter monitorexit wide "
          "multianewarray ifnull ifnonnull goto_w jsr_w").split()
OPS = dict(enumerate(_PLAIN))
ARRAYS = {4: "boolean", 5: "char", 6: "float", 7: "double", 8: "byte", 9: "short", 10: "int", 11: "long"}
_KINDS = {"B": "byte", "C": "char", "D": "double", "F": "float", "I": "int", "J": "long", "S": "short", "Z": "boolean", "V": "void"}
_FLAGS = ((1, "public"), (2, "private"), (4, "protected"), (0x400, "abstract"), (8, "static"), (0x10, "final"), (0x20, "synchronized"),
          (0x40, "volatile"), (0x80, "transient"), (0x100, "native"), (0x800, "strictfp"))


def utf8(raw: bytes) -> str:
    """Modified UTF-8: zero is two bytes, and characters above U+FFFF are two surrogates."""
    return raw.replace(b"\xc0\x80", b"\0").decode("utf-8", "surrogatepass").encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")


def kind(text: str, at: int = 0) -> tuple:
    """A type descriptor as Java writes it, and where it ends: [I is int[]."""
    depth = 0
    while text[at:at + 1] == "[":
        depth, at = depth + 1, at + 1
    if text[at:at + 1] == "L":
        end = text.find(";", at)
        if end < 0:
            raise NotReadable("a type is cut short")
        name, at = text[at + 1:end].replace("/", "."), end + 1
    elif text[at:at + 1] in _KINDS and text[at:at + 1]:
        name, at = _KINDS[text[at]], at + 1
    else:
        raise NotReadable("a type is not known")
    return name + "[]" * depth, at


def signature(text: str) -> tuple:
    """(types of the parameters, type of the result) of a method."""
    if text[:1] != "(":
        raise NotReadable("a method type does not start with a bracket")
    at, params = 1, []
    while text[at:at + 1] != ")":
        name, at = kind(text, at)
        params.append(name)
    return params, kind(text, at + 1)[0]


class JavaClass:
    def __init__(self, data: bytes):
        if data[:4] != b"\xca\xfe\xba\xbe" or len(data) < 24:
            raise NotReadable("this is not a Java class")
        self.data, self.at = data, 4
        try:
            self._read()
        except (struct.error, IndexError, UnicodeDecodeError, TypeError, KeyError) as exc:
            raise NotReadable(f"the class is damaged ({type(exc).__name__})") from None

    def _u(self, size: int) -> int:
        if self.at + size > len(self.data):
            raise NotReadable("the class is cut short")
        value = int.from_bytes(self.data[self.at:self.at + size], "big")
        self.at += size
        return value

    def _read(self):
        self.minor, self.major = self._u(2), self._u(2)
        count, self.pool = self._u(2), {}
        if self.major < 45 or count == 0:                    # fat Mach-O programs begin with the same four bytes
            raise NotReadable("this is not a Java class")
        i = 1
        while i < count:
            tag = self._u(1)
            if tag == 1:
                size = self._u(2)
                value = utf8(self.data[self.at:self.at + size])
                self.at += size
            elif tag in (3, 4):
                value = struct.unpack(">i" if tag == 3 else ">f", self._u(4).to_bytes(4, "big"))[0]
            elif tag in (5, 6):
                value = struct.unpack(">q" if tag == 5 else ">d", self._u(8).to_bytes(8, "big"))[0]
            elif tag in (7, 8, 16, 19, 20):
                value = self._u(2)
            elif tag in (9, 10, 11, 12, 17, 18):
                value = (self._u(2), self._u(2))
            elif tag == 15:
                value = (self._u(1), self._u(2))
            else:
                raise NotReadable(f"constant kind {tag} is not known")
            self.pool[i] = (tag, value)
            i += 2 if tag in (5, 6) else 1
        self.flags = self._u(2)
        self.name = self.class_name(self._u(2))
        above = self._u(2)
        self.above = self.class_name(above) if above else None
        self.interfaces = [self.class_name(self._u(2)) for _ in range(self._u(2))]
        self.fields = [self._member() for _ in range(self._u(2))]
        self.methods = [self._member() for _ in range(self._u(2))]
        self.attributes = self._attributes()
        self.bootstrap = []
        raw = self.attributes.get("BootstrapMethods")
        if raw:
            words = struct.unpack(f">{len(raw) // 2}H", raw[:len(raw) & ~1])
            p = 1
            for _ in range(words[0]):
                n = words[p + 1]
                self.bootstrap.append((words[p], list(words[p + 2:p + 2 + n])))
                p += 2 + n

    def _attributes(self) -> dict:
        out = {}
        for _ in range(self._u(2)):
            name, size = self.text(self._u(2)), self._u(4)
            if self.at + size > len(self.data):
                raise NotReadable("the class is cut short")
            out[name] = self.data[self.at:self.at + size]
            self.at += size
        return out

    def _member(self) -> dict:
        flags, name, kind_ = self._u(2), self.text(self._u(2)), self.text(self._u(2))
        return {"flags": flags, "name": name, "type": kind_, "attributes": self._attributes()}

    # --- constants ---
    def text(self, index: int) -> str:
        tag, value = self.pool.get(index, (0, None))
        if tag != 1:
            raise NotReadable("a name is not a text")
        return value

    def class_name(self, index: int) -> str:
        tag, value = self.pool.get(index, (0, None))
        if tag not in (7, 19, 20):
            raise NotReadable("a class name is missing")
        return self.text(value)

    def pair(self, index: int) -> tuple:
        tag, value = self.pool.get(index, (0, None))
        if tag != 12:
            raise NotReadable("a name and type are missing")
        a, b = value
        return self.text(a), self.text(b)

    def reference(self, index: int) -> tuple:
        """(class, name, type) of a field or method."""
        tag, value = self.pool.get(index, (0, None))
        if tag not in (9, 10, 11):
            raise NotReadable("a field or method is missing")
        owner, pair = value
        return self.class_name(owner), *self.pair(pair)

    def show(self, index: int) -> str:
        """A constant in words, the way javap writes it."""
        tag, value = self.pool[index]
        if tag == 1:
            return value
        if tag in (3, 4, 5, 6):
            return f"{'int' if tag == 3 else 'float' if tag == 4 else 'long' if tag == 5 else 'double'} {value}"
        if tag == 7:
            return f"class {self.text(value)}"
        if tag == 8:
            return f"String {_escape(self.text(value))}"
        if tag in (9, 10, 11):
            owner, name, type_ = self.reference(index)
            return f"{ {9: 'Field', 10: 'Method', 11: 'InterfaceMethod'}[tag]} {owner}.{name}:{type_}"
        if tag in (17, 18):
            return f"{'InvokeDynamic' if tag == 18 else 'Dynamic'} #{value[0]}:{':'.join(self.pair(value[1]))}"
        if tag == 12:
            return ":".join(self.pair(index))
        if tag == 15:
            return f"MethodHandle {value[0]}: {self.show(value[1])}"
        if tag == 16:
            return f"MethodType {self.text(value)}"
        return self.text(value)

    # --- code ---
    def code(self, method: dict) -> dict | None:
        raw = method["attributes"].get("Code")
        if raw is None:
            return None
        try:
            stack, local, size = struct.unpack_from(">HHI", raw)
            if 8 + size + 4 > len(raw):
                raise NotReadable("the code is cut short")
            at = 8 + size
            (count,) = struct.unpack_from(">H", raw, at)
            table = [struct.unpack_from(">HHHH", raw, at + 2 + 8 * i) for i in range(count)]
            names = {}
            at += 2 + 8 * count
            (count,) = struct.unpack_from(">H", raw, at)
            at += 2
            for _ in range(count):
                name, length = struct.unpack_from(">HI", raw, at)
                if self.text(name) == "LocalVariableTable":
                    (n,) = struct.unpack_from(">H", raw, at + 6)
                    for i in range(n):
                        start, span, word, type_, slot = struct.unpack_from(">5H", raw, at + 8 + 10 * i)
                        names.setdefault(slot, []).append((start, start + span, self.text(word), self.text(type_)))
                at += 6 + length
        except (struct.error, KeyError) as exc:
            raise NotReadable(f"the code is damaged ({type(exc).__name__})") from None
        return {"stack": stack, "locals": local, "code": raw[8:8 + size], "catches": table, "names": names}

    @staticmethod
    def instructions(code: bytes):
        """Yields (offset, name, operands). Jumps are given as their target offset."""
        at, end = 0, len(code)
        while at < end:
            start, op = at, code[at]
            name = OPS.get(op)
            if name is None:
                raise NotReadable(f"unknown instruction at {start}")
            at += 1
            try:
                if op in (0x10, 0x12, 0xBC) or 0x15 <= op <= 0x19 or 0x36 <= op <= 0x3A or op == 0xA9:
                    value = struct.unpack_from(">b" if op == 0x10 else ">B", code, at)
                    at += 1
                elif op == 0x11:
                    value, at = struct.unpack_from(">h", code, at), at + 2
                elif op in (0x13, 0x14, 0xBB, 0xBD, 0xC0, 0xC1) or 0xB2 <= op <= 0xB8:
                    value, at = struct.unpack_from(">H", code, at), at + 2
                elif op in (0xB9, 0xBA):
                    value, at = struct.unpack_from(">HB", code, at)[:2 if op == 0xB9 else 1], at + 4
                elif op == 0x84:
                    value, at = struct.unpack_from(">Bb", code, at), at + 2
                elif 0x99 <= op <= 0xA8 or op in (0xC6, 0xC7):
                    value, at = (start + struct.unpack_from(">h", code, at)[0],), at + 2
                elif op in (0xC8, 0xC9):
                    value, at = (start + struct.unpack_from(">i", code, at)[0],), at + 4
                elif op == 0xC5:
                    value, at = struct.unpack_from(">HB", code, at), at + 3
                elif op == 0xC4:
                    inner = OPS.get(code[at], "?")
                    if not (0x15 <= code[at] <= 0x19 or 0x36 <= code[at] <= 0x3A or code[at] in (0x84, 0xA9)):
                        raise NotReadable(f"unknown wide instruction at {start}")
                    value = struct.unpack_from(">Hh" if code[at] == 0x84 else ">H", code, at + 1)
                    name, at = inner + "_w", at + (5 if code[at] == 0x84 else 3)
                elif op in (0xAA, 0xAB):
                    at = (at + 3) & ~3
                    default, low = struct.unpack_from(">ii", code, at)
                    if op == 0xAA:
                        (high,) = struct.unpack_from(">i", code, at + 8)
                        count = high - low + 1
                        if not 0 <= count <= (end - at) // 4:
                            raise NotReadable(f"the switch at {start} is damaged")
                        pairs = [(low + i, start + t) for i, t in enumerate(struct.unpack_from(f">{count}i", code, at + 12))]
                        at += 12 + 4 * count
                    else:
                        if not 0 <= low <= (end - at) // 8:
                            raise NotReadable(f"the switch at {start} is damaged")
                        words = struct.unpack_from(f">{2 * low}i", code, at + 8)
                        pairs = [(words[2 * i], start + words[2 * i + 1]) for i in range(low)]
                        at += 8 + 8 * low
                    value = (pairs, start + default)
                else:
                    value = ()
            except struct.error:
                raise NotReadable(f"the instruction at {start} is cut short") from None
            yield start, name, value


def _escape(text: str) -> str:
    return "".join({"\n": "\\n", "\r": "\\r", "\t": "\\t", "\\": "\\\\", '"': '\\"'}.get(c, c if c.isprintable() else "".join(
        f"\\u{int.from_bytes(c.encode('utf-16-be', 'surrogatepass')[k:k + 2], 'big'):04x}" for k in range(0, len(c.encode("utf-16-be", "surrogatepass")), 2)))
        for c in text)


def field_line(f: dict) -> str:
    try:
        shown = kind(f["type"])[0]
    except NotReadable as exc:
        shown = f"/* {exc} */"
    return f"{words(f['flags'], 'field')}{shown} {f['name']}"


def words(flags: int, where: str = "method") -> str:
    """public static final ... (some bits mean other things for a class or a field)."""
    skip = {"class": {0x20, 0x40, 0x80, 0x100}, "field": {0x20, 0x100}, "method": {0x40, 0x80}}[where]
    return "".join(w + " " for bit, w in _FLAGS if flags & bit and bit not in skip)


def declaration(c: JavaClass, m: dict, names: list | None = None) -> str:
    params, result = signature(m["type"])
    shown = ", ".join(f"{p} {names[i]}" if names else p for i, p in enumerate(params))
    if m["name"] == "<clinit>":
        return "static {}"
    if m["name"] == "<init>":
        return f"{words(m['flags'])}{c.name.replace('/', '.')}({shown})"
    return f"{words(m['flags'])}{result} {m['name']}({shown})"


def operand(c: JavaClass, name: str, value: tuple) -> str:
    """The operands as javap writes them."""
    if name in ("tableswitch", "lookupswitch"):
        return "{ " + "".join(f"{k}: {t}; " for k, t in value[0]) + f"default: {value[1]} }}"
    if not value:
        return ""
    if name == "newarray":
        return ARRAYS.get(value[0], f"kind {value[0]}")
    if name.startswith(("ldc", "get", "put", "invoke", "new", "anewarray", "checkcast", "instanceof", "multianewarray")):
        try:
            text = c.show(value[0])
        except (KeyError, TypeError, NotReadable, IndexError):
            text = "this constant could not be read"
        return f"#{value[0]}" + "".join(f", {v}" for v in value[1:]) + f"    // {text}"
    return ", ".join(map(str, value))


def listing(c: JavaClass):
    """Yields the lines for one class."""
    what = "interface" if c.flags & 0x200 else "class"
    above = f" extends {c.above.replace('/', '.')}" if c.above and c.above != "java/lang/Object" else ""
    also = f" {'extends' if what == 'interface' else 'implements'} {', '.join(i.replace('/', '.') for i in c.interfaces)}" if c.interfaces else ""
    yield f"{words(c.flags, 'class')}{what} {c.name.replace('/', '.')}{above}{also}    // version {c.major}.{c.minor}"
    for f in c.fields:
        yield f"  {field_line(f)}"
    for m in c.methods:
        try:
            yield f"  {declaration(c, m)}"
        except NotReadable as exc:
            yield f"  {m['name']}    // {exc}"
        try:
            body = c.code(m)
            if body is None:
                continue
            for at, name, value in c.instructions(body["code"]):
                shown = operand(c, name, value)
                yield f"    {at}: {name}{' ' if shown else ''}{shown}"
            for start, end, goal, caught in body["catches"]:
                yield f"    // try {start} to {end}, catch {c.class_name(caught).replace('/', '.') if caught else 'everything'} at {goal}"
        except NotReadable as exc:
            yield f"    // could not be decoded further: {exc}"
    yield ""


def open_file(data: bytes) -> dict:
    """{"classes": [(name in the archive, JavaClass)], "problems": [...], "manifest": text} of a .class or .jar file."""
    if data[:4] == b"\xca\xfe\xba\xbe":
        return {"classes": [("", JavaClass(data))], "problems": [], "manifest": ""}
    if data[:2] != b"PK":
        raise NotReadable("this is neither a Java class nor a .jar file")
    out, total = {"classes": [], "problems": [], "manifest": ""}, 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as box:
            for info in box.infolist():
                wanted = info.filename.endswith(".class")
                if not wanted and info.filename != "META-INF/MANIFEST.MF":
                    continue
                total += info.file_size
                if info.file_size > MAX_ENTRY or total > MAX_TOTAL or len(out["classes"]) >= MAX_CLASSES:
                    out["problems"].append(f"{info.filename}: not read (size or number limit)")
                    if total > MAX_TOTAL or len(out["classes"]) >= MAX_CLASSES:
                        break
                    continue
                try:
                    with box.open(info) as handle:
                        raw = handle.read(MAX_ENTRY + 1)
                    if wanted:
                        out["classes"].append((info.filename, JavaClass(raw)))
                    else:
                        out["manifest"] = raw[:4000].decode("utf-8", "replace")
                except (NotReadable, zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError, EOFError, ValueError) as exc:
                    out["problems"].append(f"{info.filename}: {exc}")
                except Exception as exc:  # noqa: BLE001  zlib.error and the like
                    out["problems"].append(f"{info.filename}: {type(exc).__name__}")
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError) as exc:
        raise NotReadable(f"the .jar file could not be opened ({exc})") from None
    if not out["classes"] and not out["problems"]:
        raise NotReadable("there is no Java class in this ZIP file")
    return out
