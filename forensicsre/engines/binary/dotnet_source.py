"""C#-like source from the IL of a .NET program (gap G55, re-13). Own code, nothing is run.

Analogy: IL is a recipe in single hand movements ("take the egg, take the bowl, break"). This puts the movements back
into sentences ("break the egg into the bowl") and the jumps back into "if" and "while".

How: the instructions are walked once with a stack of expressions instead of values; what leaves the stack becomes a
statement. Jumps become if, else, while, do; a jump that fits none of these stays a goto, which is still correct.
It is rebuilt text, not the original source: comments and most local names are not in the file. A method with something
this reader does not know is not rebuilt, with the reason; it is never guessed.

Lambdas, iterators, async methods and inner functions are put back into the method they come from (dotnet_undo.py); where their
shape is not known, the helper classes of the compiler are shown as they are stored, with the reason.
"""
from __future__ import annotations

import re
import struct
import time
from collections import Counter
from functools import lru_cache

from . import dotnet_attrs, dotnet_declare
from . import dotnet_undo as undo
from .dotnet import NotReadable, Program, _Blob
from .dotnet_undo import CLOSURE, UNPIN, Unfit

METHOD_SECONDS = 1.0      # for the jumps of one method
TIME_LIMIT = 40.0         # for one program
SHORT = {"System.String": "string", "System.Object": "object", "System.Int32": "int", "System.Boolean": "bool", "System.Char": "char",
         "System.Byte": "byte", "System.Int64": "long", "System.Double": "double", "System.Single": "float", "System.UInt32": "uint",
         "System.UInt64": "ulong", "System.Int16": "short", "System.UInt16": "ushort", "System.SByte": "sbyte", "System.Decimal": "decimal"}
BINARY = {"add": ("+", 7), "sub": ("-", 7), "mul": ("*", 8), "div": ("/", 8), "rem": ("%", 8), "and": ("&", 4), "or": ("|", 2), "xor": ("^", 3),
          "shl": ("<<", 6), "shr": (">>", 6)}
COMPARE = {"beq": "==", "bne.un": "!=", "bge": ">=", "bgt": ">", "ble": "<=", "blt": "<", "ceq": "==", "cgt": ">", "clt": "<"}
FLIP = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}
OPERATORS = {"op_Equality": "==", "op_Inequality": "!=", "op_Addition": "+", "op_Subtraction": "-", "op_Multiply": "*", "op_Division": "/",
             "op_LessThan": "<", "op_GreaterThan": ">", "op_LessThanOrEqual": "<=", "op_GreaterThanOrEqual": ">="}
LEVEL = {"==": 5, "!=": 5, "<": 5, ">": 5, "<=": 5, ">=": 5, "+": 7, "-": 7, "*": 8, "/": 8}
CONV = {"i1": "sbyte", "i2": "short", "i4": "int", "i8": "long", "u1": "byte", "u2": "ushort", "u4": "uint", "u8": "ulong", "r4": "float",
        "r8": "double", "i": "nint", "u": "nuint"}
WHOLE = {"int", "long", "uint", "ulong", "short", "ushort", "byte", "sbyte", "char", "bool"}
KEYWORDS = set("abstract as base bool break byte case catch char checked class const continue decimal default delegate do double else enum event "
               "explicit extern false finally fixed float for foreach goto if implicit in int interface internal is lock long namespace new null "
               "object operator out override params private protected public readonly ref return sbyte sealed short sizeof stackalloc static "
               "string struct switch this throw true try typeof uint ulong unchecked unsafe ushort using virtual void volatile while".split())


def _nested(text: str) -> str:
    """List`1/Enumerator<int> is List<int>.Enumerator: the arguments go to the part that takes them."""
    out, at = "", 0
    for m in re.finditer(r"[\w.]+(?:`\d+)?(?:/[\w`]+)+<", text):
        if m.start() < at:
            continue
        depth, end = 1, m.end()
        while end < len(text) and depth:
            depth += (text[end] == "<") - (text[end] == ">")
            end += 1
        args, parts = _split_top(text[m.end():end - 1], ","), []
        for part in m[0][:-1].split("/"):
            name, _, count = part.partition("`")
            take, args = args[:int(count or 0)], args[int(count or 0):]
            parts.append(name + (f"<{', '.join(_nested(a) for a in take)}>" if take else ""))
        out += text[at:m.start()] + ".".join(parts)
        at = end
    return out + text[at:]


@lru_cache(1 << 15)
def type_name(text: str) -> str:
    if "/" in text:
        text = _nested(text)
    text = re.sub(r"`\d+", "", text).replace("/", ".")
    if " *(" in text:
        text = _pointers(text)
    return re.sub(r"[\w.]+", lambda m: SHORT.get(m[0], m[0]), text)


def _addresses(lines) -> bool:
    """Does the text of a method take an address (&x) or name the type of a pointer to a function?"""
    return any(re.search(r"delegate\*|(?<![&\w])&[A-Za-z_(@]", re.sub(r'"(?:[^"\\]|\\.)*"', '""', x)) for x in lines or () if "&" in x or "delegate*" in x)


def _pointers(text: str) -> str:
    """method unmanaged cdecl int32 *(void*)  is written  delegate* unmanaged[Cdecl]<void*, int32>  in C# (reva-final-02)."""
    while (i := text.rfind("method ")) >= 0 and (k := text.find(" *(", i)) > 0:
        end, depth = k + 2, 0
        while end < len(text):
            depth += (text[end] == "(") - (text[end] == ")")
            end += 1
            if depth == 0:
                break
        back, inner = text[i + 7:k], text[k + 3:end - 1]
        way = re.match(r"unmanaged (?:(cdecl|stdcall|thiscall|fastcall) )?", back)
        back = back[way.end():] if way else back
        kinds = [x for x in _top(inner) if x] + [back]
        kinds = [f"ref {x[:-1]}" if x.endswith("&") else x for x in kinds]
        text = f"{text[:i]}delegate*{f' unmanaged[{way[1].capitalize()}]' if way and way[1] else ' unmanaged' if way else ''}<{', '.join(kinds)}>{text[end:]}"
    return text


def _top(text: str) -> list:
    """a, b<c, d>, e  -> the parts between the commas that stand in no brackets."""
    out, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        depth += (ch in "<([") - (ch in ">)]")
        if ch == "," and depth == 0:
            out.append(text[start:i].strip())
            start = i + 1
    return [*out, text[start:].strip()]


def ident(name: str) -> str:
    return "@" + name if name in KEYWORDS else name


class E:
    """An expression: text, type, how strongly it binds (9: no brackets needed), and whether it is a constant."""
    __slots__ = ("text", "type", "level", "fixed", "value", "part")

    def __init__(self, text, type_="?", level=9, fixed=False, value=None, part=None):
        self.text, self.type, self.level, self.fixed, self.value = text, type_, level, fixed, value
        self.part = part                                        # what it was made of, where a later step asks: ("*", a, b), ("conv", a), ("data", field), ("method", class, name)

    def at(self, level):
        return self.text if self.level >= level else f"({self.text})"


OWN_EQUAL = {"string", "System.Type", "System.Delegate", "System.MulticastDelegate", "System.Version", "System.Uri", "System.Reflection.MethodInfo",
             "System.Reflection.MethodBase", "System.Reflection.FieldInfo", "System.Reflection.PropertyInfo", "System.Reflection.ConstructorInfo",
             "System.Reflection.MemberInfo", "System.Reflection.Assembly", "System.Reflection.Module", "System.Reflection.EventInfo", "System.Reflection.ParameterInfo"}


class _Values:
    """Names of the value types of the program that is being written (reva-final-02: also those met while a method is read)."""
    def __init__(self):
        self.program, self.count, self.names, self.numbers = None, -1, set(), None

    def __contains__(self, name):
        if self.program is None:
            return False
        if self.count != len(self.program.value_types):
            self.count = len(self.program.value_types)
            self.names = {type_name(n) for n in self.program.value_types} | {type_name(t["name"]) for t in self.program.types if t["kind"] in ("enum", "struct")}
        return name in self.names

    def start(self, program):
        self.program, self.count, self.numbers = program, -1, None
        self.compared = {type_name(t["name"]).split("<")[0] for t in program.types if t["kind"] != "struct" and any(m["name"] == "op_Equality" for m in t["methods"])}

    def under(self, name) -> str | None:
        """The number type of an enum of this program: ulong for enum Flags : ulong."""
        if self.program is None or name in WHOLE or name not in self:
            return None
        if self.numbers is None:
            self.numbers = {}
            for k, owner in self.program.field_owner.items():
                if self.program._string(self.program._row(0x04, k)[1]) == "value__":
                    self.numbers[type_name(self.program._type_name(0x02, owner))] = type_name(self.program._member(0x04, k).split(" ")[0])
        return self.numbers.get(name)

    def own_equal(self, name) -> bool:
        """reva-final-02: a class with an operator == of its own: a comparison of the two addresses must not call it."""
        return self.program is not None and (name.split("<")[0] in self.compared or name in OWN_EQUAL)


_ENUMS = _Values()


def _as(e: E, wanted: str) -> str:
    """A constant written for its place: 1 as true for a bool, 65 as 'A' for a char, 7 as (Level)7 for an enum."""
    if isinstance(e.value, int) and not isinstance(e.value, bool) and e.value != 0 and wanted in _ENUMS and e.text.lstrip("-").rstrip("LUu").isdigit():
        top = {"int": 1 << 31, "uint": 1 << 32, "long": 1 << 63, "short": 1 << 15, "sbyte": 128, "byte": 256, "ushort": 65536}.get(_ENUMS.under(wanted), 1 << 64)
        return f"({wanted}){e.text}" if 0 < e.value < top else f"unchecked(({wanted})({e.text}))"
    if e.value is None and (e.type in _ENUMS and wanted in WHOLE - {"bool"} or wanted in _ENUMS and e.type in WHOLE - {"bool"}):
        return f"({wanted}){e.at(8.5)}"                                   # reva-final-02: an enum and its number are the same for the machine, not for C#
    if wanted.startswith("delegate*") and e.type != wanted:
        return "null" if e.value == 0 and type(e.value) is int or e.text == "null" else f"&{e.text}" if e.part and e.part[0] == "method" else f"({wanted}){e.at(8.5)}"
    if wanted in ("void*", "nint", "nuint") and e.part and e.part[0] == "method" and e.part[3]:
        return f"({wanted})({e.part[3]})&{e.text}"
    if wanted.endswith("*") and e.text.startswith("ref "):
        return f"{'' if wanted == 'void*' else f'({wanted})'}System.Runtime.CompilerServices.Unsafe.AsPointer({e.text})"
    if wanted.endswith("*") and e.type != wanted and "(" not in wanted:
        return "null" if e.value == 0 and isinstance(e.value, int) or e.text == "null" else f"({wanted}){e.at(8.5)}"
    if e.value is not None and isinstance(e.value, int):
        if wanted == "bool" and e.value in (0, 1):
            return "true" if e.value else "false"
        if wanted == "char" and 0 <= e.value < 0x10000:
            return f"'{chr(e.value)}'" if 32 <= e.value < 127 and e.value not in (39, 92) else f"'\\u{e.value:04x}'"
    if type(e.value) is int and (e.type, wanted) in (("ulong", "long"), ("uint", "int")) and e.text.endswith(("UL", "u")):
        return _number(e.value, wanted).text
    if e.value is not None and isinstance(e.value, int) and e.value < 0 and wanted in ("uint", "ulong"):
        return str(e.value & (0xFFFFFFFF if wanted == "uint" else 0xFFFFFFFFFFFFFFFF))
    if e.value is None and "bool" not in (e.type, wanted) and e.type in WHOLE and wanted in WHOLE and e.type != wanted and (
            wanted not in ("int", "long", "ulong") or e.type in ("uint", "ulong", "long")):
        inner = e.text.startswith(f"({e.type})") and e.level == 8.5 and SIZES.get(wanted, 9) <= SIZES[e.type]      # (uint)(byte)x keeps both, (byte)(int)x does not
        return f"({wanted}){e.text[len(e.type) + 2:]}" if inner else f"({wanted}){e.at(8.5)}"
    if e.type == "bool" and wanted in WHOLE - {"bool"}:
        return f"({e.text} ? 1 : 0)" if wanted in ("int", "long", "uint", "ulong") else f"({wanted})({e.text} ? 1 : 0)"
    if wanted == "bool" and e.type in WHOLE - {"bool"}:
        return f"{e.at(6)} != 0"
    return e.text


def _not(c: E) -> E:
    if c.value and isinstance(c.value, tuple):
        left, op, right, safe = c.value
        if safe or op in ("==", "!="):
            return _compare(left, FLIP[op], right)
    if c.text.startswith("!") and c.level == 8.5:
        return E(c.text[1:], "bool")
    return E("!" + c.at(8.5), "bool", 8.5)


SIGNED = {"int", "short", "sbyte"}


def _number(v: int, kind: str) -> E:
    """A constant with the type it has at this place: -1 as uint is 4294967295u (reva-final-02)."""
    bits = 64 if kind in ("long", "ulong") else 32
    v &= (1 << bits) - 1
    if kind in ("int", "long") and v >> (bits - 1):
        v -= 1 << bits
    return E(str(v) + {"long": "L", "uint": "u", "ulong": "UL"}.get(kind, ""), kind, 9 if v >= 0 else 8.5, True, v)


LOOSE = re.compile(r"\((?:sbyte|byte|short|ushort|char|int|uint|long|ulong|nint|nuint)\)| [+*-] |(?<![\w)\]])-[^\d]|\+\+|--")


def _outside(text: str) -> str:
    """The text without its strings and without what stands in checked(...) and unchecked(...)."""
    text, out, i = re.sub(r'"(?:[^"\\]|\\.)*"', '""', text), [], 0
    for m in re.finditer(r"\b(?:un)?checked\(", text):
        if m.start() < i:
            continue
        out.append(text[i:m.start()])
        i, depth = m.end(), 1
        while i < len(text) and depth:
            depth += (text[i] == "(") - (text[i] == ")")
            i += 1
    return "".join([*out, text[i:]])


def _free(e: E) -> E:
    """An operand of checked(...): C# would check every step inside it as well, the machine only the last one (reva-final-02)."""
    inner = e
    while inner.part and inner.part[0] == "conv" and (inner.part[1].type in ("byte", "ushort", "char", "uint") and inner.type in ("long", "ulong")
                                                      or inner.part[1].type in ("int", "short", "sbyte") and inner.type == "long"):
        inner = inner.part[1]                                             # made wider: nothing can be lost there
    return E(f"unchecked({e.text})", e.type, 9, e.fixed, e.value) if e.value is None and LOOSE.search(_outside(inner.text)) else e


def _kept(e: E) -> E:
    """A constant in a step that always ends in an overflow: C# refuses it unless the number comes from somewhere."""
    return E(f"new {e.type}[] {{ {e.text} }}[0]", e.type, 9)


def _enum_number(e: E) -> E:
    """The number of an enum of this program, for the steps C# does not do with an enum."""
    kind = _ENUMS.under(e.type)
    return e if not kind else E(e.text, "int", e.level, e.fixed, e.value) if type(e.value) is int else E(f"({kind}){e.at(8.5)}", kind, 8.5)


def _worked_out(word: str, base: str, a: E, b: E) -> E | None:
    """The result of a step with two constants; C# would refuse some of them as they stand."""
    if not (type(a.value) is type(b.value) is int and {a.type, b.type} <= {"int", "uint", "long", "ulong"}):
        return None
    wide, free = bool({a.type} & {"long", "ulong"} or word not in ("shl", "shr") and b.type in ("long", "ulong")), base.endswith(".un")
    kind = ("ulong" if wide else "uint") if free else "long" if wide else "int"
    x, y = _number(a.value, kind).value, _number(b.value, kind).value
    if word in ("div", "rem"):
        if y == 0 or not free and y == -1:
            return None
        q = abs(x) // abs(y) * (1 if (x < 0) == (y < 0) else -1)
        v = q if word == "div" else x - q * y
    elif word in ("shl", "shr"):
        v = x << (b.value & (63 if wide else 31)) if word == "shl" else x >> (b.value & (63 if wide else 31))
    else:
        v = {"add": x + y, "sub": x - y, "mul": x * y, "and": x & y, "or": x | y, "xor": x ^ y}[word]
    out = _number(v, kind)
    if ".ovf" in base and out.value != v:
        return None
    return out if free or not {a.type, b.type} & {"uint", "ulong"} or word in ("shl", "shr", "div", "rem") else _number(v, "ulong" if wide else "uint")


def _signs(a: E, b: E, signed) -> tuple:
    """Both numbers of a step the way the machine takes them (reva-final-02). The machine knows 32 and 64 bits, and the instruction says with or without
    sign; C# looks at the types: int with uint would be worked out as long, long with ulong is refused. signed None: the step is the same for both."""
    if a.type != b.type and a.value is None and b.value is None and (_ENUMS.under(a.type) or _ENUMS.under(b.type)):
        a, b = _enum_number(a), _enum_number(b)
    under = _ENUMS.under(a.type) or _ENUMS.under(b.type)
    if signed is not None and under and signed == (under in ("uint", "ulong", "byte", "ushort")):      # (long)flags < 0: the enum itself has no sign
        a, b = _enum_number(a), _enum_number(b)
    if not {a.type, b.type} <= WHOLE:
        return a, b
    wide = {a.type, b.type} & {"long", "ulong"}
    if signed is False:                                                   # -1 without its sign is the biggest number there is
        below = any(type(x.value) is int and x.value < 0 for x in (a, b))
        a, b = (_number(x.value, "ulong" if wide else "uint") if below and type(x.value) is int else x for x in (a, b))
    with_sign, without = ("long", "ulong") if wide else ("int", "uint")
    if signed is None and not (without in (a.type, b.type) and {a.type, b.type} & (SIGNED | {"long"})) or signed and without not in (a.type, b.type):
        return a, b
    target = with_sign if signed else without

    def one(x):
        return x if x.value is not None or x.type == target or x.type in ("char", "byte", "ushort", "bool") else E(f"({target}){x.at(8.5)}", target, 8.5)
    return one(a), one(b)


def _compare(a: E, op: str, b: E) -> E:
    if a.type != b.type and a.value is None and b.value is None and all(x.type in WHOLE or x.type in _ENUMS for x in (a, b)):
        a, b = _enum_number(a), _enum_number(b)                           # reva-final-02: C# does not compare an enum with a number that is worked out
    if op in ("==", "!=") and a.type == "bool" and b.value in (0, 1) and isinstance(b.value, int):
        return a if (b.value == 1) == (op == "==") else _not(a)
    if b.text == "null" and op in ("==", "!=") and a.level == 5 and " as " in a.text:
        e = E(a.text.replace(" as ", " is ", 1), "bool", 5)
        return e if op == "!=" else E(f"!({e.text})", "bool", 8.5)
    if op in ("==", "!=") and a.value is None and b.value is None and _ENUMS.own_equal(a.type) and a.type != "string":
        if b.text == "null":
            e = E(f"{a.at(5.1)} is null", "bool", 5)
            return e if op == "==" else E(f"!({e.text})", "bool", 8.5)
        if b.type == a.type:
            return E(f"(object){a.at(8.5)} {op} {b.at(5.1)}", "bool", 5, value=(a, op, b, False))
    if (a.type == "bool") != (b.type == "bool") and {a.type, b.type} <= WHOLE and not any(type(x.value) is int for x in (a, b)):
        a, b = (E(_as(x, "int"), "int", 9) if x.type == "bool" else x for x in (a, b))
    left = _as(a, b.type) if a.value is not None and not isinstance(a.value, tuple) else a.text
    right = _as(b, a.type) if b.value is not None and not isinstance(b.value, tuple) else b.text
    left = left if a.level > 5 or left != a.text else f"({left})"
    right = right if b.level > 5 or right != b.text else f"({right})"
    return E(f"{left} {op} {right}", "bool", 5, value=(a, op, b, (a.type in WHOLE or a.value is not None) and (b.type in WHOLE or b.value is not None)))


def _truth(e: E) -> E:
    """A value type in a test is an enum, never null: the test is against 0 (found with ILSpy, re-18)."""
    if e.type == "bool":
        return e
    if e.type in _ENUMS:
        return _compare(e, "!=", E("0", "int", fixed=True, value=0))
    if e.level == 5 and " as " in e.text:
        return _compare(e, "!=", E("null", "null", fixed=True))
    if e.type in WHOLE or isinstance(e.value, int):
        return _compare(e, "!=", E("0", "int", fixed=True, value=0))
    return _compare(e, "!=", E("null", "null", fixed=True))


def _split_top(text: str, sep: str) -> list:
    out, depth, start, past = [], 0, 0, 0
    for i, ch in enumerate(text):
        if sep == " " and i == start:
            past = undo.pointer_end(text, i)
        if i < past:
            continue
        depth += (ch in "<([") - (ch in ">)]")
        if ch == sep and depth == 0:
            out.append(text[start:i])
            start = i + 1
    return [p.strip() for p in [*out, text[start:]] if p.strip()]


SIZES = {"sbyte": 1, "byte": 1, "bool": 1, "short": 2, "ushort": 2, "char": 2, "int": 4, "uint": 4, "float": 4, "long": 8, "ulong": 8, "double": 8}


def _index(e: E) -> E:
    """(long)i is i again where only the address counts; not where a negative number would change."""
    while e.part and e.part[0] == "conv":
        inner = e.part[1]
        if inner.type not in (("int", "long", "short", "sbyte", "ushort", "byte", "char", "nint") if e.type in ("nint", "long") else ("uint", "ushort", "byte", "char")):
            break
        e = inner
    return e


def _move(p: E, by: E, op: str) -> E:
    """A pointer and a number of bytes: p + i when the bytes are i times the size of one element."""
    kind, by = p.type[:-1], _index(by)
    size = SIZES.get(kind)
    if isinstance(by.value, int) and by.value == 0:
        return p
    if isinstance(by.value, int) and size and by.value % size == 0:
        n = by.value // size
        return E(f"{p.at(7)} {op if n > 0 else '-' if op == '+' else '+'} {abs(n)}", p.type, 7)
    if by.part and by.part[0] == "*":
        _, one, times = by.part
        if isinstance(times.value, int) and times.value == size or times.text == f"sizeof({kind})":
            return E(f"{p.at(7)} {op} {_index(one).at(7.1)}", p.type, 7)
    if size == 1 or by.text == f"sizeof({kind})":
        return E(f"{p.at(7)} {op} {by.at(7.1) if size == 1 else 1}", p.type, 7)
    return E(f"({p.type})((byte*){p.at(8.5)} {op} {by.at(7.1)})", p.type, 8.5)


def _type_args(text: str) -> list:
    """The type arguments of a class and of the classes around it, in their order."""
    out, depth, start = [], 0, 0
    for i, c in enumerate(text):
        if c == "<":
            depth, start = depth + 1, start if depth else i + 1
        elif c == ">":
            depth -= 1
            if depth == 0 and i + 1 < len(text) and (text[i + 1].isalnum() or text[i + 1] == "_"):
                continue                                                # <Name>b__0 is part of a name
            if depth == 0:
                out += _split_top(text[start:i], ",")
    return out


def generics(program: Program, owner: tuple, count: int | None = None) -> str:
    """<T, U> of a class or a method, as it is written behind the name."""
    names = [program.generics[owner, n] for n in range(64) if (owner, n) in program.generics] if count != 0 else []
    names = names[-count:] if count else names
    return f"<{', '.join(names)}>" if names else ""


class _Method:
    def __init__(self, program: Program, item: dict, parent=None, state=None, level: int = 2):
        self.p, self.item, self.out, self.stack, self.temps = program, item, [], [], 0
        self.level, self.more, self.undo = level, level > 0, level > 1       # more: pointers, filters, references; undo: also the helper classes of the compiler
        self.parent, self.state = parent, state                             # state: the helper class when this is its MoveNext
        self.root = parent.root if parent else self
        self.helpers = undo.helpers(program, type_name) if self.undo else {}
        if not parent:
            self.wide, self.mixed = {}, {}                # reva-final-02: places of the stack where two types meet
            self.number, self.renamed, self.given, self.own, self.inlined, self.functions = 0, {}, set(), set(), set(), {}
        self.base = self.root.number * 100                                  # names V_, tmp and stack of inner parts must differ from the outer ones
        self.pinned, self.refs, self.pins, self.same, self.extra = set(), set(), {}, {}, []
        self.kinds_of_temps = {}
        self.filters, self.make_async, self.unsafe, self.plain_part, self.starter = 0, False, False, False, None
        self.locals, self.names = [], [ident(n) if re.fullmatch(r"\w+", n) else f"arg{i + 1}" for i, n in enumerate(item["params"])]
        self.kinds = [type_name(k) for k in item["kinds"]]
        self.owner = type_name(program._type_name(0x02, item["owner"][0]))
        self.saved, self.joined = {}, {}

    # --- names ---
    def pointer_to(self, value: int, base: str) -> str:
        """The type of &Method, as C# needs it in front when the address goes into a void*; "" where it is not known."""
        if base != "ldftn" or value >> 24 != 0x06:
            return ""
        blob, where = self.p._heap_item("#Blob", self.p._row(0x06, value & 0xFFFFFF)[4]), (0x06, value & 0xFFFFFF)
        if not blob or blob[0] & 0x3F:                                        # an own object, or type parameters
            return ""
        kind = type_name(self.p.pointer_type(blob))
        lines = " ".join(x for x in dotnet_attrs.reader(self.p).lines(where) if "UnmanagedCallersOnly" in x)
        if lines:
            ways = re.findall(r"CallConv(Cdecl|Stdcall|Thiscall|Fastcall)\b", lines)
            kind = kind.replace("delegate*", f"delegate* unmanaged[{ways[0]}]" if ways else "delegate* unmanaged", 1)
        return kind

    def member(self, value: int) -> dict:
        table, index = value >> 24, value & 0xFFFFFF
        shown = self.p._member(table, index)
        spec = table == 0x2B
        if spec:
            (table, index), _ = self.p._row(0x2B, index)
        blob = self.p._heap_item("#Blob", self.p._row(table, index)[2 if table in (0x0A, 0x04) else 4])
        head, _, tail = shown.partition("::")
        parts = _split_top(head, " ")
        name = tail
        params = []
        if blob[:1] != b"\x06":
            cut = tail.index("(", 1 if tail.startswith("(") else 0)
            name, params = tail[:cut], _split_top(tail[cut + 1:-1], ",")
        return {"returns": type_name(parts[0]), "owner": type_name(" ".join(parts[1:])), "name": type_name(name) if spec else name,
                "params": [type_name(x) for x in params], "this": bool(blob and blob[0] & 0x20), "field": blob[:1] == b"\x06"}

    def filled(self, value: int) -> dict:
        """member(), with the real types in the place of !0 and !!0 (the first type argument of the class and of the method)."""
        m = self.member(value)
        if value >> 24 == 0x2B and (mine := self.p._row(0x2B, value & 0xFFFFFF)[0])[0] == 0x06:                # reva-final-02: T of a method of this program
            own = {name: n for (owner, n), name in self.p.generics.items() if owner == mine}
            for word in own:
                find = re.compile(rf"(?<![\w.]){re.escape(word)}(?![\w.])")
                m["returns"], m["params"] = find.sub(f"!!{own[word]}", m["returns"]), [find.sub(f"!!{own[word]}", x) for x in m["params"]]
        if "!" in m["returns"] + "".join(m["params"]):
            given = {"!!": _type_args(m["name"][m["name"].rindex(">", 0, -1) + 1 if m["name"][0] == "<" else 0:]) if value >> 24 == 0x2B else [], "!": _type_args(m["owner"])}

            def put(t):
                return re.sub(r"(!!?)(\d+)", lambda k: given[k[1]][int(k[2])] if int(k[2]) < len(given[k[1]]) else k[0], t)
            m["returns"], m["params"] = put(m["returns"]), [put(x) for x in m["params"]]
        return m

    def read_locals(self):
        pos = self.p._offset(self.item["rva"])
        if self.p._unpack("<B", pos)[0] & 3 != 3:
            return
        token = self.p._unpack("<HHII", pos)[3]
        self.here()
        if token >> 24 == 0x11:
            r = _Blob(self.p._heap_item("#Blob", self.p._row(0x11, token & 0xFFFFFF)[0]))
            if r.byte() == 7:
                for n in range(min(r.number(), 65535)):
                    if r.data[r.pos:r.pos + 1] == b"\x45":
                        self.pinned.add(n)
                    kind = type_name(self.p._type(r))
                    if kind.endswith("&") and self.more:
                        kind = kind[:-1]
                        self.refs.add(n)
                    self.locals.append(kind)
        if len(self.locals) > 99 and self.parent:
            raise Unfit("an inner method with very many variables")

    def here(self):
        """T means the T of this class and this method again."""
        self.p.owner_type, self.p.owner_method = (0x02, self.item["owner"][0]), (0x06, self.item["owner"][1])

    def local(self, n: int) -> E:
        return self.same.get(n) or E(f"V_{self.base + n}", self.locals[n] if n < len(self.locals) else "?")

    # --- the helper classes of the compiler (dotnet_undo.py) ---
    def is_closure(self, kind: str) -> bool:
        return self.undo and "<" in kind and self.helpers.get(undo.bare(kind), {}).get("kind") == "closure"

    def captured(self, kind: str, name: str, type_: str) -> E:
        """A field of a helper class as what it stands for: a variable of the method, this, or the next helper class."""
        info = self.helpers[kind]
        if name.endswith("__this") and name.startswith("<>"):
            return E("this", type_, fixed=True)
        if self.is_closure(type_):
            return E(CLOSURE, type_, fixed=True)
        params = set(self.root.item["params"])
        if info["kind"] == "state":
            word = {"<>1__state": undo.STATE, "<>2__current": undo.CURRENT, "<>t__builder": undo.BUILDER, "<>v__promiseOfValueOrEnd": undo.PROMISE,
                    "<>w__disposeMode": undo.DISPOSE}.get(name)
            if word:
                return E(word, type_)
            if re.fullmatch(r"\w+", name):
                return E(ident(name), type_)                              # a parameter
            params |= {n for n in info["fields"] if re.fullmatch(r"\w+", n)}
        key = kind, name
        if key not in self.root.renamed:
            if name.startswith("<>9"):
                raise Unfit("a lambda that is kept in its helper class")
            m = re.fullmatch(r"(?:CS\$)?<(\w*)>[\w$]*", name)
            plain = m[1] or "it" if m else name
            if not re.fullmatch(r"\w+", plain):
                raise Unfit("a variable with a name of another kind")
            taken = {v for v in self.root.renamed.values()} | (params if m else set())
            new, n = plain, 2
            while new in taken:
                new, n = f"{plain}_{n}", n + 1
            self.root.renamed[key] = new
        return E(ident(self.root.renamed[key]), type_)

    def variables(self, kind: str) -> list:
        """The declarations that stand for a helper class of captured variables."""
        out, kind = [], undo.bare(kind)
        for name, t in undo.field_rows(self.p, self.helpers[kind], type_name):
            if not (name.endswith("__this") or name.startswith("<>9") or self.is_closure(t) or (kind, name) in self.root.given):
                out.append(f"{t} {self.captured(kind, name, t).text} = default({t});")
        self.here()
        return out

    def target(self, owner: str, name: str) -> dict | None:
        """The method behind a name that a compiler made for a lambda or an inner function."""
        if not self.undo or not re.match(r"<[^<>]*>[bg]__", name):
            return None
        if not hasattr(self.p, "made_methods"):
            self.p.made_methods = {(undo.bare(type_name(t["name"])), m["name"]): m for t in self.p.types for m in t["methods"] if m["name"].startswith("<")}
        item = self.p.made_methods.get((undo.bare(owner), re.sub(r"(?<=\w)<.*>$", "", name)))
        return item if item and (item["rva"] or item["native"]) and not item["problem"] else None

    def inner(self, item: dict) -> tuple:
        """(lines, is it async) of a method that belongs inside this one."""
        root = self.root
        if item["token"] in root.own or len(root.own) > 12:
            raise Unfit("a method inside itself")
        root.number += 1
        if root.number > 400:
            raise Unfit("too many inner methods")
        root.own.add(item["token"])
        part = _Method(self.p, item, self, level=self.level)
        lines = part.rebuild()
        root.own.discard(item["token"])
        root.inlined.add(item["token"])
        root.unsafe |= part.unsafe
        self.here()
        return lines, part.make_async

    def delegate(self, owner: str, this: E, method: E) -> str | None:
        """new Action(helper.Method) as new Action(() => ...)."""
        item = self.target(*method.part[1:3]) if method.part else None
        if item is None or this.text not in ("null", "this", CLOSURE):
            return None
        local = re.match(r"<[^<>]*>g__(\w+)", item["name"])
        if local:
            self.function(item, local[1])
            return f"new {owner}({ident(local[1])})"
        lines, is_async = self.inner(item)
        names = [ident(n) if re.fullmatch(r"\w+", n) else f"arg{i + 1}" for i, n in enumerate(item["params"])]
        kinds = [type_name(k) for k in item["kinds"]]
        head = f"({', '.join(names)})" if len(names) != 1 else names[0]
        if any(k.endswith("&") for k in kinds):
            head = "(" + ", ".join(f"ref {k[:-1]} {n}" if k.endswith("&") else f"{k} {n}" for k, n in zip(kinds, names)) + ")"
        marks, front = _inner_marks(self.p, item)                         # rx-26: [A] [return: B] ([C] int x) => ...
        if marks or any(front):
            head = "(" + ", ".join(f + (f"ref {k[:-1]}" if k.endswith("&") else k) + f" {n}" for f, k, n in zip(front or [""] * len(names), kinds, names)) + ")"
        head = "".join(m + " " for m in marks) + "async " * is_async + head
        one = lines[0] if len(lines) == 1 else ""
        if re.fullmatch(r"return (?!ref )[^\n]*;", one):
            return f"new {owner}({head} => {one[7:-1]})"
        if re.fullmatch(r"[^={\n]*\(.*\);|[\w.]+ = [^{\n]*;", one) and not one.startswith(("throw", "return", "var ", "yield")):
            return f"new {owner}({head} => {one[:-1]})"
        return f"new {owner}({head} =>\n{{\n" + "".join(f"    {x}\n" for x in lines) + "})"

    def function(self, item: dict, name: str) -> None:
        """A local function: written once, at the start of the method."""
        root = self.root
        if item["token"] in root.functions:
            return
        root.functions[item["token"]] = []
        lines, is_async = self.inner(item) if item["rva"] else ([], False)
        marks, front = _inner_marks(self.p, item)                         # rx-26: attributes of a local function and its parameters
        front = front or [""] * len(item["kinds"])
        params = [f"{f}{'ref ' + k[:-1] if k.endswith('&') else k} {ident(n)}" for f, k, n in zip(front, map(type_name, item["kinds"]), item["params"]) if not self.is_closure(k)]
        back = type_name(item["returns"])
        back = f"ref {back[:-1]}" if back.endswith("&") else back
        head = f"{'async ' * is_async}{back} {ident(name)}{generics(self.p, (0x06, item['owner'][1]))}({', '.join(params)})"
        if not item["rva"]:
            function, library = item["native"]
            root.functions[item["token"]] = [f'[System.Runtime.InteropServices.DllImport("{library}", EntryPoint = "{function}")]', f"static extern {head};"]
            return
        root.functions[item["token"]] = [*marks, head, "{",
                                         *("    " + x for x in lines), "}"]

    def argument(self, n: int) -> E:
        if not self.item["static"]:
            if n == 0:
                return E("this", self.owner)
            n -= 1
        if n >= len(self.names):
            raise NotReadable("an argument number does not exist")
        return E(self.names[n], self.kinds[n])

    # --- stack and statements ---
    def pop(self) -> E:
        if not self.stack:
            raise NotReadable("the stack is empty where a value is needed")
        return self.stack.pop()

    def spill(self):
        for i, e in enumerate(self.stack):
            if not e.fixed:
                self.stack[i] = self.temp(e)

    def temp(self, e: E) -> E:
        self.temps += 1
        name = f"tmp{self.base + self.temps}"
        self.out.append(["s", f"{'ref ' if e.text.startswith('ref ') else ''}var {name} = {e.text};"])
        self.kinds_of_temps[name] = None if e.text.startswith("ref ") or not re.fullmatch(r"[\w.<>*, \[\]]+", e.type) else e.type
        return E(("ref " if e.text.startswith("ref ") else "") + name, e.type, fixed=True)

    def say(self, text: str):
        self.spill()
        self.out.append(["s", text])

    def assign(self, target: str, type_: str, e: E):
        self.say(f"{target} = {_as(e, type_)};")

    @staticmethod
    def plain(e: E) -> E:
        """The thing behind an address: ref x gives x."""
        if e.text.startswith("ref "):
            return E(e.text[4:], e.type, fixed=e.text[4:] == CLOSURE)
        if not e.type.endswith("*"):
            return e
        return E(e.text[1:], e.type[:-1]) if re.fullmatch(r"&[\w.]+", e.text) else E(f"*{e.at(8.5)}", e.type[:-1], 8.5)

    def through(self, e: E, kind: str | None) -> E:
        """An address read or written as another type: the pointer is turned first."""
        if not self.more or e.text.startswith("ref ") or kind is None or not (e.type.endswith("*") or e.type in ("nint", "nuint")):
            return e
        mine = e.type[:-1]
        if e.type.endswith("*") and (mine == kind or mine in _ENUMS or SIZES.get(kind) and SIZES.get(mine) == SIZES[kind] and not {"float", "double"} & {mine, kind}):
            return e
        return E(f"({kind}*){e.at(8.5)}", kind + "*", 8.5)

    # --- calls ---
    def call(self, value: int, name: str):
        m = self.filled(value)
        args = [self.pop() for _ in m["params"]][::-1]
        texts = [_as(a, t) if not (t.endswith("&") and not a.text.startswith("ref ")) else a.text for a, t in zip(args, m["params"])]
        for k, (a, t) in enumerate(zip(args, m["params"])):              # rx-21: a number for an enum of another program, so that the
            if isinstance(a.value, int) and not isinstance(a.value, bool) and texts[k] == a.text and a.text.lstrip("-").isdigit() and \
                    re.fullmatch(r"[\w.]+\.\w+", t) and t not in ("System.Object", "System.ValueType", "System.Enum"):   # right overload is chosen
                texts[k] = f"({t}){a.text if a.value >= 0 else f'({a.text})'}"
        owner = m["owner"]
        self.by_ref(value, m, texts)
        if name == "newobj":
            if self.is_closure(owner):
                self.out.append(["open", owner])
                self.stack.append(E(CLOSURE, owner, fixed=True))
                return
            if len(args) == 2 and args[1].type == "method" and (made := self.delegate(owner, *args)):
                self.stack.append(E(made, owner, 8.9))
                return
            if len(args) == 2 and args[1].type == "method":
                texts = [args[1].text if args[0].text == "null" else f"{args[0].at(9)}.{args[1].text.rsplit('.', 1)[-1]}"]
            if owner.startswith("System.ReadOnlySpan<") and len(args) == 2 and "<PrivateImplementationDetails>." in args[0].text and type(args[1].value) is int:
                shown = self.kept_numbers(args[0], owner[20:-1], args[1].value)       # reva-final-02: "text"u8 and new byte[] { ... } as a span
                texts = [shown] if shown else texts
            self.stack.append(E(f"new {owner}({', '.join(texts)})", owner, 8.9))
            return
        this = self.plain(self.pop()) if m["this"] else None
        short = m["name"]
        if self.more and owner.endswith("RuntimeHelpers"):
            if short == "InitializeArray" and self.filled_array(args):
                return
            if short == "get_OffsetToStringData" and self.pins:             # a fixed pointer to a text starts at its first letter already
                self.stack.append(E("0", "int", fixed=True, value=0))
                return
        if self.undo and (local := re.match(r"<[^<>]*>g__(\w+)", short)):
            item = self.target(owner, short)
            if item is None:
                raise Unfit("an inner function was not found")
            self.function(item, local[1])
            e = E(f"{ident(local[1])}({', '.join(t for a, t in zip(args, texts) if not self.is_closure(a.type))})", m["returns"])
            if m["returns"] == "void":
                self.say(e.text + ";")
            else:
                self.stack.append(E("ref " + e.text, e.type[:-1]) if e.type.endswith("&") else e)
            return
        if self.undo and re.fullmatch(r"<>n__\w+", short) and this is not None and this.text == "this":      # base.M(...) inside a lambda or an async method
            if not hasattr(self.p, "base_calls"):
                self.p.base_calls = {(undo.bare(type_name(t["name"])), x["name"]): x for t in self.p.types for x in t["methods"] if x["name"].startswith("<>n__")}
            item = self.p.base_calls.get((undo.bare(owner), short))
            steps = [s for s in self.p.instructions(item) if s[1].split("    //")[0] not in ("nop", "ret", "br.s")] if item and item["rva"] else []
            self.here()
            if not steps or steps[-1][1] != "call" or not all(s[1].startswith("ldarg") for s in steps[:-1]) or len(steps) != len(args) + 2:
                raise Unfit("a call of the base class of another shape")
            short, this, name = self.member(steps[-1][3])["name"], E("base", owner), "base"
            self.root.inlined.add(item["token"])
        if short == ".ctor":
            if this.text == "this":
                self.out.append(["s", f"{'this' if owner == self.owner else 'base'}({', '.join(texts)});"])
            else:
                self.say(f"{this.text} = new {owner}({', '.join(texts)});")
            return
        if owner == "System.Type" and short == "GetTypeFromHandle" and args[0].type == "handle":
            self.stack.append(E(args[0].text, "System.Type"))
            return
        mine = this.type if this is not None and self.parent else self.owner
        if this is not None and name == "call" and this.text == "this" and owner != mine and mine.split("<")[0] != owner.split("<")[0]:
            this = E("base", owner)
        if this is not None and name == "callvirt" and this.type != owner and this.text != "this" and (this.type.split("<")[0], short) in self.explicit():
            this = E(f"({owner}){this.at(8.5)}", owner, 8.5)               # an explicit member is only reached through its interface
        if this is not None and short == "Equals" and len(args) == 1 and args[0].part == ("box",) and this.type in _ENUMS and texts[0] == args[0].text:
            texts[0] = f"(object){args[0].at(8.5)}"
        where = this.at(9) if this else owner
        if short in ("op_Implicit", "op_Explicit") and len(args) == 1 and not m["this"]:      # reva-final-02: conversions and signs with their own sign
            self.stack.append(E(f"({m['returns']}){args[0].at(8.5) if texts[0] == args[0].text else f'({texts[0]})'}", m["returns"], 8.5))
            return
        if short in dotnet_declare.UNARY and len(args) == 1 and not m["this"]:
            self.stack.append(E(dotnet_declare.UNARY[short] + args[0].at(8.6), m["returns"], 8.5))
            return
        if short == "op_True" and len(args) == 1 and not m["this"]:
            self.stack.append(E(f"({args[0].text} ? true : false)", "bool"))
            return
        if short in ("op_Increment", "op_Decrement") and len(args) == 1 and not m["this"] and re.fullmatch(r"[\w.]+", args[0].text):
            one = self.temp(args[0])
            self.say(f"{one.text}{'++' if short == 'op_Increment' else '--'};")
            self.stack.append(one)
            return
        if short in OPERATORS and len(args) == 2:
            op = OPERATORS[short]
            self.stack.append(E(f"{args[0].at(LEVEL[op])} {op} {args[1].at(LEVEL[op] + .1)}", m["returns"], LEVEL[op]))
            return
        if owner == "string" and short == "Concat" and 2 <= len(args) <= 4 and "string" in [a.type for a in args[:2]] and set(m["params"]) <= {"string", "object"}:
            self.stack.append(E(args[0].at(7) + "".join(f" + {a.at(7.1)}" for a in args[1:]), "string", 7))
            return
        named = short[4:] == "Chars" and owner in ("string", "System.Text.StringBuilder") or (re.sub(r"<.*?>+", "", owner), short[4:]) in named_indexers(self.p)
        if named and short.startswith("get_") and args:
            e = E(f"{where}[{', '.join(texts)}]", m["returns"])
        elif named and short.startswith("set_") and len(args) > 1:
            self.say(f"{where}[{', '.join(texts[:-1])}] = {texts[-1]};")
            return
        elif short.startswith("get_") and (not args or short == "get_Item"):
            e = E(f"{where}[{', '.join(texts)}]" if short == "get_Item" and args else f"{where}.{short[4:]}", m["returns"])
        elif short.startswith("set_") and (len(args) == 1 or short == "set_Item"):
            self.say(f"{where}[{', '.join(texts[:-1])}] = {texts[-1]};" if short == "set_Item" and len(args) > 1 else f"{where}.{short[4:]} = {texts[0]};")
            return
        elif re.fullmatch(r"(?:add|remove)_\w+", short) and len(args) == 1 and m["returns"] == "void" and self.accessor(value, m):
            self.say(f"{where}.{ident(short.partition('_')[2])} {'+=' if short[0] == 'a' else '-='} {texts[0]};")       # rx-21: events
            return
        elif short == "Invoke" and this and len(args) == len(m["params"]) and "Action" in owner + "Func" and owner.split("<")[0] in ("System.Action", "System.Func"):
            e = E(f"{where}({', '.join(texts)})", m["returns"])
        else:
            e = E(f"{where}.{ident(short)}({', '.join(texts)})", m["returns"])
        # Values of type T of a generic owner keep the real type when the owner names it.
        inner = re.fullmatch(r"[\w.]+<(.*)>", owner)
        if inner and re.fullmatch(r"T\w*", e.type):
            real = _split_top(inner[1], ",")
            e.type = {"TKey": real[0], "TValue": real[-1]}.get(e.type, real[0])
        if m["returns"] == "void":
            self.say(e.text + ";")
        elif e.type.endswith("&") and self.more:
            self.stack.append(E("ref " + e.text, e.type[:-1]))
        else:
            self.stack.append(e)

    def by_ref(self, value: int, m: dict, texts: list) -> None:
        """ref x as out x or in x, where the declaration of the called method says so (reva-final-02)."""
        if not any(x.startswith("ref ") for x in texts):
            return
        table, index = value >> 24, value & 0xFFFFFF
        if table == 0x2B:
            (table, index), _ = self.p._row(0x2B, index)
        item = None
        if table == 0x06:
            if not hasattr(self.p, "by_index"):
                self.p.by_index = {x["owner"][1]: x for t in self.p.types for x in t["methods"]}
            item = self.p.by_index.get(index)
        else:
            item = self.target(m["owner"], m["name"])
        if item is not None and len(item["kinds"]) == len(texts):
            words = dotnet_declare.reader(self.p)
            for n, x in enumerate(texts):
                if x.startswith("ref "):
                    word = words.by_ref(item, n)
                    texts[n] = (word if word in ("out", "in") else "ref") + x[3:]
            self.here()
        elif item is None and re.match(r"Try[A-Z]|Deconstruct$", m["name"]):       # a method of another program: Try... gives its result through out
            last = max(n for n, x in enumerate(texts) if x.startswith("ref "))
            for n, x in enumerate(texts):
                if x.startswith("ref ") and (n == last or m["name"] == "Deconstruct"):
                    texts[n] = "out" + x[3:]

    def explicit(self) -> set:
        if not hasattr(self.p, "explicit_members"):
            self.p.explicit_members = {(type_name(t["name"]).split("<")[0], x["name"].rsplit(".", 1)[1]) for t in self.p.types for x in t["methods"] if _explicit(x["name"])}
        return self.p.explicit_members

    def accessor(self, value: int, m: dict) -> bool:
        """Is this call the add or remove of an event? Inside the program the metadata says so; for another program the name and a delegate
        type of the parameter must fit."""
        table, index = value >> 24, value & 0xFFFFFF
        if table == 0x06:
            labels = dotnet_attrs.reader(self.p)
            labels.events(0)
            return any(index in (k.get(0x08), k.get(0x10)) for (t, _), k in labels.semantics.items() if t == 0x14)
        kind = m["params"][0].split("<")[0]
        return kind.endswith(("Handler", "EventHandler")) or kind in ("System.Action", "System.Func")

    def kept_numbers(self, where: E, kind: str, count: int) -> str | None:
        """new byte[] { 1, 2 } for numbers that the compiler keeps in the file and reads there."""
        m = re.search(r"<PrivateImplementationDetails>\.([\w.]+)$", where.text)
        if not m or kind not in ("byte", "sbyte", "bool") or not 0 < count <= 4096:
            return None
        if not hasattr(self.p, "data_places"):
            self.p.data_places = {row[1]: row[0] for row in (self.p._row(0x1D, i) for i in range(1, self.p.rows[0x1D] + 1))}
        if not hasattr(self.p, "data_names"):
            self.p.data_names = {self.p._string(self.p._row(0x04, k)[1]): k for k in self.p.data_places}
        place = self.p.data_places.get(self.p.data_names.get(m[1]))
        if place is None:
            return None
        values = self.p._unpack(f"<{count}{'b' if kind == 'sbyte' else 'B'}", self.p._offset(place))
        return f"new {kind}[] {{ {', '.join(('true' if v else 'false') if kind == 'bool' else str(v) for v in values)} }}"

    def filled_array(self, args: list) -> bool:
        """The numbers of an array that the compiler keeps in the file: new int[] { 1, 2, 3 }."""
        array, data = args
        last = self.out[-1] if self.out else [""]
        m = re.fullmatch(rf"var {re.escape(array.text)} = new (\w+)\[(\d+)\];", last[1]) if last[0] == "s" else None
        if not m or m[1] not in SIZES or not data.part or int(m[2]) > 4096:
            return False
        if not hasattr(self.p, "data_places"):
            self.p.data_places = {row[1]: row[0] for row in (self.p._row(0x1D, i) for i in range(1, self.p.rows[0x1D] + 1))}
        if data.part[1] not in self.p.data_places:
            return False
        kind = m[1]
        form = {"sbyte": "b", "byte": "B", "bool": "B", "short": "h", "ushort": "H", "char": "H", "int": "i", "uint": "I", "long": "q", "ulong": "Q", "float": "f",
                "double": "d"}[kind]
        values = self.p._unpack(f"<{m[2]}{form}", self.p._offset(self.p.data_places[data.part[1]]))
        if form in "fd":
            shown = [repr(v) + "f" * (form == "f") for v in values]
            if any("n" in x for x in shown):                              # nan, inf
                return False
        else:
            shown = [_as(E(str(v), "int", value=int(v)), kind) if kind in ("char", "bool") else str(v) for v in values]
        last[1] = f"var {array.text} = new {kind}[] {{ {', '.join(shown)} }};"
        return True

    def captured_field(self, base: str, e: E, m: dict, v: E | None) -> None:
        """A field of a helper class is read or written."""
        kind = undo.bare(e.type)
        to = self.captured(kind, m["name"], m["returns"])
        if v is None:
            self.stack.append(E("ref " + to.text, to.type) if base == "ldflda" and to.text != "this" else to)
        elif to.text in ("this", CLOSURE):
            if v.text not in (to.text, "null"):
                raise Unfit("a helper class that belongs to another object")
        elif v.text == to.text and (m["name"] in self.item["params"] or self.state):
            self.root.given.add((kind, m["name"]))                            # a parameter that moves into the helper class keeps its name
        else:
            self.assign(to.text, to.type, v)

    def address(self, e: E) -> E | None:
        """conv.u and conv.i on an address: the pointer itself."""
        self.unsafe = True
        if e.text.startswith("ref "):
            e, name = self.plain(e), e.text[4:].split("[")[0]
            if name in self.pins and e.text in (name, name + "[0]"):
                return E(self.pins[name], e.type + "*")
            return E(f"&{e.at(8.5)}" if re.fullmatch(r"[^ ]*", e.text) else f"&({e.text})", e.type + "*", 8.5)
        return e if e.type.endswith("*") else E(self.pins[e.text], "char*") if e.text in self.pins else None

    def pin(self, n: int, e: E, v: E) -> None:
        """fixed: the thing may not move in memory while a pointer to it is used."""
        if v.value == 0 and isinstance(v.value, int) or v.text == "null":
            self.say(f"{UNPIN} {e.text}")
            return
        name = f"pin{self.base + n}" + "_" * sum(x[0] == "pin" and x[1] == e.text for x in self.out)
        self.unsafe = True
        self.spill()
        if n in self.refs:
            what = f"&{self.plain(v).text}"
        else:
            self.assign(e.text, e.type, v)
            what = e.text
        self.pins[e.text] = name
        self.out.append(["pin", e.text, f"fixed ({'char' if e.type == 'string' else e.type[:-2] if e.type.endswith('[]') else e.type}* {name} = {what})"])

    # --- one instruction ---
    def step(self, at: int, full: str, shown: str, value):
        name = full.split("    //")[0]
        base = name[:-2] if name.endswith(".s") else name
        put = self.stack.append
        if base in ("nop", "break") or base in ("volatile.", "readonly.", "tail.", "constrained.", "unaligned."):
            return
        if base.startswith("ldarg"):
            e = self.argument(value)
            if self.is_closure(e.type):
                put(E("ref " + CLOSURE if e.type.endswith("&") else CLOSURE, e.type.rstrip("&"), fixed=True))
                return
            put(E("ref " + e.text, e.type) if base == "ldarga" else E("ref " + e.text, e.type[:-1]) if e.type.endswith("&") else
                E(e.text, e.type, fixed=e.text == "this"))
        elif base == "starg":
            e = self.argument(value)
            self.assign(e.text, e.type, self.pop())
        elif base.startswith(("ldloc", "stloc")) :
            n = value if value is not None else int(base[-1])
            e = self.local(n)
            if base.startswith("stloc"):
                v = self.pop()
                if e.type.endswith("&"):
                    raise NotReadable("a local variable that is a reference")
                if self.is_closure(e.type) and v.text in (CLOSURE, "null"):
                    return
                if self.state and v.text == "this":                        # the method works with a copy of "this"
                    self.same[n] = v
                elif n in self.pinned and self.more:
                    self.pin(n, e, v)
                elif n in self.refs:
                    if not v.text.startswith("ref ") and not v.type.endswith("*"):
                        raise NotReadable("a reference that is set to a number")
                    self.say(f"{e.text} = ref {self.plain(v).text};")
                else:
                    self.assign(e.text, e.type, v)
            elif self.is_closure(e.type):
                put(E("ref " + CLOSURE if base == "ldloca" else CLOSURE, e.type, fixed=True))
            else:
                put(E("ref " + e.text, e.type) if base == "ldloca" or n in self.refs else e)
        elif base == "ldnull":
            put(E("null", "null", fixed=True))
        elif base.startswith("ldc.i4"):
            n = value if value is not None else -1 if base.endswith("m1") else int(base[-1])
            put(E(str(n), "int", 9 if n >= 0 else 8.5, True, n))
        elif base == "ldc.i8":
            put(E(f"{value}L", "long", 9 if value >= 0 else 8.5, True, value))
        elif base in ("ldc.r4", "ldc.r8"):
            if value != value or value in (float("inf"), float("-inf")):
                word = "NaN" if value != value else "PositiveInfinity" if value > 0 else "NegativeInfinity"
                put(E(("float." if base.endswith("4") else "double.") + word, "double", fixed=True))
            else:
                put(E(repr(value) + ("f" if base.endswith("4") else ""), "float" if base.endswith("4") else "double", 9 if value >= 0 else 8.5, True))
        elif base == "ldstr":
            put(E(_text(self.p, value), "string", fixed=True))
        elif base == "dup":
            e = self.pop()
            if not e.fixed:
                self.spill()
                e = self.temp(e)
            put(e)
            put(e)
        elif base == "pop":
            e = self.pop()
            if self.more and e.text.startswith("ref "):
                e = self.plain(e)
            if not e.fixed and e.type not in ("method", "handle", "null") and (e.text.endswith(")") or re.search(r" [/%] |checked\(|\[|(?<!^this)\.[A-Za-z_@]", e.text)):
                # reva-final-02: a value nobody reads: working it out may still end in an error (a division by zero, no object)
                self.say(e.text + ";" if e.level >= 8.9 and not e.text.startswith(("checked(", "unchecked(")) else f"_ = {e.text};")
        elif base.split(".")[0] in BINARY:
            word = base.split(".")[0]
            op, level = BINARY[word]
            b, a = self.pop(), self.pop()
            if word in ("add", "sub") and self.more and (a.type.endswith("*") or b.type.endswith("*")):
                if a.type.endswith("*") and b.type.endswith("*"):
                    put(E(f"(byte*){a.at(8.5)} - (byte*){b.at(8.5)}", "long", 7))
                else:
                    put(_move(a, b, op) if a.type.endswith("*") else _move(b, a, op))
                return
            parts = ("*", a, b) if word == "mul" else None
            if op not in "&|^":
                a, b = _enum_number(a), _enum_number(b)
            if op in "&|^" and (a.type in _ENUMS) != (b.type in _ENUMS):    # reva-final-02: flags & ~Marks.One
                whole = a.type if a.type in _ENUMS else b.type
                a, b = (x if x.type == whole else E(_as(x, whole) if x.value != 0 else x.text, whole, 8.5) for x in (a, b))
            if a.type != b.type and "bool" in (a.type, b.type):
                a, b = (E(_as(x, "int"), "int", 9, x.fixed) if x.type == "bool" else x for x in (a, b))
            if word in ("shl", "shr"):
                if base == "shr" and a.type in ("uint", "ulong") and a.value is None:
                    a = E(f"({'int' if a.type == 'uint' else 'long'}){a.at(8.5)}", "int" if a.type == "uint" else "long", 8.5)
            else:
                a, b = _signs(a, b, False if base.endswith(".un") else True if word in ("div", "rem") or ".ovf" in base else None)
            if base.endswith(".un") and a.type not in ("uint", "ulong"):
                kind = "ulong" if a.type == "long" else "uint"
                a = _number(a.value, kind) if type(a.value) is int else E(f"({kind}){a.at(8.5)}", kind, 8.5)
            if made := _worked_out(word, base, a, b):
                put(made)
                return
            logic = a.type == b.type == "bool" and op in "&|^"
            kind = "bool" if logic else a.type if a.type == b.type and a.type in _ENUMS else next((t for t in ("double", "float", "ulong", "long", "uint") if t in (a.type, b.type)), "int")
            if word in ("shl", "shr"):                                    # the number of places has no say in the type
                kind = a.type if a.type in ("uint", "long", "ulong") else "int"
            elif kind in ("uint", "ulong"):
                a, b = (E(_as(x, kind), kind, x.level, x.fixed, x.value) if x.value is not None else x for x in (a, b))
            if word in ("div", "rem") and type(b.value) is int and (b.value == 0 or type(a.value) is int):
                b = _kept(b)                                              # always an error; C# refuses to write it down
            if ".ovf" in base:
                a, b = _free(a), _free(b)
                if type(a.value) is type(b.value) is int:
                    b = _kept(b)
            if word in ("shl", "shr") and b.type not in ("int", "short", "sbyte", "byte", "ushort", "char"):
                b = _number(b.value, "int") if type(b.value) is int else E(f"(int){b.at(8.5)}", "int", 8.5)
            e = E(f"{a.at(level)} {op} {b.at(level + .1)}", kind, level)
            e.part = parts
            if kind == "int" and ".ovf" not in base and all(type(x.value) is int for x in (a, b)) and op in "+-*" and not -2 ** 31 <= {"+": a.value + b.value, "-": a.value - b.value, "*": a.value * b.value}[op] < 2 ** 31:
                e = E(f"unchecked({e.text})", kind, part=parts)            # C# refuses a constant that does not fit
            put(E(f"checked({e.text})", kind, part=parts) if ".ovf" in base else e)
        elif base in ("neg", "not"):
            e = self.pop() if base == "not" else _enum_number(self.pop())
            if type(e.value) is int and e.type in ("int", "uint", "long", "ulong"):
                put(_number(-e.value if base == "neg" else ~e.value, e.type))
                return
            if base == "neg" and e.type in ("uint", "ulong"):             # C#: -x of a uint is a long, and -x of a ulong is refused
                e = E(f"({'int' if e.type == 'uint' else 'long'}){e.at(8.5)}", "int" if e.type == "uint" else "long", 8.5)
            put(E(("-" if base == "neg" else "~") + e.at(8.6), "int" if e.type in ("byte", "sbyte", "short", "ushort", "char") else e.type, 8.4 if base == "neg" else 8.5))      # (Few)-a would be Few minus a
        elif base.startswith("conv."):
            kind = [k for k in base.split(".") if k != "ovf"]
            to = CONV.get(kind[1])
            e = self.pop()
            if kind[1] == "r":
                to = "double"
            if to is None:
                raise NotReadable(f"{base} is not known")
            if e.type == "bool" and self.more:
                e = E(_as(e, "int"), "int", 9)
            if type(e.value) is int and e.type in ("int", "uint", "long", "ulong") and kind[1] not in ("i", "u", "r", "r4", "r8"):
                v = e.value if kind[1] != "u8" or e.type != "int" and ".ovf" not in base else e.value if ".ovf" in base else e.value & 0xFFFFFFFF
                v = _number(v, "int").value if kind[1] == "i8" and e.type == "uint" and ".ovf" not in base else v
                if ".ovf" in base and base.endswith(".un"):
                    e = _number(v, "ulong" if e.type in ("long", "ulong") else "uint")
                    v = e.value
                size, free = 8 * SIZES[to], to in ("byte", "ushort", "uint", "ulong")
                cut = v & ((1 << size) - 1)
                cut -= 1 << size if not free and cut >> (size - 1) else 0
                if ".ovf" in base and cut != v:
                    e = _kept(e)
                if ".ovf" not in base or cut == v:
                    put(_number(cut, "long" if to == "ulong" and cut < 1 << 63 else to if size >= 32 else "int"))       # a positive long constant fits ulong too
                    return
            if self.more and kind[1] in ("i", "u"):
                if made := self.address(e):
                    put(made)
                    return
                if isinstance(e.value, int):
                    put(E(f"({to}){e.at(8.5)}", to, 8.5, True, e.value))
                    return
            if ".ovf" in base:
                if base.endswith(".un") and (_ENUMS.under(e.type) or e.type) not in ("uint", "ulong", "char", "byte", "ushort"):
                    e = E(f"({'ulong' if (_ENUMS.under(e.type) or e.type) == 'long' else 'uint'}){e.at(8.5)}", "?", 8.5)
                if not base.endswith(".un") and (_ENUMS.under(e.type) or e.type) in ("uint", "ulong") and e.value is None:       # taken with its sign
                    kind = "int" if (_ENUMS.under(e.type) or e.type) == "uint" else "long"
                    e = E(f"unchecked(({kind}){e.at(8.5)})", kind, 9)
                put(E(f"checked(({to}){_free(e).at(8.5)})", to))
                return
            given = _ENUMS.under(e.type) or e.type                        # reva-final-02: how 32 bits become 64: the instruction says it, C# asks the type
            if kind[1] in ("u8", "u") and type(e.value) is int and e.value < 0 and given in SIGNED:
                put(E(f"{e.value & 0xFFFFFFFF}L", "long", 9, True, e.value & 0xFFFFFFFF))       # a positive long constant fits ulong too
                return
            if kind[1] in ("u8", "u") and given in SIGNED and e.value is None:
                e = E(f"(uint){e.at(8.5)}", "uint", 8.5)
            elif kind[1] in ("i8", "i", "r4", "r8") and given in ("uint", "ulong") and e.value is None and (given == "uint" or kind[1] in ("r4", "r8")):
                e = E(f"({'int' if given == 'uint' else 'long'}){e.at(8.5)}", "int" if given == "uint" else "long", 8.5)
            elif kind[1] == "r" and base.endswith(".un"):
                e = _number(e.value, "ulong" if given == "long" else "uint") if type(e.value) is int and given in ("int", "long") else \
                    E(f"({'ulong' if given == 'long' else 'uint'}){e.at(8.5)}", "ulong" if given == "long" else "uint", 8.5) if given in SIGNED | {"long"} else e
                put(E(f"(double){e.at(8.5)}", "double", 8.5, part=("real", e)))
                return
            elif kind[1] == "r4" and e.part and e.part[0] == "real":      # (float)x in one step: over double it could be rounded twice
                e = e.part[1]
            put(E(f"({to}){e.at(8.5)}", to, 8.5, part=("conv", e)) if e.type != to else e)
        elif base in ("ceq", "cgt", "clt", "cgt.un", "clt.un"):
            b, a = self.pop(), self.pop()
            op = COMPARE[base[:3]]
            if base == "cgt.un" and b.value is None and b.part and b.part[0] == "conv" and type(b.part[1].value) is int and b.part[1].value == 0:
                b = b.part[1]                                             # (long)0: flags with 64 bits against no flag at all
            if base == "cgt.un" and (b.text == "null" or b.value == 0 and a.type not in ("double", "float")):
                op = "!="
            elif base.endswith(".un"):
                if a.type in ("double", "float"):
                    put(_not(E(_compare(a, FLIP[op], b).text, "bool", 5)))
                    return
                if not (a.type.endswith("*") and b.type.endswith("*")):
                    kinds = [_ENUMS.under(x.type) or x.type for x in (a, b)]
                    if not set(kinds) <= WHOLE:
                        raise NotReadable("a comparison without sign of something that is not a number")
                    a, b = (E(f"({k}){x.at(8.5)}", k, 8.5) if k != x.type and x.value is None else x for x, k in zip((a, b), kinds))
                    a, b = _signs(a, b, False)
            else:
                a, b = _signs(a, b, None if op == "==" else True)
            put(_compare(a, op, b))
        elif base in ("br", "leave"):
            if base == "leave":
                self.stack.clear()
            self.flush([value])
            self.out.append(["goto", value])
        elif base in ("brtrue", "brfalse"):
            c = _truth(self.pop())
            self.flush([value])
            self.out.append(["if", c if base == "brtrue" else _not(c), value])
        elif base in COMPARE or base[:-3] in COMPARE and base.endswith(".un"):
            b, a = self.pop(), self.pop()
            op = COMPARE.get(base) or COMPARE[base[:-3]]
            if base.endswith(".un") and base != "bne.un":
                if a.type in ("double", "float"):
                    c = _not(E(*(lambda q: (q.text, "bool", 5))(_compare(a, FLIP[op], b))))
                elif a.type.endswith("*") and b.type.endswith("*"):
                    c = _compare(a, op, b)
                else:
                    kinds = [_ENUMS.under(x.type) or x.type for x in (a, b)]
                    if set(kinds) <= WHOLE:
                        a, b = (E(f"({k}){x.at(8.5)}", k, 8.5) if k != x.type and x.value is None else x for x, k in zip((a, b), kinds))
                        c = _compare(*[(x, op, y) for x, y in [_signs(a, b, False)]][0])
                    elif {a.type, b.type} <= {"nuint", "nint", "int", "uint"}:
                        c = _compare(*(E(f"(nuint){x.at(8.5)}", "nuint", 8.5) if x.type == "nint" else x for x in (a,)), op, E(f"(nuint){b.at(8.5)}", "nuint", 8.5) if b.type == "nint" else b)
                    else:
                        c = _compare(E(f"(uint){a.at(8.5)}", "uint", 8.5), op, E(f"(uint){b.at(8.5)}", "uint", 8.5) if b.value is None else b)
            else:
                a, b = _signs(a, b, None if op in ("==", "!=") else True)
                c = _compare(a, op, b)
            self.flush([value])
            self.out.append(["if", c, value])
        elif base == "switch":
            e = self.pop()
            self.flush(value)
            self.out.append(["switch", e.text, value])
        elif base in ("call", "callvirt", "newobj"):
            self.call(value, base)
        elif base == "calli" and self.more:                           # reva-final-02: a call through a function pointer
            blob = self.p._heap_item("#Blob", self.p._row(0x11, value & 0xFFFFFF)[0])
            if not blob or blob[0] & 0x20:
                raise NotReadable("a call through a pointer with an own object is not rebuilt")
            kind = type_name(self.p.pointer_type(blob))
            returns, kinds = self.p._method_signature(self.p.blob(blob))
            returns, kinds = type_name(returns), [type_name(k) for k in kinds]
            where = self.pop()
            args = [self.pop() for _ in kinds][::-1]
            self.unsafe = True
            texts = [a.text if k.endswith("&") else _as(a, k) for a, k in zip(args, kinds)]
            e = E(f"{where.at(9) if where.type == kind else f'(({kind}){where.at(8.5)})'}({', '.join(texts)})", returns)
            if returns == "void":
                self.say(e.text + ";")
            else:
                put(E("ref " + e.text, returns[:-1]) if returns.endswith("&") else e)
        elif base == "ret":
            if self.item["returns"] == "void":
                self.out.append(["s", "return;"])
            else:
                self.out.append(["s", f"return {_as(self.pop(), type_name(self.item['returns']))};"])
        elif base in ("ldfld", "ldflda", "stfld", "ldsfld", "ldsflda", "stsfld"):
            m = self.filled(value)
            v = self.pop() if base.startswith("st") else None
            if "sfld" not in base and self.undo:
                e = self.plain(self.pop())
                if self.is_closure(e.type) or self.state and undo.bare(e.type) == self.state:
                    self.captured_field(base, e, m, v)
                    return
                put(e)
            where = m["owner"] if "sfld" in base else self.plain(self.pop()).at(9)
            text = f"{where}.{ident(m['name'])}"
            if v:
                self.assign(text, m["returns"], v)
            else:
                put(E(("ref " if base.endswith("a") else "") + text, m["returns"]))
        elif base in ("box", "castclass", "unbox.any", "isinst", "newarr", "ldtoken", "initobj", "ldobj", "stobj", "sizeof"):
            table = value >> 24
            kind = type_name(self.p._type_name(table, value & 0xFFFFFF)) if table in (1, 2, 0x1B) else None
            if base == "ldtoken":
                if kind and table in (1, 2) and "`" in (raw := self.p._type_name(table, value & 0xFFFFFF)):       # typeof(List<>)
                    kind = re.sub(r"[\w.]+", lambda m: SHORT.get(m[0], m[0]), re.sub(r"`(\d+)", lambda m: "<" + "," * (int(m[1]) - 1) + ">", raw).replace("/", "."))
                put(E(f"typeof({kind})", "handle", fixed=True) if kind else
                    E(f"/* data of {shown} */", "handle", fixed=True, part=("data", value & 0xFFFFFF) if table == 4 else None))
                return
            if base == "sizeof":
                put(E(f"sizeof({kind})", "int", fixed=True))
                return
            if base == "stobj":
                v = self.pop()
                self.assign(self.plain(self.through(self.pop(), kind)).text, kind, v)
                return
            e = self.pop()
            if base == "box":
                put(E(_as(e, kind), kind, e.level, e.fixed, part=("box",)))
            elif base == "newarr":
                put(E(f"new {kind.replace('[]', '')}[{e.text}]" + "[]" * kind.count("[]"), kind + "[]", 8.9))
            elif base == "initobj" and self.is_closure(e.type):
                return
            elif base == "initobj":
                self.assign(self.plain(e).text, kind, E(f"default({kind})"))
            elif base == "ldobj":
                put(self.plain(self.through(e, kind)))
            else:
                put(E(f"{e.at(5.1)} as {kind}", "object" if kind in WHOLE | {"float", "double", "decimal"} or kind in _ENUMS else kind, 5) if base == "isinst" else E(f"({kind}){e.at(8.5)}", kind, 8.5))
        elif base == "unbox" and self.more:
            kind = type_name(self.p._type_name(value >> 24, value & 0xFFFFFF))
            put(E(f"ref (({kind}){self.pop().at(8.5)})", kind))
        elif base in ("cpblk", "initblk") and self.more:
            n, what, to = self.pop(), self.pop(), self.pop()
            self.unsafe = True
            self.say(f"System.Runtime.CompilerServices.Unsafe.{'CopyBlock' if base == 'cpblk' else 'InitBlock'}({to.text}, {_as(what, 'byte') if base == 'initblk' else what.text}, {_as(n, 'uint')});")
        elif base == "ldlen":
            put(E(f"{self.pop().at(9)}.Length", "int"))
        elif base.startswith("ldelem"):
            i, a = self.pop(), self.pop()
            put(E(("ref " if base == "ldelema" else "") + f"{a.at(9)}[{i.text}]", a.type[:-2] if a.type.endswith("[]") else "?"))
        elif base.startswith("stelem"):
            v, i, a = self.pop(), self.pop(), self.pop()
            self.assign(f"{a.at(9)}[{i.text}]", a.type[:-2], v)
        elif base.startswith("ldind"):
            put(self.plain(self.through(self.pop(), CONV.get(base[6:]))))
        elif base.startswith("stind"):
            v = self.pop()
            e = self.plain(self.through(self.pop(), CONV.get(base[6:])))
            self.assign(e.text, e.type, v)
        elif base in ("ldftn", "ldvirtftn"):
            m = self.member(value)
            if base == "ldvirtftn":
                self.pop()
            put(E(f"{m['owner']}.{ident(m['name'])}", "method", fixed=True, part=("method", m["owner"], m["name"], self.pointer_to(value, base))))
        elif base == "localloc" and self.more:
            n = self.pop()
            self.spill()
            self.temps, self.unsafe = self.temps + 1, True
            name = f"tmp{self.base + self.temps}"
            self.out.append(["s", f"byte* {name} = stackalloc byte[{n.value if isinstance(n.value, int) else f'(int)({n.text})'}];"])
            put(E(name, "byte*", fixed=True))
        elif base in ("throw", "rethrow"):
            if base == "rethrow":
                self.out.append(["s", "throw;"])
            else:
                e = self.pop()                                            # rx-21: a value kept as object (after await) is thrown as an exception
                self.out.append(["s", f"throw {e.text if e.type != 'object' else '(System.Exception)' + e.at(9)};"])
        elif base in ("endfinally", "endfilter"):
            if base == "endfilter":
                if not self.more:
                    raise NotReadable("an exception filter is not rebuilt")
                self.out.append(["s", f"return {_as(_truth(self.pop()), 'bool')};"])
                return
            self.out.append(["end"])
        else:
            raise NotReadable(f"the instruction {name} is not rebuilt")

    def flush(self, targets=()):
        """Values that stay on the stack over a jump get a name, the same name on every way to the same place."""
        known = [self.joined[t] for t in targets if t in self.joined]
        if any(len(n) != len(self.stack) for n in known):
            raise NotReadable("the stack has two different depths at one place")
        for i, e in enumerate(self.stack):
            if e.text == CLOSURE or e.text == "this" and self.state:           # a helper class needs no name
                e.text, e.fixed = f"{e.text}|{e.type}", True
                if known and known[0][i] != e.text:
                    raise NotReadable("two different things at one place of the stack")
                continue
            name = known[0][i] if known else e.text if e.text in self.saved else e.text[4:] if e.text.startswith("ref ") and e.text[4:] in self.saved else None
            told = next((self.root.wide[k] for t in targets if (k := (self.item["token"], t, i)) in self.root.wide), None)
            if e.text == "null" and told is None and name in (None, "null"):      # reva-final-02: null waits as null, it needs no name and has no type
                continue
            if name is not None and self.more:
                mine, his = "null" if e.text == "null" else e.type, "null" if name == "null" else self.saved[name][1]
                if mine != his and (name == "null" or mine.endswith("*") and his in ("nint", "nuint") or "object" in (mine, his) and "null" not in (mine, his) and not {mine, his} & WHOLE):
                    self.root.mixed |= {(self.item["token"], t, i): mine if his in ("null", "nint", "nuint") else "object" for t in targets if (self.item["token"], t, i) not in self.root.wide}      # (nuint)0 is a pointer to nothing
                low, high = {"byte": (0, 256), "sbyte": (-128, 128), "short": (-32768, 32768)}.get(his, (0, 65536))
                if his in ("char", "byte", "ushort", "short", "sbyte") and type(e.value) is int and not low <= e.value < high:      # *p or -1
                    self.root.mixed |= {(self.item["token"], t, i): "int" for t in targets if (self.item["token"], t, i) not in self.root.wide}
                small = {"byte", "sbyte", "short", "ushort", "char"}
                if his in small and mine != his and e.value is None and mine in small | {"int", "uint"}:      # the machine keeps 32 bits there, whatever way it came
                    self.root.mixed |= {(self.item["token"], t, i): mine if mine == "uint" else "int" for t in targets if (self.item["token"], t, i) not in self.root.wide}
                if name == "null":
                    continue
            if name is None:
                kind = e.type if e.type != "null" else "object"
                if e.text.startswith("ref ") and self.more:                # an address: T here; stays one
                    kind = "ref " + kind
                elif told is not None:
                    kind = told
                name = next((n for n, (k, t) in self.saved.items() if (k, t) == (i, kind)), None)
                if name is None:
                    name = f"stack{self.base + i}" + "_" * sum(k == i for k, _ in self.saved.values())
                    self.saved[name] = (i, kind)
            if e.text != name and e.text != "ref " + name:
                self.out.append(["s", f"{name} = {e.text if self.saved[name][1].startswith('ref ') else _as(e, self.saved[name][1])};"])
            if e.text != name:
                self.stack[i] = self.waiting(name)
        for t in targets:
            self.joined.setdefault(t, [e.text[4:] if e.text.startswith("ref ") and e.text[4:] in self.saved else e.text for e in self.stack])
        self.stack = [self.waiting(e.text) if "|" in e.text and e.fixed and e.text.startswith((CLOSURE, "this|")) else e for e in self.stack]

    def waiting(self, name: str) -> E:
        """A value that stayed on the stack over a jump."""
        if name == "null":
            return E("null", "null", fixed=True)
        word, _, kind = name.partition("|")
        if kind and word in (CLOSURE, "this"):
            return E(word, kind, fixed=True)
        kind = self.saved[name][1]
        return E("ref " + name, kind[4:]) if kind.startswith("ref ") else E(name, kind)

    # --- whole method ---
    def rebuild(self) -> list:
        self.read_locals()
        _, size, clauses = self.p._body(self.item["rva"])
        steps = list(self.p.instructions(self.item))
        dropped, self.filter_kinds = [], {}
        if self.undo:
            steps = undo.without_caches(steps)
            lines = self.machine(steps)
            if lines is not None:
                return lines
            if self.state:                                               # "when something goes wrong, Dispose": the finally blocks say it already
                dropped = [(c[3], c[3] + c[4]) for c in clauses if c[0] == 4]
                clauses = [c for c in clauses if c[0] != 4]
        if self.more:
            for c in (c for c in clauses if c[0] == 1):
                steps = [list(s) for s in steps]
                found = undo.filter_start(steps, c[5])
                self.filter_kinds[c[5]] = type_name(self.p._type_name(found[1] >> 24, found[1] & 0xFFFFFF)) if found else "System.Exception"
                if found:
                    steps[found[0]:found[0] + 6] = [[c[5], "nop", "", None]]
        targets = {0}
        for _, name, _, value in steps:
            word = name.split("    //")[0]
            if word.startswith(("br", "beq", "bne", "bge", "bgt", "ble", "blt", "leave")) and word != "break":
                targets.add(value)
            elif word == "switch":
                targets.update(value)
        caught = {}
        for flags, t0, tn, h0, hn, extra in clauses:
            if flags not in ((0, 1, 2, 4) if self.more else (0, 2)):
                raise NotReadable("a filter or fault block is not rebuilt")
            caught[h0] = type_name(self.p._type_name(extra >> 24, extra & 0xFFFFFF)) if flags == 0 else self.filter_kinds[extra] if flags == 1 else None
            if caught[h0] == "object" and self.more:                     # catch without a type
                caught[h0] = "System.Exception"
            if flags == 1:
                caught[extra] = caught[h0]
        marks, ended = [], False
        bounds = {x for c in clauses for x in (c[1], c[1] + c[2], c[3], c[3] + c[4])} | set(caught)
        around = [(c[5] if c[0] == 1 else c[3], c[3] + c[4]) for c in clauses if c[0] in (0, 1)]
        deep = {h: sum(a <= h < b for a, b in around) + self.base for h in caught}
        self.caught = caught
        self.error_names = {h: "ex" if n <= 1 or not self.more else f"ex{n}" for h, n in deep.items()}        # a catch inside a catch needs its own name
        for at, name, shown, value in steps:
            if any(a <= at < b for a, b in dropped):
                ended = True
                continue
            if at in targets or at in bounds:
                if not ended:
                    self.flush([at])
                self.stack = [self.waiting(n) for n in self.joined.get(at, [])]
                if at in caught:
                    self.stack = [E(self.error_names[at], caught[at], fixed=True)] if caught[at] else []
                marks.append((at, len(self.out)))
                self.out.append(["label", at])
            elif ended:
                self.stack = []
            self.step(at, name, shown, value)
            word = name.split("    //")[0]
            ended = word.startswith(("br.", "leave", "ret", "throw", "rethrow", "endfinally", "endfilter")) or word == "br"
        place = dict(marks)
        place[size] = len(self.out)
        self.out.append(["label", size])
        items = self._regions(self.out, clauses, place)
        if self.state and not self.plain_part:
            items = self.told(items)
        elif self.refs - self.pinned:
            undo.short_returns(items)
        opened = set()
        if self.more:
            total = jumps(items)
            for part in undo.walk(items):
                self.fix(part, total)
                for i in range(len(part) - 1, -1, -1):
                    if part[i][0] == "open":
                        opened.add(part[i][1])
                        part[i:i + 1] = [["s", line] for line in self.variables(part[i][1])]
            if self.pinned:
                self.unpinned(items)
        items = structure(items)
        if self.more:
            _initials(items)
        for n in sorted(self.refs - self.pinned):
            self.declare(items, n)
        self.unsafe |= any(t.endswith("*") or "delegate*" in t for t in self.locals)
        text = "\n".join(render(items)) if self.state or self.refs else ""
        head = [f"{t} V_{self.base + i} = default({t});" for i, t in enumerate(self.locals)
                if not self.is_closure(t) and i not in self.refs and (not self.state or re.search(rf"\bV_{self.base + i}\b", text))]
        for t in dict.fromkeys(self.locals):                                # helper classes that are structures are never made with new
            if self.is_closure(t) and t not in opened and not self.state:
                head += self.variables(t)
        if self.state and not self.plain_part:
            head += self.variables_of_state(text)
        head += [f"scoped {t} {n} = ref System.Runtime.CompilerServices.Unsafe.NullRef<{t[4:]}>();" if t.startswith("ref ") else
                 f"{t if t not in ('?', 'handle', 'method') else 'object'} {n};" for n, (_, t) in sorted(self.saved.items())]
        if self is self.root or self.starter is self.root:
            head += [line for lines in self.root.functions.values() for line in lines]
        head += self.extra
        if self.plain_part:
            self.kept = items, head
        lines = [y for x in head + render(items) for y in x.split("\n")]
        if lines and (lines[-1] == "return;" or lines[-1] == "yield break;" and any("yield return" in x for x in lines)):
            lines.pop()
        if self.undo and self is self.root:
            self.clean(lines)
        return lines

    def clean(self, lines: list) -> None:
        if any("_" in x and undo.LEFT.search(re.sub(r'"(?:[^"\\]|\\.)*"', '""', x)) for x in lines):
            raise Unfit("a name of the compiler would be left")

    def machine(self, steps: list) -> list | None:
        """The start of an iterator or an async method: the lines of the real body, or None when it is an ordinary method."""
        if self.state:
            return None
        info = None
        for s in steps:
            if ">d" in s[2] and s[1] in ("newobj", "initobj", "stfld"):
                name = undo.bare(type_name(self.p._type_name(s[3] >> 24, s[3] & 0xFFFFFF)) if s[1] == "initobj" else self.member(s[3])["owner"])
                info = self.helpers.get(name)
                if info and info["kind"] == "state":
                    break
        else:
            return None
        part = _Method(self.p, info["methods"]["MoveNext"], self, name, self.level)
        part.base, part.starter = self.base, self
        lines = part.rebuild()
        self.make_async, self.root.unsafe = "<>t__builder" in info["fields"], self.root.unsafe | part.unsafe
        self.root.inlined |= {m["token"] for m in info["methods"].values()}
        self.here()
        if self is self.root:
            self.clean(lines)
        return lines

    def told(self, items: list) -> list:
        """The statements of MoveNext in the order of the source."""
        info, root = self.helpers[self.state], self.root
        if "<>v__promiseOfValueOrEnd" in info["fields"]:
            return undo.async_iterator(items)
        if "<>t__builder" in info["fields"]:
            return undo.asynchronous(items)
        finallies = {}
        for name, item in info["methods"].items():
            if "__Finally" in name:
                root.number += 1
                part = _Method(self.p, item, self, self.state, self.level)
                part.plain_part = True
                part.rebuild()
                finallies[name], head = part.kept
                if finallies[name] and finallies[name][-1] == ["s", "return;"]:
                    finallies[name].pop()
                self.extra += head
        self.here()
        return undo.iterator(items, finallies)

    def variables_of_state(self, text: str) -> list:
        params, out = set(self.starter.item["params"]), []
        for name, t in undo.field_rows(self.p, self.helpers[self.state], type_name):
            if name in params or name.startswith(("<>1__", "<>2__", "<>3__", "<>4__", "<>t__", "<>l__", "<>9")) or self.is_closure(t):
                continue
            shown = self.captured(self.state, name, t).text
            if re.search(rf"(?<![\w.]){shown}\b", text):
                out.append(f"{t} {shown} = default({t});")
        self.here()
        return out

    def fix(self, part: list, total: Counter) -> None:
        """["pin"] up to its end becomes a fixed block."""
        for i in range(len(part) - 2, 5, -1):         # older compilers: if (a == null || a.Length == 0) p = null; else p = &a[0];  is  fixed (T* p = a)
            x, (one, two, none, out, way, some) = part[i], part[i - 6:i]
            if x[0] == "pin" and one[0] == two[0] == "if" and none[0] == some[0] == part[i + 1][0] == "label" and way == ["goto", part[i + 1][1]] and \
                    one[2] == none[1] and two[2] == some[1] and total[none[1]] == total[some[1]] == 1 and out == ["s", f"{UNPIN} {x[1]}"]:
                array = one[1].text.removesuffix(" == null")
                if two[1].text == f"{array}.Length != 0" and x[2].endswith(f" = &{array}[0])"):
                    part[i - 6:i + 1] = [["pin", x[1], x[2].replace(f" = &{array}[0])", f" = {array})")]]
                    self.fix(part, total)
                    return
        for i in range(len(part) - 2, 0, -1):         # reva-final-02: var tmp = stack0; pin; stack0 = tmp;  puts a value aside and takes it back: nothing happened
            if part[i][0] == "pin" and part[i - 1][0] == part[i + 1][0] == "s" and (m := re.fullmatch(r"var (tmp\d+) = (stack\d+_*);", part[i - 1][1])) and \
                    part[i + 1][1] == f"{m[2]} = {m[1]};" and not re.search(rf"\b{m[1]}\b", "\n".join(render(part[i + 2:]))):
                del part[i + 1], part[i - 1]
        for i in range(len(part) - 3, 3, -1):         # reva-final-02: if (text == null) p = null; else p = &first letter;  is  fixed (char* p = text)
            x, (test, none, way, some), then, end = part[i], part[i - 4:i], part[i + 1], part[i + 2]
            if x[0] == "pin" and test[0] == "if" and none[0] == then[0] == "s" and some[0] == end[0] == "label" and test[2] == some[1] and way == ["goto", end[1]] \
                    and total[some[1]] == total[end[1]] == 1 and test[1].text.endswith(" != null") and none[1].startswith("stack"):
                text, name = test[1].text.removesuffix(" != null"), none[1].split(" = ")[0]
                pin = re.fullmatch(r"fixed \(char\* (pin\d+_*) = &(.+)\.GetPinnableReference\(\)\)", x[2])
                before = part[i - 5] if i > 4 else ["", ""]
                same = pin and (pin[2].strip("()") == text.strip("()") or before == ["s", f"{pin[2]} = {text};"])          # held under a second name, set right in front
                if same and none[1] in (f"{name} = (nuint)0;", f"{name} = (nint)0;", f"{name} = null;", f"{name} = 0;") and then[1] == f"{name} = {pin[1]};":
                    part[i - 4:i + 3] = [["pin", x[1], f"fixed (char* {pin[1]} = {text})"], then]
                    self.fix(part, total)
                    return
        for i in range(len(part) - 1, -1, -1):
            if part[i][0] == "pin":
                end = next((k for k in range(i + 1, len(part)) if part[k] == ["s", f"{UNPIN} {part[i][1]}"]), len(part))
                body, joined = part[i + 1:end], False
                if not _closed(body, total):                                  # the block ends where another way comes in
                    own = jumps(body)
                    end = next((k for k in range(i + 1, end) if part[k][0] == "label" and total[part[k][1]] != own[part[k][1]]), end)
                    body = part[i + 1:end]
                    end, joined = end - 1, True
                if not _closed(body, total) or joined and not _ends(body):
                    raise Unfit("a jump into a fixed block")
                outer = []                                                    # reva-final-02: a value made inside and read behind the block
                behind = "\n".join(render(part[end + 1:]))
                for inside in undo.walk(body):
                    for x in inside:
                        if x[0] == "s" and (m := re.match(r"(?:ref )?var (tmp\d+) = ", x[1])) and re.search(rf"\b{m[1]}\b", behind):
                            kind = self.kinds_of_temps.get(m[1])
                            if not kind or kind in ("null", "method", "handle") or kind == "?":
                                raise Unfit("a value made in a fixed block is read behind it")
                            outer.append(["s", f"{kind} {m[1]};"])
                            x[1] = x[1][4:]
                part[i:end + 1] = [*outer, ["fixed", part[i][2], body, part[i][1]]]

    def unpinned(self, items: list, held: frozenset = frozenset()) -> None:
        """The other ends of a fixed block (one on every way out) say nothing that the block does not say."""
        for x in items:
            if x[0] == "s" and x[1].startswith(UNPIN) and x[1][len(UNPIN) + 1:] not in held:
                raise Unfit("a fixed block of another shape")
        items[:] = [x for x in items if not (x[0] == "s" and x[1].startswith(UNPIN))]
        for i in range(len(items) - 1, -1, -1):
            x = items[i]
            for part in _inside(x):
                inner = {x[3]} if x[0] == "fixed" else {y[3] for p in undo.walk(x[1]) for y in p if y[0] == "fixed"} if x[0] == "try" and part is not x[1] else set()
                self.unpinned(part, held | inner)
            if x[0] == "try" and len(x[2]) == 1 and x[2][0][0] == "finally" and all(y[0] in ("label", "end") for y in x[2][0][1]):
                items[i:i + 1] = x[1]                                          # a finally block that only ended a fixed block

    def declare(self, items: list, n: int) -> None:
        """A variable that is a reference has to be made and set in one line."""
        name, kind = f"V_{self.base + n}", self.locals[n]
        for part in undo.walk(items):
            have = [i for i, x in enumerate(part) if re.search(rf"\b{name}\b", "\n".join(render([x])))]
            if not have:
                continue
            first = part[have[0]]
            if first[0] == "s" and first[1].startswith(f"{name} = ref "):
                part[have[0]] = ["s", f"ref {kind} {first[1]}"]
                return
            if len(have) > 1 or first[0] == "s":
                break
        else:
            return
        if kind not in SIZES:
            raise NotReadable("a reference without a first value")
        self.unsafe = True
        self.extra.append(f"ref {kind} {name} = ref *({kind}*)null;")

    def when(self, items: list, kind: str, name: str) -> tuple:
        """The condition of a filter: (text, statements for the start of the catch block)."""
        items = structure(items)
        before = [x[1] for x in items[:-1] if x[0] == "s"]
        if items and len(before) == len(items) - 1 and items[-1][0] == "s" and items[-1][1].startswith("return ") and \
                all(re.fullmatch(rf"V_\d+ = {name};", x) for x in before):
            text = items[-1][1][7:-1]
            for x in before:
                text = re.sub(rf"\b{x.split(' ')[0]}\b", name, text)
            return text, [["s", x] for x in before]
        self.filters += 1
        test = f"Filter{self.base + self.filters}"
        self.extra += [f"bool {test}({kind} {name})", "{", *render(items, "    "), "}"]
        return f"{test}({name})", []

    def _regions(self, out: list, clauses: list, place: dict) -> list:
        """Puts try, catch and finally around their statements, inner ones first."""
        spans = []                                   # (first, after, node) in the flat list
        groups = {}
        for c in clauses:
            groups.setdefault((c[1], c[1] + c[2]), []).append(c)
        flat = [(i, i + 1, x) for i, x in enumerate(out)]
        for (t0, t1), group in sorted(groups.items(), key=lambda g: g[0][1] - g[0][0]):
            def cut(a, b):
                return [x for x in flat if a <= x[0] and x[1] <= b]
            try:
                a, b = place[t0], place[t1]
                body = [x[2] for x in cut(a, b)]
                handlers, last = [], b
                for flags, _, _, h0, hn, extra in group:
                    h, e = place[h0], place[h0 + hn]
                    inside = [x[2] for x in cut(h, e)]
                    name = self.error_names[h0]
                    title = "finally" if flags == 2 else "catch" if flags == 4 else f"catch ({self.caught[h0]} {name})"
                    if flags == 4:                                       # fault: like finally, but only after an error
                        inside = [x for x in inside if x[0] != "end"] + [["s", "throw;"]]
                    if flags == 1:
                        test, start = self.when([x[2] for x in cut(place[extra], h)], self.filter_kinds[extra], name)
                        title += f" when ({test})"
                        inside = start + inside
                        flat[:] = [x for x in flat if not (place[extra] <= x[0] and x[1] <= h)]
                    handlers.append((title, inside))
                    last = max(last, e)
            except KeyError:
                raise NotReadable("a try block ends inside an instruction") from None
            # The label in front of the block stays outside, so that jumps to its start still work.
            first = body.pop(0) if body and body[0][0] == "label" else None
            node = ["try", body, handlers]
            flat = [x for x in flat if not (a <= x[0] and x[1] <= last)]
            flat += ([(a, a, first)] if first else []) + [(a, last, node)]
            flat.sort(key=lambda x: (x[0], x[1]))
            spans.append((a, last))
        return [x[2] for x in flat]


def _text(p: Program, value: int) -> str:
    raw = p._heap_item("#US", value & 0xFFFFFF)
    text = raw[:len(raw) & ~1].decode("utf-16-le", "surrogatepass")
    out = []
    for ch in text:
        out.append({'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\0": "\\0"}.get(ch) or (ch if 32 <= ord(ch) < 127 else f"\\u{ord(ch):04x}" if
                   ord(ch) < 0x10000 else ch))
    return '"' + "".join(out) + '"'


# --- jumps to if, while, do ----------------------------------------------------------------
def _inside(node) -> list:
    """The lists of statements inside one node."""
    kind = node[0]
    if kind == "loop" or kind == "fixed":
        return [node[2]]
    if kind == "ifelse":
        return [node[2], node[3]]
    if kind == "try":
        return [node[1], *(h[1] for h in node[2])]
    if kind == "cases":
        return [c[1] for c in node[2]]
    return []


def jumps(items: list, c: Counter | None = None) -> Counter:
    c = Counter() if c is None else c
    for x in items:
        if x[0] == "goto":
            c[x[1]] += 1
        elif x[0] == "if":
            c[x[2]] += 1
        elif x[0] == "switch":
            c.update(x[2])
        for part in _inside(x):
            jumps(part, c)
    return c


def _labels(items: list) -> set:
    return {x[1] for x in items if x[0] == "label"} | {t for x in items for part in _inside(x) for t in _labels(part)}


def _swap(items: list, target: int, word: str, loop: bool = True):
    """goto target becomes break or continue, but not inside an inner loop."""
    for i, x in enumerate(items):
        if x[0] == "goto" and x[1] == target:
            items[i] = ["s", word]
        elif x[0] == "if" and x[2] == target:
            items[i] = ["ifelse", x[1], [["s", word]], []]
        elif x[0] != "loop" and not (x[0] == "cases" and word == "break;"):
            for part in _inside(x):
                _swap(part, target, word)


def _initials(items: list) -> None:
    """reva-final-02: var x = new T(); x.A = 1; x.B = 2;  is  var x = new T() { A = 1, B = 2 };"""
    for part in undo.walk(items):
        for i, x in enumerate(part):
            m = re.fullmatch(r"var (tmp\d+) = (new [\w.<>, ]+\(.*\));", x[1]) if x[0] == "s" else None
            if not m:
                continue
            find, given, k = re.compile(rf"{m[1]}\.(@?\w+) = (.*);", re.S), [], i + 1
            while k < len(part) and part[k][0] == "s" and (n := find.fullmatch(part[k][1])) and not re.search(rf"\b{m[1]}\b", n[2]) and n[1] not in [g[0] for g in given]:
                given.append((n[1], n[2]))
                k += 1
            if given:
                x[1] = f"var {m[1]} = {m[2]} {{ {', '.join(f'{a} = {b}' for a, b in given)} }};"
                part[i + 1:k] = [["nothing"]] * len(given)
        part[:] = [x for x in part if x[0] != "nothing"]


def structure(items: list) -> list:
    """Repeats the patterns below until nothing changes or the time is over; jumps that are left stay gotos. Every pattern needs that no jump from elsewhere lands inside."""
    until = time.monotonic() + METHOD_SECONDS                      # every step keeps the meaning, so stopping early is fine
    while time.monotonic() < until and _pass(items, jumps(items)):
        pass
    return items


def _ends(items: list) -> bool:
    """True when the line after these statements is never reached this way."""
    if not items:
        return False
    x = items[-1]
    if x[0] == "s":
        return x[1].startswith(("return", "throw", "break;", "continue;", "yield break;"))
    if x[0] == "ifelse":
        return _ends(x[2]) and _ends(x[3])
    return x[0] == "goto" or x[0] == "try" and _ends(x[1]) and all(title.startswith("finally") or _ends(part) for title, part in x[2])


def _closed(body: list, total: Counter) -> bool:
    own = jumps(body)
    return all(total[t] == own[t] for t in _labels(body))


def _pass(items: list, total: Counter) -> bool:
    for x in items:
        for part in _inside(x):
            if _pass(part, total):
                return True
    place = {x[1]: i for i, x in enumerate(items) if x[0] == "label"}
    for i, x in enumerate(items):
        if x[0] == "label" and not total[x[1]]:
            del items[i]
            return True
        if x[0] in ("goto", "end") and i + 1 < len(items):
            if x[0] == "end" or items[i + 1][0] == "label" and items[i + 1][1] == x[1]:
                del items[i]
                return True
        if x[0] == "s" and x[1].startswith(("return", "throw", "break;", "continue;", "yield break;")) or x[0] == "goto" or x[0] in ("try", "ifelse") and _ends([x]):
            if i + 1 < len(items) and items[i + 1][0] != "label":
                del items[i + 1]                                   # never reached
                return True
        if x[0] in ("try", "fixed"):                               # leaving the block to the next line needs no jump
            after = i + 1
            while after < len(items) and items[after][0] == "label":
                for part in _inside(x):
                    if part and part[-1][0] == "goto" and part[-1][1] == items[after][1]:
                        part.pop()
                        return True
                after += 1
            for part in _inside(x):
                if part and part[-1][0] == "end":
                    part.pop()
                    return True
    for i, x in enumerate(items):
        if x[0] == "switch" and _cases(items, i, place, total):
            return True
    # Conditions: two tests with one goal
    for i in range(len(items) - 1):
        a, b = items[i], items[i + 1]
        if a[0] == b[0] == "if":
            if a[2] == b[2]:
                items[i:i + 2] = [["if", E(f"{a[1].at(1)} || {b[1].at(1.1)}", "bool", 1, value=None), a[2]]]
                return True
            if i + 2 < len(items) and items[i + 2][0] == "label" and items[i + 2][1] == a[2]:
                items[i:i + 2] = [["if", E(f"{_not(a[1]).at(1.5)} && {b[1].at(1.6)}", "bool", 1.5), b[2]]]
                return True
    # Loops, the shortest first
    found = []
    for j, x in enumerate(items):
        if x[0] in ("if", "goto") and place.get(x[-1], j) < j:
            found.append((j - place[x[-1]], place[x[-1]], j))
    for _, b, j in sorted(found):
        start, jump = items[b][1], items[j]
        follow = items[j + 1][1] if j + 1 < len(items) and items[j + 1][0] == "label" else None
        before = items[b - 1] if b else None
        if jump[0] == "if" and before and before[0] == "goto" and b < place.get(before[1], -1) < j:      # while (test at the end)
            c = place[before[1]]
            test = jump[1]
            between = items[c + 1:j]
            kept = re.fullmatch(r"(V_\d+) = (.*);", between[0][1]) if len(between) == 1 and between[0][0] == "s" else None
            if kept and test.text == kept[1] and test.type == "bool":          # debug builds store the test first
                test, between = E(between[0][1][:-1], "bool", 1), []
            if not between and total[start] == 1 + jumps(items[b + 1:c])[start]:
                body = items[b + 1:c]
                if jumps(body)[start] or not _closed(body, total) or total[before[1]] != 1 + jumps(body)[before[1]]:
                    continue
                _swap(body, before[1], "continue;")
                if follow is not None:
                    _swap(body, follow, "break;")
                items[b - 1:j + 1] = [["loop", ["while", test], body]]
                return True
            body, head = items[b + 1:c], items[c + 1:j]                    # reva-final-02: lines in front of the test: while (true) { lines; if (!test) break; body }
            if between and total[start] == 1 + jumps(body)[start] + jumps(head)[start] and not jumps(body)[start] and not jumps(head)[start] and \
                    _closed(body, total) and _closed(head, total) and not jumps(head)[before[1]] and total[before[1]] == 1 + jumps(body)[before[1]]:
                _swap(body, before[1], "continue;")
                if follow is not None:
                    _swap(body, follow, "break;")
                    _swap(head, follow, "break;")
                items[b - 1:j + 1] = [["loop", ["while", E("true", "bool")], [*head, ["ifelse", _not(jump[1]), [["s", "break;"]], []], *body]]]
                return True
            continue
        body = items[b + 1:j]
        if total[start] != 1 + jumps(body)[start] or not _closed(body, total):
            continue
        if jump[0] == "if":
            if jumps(body)[start]:
                continue
            if follow is not None:
                _swap(body, follow, "break;")
            items[b:j + 1] = [["loop", ["do", jump[1]], body]]
        else:
            _swap(body, start, "continue;")
            if follow is not None:
                _swap(body, follow, "break;")
            items[b:j + 1] = [["loop", ["while", E("true", "bool")], body]]
        return True
    # if and else, the innermost first
    for i in range(len(items) - 1, -1, -1):
        x = items[i]
        if x[0] != "if" or place.get(x[2], -1) <= i:
            continue
        j = place[x[2]]
        body = items[i + 1:j]
        if not _closed(body, total):
            continue
        if body and body[-1][0] == "goto" and total[x[2]] == 1 and place.get(body[-1][1], -1) > j:
            k = place[body[-1][1]]
            other = items[j + 1:k]
            if _closed(other, total):
                items[i:k] = [["ifelse", _not(x[1]), body[:-1], other]]
                return True
        items[i:j] = [["ifelse", _not(x[1]), body, []]]
        return True
    return False


def _cases(items: list, i: int, place: dict, total: Counter) -> bool:
    """switch with its cases, when every case ends with a return, a throw or a jump to one common end."""
    targets = items[i][2]
    other = items[i + 1][1] if i + 1 < len(items) and items[i + 1][0] == "goto" else None
    first = i + 2 if other is not None else i + 1
    if other is None:
        if first >= len(items) or items[first][0] != "label":
            return False
        other = items[first][1]                              # no jump: the line after the switch is the default
        return False
    used = Counter(targets) + Counter([other])
    starts = sorted({place.get(t, -1) for t in used})
    if starts[0] != first:
        return False
    parts = [(items[a][1], items[a + 1:b]) for a, b in zip(starts, starts[1:])]
    last = starts[-1]
    goals = Counter(p[1][-1][1] for p in parts if p[1] and p[1][-1][0] == "goto")
    if items[last][1] == other and set(goals) <= {other}:
        end, after = other, last
    elif len(goals) == 1 and place.get(next(iter(goals)), -1) > last:
        end = next(iter(goals))
        after = place[end]
        parts.append((items[last][1], items[last + 1:after]))
    else:
        return False
    for label, body in parts:
        ok = body and (body[-1][0] == "goto" and body[-1][1] == end or body[-1][0] == "s" and body[-1][1].startswith(("return", "throw")))
        if not ok and label == parts[-1][0] and end != other:
            body.append(["goto", end])
            ok = True
        if not ok or not _closed(body, total) or total[label] != used[label]:
            return False
    cases = []
    for label, body in parts:
        _swap(body, end, "break;")
        cases.append(([n for n, t in enumerate(targets) if t == label] + (["default"] if label == other else []), body))
    if end == other and end in targets:
        cases.append(([n for n, t in enumerate(targets) if t == end], [["s", "break;"]]))
    items[i:after] = [["cases", items[i][1], cases]]
    return True


def render(items: list, pad: str = "") -> list:
    out = []
    for x in items:
        kind = x[0]
        if kind == "s":
            out += [pad + line for line in x[1].split("\n")]
        elif kind == "fixed":
            out += [pad + x[1], pad + "{", *render(x[2], pad + "    "), pad + "}"]
        elif kind == "label":
            out.append(f"{pad}IL_{x[1]:04X}: ;")
        elif kind == "goto":
            out.append(f"{pad}goto IL_{x[1]:04X};")
        elif kind == "if":
            out.append(f"{pad}if ({x[1].text}) goto IL_{x[2]:04X};")
        elif kind == "switch":
            out += [f"{pad}switch ({x[1]})", pad + "{"] + [f"{pad}    case {n}: goto IL_{t:04X};" for n, t in enumerate(x[2])] + [pad + "}"]
        elif kind == "cases":
            out += [f"{pad}switch ({x[1]})", pad + "{"]
            for names, part in x[2]:
                out += [f"{pad}    default:" if n == "default" else f"{pad}    case {n}:" for n in names] + render(part, pad + "        ")
            out.append(pad + "}")
        elif kind == "loop":
            word, test = x[1]
            out += [f"{pad}while ({test.text})" if word == "while" else f"{pad}do", pad + "{", *render(x[2], pad + "    "), pad + "}"]
            if word == "do":
                out[-1] += f" while ({test.text});"
        elif kind == "ifelse":
            test, yes, no = x[1], x[2], x[3]
            if not yes and no:
                test, yes, no = _not(test), no, []
            out += [f"{pad}if ({test.text})", pad + "{", *render(yes, pad + "    "), pad + "}"]
            if no:
                out += [f"{pad}else", pad + "{", *render(no, pad + "    "), pad + "}"]
        elif kind == "block":                                     # used for Java, which has no goto
            out += [f"{pad}IL_{x[1]:04X}:", pad + "{", *render(x[2], pad + "    "), pad + "}"]
        elif kind == "try":
            out += [pad + (x[3] if len(x) > 3 else "try"), pad + "{", *render(x[1], pad + "    "), pad + "}"]
            for title, part in x[2]:
                out += [pad + title, pad + "{", *render(part, pad + "    "), pad + "}"]
    return out


# --- whole program --------------------------------------------------------------------------
def method(program: Program, item: dict) -> tuple:
    """(lines of the body, None) or (None, why it was not rebuilt)."""
    if item["problem"]:
        return None, f"its parameters could not be read: {item['problem']}"
    if not item["rva"] or item["impl"] & 3:
        return None, "it has no IL"
    if not hasattr(program, "inlined"):
        program.inlined, program.words, program.kept = set(), {}, {}
    why, own = {}, undo.helpers(program, type_name).get(undo.bare(type_name(program._type_name(0x02, item["owner"][0]))))
    for level in (1, 0) if own else (2, 1, 0):                  # with the helper classes undone; as they are stored; without pointers and filters
        try:
            worker = _Method(program, item, level=level)
            if _ENUMS.program is not program:
                _ENUMS.start(program)
            lines = worker.rebuild()
            for _ in range(3):                                            # reva-final-02: two ways gave a place of the stack two types: once more, as object
                if not worker.mixed:
                    break
                wide, worker = worker.wide | worker.mixed, _Method(program, item, level=level)
                worker.wide = wide
                lines = worker.rebuild()
            program.inlined |= worker.inlined
            program.words[item["token"]] = "unsafe " * (worker.unsafe or _addresses(lines) or "*" in item["returns"] + "".join(item["kinds"])) + "async " * worker.make_async
            if 2 in why and level < 2 and any("<" in x and undo.LEFT.search(x) for x in lines):
                program.kept[item["token"]] = why[2]
            return lines, None
        except NotReadable as exc:
            why[level] = str(exc)
        except Unfit as exc:
            why[level] = str(exc)
        except (struct.error, IndexError, KeyError, ValueError, RecursionError, TypeError, AttributeError) as exc:
            why[level] = f"its instructions do not fit together ({type(exc).__name__})"
    return None, why[1]


def fields(program: Program, type_index: int, hide=lambda name: False) -> list:
    out, labels = [], dotnet_attrs.reader(program)
    for k, owner in program.field_owner.items():
        if owner == type_index:
            flags, name, _ = program._row(0x04, k)
            if hide(program._string(name)):
                continue
            buffer = _fixed_buffer(program, labels, k)                   # rx-26: public fixed int Values[4];
            out += _guarded(lambda: labels.lines((0x04, k), labels.field_flags(k, flags) + labels.marshal((0x04, k)),
                                                 lambda owner, text: owner == FIXED_ATTRIBUTE and buffer is not None))
            if buffer:
                out.append(f"{dotnet_declare.ACCESS.get(flags & 7, 'internal')} fixed {buffer[0]} {ident(program._string(name))}[{buffer[1]}];")
                continue
            kind = type_name(_split_top(program._member(0x04, k).partition("::")[0], " ")[0])
            words, given = dotnet_declare.reader(program).field(k, kind)
            out.append(f"{words}{kind} {ident(program._string(name))}{given};")
    return out


FIXED_ATTRIBUTE = "System.Runtime.CompilerServices.FixedBufferAttribute"
COMPILER_MADE = {                                                         # rx-26: what the C# compiler puts on every assembly or module itself
    "System.Runtime.CompilerServices.CompilationRelaxations(8)", "System.Runtime.CompilerServices.RuntimeCompatibility(WrapNonExceptionThrows = true)",
    "System.Security.UnverifiableCode", "System.Security.Permissions.SecurityPermission(System.Security.Permissions.SecurityAction.RequestMinimum, SkipVerification = true)"}
_SIZES = {"bool": 1, "byte": 1, "sbyte": 1, "char": 2, "short": 2, "ushort": 2, "int": 4, "uint": 4, "float": 4, "long": 8, "ulong": 8, "double": 8}


def _fixed_buffer(program: Program, labels, k: int):
    """rx-26: (element type, length) of a fixed buffer field (its FixedBuffer attribute), or None."""
    try:
        if FIXED_ATTRIBUTE not in labels.names((0x04, k)):
            return None
        for line in labels.lines((0x04, k)):
            m = re.search(r"FixedBuffer\(typeof\(([\w.]+)\), (\d+)\)", line)
            if m:
                kind = type_name(m[1])
                return (kind, int(m[2])) if kind in _SIZES else None
    except NotReadable:
        return None
    return None


def _fixed_sizes(program: Program) -> dict:
    """{field name: element size} of every fixed buffer of the program (for rewriting the element access in the code)."""
    labels, out = dotnet_attrs.reader(program), {}
    for k in program.field_owner:
        buffer = _fixed_buffer(program, labels, k)
        if buffer:
            out[program._string(program._row(0x04, k)[1])] = _SIZES[buffer[0]]
    return out


def _fixed_access(lines: list, sizes: dict) -> list:
    """x.Values.FixedElementField + (nint)i * 4 -> x.Values[i]; such a statement stands in an unsafe block, as C# needs."""
    if not sizes:
        return lines
    out = []
    for line in lines:
        new = re.sub(r"\.(\w+)\.FixedElementField \+ \(nint\)(\w+|\([^()]*\)) \* (\d+)",
                     lambda m: f".{m[1]}[{m[2]}]" if sizes.get(m[1]) == int(m[3]) else m[0], line)
        new = re.sub(r"\.(\w+)\.FixedElementField\b(?! \+)", lambda m: f".{m[1]}[0]" if m[1] in sizes else m[0], new)
        if new != line and new.rstrip().endswith(";") and "FixedElementField" not in new:
            pad = len(new) - len(new.lstrip())
            new = " " * pad + "unsafe { " + new.strip() + " }"
        out.append(new)
    return out


def enum_lines(program: Program, type_index: int) -> tuple:
    """(whole number type, its names with their values) of an enum; the values stand in the Constant table."""
    if not hasattr(program, "constants"):
        rows = (program._row(0x0B, i) for i in range(1, program.rows[0x0B] + 1))
        program.constants = {owner[1]: (kind & 255, blob) for kind, owner, blob in rows if owner[0] == 0x04}
    kind, out = "int", []
    for k, owner in program.field_owner.items():
        if owner != type_index:
            continue
        flags, name, _ = program._row(0x04, k)
        if not flags & 0x10:
            kind = type_name(_split_top(program._member(0x04, k).partition("::")[0], " ")[0])
            continue
        code, blob = program.constants.get(k, (0, 0))
        raw = program._heap_item("#Blob", blob)
        signed = code in (4, 6, 8, 10)
        if not raw or code not in range(2, 12):
            raise NotReadable(f"the value of {ident(program._string(name))} is missing")
        out += _guarded(lambda: dotnet_attrs.reader(program).lines((0x04, k)))          # rx-21: attributes of the names
        out.append(f"{ident(program._string(name))} = {int.from_bytes(raw, 'little', signed=signed)},")
    return kind, out


def interfaces(program: Program, row: int) -> list:
    """rx-26: names of the interfaces one type row implements (InterfaceImpl table)."""
    if not hasattr(program, "interface_rows"):
        program.interface_rows = {}
        for i in range(1, program.rows[0x09] + 1):
            owner, which = program._row(0x09, i)
            program.interface_rows.setdefault(owner, []).append(which)
    return [type_name(program._type_name(*which)) for which in program.interface_rows.get(row, ())]


def _inner_marks(program: Program, item: dict) -> tuple:
    """rx-26: ([attributes of a lambda or local function, return ones included], [text in front of each parameter]); nothing when unreadable."""
    try:
        labels = dotnet_attrs.reader(program)
        back, front = labels.parameters(item)
        own = [x for x in labels.lines((0x06, item["owner"][1])) if x.startswith("[")]
        return own + [x for x in back if x.startswith("[")], front if any(front) else []
    except NotReadable:
        return [], []


def named_indexers(program: Program) -> dict:
    """reva-final-02: {(type, name)}: indexers that the program gave a name of their own ([IndexerName("Row")]); the name stands in the DefaultMember mark."""
    if not hasattr(program, "index_names"):
        program.index_names, program.index_rows = set(), {}
        labels = dotnet_attrs.reader(program)
        for entry in program.types:
            row = int(entry["token"], 16) & 0xFFFFFF
            if not any(re.match(r"[gs]et_", m["name"]) and m["params"] for m in entry["methods"]):
                continue
            for text in _guarded(lambda: labels.lines((0x02, row))):
                m = re.fullmatch(r'\[(?:System\.Reflection\.)?DefaultMember\("(\w+)"\)\]', text)
                if m and m[1] != "Item" and any(x["name"] in ("get_" + m[1], "set_" + m[1]) and len(x["params"]) > (x["name"][0] == "s") for x in entry["methods"]):
                    program.index_names.add((re.sub(r"<.*?>+", "", type_name(entry["name"])), m[1]))
                    program.index_rows[row] = m[1]
    return program.index_names


def _accessor(name: str) -> tuple:
    """rx-26: ('get' or 'set', property name) of get_Size, IShape.get_Size ...; (None, None) for other methods."""
    m = re.fullmatch(r"(.*\.)?(get|set)_([^.]+)", name)
    return (m[2], (m[1] or "") + m[3]) if m else (None, None)


def _indexer(item: dict, word: str, prop_name: str, own: str = "Item") -> list:
    """rx-26: [(kind, name)] of the index of an indexer accessor (get_Item(int i), set_Item(int i, T value)), else []."""
    if not prop_name or prop_name.rsplit(".", 1)[-1] not in ("Item", own):
        return []
    pairs = list(zip(item["kinds"], item["params"]))
    pairs = pairs[:-1] if word == "set" else pairs
    if not pairs or any(k.endswith("&") for k, _ in pairs):
        return []
    return pairs


def _explicit(name: str) -> bool:
    """rx-26: IShape.Name, an explicit implementation of an interface member (not .ctor, not a compiler name)."""
    return "." in name and not name.startswith((".", "<")) and not re.match(r"<", name)


def _guarded(make) -> list:
    """Attribute lines, or one note when the metadata behind them is damaged (rx-21)."""
    try:
        return list(make())
    except NotReadable as exc:
        return [f"// the attributes could not be read: {exc}"]


def _joined(program: Program, parts: dict):
    """reva-final-02: the lines of every type; a type inside another one stands inside it, and a namespace around the types that belong to it."""
    inside = {}
    for row in parts:
        outer = program.enclosing.get(row)
        if outer in parts and outer != row and any(x == "}" for x in parts[outer]):
            inside.setdefault(outer, []).append(row)
    held = {x for rows in inside.values() for x in rows}

    def lines(row, depth=0):
        mine = parts[row]
        if row not in inside or depth > 40:
            yield from mine
            return
        end = len(mine) - 1 - mine[::-1].index("}")
        yield from mine[:end]
        for child in inside[row]:
            yield ""
            yield from ("    " + x if x else x for x in _trimmed(lines(child, depth + 1)))
        yield from mine[end:]
    space = ""
    for row in parts:
        if row in held:
            continue
        name = program._string(program._row(0x02, row)[2]) if parts[row] else space
        if name != space:
            if space:
                yield from ("}", "")
            if name:
                yield from (f"namespace {'.'.join(ident(x) for x in name.split('.'))}", "{")
            space = name
        yield from lines(row)
    if space:
        yield "}"


def _trimmed(lines):
    rows = list(lines)
    while rows and not rows[-1]:
        rows.pop()
    return rows


def source(program: Program):
    """Yields the lines; program.rebuilt holds the numbers: done, not rebuilt (with reasons), methods that still hold a goto."""
    said = dotnet_declare.reader(program)
    done, reasons, gotos = 0, Counter(), 0
    until, late = time.monotonic() + TIME_LIMIT, "the time for this program was over"

    def rebuild(item):
        return results[item["token"]]
    mentioned = set()                         # names of the compiler that stand in the text
    labels = dotnet_attrs.reader(program)     # rx-21: attributes and events
    whole = [x.replace("[", f"[{word}: ", 1) if x.startswith("[") else x                      # rx-26: [assembly: ...] and [module: ...]
             for word, row in (("assembly", (0x20, 1)), ("module", (0x00, 1))) if program.rows[row[0]]
             for x in _guarded(lambda: labels.lines(row, labels.assembly_flags() if row[0] == 0x20 else (), lambda owner, text: text in COMPILER_MADE or owner == "System.Diagnostics.DebuggableAttribute") +
                               [y for y in (labels.security(row) if row[0] == 0x20 else []) if y.strip("[]") not in COMPILER_MADE])]
    if whole:
        yield from whole + [""]
    sizes = {}
    try:
        sizes = _fixed_sizes(program)
    except NotReadable:
        pass
    results = {}
    parts = {}                                # reva-final-02: the lines of each type

    def one_type(entry):
        nonlocal done, gotos
        if re.fullmatch(r"<\w+>e__FixedBuffer", entry["name"].rsplit("/", 1)[-1]) and sizes:
            return                                                      # rx-26: the helper struct of a fixed buffer
        results.clear()
        for item in entry["methods"]:
            results[item["token"]] = (None, late) if item["rva"] and time.monotonic() > until else method(program, item)
            if sizes and results[item["token"]][0]:
                before = results[item["token"]][0]
                results[item["token"]] = (_fixed_access(before, sizes), results[item["token"]][1])
                words = getattr(program, "words", {}).get(item["token"], "")
                rest = [x for x in results[item["token"]][0] if not x.lstrip().startswith("unsafe { ")]
                if results[item["token"]][0] != before and "async " in words and "unsafe " in words and \
                        not any("*" in x.replace(" * ", "") or "&" in x.replace("&&", "") or "stackalloc" in x for x in rest):
                    program.words[item["token"]] = words.replace("unsafe ", "")   # await is not allowed in an unsafe method
        last = entry["name"].rsplit("/", 1)[-1].partition("`")[0]
        made = getattr(program, "inlined", set())
        with_code = [m for m in entry["methods"] if m["rva"]]
        if last.startswith(("<", "CS$<>", "__StaticArrayInit")) and not last.startswith(("<Module>", "<>f__")) and not {last, last.partition("=")[0], last.partition("{")[0]} & mentioned \
                and ("PrivateImplementationDetails" in entry["name"] or with_code or last.startswith("<>c__DisplayClass")) and all(m["token"] in made or m["name"] in (".ctor", ".cctor") for m in with_code):
            done += len(with_code)                 # a helper class whose content stands in the methods it belongs to
            program.hidden_helpers = getattr(program, "hidden_helpers", 0) + 1
            return
        for lines, _ in results.values():
            for line in lines or ():
                if "<" in line or "CS$" in line:
                    mentioned.update(re.findall(r"(?:CS\$)?<\w*>[\w$|]*", line))
        if entry["name"] == "<Module>" and not entry["methods"]:
            return
        table, parent = program._row(0x02, int(entry["token"], 16) & 0xFFFFFF)[3]
        try:
            base = type_name(program._type_name(table, parent)) if parent else ""
        except NotReadable:
            base = "?"
        show = base and base not in ("object", "System.ValueType", "System.Enum")
        row = int(entry["token"], 16) & 0xFFFFFF
        own_name = re.sub(r"`\d+$", "", entry["name"].rsplit("/", 1)[-1] if row in program.enclosing else program._string(program._row(0x02, row)[1]))
        if entry["kind"] == "enum":
            try:
                whole, names = enum_lines(program, int(entry["token"], 16) & 0xFFFFFF)
                yield from _guarded(lambda: labels.lines((0x02, int(entry["token"], 16) & 0xFFFFFF), labels.type_flags(int(entry["token"], 16) & 0xFFFFFF, "enum")))
                yield from (f"{said.type_words(row, 'enum')}enum {ident(own_name)}{' : ' + whole if whole != 'int' else ''}", "{", *("    " + n for n in names), "}", "")
                return
            except NotReadable as exc:
                yield f"// the values of this enum could not be read: {exc}"
        count = re.search(r"`(\d+)$", entry["name"])
        row = int(entry["token"], 16) & 0xFFFFFF
        names = _guarded(lambda: labels.names((0x02, row)))
        named_indexers(program)
        own_index = program.index_rows.get(row, "Item")                   # reva-final-02
        indexer = any(m["name"] in ("get_" + own_index, "set_" + own_index) for m in entry["methods"])
        yield from _guarded(lambda: labels.lines((0x02, row), labels.type_flags(row, entry["kind"]), lambda owner, text:
                            owner == "System.Reflection.DefaultMemberAttribute" and indexer and text.endswith(f'("{own_index}")') or
                            owner == "System.ObsoleteAttribute" and "System.Runtime.CompilerServices.IsByRefLikeAttribute" in names and "embedded references" in text))
        events, shown_accessors = [], set()
        try:
            events = labels.events(row)
        except NotReadable as exc:
            yield f"// the events could not be read: {exc}"
        backing = {e["name"] for e in events if labels.field_like(e)}
        autos = {}                                                        # rx-21: auto-properties, { get; set; }
        try:
            stored = {program._string(program._row(0x04, k)[1]) for k, o in program.field_owner.items() if o == row}
        except NotReadable:
            stored = set()
        for item in entry["methods"]:
            m = re.fullmatch(r"get_(\w+)", item["name"])
            name = m and m[1]
            if not name or f"<{name}>k__BackingField" not in stored or item["params"]:
                continue
            got = rebuild(item)[0]
            if not got or len(got) != 1 or not re.fullmatch(rf"return [\w.]+\.<{name}>k__BackingField;", got[0]):
                continue
            setter = next((s for s in entry["methods"] if s["name"] == "set_" + name and len(s["params"]) == 1), None)
            put = rebuild(setter)[0] if setter else None
            if setter and (not put or len(put) != 1 or not re.fullmatch(rf"[\w.]+\.<{name}>k__BackingField = value;", put[0])):
                continue
            autos[name] = bool(setter)
        if autos:
            find = re.compile(r"\.<(" + "|".join(map(re.escape, autos)) + r")>k__BackingField\b")
            for token, (lines, why) in list(results.items()):
                if lines:
                    results[token] = ([find.sub(r".\1", x) for x in lines], why)
            backing |= {f"<{n}>k__BackingField" for n in autos}
        try:
            field_lines = fields(program, int(entry["token"], 16) & 0xFFFFFF, lambda n: n.startswith(("CS$<>", "<>9")) and n not in mentioned or n in backing)
        except NotReadable as exc:
            field_lines = [f"// the fields could not be read: {exc}"]
        if last == "<PrivateImplementationDetails>":                      # reva-final-02: stays when a switch over texts uses its method
            field_lines = [x for x in field_lines if "__StaticArrayInitTypeSize" not in x and not re.search(r" \w{64};$", x)]
        yield from _guarded(lambda: labels.security((0x02, row)))
        own_name = re.sub(r"`\d+$", "", entry["name"].rsplit("/", 1)[-1])
        if row not in program.enclosing or program.enclosing[row] == row:
            own_name = re.sub(r"`\d+$", "", program._string(program._row(0x02, row)[1]))
        if own_name.startswith("<>f__AnonymousType"):
            yield "// an anonymous type of the program (new { ... }); it is written with names that C# accepts"
        try:
            ancestors = ([base] if show else []) + interfaces(program, row)                     # rx-26: the interfaces after the base class
        except NotReadable:
            ancestors = [base] if show else []
        unsafe = "unsafe " if any(re.match(r"(?:\w+ )*fixed |(?!\[|//)[^=(\"]*\*", x) for x in field_lines) else ""
        given, shown_type = int(count[1]) if count else 0, ident(own_name)
        limits = said.where((0x02, row), given)
        generic = said.names((0x02, row), given)
        if base in ("System.MulticastDelegate", "System.Delegate") and (line := said.delegate(entry, shown_type, generic, limits)):
            yield line
            yield ""
            return
        yield f"{said.type_words(row, entry['kind'])}{unsafe}{entry['kind']} {shown_type}{generic}{' : ' + ', '.join(ancestors) if ancestors else ''}{limits}"
        yield "{"
        for line in field_lines:
            yield "    " + line
        by_row = {m["owner"][1]: m for m in entry["methods"]}
        for event in events:                                              # rx-21: events
            add, remove = by_row.get(event["add"]), by_row.get(event["remove"])
            if not add or not remove:
                continue
            head = f"event {event['type']} {event['name']}" if _explicit(event["name"]) else f"{said.method_words(program._row(0x06, add['owner'][1])[2], entry['kind'], True)}event {event['type']} {ident(event['name'])}"
            shown_accessors |= {add["token"], remove["token"]}
            yield ""
            yield from ("    " + x for x in _guarded(lambda: labels.lines((0x14, event["index"]))))
            if event["name"] in backing:
                yield f"    {head};"
                done += bool(add["rva"]) + bool(remove["rva"])            # reference assemblies keep the event without code
                continue
            if not add["rva"] and not remove["rva"]:                      # abstract or in an interface: nothing to rebuild
                yield f"    {head};"
                continue
            yield f"    {head}"
            yield "    {"
            for word, item in (("add", add), ("remove", remove)):
                lines, why = rebuild(item)
                yield f"        {word}"
                yield "        {"
                if lines is None:
                    reasons[why] += 1
                    yield f"            // not rebuilt: {why}"
                else:
                    done += 1
                    gotos += any("goto " in x for x in lines)
                    yield from ("            " + x for x in lines)
                yield "        }"
            yield "    }"
        pairs = {}
        for item in entry["methods"]:
            word, prop_name = _accessor(item["name"])                     # rx-26: also IShape.get_Size (explicit) and interface accessors
            index = _indexer(item, word, prop_name, own_index)                         # rx-26: indexers, this[int i]
            if program._row(0x06, item["owner"][1])[2] & 0x800 and word and (index or len(item["params"]) == (word == "set")):
                pairs.setdefault((prop_name, tuple(k for k, _ in index)), {})[word] = (item, *rebuild(item))          # reva-final-02: more than one indexer
        for item in entry["methods"]:
            word, prop_name = _accessor(item["name"])
            pair = pairs.get((prop_name, tuple(k for k, _ in _indexer(item, word, prop_name, own_index)))) if word else None
            bare = pair is not None and all(p[1] is None and p[2] == "it has no IL" for p in pair.values())
            if pair is not None and any(p[0] is item for p in pair.values()) and (bare or all(p[1] is not None for p in pair.values())):
                if next(iter(pair.values()))[0] is item:
                    kind = item["returns"] if word == "get" else item["kinds"][-1]
                    levels = {w: program._row(0x06, p[0]["owner"][1])[2] for w, p in pair.items()}
                    most = max(levels.values(), key=lambda f: dotnet_declare.RANK.get(f & 7, 0))
                    front_words = "" if _explicit(prop_name) else said.method_words(most, entry["kind"], not bare)
                    narrow = {w: "" if _explicit(prop_name) or f & 7 == most & 7 else dotnet_declare.ACCESS.get(f & 7, "internal") + " " for w, f in levels.items()}
                    record = any(x["name"] == "<Clone>$" for x in entry["methods"])          # "with { X = 1 }" sets them behind the copy
                    tells = {w: ("set /* init */" if record else "init") if w == "set" and said.is_init(p[0]) else w for w, p in pair.items()}
                    shown_name = prop_name if _explicit(prop_name) else ident(prop_name)
                    index = _indexer(item, word, prop_name, own_index)
                    if index:
                        shown_name = re.sub(rf"(^|\.)(?:Item|{own_index})$", r"\1this", shown_name) + "[" + ", ".join(f"{type_name(k)} {ident(n)}" for k, n in index) + "]"
                    yield ""
                    prop = (_guarded(lambda: [labels.properties(row)]) + [{}])[0]
                    prop = said.property_of(item["owner"][1]) or (prop.get(prop_name) if isinstance(prop, dict) else None)
                    if prop and said.marked((0x17, prop), "RequiredMemberAttribute"):
                        front_words += "required "
                    if kind.endswith("&"):
                        kind = "ref " + kind[:-1]
                    if prop:
                        yield from ("    " + x for x in _guarded(lambda: labels.lines((0x17, prop))))
                    if index and own_index != "Item" and prop_name == own_index:
                        yield f'    [System.Runtime.CompilerServices.IndexerName("{own_index}")]'
                    if bare:                                              # rx-26: abstract or in an interface: int Size { get; set; }
                        yield f"    {front_words}{type_name(kind)} {shown_name} {{ {' '.join(narrow[w] + tells[w] + ';' for w in pair)} }}"
                        continue
                    if prop_name in autos:
                        yield f"    {front_words}{type_name(kind)} {shown_name} {{ {' '.join(narrow[w] + tells[w] + ';' for w in ('get', 'set') if w in pair)} }}"
                        done += len(pair)
                        continue
                    yield f"    {front_words}{type_name(kind)} {shown_name}"
                    yield "    {"
                    for word, (accessor, lines, _) in pair.items():
                        yield from ("        " + x for x in _guarded(lambda: labels.lines((0x06, accessor["owner"][1]), labels.method_flags(accessor["owner"][1]))))
                        yield f"        {narrow[word]}{tells[word]}"
                        yield "        {"
                        for line in lines:
                            yield "            " + line
                        yield "        }"
                        done += 1
                        gotos += any("goto " in x for x in lines)
                    yield "    }"
                continue
            if item["token"] in shown_accessors:
                continue
            if item["name"] == "<Main>" and any(m["name"] == "Main" for m in entry["methods"]):
                done += 1                                                 # the start the compiler adds for "async Task Main"
                continue
            lines, why = rebuild(item)
            if item["token"] in made and re.match(r"<[^<>]*>[bgn]__", item["name"]) and item["name"] not in mentioned:
                done += 1
                continue
            yield ""
            if item["token"] in getattr(program, "kept", {}):
                yield f"    // shown with the helper classes of the compiler: {program.kept[item['token']]}"
            back, front = [], []
            try:                                                          # rx-26: attributes, MarshalAs, In/Out/Optional of parameters
                back, front = labels.parameters(item)
            except NotReadable as exc:
                back = [f"// the attributes of the parameters could not be read: {exc}"]
            flags, owner = program._row(0x06, item["owner"][1])[2], (0x06, item["owner"][1])
            extension = said.marked(owner, "ExtensionAttribute")
            shown_parameters = said.parameters(item, front, extension)
            access = said.method_words(flags, entry["kind"], lines is not None)
            made_words = program.words.get(item["token"], "") if lines is not None else "unsafe " if "*" in item["returns"] + "".join(item["kinds"]) else ""
            kind = type_name(item["returns"])
            if kind.endswith("&"):
                kind = ("ref readonly " if 0 in item.get("param_rows", {}) and said.marked((0x08, item["param_rows"][0][0]), "IsReadOnlyAttribute") else "ref ") + kind[:-1]
            if item["name"] in (".ctor", ".cctor"):
                own = ident(own_name)
                head = f"static {own}()" if item["name"] == ".cctor" else f"{access}{made_words}{own}({shown_parameters})"
                start = next((k for k, x in enumerate(lines or []) if x.startswith(("base(", "this("))), None)
                if start is not None and all(re.fullmatch(r"this\.[\w@]+ = [^;]*;|\w[^=]* (V_|stack)\d+;|var tmp\d+ = new [^;]*;", x) for x in lines[:start]):
                    last_line = start                                      # reva-final-02: a lambda in the call takes more than one line
                    while last_line < len(lines) - 1 and lines[last_line + 1].startswith((" ", "{", "}")) and not (lines[last_line] == "}));" or lines[last_line].endswith(");")
                                                                                                                 and last_line == start):
                        last_line += 1
                    call = "\n    ".join(lines[start:last_line + 1]).removesuffix(";")
                    del lines[start:last_line + 1]
                    head += "" if call == "base()" else f" : {call}"
            elif item["name"] == "Finalize" and not item["params"] and flags & 0x40 and not flags & 0x100 and lines and lines[:2] == ["try", "{"] and \
                    lines[-4:] == ["finally", "{", "    base.Finalize();", "}"]:                  # reva-final-02: a destructor
                head, lines = f"{made_words}~{ident(own_name)}()", [x[4:] for x in lines[2:-5]]
            elif flags & 0x810 == 0x810 and item["name"] in ("op_Implicit", "op_Explicit", "op_CheckedExplicit"):
                word = {"op_Implicit": "implicit operator ", "op_Explicit": "explicit operator "}.get(item["name"], "explicit operator checked ")
                head = f"{access}{made_words}{word}{kind}({shown_parameters})"
            elif flags & 0x810 == 0x810 and item["name"] in dotnet_declare.OPERATOR:
                head = f"{access}{made_words}{kind} operator {dotnet_declare.OPERATOR[item['name']]}({shown_parameters})"
            else:
                apart = _explicit(item["name"])                           # rx-26: string IShape.Name() has no words in front
                access = "static " * bool(flags & 0x10) if apart else access
                if item["native"] or item["impl"] & 0x1000 and lines is None:
                    access += "extern "
                same = flags & 0x40 and not flags & 0x100 or apart        # an override may not say the limits again
                head = f"{access}{made_words}{kind} {type_name(item['name']) if apart else ident(item['name'])}{said.names(owner)}({shown_parameters}){said.where(owner, None, bool(same))}"
            required = said.marked(owner, "CompilerFeatureRequiredAttribute")      # the compiler writes a mark for old compilers itself
            yield from ("    " + x for x in _guarded(lambda: labels.lines((0x06, item["owner"][1]), labels.method_flags(item["owner"][1]), lambda own, text:
                                                                          required and own == "System.ObsoleteAttribute" and "required members" in text)))
            yield from ("    " + x for x in _guarded(lambda: labels.security((0x06, item["owner"][1]))) + back)
            if lines is None and why == "it has no IL":                  # rx-21: abstract, extern and interface methods end with ";"
                yield f"    {head};"
                continue
            yield f"    {head}"
            if lines is None:
                reasons[why] += 1
                yield f"    // not rebuilt: {why}"
                continue
            done += 1
            gotos += any("goto " in x for x in lines)
            yield "    {"
            for line in lines:
                yield "        " + line
            yield "    }"
        yield "}"
        yield ""

    for entry in program.types:
        parts[int(entry["token"], 16) & 0xFFFFFF] = [dotnet_declare.plain(y) for x in one_type(entry) for y in x.split("\n")]
    yield from _joined(program, parts)
    program.rebuilt = {"methods": done, "not_rebuilt": sum(reasons.values()), "reasons": dict(reasons.most_common(20)), "with_goto": gotos,
                       "helpers_undone": getattr(program, "hidden_helpers", 0), "helpers_left": len(getattr(program, "kept", {}))}
