"""How C# declares a type or a member (gap G55, reva-final-02). Used by dotnet_source.py.

The metadata of a .NET program keeps the words of a declaration as numbers: flags, constants, limits of type parameters. This module writes them
as the words again: delegates, const, readonly, operators, "where T : ...", default values, out, in and params. What has no word in C# stays as it was.
"""
from __future__ import annotations

import re
import struct

from . import dotnet_attrs
from .dotnet import NotReadable

ACCESS = {1: "private", 2: "private protected", 3: "internal", 4: "protected", 5: "protected internal", 6: "public"}
RANK = {1: 0, 2: 1, 3: 2, 4: 2, 5: 3, 6: 4}
TYPE_ACCESS = {0: "internal", 1: "public", 2: "public", 3: "private", 4: "protected", 5: "internal", 6: "private protected", 7: "protected internal"}
CS = "System.Runtime.CompilerServices."
OPERATOR = {"op_Addition": "+", "op_Subtraction": "-", "op_Multiply": "*", "op_Division": "/", "op_Modulus": "%", "op_BitwiseAnd": "&", "op_BitwiseOr": "|",
            "op_ExclusiveOr": "^", "op_LeftShift": "<<", "op_RightShift": ">>", "op_UnsignedRightShift": ">>>", "op_Equality": "==", "op_Inequality": "!=",
            "op_LessThan": "<", "op_GreaterThan": ">", "op_LessThanOrEqual": "<=", "op_GreaterThanOrEqual": ">=", "op_UnaryNegation": "-", "op_UnaryPlus": "+",
            "op_LogicalNot": "!", "op_OnesComplement": "~", "op_Increment": "++", "op_Decrement": "--", "op_True": "true", "op_False": "false",
            "op_CheckedAddition": "checked +", "op_CheckedSubtraction": "checked -", "op_CheckedMultiply": "checked *", "op_CheckedDivision": "checked /",
            "op_CheckedUnaryNegation": "checked -", "op_CheckedIncrement": "checked ++", "op_CheckedDecrement": "checked --"}
UNARY = {"op_UnaryNegation": "-", "op_UnaryPlus": "+", "op_LogicalNot": "!", "op_OnesComplement": "~"}
NUMBER = {4: "<b", 5: "<B", 6: "<h", 7: "<H", 8: "<i", 9: "<I", 10: "<q", 11: "<Q", 12: "<f", 13: "<d"}
KIND = {2: "bool", 3: "char", 4: "sbyte", 5: "byte", 6: "short", 7: "ushort", 8: "int", 9: "uint", 10: "long", 11: "ulong", 12: "float", 13: "double"}


class Declare:
    """The declarations of one program."""

    def __init__(self, program):
        self.p, self.labels = program, dotnet_attrs.reader(program)
        self.constants, self.limits, self.params = {}, {}, {}
        for i in range(1, program.rows[0x0B] + 1):
            kind, owner, blob = program._row(0x0B, i)
            self.constants[owner] = (kind & 255, blob)
        for i in range(1, program.rows[0x2A] + 1):
            number, flags, owner, name = program._row(0x2A, i)
            self.params.setdefault(owner, {})[number] = (i, flags, program._string(name))
        for i in range(1, program.rows[0x2C] + 1):
            owner, kind = program._row(0x2C, i)
            self.limits.setdefault(owner[1] if type(owner) is tuple else owner, []).append(kind)
        self.values = None

    def marked(self, parent: tuple, name: str) -> bool:
        return (CS + name if "." not in name else name) in self.labels.names(parent)

    def is_value(self, kind: str) -> bool:
        """Whether a type name is a value type, as far as this file tells it."""
        from .dotnet_source import type_name
        if self.values is None or self.values[0] != len(self.p.value_types):
            self.values = len(self.p.value_types), {type_name(n) for n in self.p.value_types}
        return kind in self.values[1] or kind in KIND.values() or kind in ("decimal", "nint", "nuint") or kind.startswith("System.Nullable<")

    # --- constants ---
    def constant(self, parent: tuple, kind: str) -> str | None:
        """The value of a const field or of a parameter, as C# writes it for that type; None when there is none."""
        if parent not in self.constants:
            return None
        code, blob = self.constants[parent]
        raw = self.p._heap_item("#Blob", blob)
        if code == 0x0E:
            return dotnet_attrs._text(raw.decode("utf-16-le", "surrogatepass"))
        if code == 0x12:
            return "default" if self.is_value(kind) or re.fullmatch(r"T\w*", kind) else "null"
        if code == 2:
            return "true" if raw[:1] != b"\0" else "false"
        if code == 3:
            n = struct.unpack("<H", raw[:2])[0]
            return f"'{chr(n)}'" if 32 <= n < 127 and n not in (39, 92) else f"'\\u{n:04x}'"
        if code not in NUMBER:
            raise NotReadable("a constant of an unknown kind")
        value = struct.unpack(NUMBER[code], raw)[0]
        if code in (12, 13):
            word = KIND[code]
            if value != value or value in (float("inf"), float("-inf")):
                return f"{word}.NaN" if value != value else f"{word}.{'Positive' if value > 0 else 'Negative'}Infinity"
            if code == 12:                                                 # the shortest text that gives the same float
                return next(t for t in (f"{value:.{n}g}" for n in range(6, 12)) if struct.pack("<f", float(t)) == raw) + "f"
            return repr(value) + ("" if "." in repr(value) or "e" in repr(value) else ".0")
        bare = kind.removeprefix("System.Nullable<").removesuffix(">")
        text = str(value)
        if bare == KIND[code] or bare in KIND.values() or bare == "?":
            return text + {"long": "L", "ulong": "UL", "uint": "u"}.get(KIND[code], "")
        return f"({bare}){text if value >= 0 else f'({text})'}"             # an enum

    def money(self, parent: tuple) -> str | None:
        """The value of a decimal constant (it stands in an attribute)."""
        for ctor, blob in self.labels.by_parent.get(parent, ()):
            try:
                owner, text = self.labels.one(ctor, blob)
            except NotReadable:
                continue
            m = re.search(r"DecimalConstant\((.*)\)$", text)
            if m and owner.endswith("DecimalConstantAttribute"):
                nums = [int(re.sub(r"\(\w+\)|[uUlL()]", "", x)) for x in m[1].split(", ")]
                if len(nums) == 5:
                    scale, sign, *rest = nums
                    digits = str(sum((n & 0xFFFFFFFF) << s for n, s in zip(rest, (64, 32, 0)))).rjust(scale + 1, "0")
                    return ("-" if sign else "") + (digits[:-scale] + "." + digits[-scale:] if scale else digits) + "m"
        return None

    # --- modifiers ---
    def modifiers(self, blob: bytes, at: int) -> list:
        """Names of the "required modifiers" at one place of a signature: IsVolatile, IsExternalInit ..."""
        from .dotnet import _Blob
        out, r = [], _Blob(blob)
        r.pos = at
        while r.pos < len(blob) and blob[r.pos] in (0x1F, 0x20):
            r.pos += 1
            token = r.number()
            table = (0x02, 0x01, 0x1B)[token & 3] if token & 3 < 3 else None
            try:
                out.append(self.p._type_name(table, token >> 2) if table else "?")
            except NotReadable:
                out.append("?")
        return out

    def is_init(self, item: dict) -> bool:
        blob = self.p._heap_item("#Blob", self.p._row(0x06, item["owner"][1])[4])
        return any(x.endswith("IsExternalInit") for x in self.modifiers(blob, 2))

    def property_of(self, method: int) -> int | None:
        """The row of the property that a get or set method belongs to."""
        if not hasattr(self, "owned"):
            self.labels.events(0)
            self.owned = {m: row for (table, row), kinds in self.labels.semantics.items() if table == 0x17 for m in kinds.values()}
        return self.owned.get(method)

    # --- types ---
    def type_words(self, row: int, kind: str) -> str:
        flags = self.p._row(0x02, row)[0]
        words = [TYPE_ACCESS[flags & 7]]
        if kind == "class":
            words += ["static"] if flags & 0x180 == 0x180 else ["abstract"] if flags & 0x80 else ["sealed"] if flags & 0x100 else []
        if kind == "struct":
            words += ["readonly"] if self.marked((0x02, row), "IsReadOnlyAttribute") else []
            words += ["ref"] if self.marked((0x02, row), "IsByRefLikeAttribute") else []
        return " ".join(words) + " "

    def names(self, owner: tuple, count: int | None = None) -> str:
        """<T, U> with the attributes and in/out of each parameter."""
        rows = [self.params.get(owner, {})[n] for n in sorted(self.params.get(owner, {}))]
        if count is not None:
            rows = rows[-count:] if count else []
        parts = []
        for index, flags, name in rows:
            marks = [x for x in self.labels.lines((0x2A, index)) if x.startswith("[")]
            parts.append("".join(x + " " for x in marks) + {1: "out ", 2: "in "}.get(flags & 3, "") + name)
        return f"<{', '.join(parts)}>" if parts else ""

    def where(self, owner: tuple, count: int | None = None, short: bool = False) -> str:
        """ where T : class, IShape, new() ... ; short: what an override may repeat."""
        from .dotnet_source import type_name
        rows = [self.params.get(owner, {})[n] for n in sorted(self.params.get(owner, {}))]
        if count is not None:
            rows = rows[-count:] if count else []
        out = ""
        for index, flags, name in rows:
            parts = []
            if flags & 4:
                parts.append("class")
            if flags & 8:
                parts.append("unmanaged" if self.marked((0x2A, index), "IsUnmanagedAttribute") else "struct")
            if not short:
                if owner[0] == 0x02:
                    self.p.owner_type, self.p.owner_method = owner, None
                else:
                    self.p.owner_type, self.p.owner_method = (0x02, self.p.method_owner.get(owner[1], 0)), owner
                for kind in self.limits.get(index, ()):
                    text = type_name(self.p._type_name(*kind))
                    if text not in ("System.ValueType", "object") or not flags & 8 and text != "object":
                        parts.append(text)
                if flags & 0x10 and not flags & 8:
                    parts.append("new()")
                if flags & 0x20:
                    parts.append("allows ref struct")
            if parts:
                out += f" where {name} : {', '.join(parts)}"
        return out

    # --- members ---
    def field(self, k: int, kind: str) -> tuple:
        """(words in front of a field, " = value" of a constant)."""
        flags, _, blob = self.p._row(0x04, k)
        words = [ACCESS.get(flags & 7, "internal")]
        value = ""
        if flags & 0x40:
            text = self.constant((0x04, k), kind)
            if text is not None:
                return " ".join(words + ["const"]) + " ", f" = {text}"
        elif kind == "decimal" and flags & 0x30 == 0x30 and (text := self.money((0x04, k))):
            return " ".join(words + ["const"]) + " ", f" = {text}"
        words += ["static"] if flags & 0x10 else []
        words += ["readonly"] if flags & 0x20 else []
        words += ["volatile"] if any(x.endswith("IsVolatile") for x in self.modifiers(self.p._heap_item("#Blob", blob), 1)) else []
        words += ["required"] if self.marked((0x04, k), "RequiredMemberAttribute") else []
        return " ".join(words) + " ", value

    def method_words(self, flags: int, inside: str, body: bool) -> str:
        """public static ... of a method; inside: the kind of the type around it."""
        if inside == "interface":
            words = [ACCESS.get(flags & 7, "internal")] if flags & 7 != 6 else []
            words += ["static"] if flags & 0x10 else []
            words += (["abstract"] if flags & 0x400 else ["virtual"] if flags & 0x40 else []) if flags & 0x10 else []
            return "".join(w + " " for w in words)
        words = [ACCESS.get(flags & 7, "internal")] + (["static"] if flags & 0x10 else [])
        if flags & 0x40:
            new, final, empty = flags & 0x100, flags & 0x20, flags & 0x400
            if new:
                words += ["abstract"] if empty else [] if final else ["virtual"]
            else:
                words += ["abstract"] if empty else ["sealed"] if final else []
                words.append("override")
        return " ".join(words) + " "

    def by_ref(self, item: dict, n: int) -> str:
        """out, in, ref readonly or ref of parameter n (from 0)."""
        row, flags = item.get("param_rows", {}).get(n + 1, (None, 0))
        if flags & 3 == 2:
            return "out"
        if row is not None and self.marked((0x08, row), "IsReadOnlyAttribute"):
            return "in"
        if row is not None and self.marked((0x08, row), "RequiresLocationAttribute"):
            return "ref readonly"
        return "ref"

    def parameters(self, item: dict, front: list, extension: bool = False) -> str:
        """The parameters of a method between ( and ), with ref, out, in, params, this and their default values."""
        from .dotnet_source import ident, type_name
        total, ends = len(item["kinds"]), []
        rows = item.get("param_rows", {})
        open_ = True                                                      # a default value is only allowed when every parameter behind has one
        for n in range(total - 1, -1, -1):
            row, flags = rows.get(n + 1, (None, 0))
            kind = type_name(item["kinds"][n])
            many = row is not None and (self.marked((0x08, row), "System.ParamArrayAttribute") or self.marked((0x08, row), "ParamCollectionAttribute"))
            text = None
            if flags & 0x10 and not many and not kind.endswith("&"):
                text = self.constant((0x08, row), kind) or (self.money((0x08, row)) if kind == "decimal" else None)
            ends.append((many, text if open_ else None, text))
            open_ = open_ and (text is not None or many)
        out = []
        for n, (many, text, value) in zip(range(total), reversed(ends)):
            kind = type_name(item["kinds"][n])
            marks = front[n] if n < len(front) else ""
            if text is None and value is not None:
                marks = f"[System.Runtime.InteropServices.Optional, System.Runtime.InteropServices.DefaultParameterValue({value})] " + marks.replace("[System.Runtime.InteropServices.Optional] ", "")
            elif text is not None:
                marks = marks.replace("[System.Runtime.InteropServices.Optional] ", "")
            word = "this " if extension and n == 0 else "params " if many else ""
            if kind.endswith("&"):
                kind, word = kind[:-1], word + self.by_ref(item, n) + " "
            out.append(f"{marks}{word}{kind} {ident(item['params'][n])}" + (f" = {text}" if text is not None else ""))
        return ", ".join(out)

    def delegate(self, entry: dict, name: str, generic: str, limits: str) -> str | None:
        """public delegate int Work(int a); or None when the class is not the usual shape."""
        from .dotnet_source import type_name
        invoke = [m for m in entry["methods"] if m["name"] == "Invoke"]
        if len(invoke) != 1 or not {m["name"] for m in entry["methods"]} <= {".ctor", "Invoke", "BeginInvoke", "EndInvoke"} or invoke[0]["rva"] or invoke[0]["problem"]:
            return None
        item, row = invoke[0], int(entry["token"], 16) & 0xFFFFFF
        back, front = self.labels.parameters(item)
        kind = type_name(item["returns"])
        kind = "ref " + kind[:-1] if kind.endswith("&") else kind
        unsafe = "unsafe " if "*" in kind + "".join(item["kinds"]) else ""
        return "\n".join([*back, f"{TYPE_ACCESS[self.p._row(0x02, row)[0] & 7]} {unsafe}delegate {kind} {name}{generic}({self.parameters(item, front)}){limits};"])


def reader(program) -> Declare:
    if not hasattr(program, "declares"):
        program.declares = Declare(program)
    return program.declares


MADE = re.compile(r"(?<![\w>])(@?)<([\w.,|]*)>([\w$|]+)")               # <>c, <Main>b__0, <G>$1F: never List<int>, there a name stands in front
QUOTED = re.compile(r'("(?:[^"\\]|\\.)*")')


def plain(line: str) -> str:
    """Names that only the compiler may write (anonymous types, the copy method of a record, helper classes that stay) as names C# accepts:
    <>f__AnonymousType0 is AnonymousType0, <A>j__TPar is A_TPar, <Clone>$ is Clone__. Texts and remarks stay as they are."""
    if "<" not in line or line.lstrip().startswith("//"):
        return line

    def name(m):
        rest = m[3].replace("$", "__").replace("|", "_")
        rest = rest.removeprefix("f__") if rest.startswith("f__AnonymousType") else "_TPar" if rest == "j__TPar" else "_Field" if rest == "i__Field" else rest
        out = re.sub(r"\W", "_", m[2]) + (rest if not m[2] or rest[0] == "_" else "_" + rest)
        return "_" + out if out[0].isdigit() else out
    parts = QUOTED.split(line)
    for i in range(0, len(parts), 2):
        if "<" in parts[i]:
            parts[i] = MADE.sub(name, MADE.sub(name, parts[i]).replace("<PrivateImplementationDetails>", "PrivateImplementationDetails__"))
    return "".join(parts)
