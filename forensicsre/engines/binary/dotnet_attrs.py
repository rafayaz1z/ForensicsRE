"""Attributes and events of a .NET program, written as C# (gap G55, rx-21). Used by dotnet_source.py.

Analogy: an attribute is a label stuck on a class or a method ("[Obsolete]"). The label's values are stored packed in one blob; this module
unpacks them by the rules of ECMA-335 (partition II, 23.3). An event is a pair of methods (add and remove) that the metadata ties to one
name; when the compiler wrote both for us, C# shows one line: "public event EventHandler Opened;".

Nothing here runs code. A blob whose packing does not add up exactly is not guessed at: the attribute is shown by its name with a note.
"""
from __future__ import annotations

import re
import struct

from .dotnet import NotReadable, _Blob

# Labels the compiler sticks on by itself; C# writes them as keywords or not at all (ILSpy leaves them out too).
HIDDEN = {
    "System.Runtime.CompilerServices.CompilerGeneratedAttribute", "System.Runtime.CompilerServices.AsyncStateMachineAttribute",
    "System.Runtime.CompilerServices.IteratorStateMachineAttribute", "System.Runtime.CompilerServices.AsyncIteratorStateMachineAttribute",
    "System.Runtime.CompilerServices.NullableAttribute", "System.Runtime.CompilerServices.NullableContextAttribute",
    "System.Runtime.CompilerServices.NullablePublicOnlyAttribute", "System.Runtime.CompilerServices.IsReadOnlyAttribute",
    "System.Runtime.CompilerServices.IsByRefLikeAttribute", "System.Runtime.CompilerServices.ExtensionAttribute",
    "System.ParamArrayAttribute", "System.Runtime.CompilerServices.DecimalConstantAttribute", "System.Runtime.CompilerServices.DynamicAttribute",
    "System.Runtime.CompilerServices.TupleElementNamesAttribute", "System.Runtime.CompilerServices.IsUnmanagedAttribute",
    "System.Runtime.CompilerServices.RefSafetyRulesAttribute", "System.Runtime.CompilerServices.ScopedRefAttribute",
    "System.Runtime.CompilerServices.RequiredMemberAttribute", "System.Runtime.CompilerServices.CompilerFeatureRequiredAttribute",
    "System.Runtime.CompilerServices.IsExternalInit", "System.Runtime.CompilerServices.NativeIntegerAttribute",
    "System.Runtime.CompilerServices.ParamCollectionAttribute", "Microsoft.CodeAnalysis.EmbeddedAttribute",
    "System.Diagnostics.DebuggerStepThroughAttribute", "System.Runtime.CompilerServices.AsyncMethodBuilderAttribute",
}
MAX_ATTRIBUTES = 64           # per member: more are left out with a note
IOP = "System.Runtime.InteropServices."
UNMANAGED = {0x02: "Bool", 0x03: "I1", 0x04: "U1", 0x05: "I2", 0x06: "U2", 0x07: "I4", 0x08: "U4", 0x09: "I8", 0x0A: "U8", 0x0B: "R4", 0x0C: "R8",
             0x0F: "Currency", 0x13: "BStr", 0x14: "LPStr", 0x15: "LPWStr", 0x16: "LPTStr", 0x17: "ByValTStr", 0x19: "IUnknown", 0x1A: "IDispatch",
             0x1B: "Struct", 0x1C: "Interface", 0x1D: "SafeArray", 0x1E: "ByValArray", 0x1F: "SysInt", 0x20: "SysUInt", 0x22: "VBByRefStr",
             0x23: "AnsiBStr", 0x24: "TBStr", 0x25: "VariantBool", 0x26: "FunctionPtr", 0x28: "AsAny", 0x2A: "LPArray", 0x2B: "LPStruct",
             0x2C: "CustomMarshaler", 0x2D: "Error", 0x2E: "IInspectable", 0x2F: "HString", 0x30: "LPUTF8Str"}   # rx-26: ECMA-335 II.23.4
ACTIONS = {1: "Request", 2: "Demand", 3: "Assert", 4: "Deny", 5: "PermitOnly", 6: "LinkDemand", 7: "InheritanceDemand", 8: "RequestMinimum",
           9: "RequestOptional", 10: "RequestRefuse"}
MAX_ARRAY = 256               # values of one array in an attribute


def _text(value: str) -> str:
    out = []
    for ch in value:
        out.append({"\\": "\\\\", "\"": "\\\"", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\0": "\\0"}.get(ch) or
                   (ch if " " <= ch < "\x7f" else f"\\u{ord(ch):04x}" if ord(ch) < 0x10000 else ch))
    return "\"" + "".join(out) + "\""


def short(name: str) -> str:
    """System.ObsoleteAttribute -> System.Obsolete, as C# allows."""
    head, _, rest = name.partition("<")
    if head.endswith("Attribute") and len(head.rsplit(".", 1)[-1]) > len("Attribute"):
        head = head[:-len("Attribute")]
    return head + ("<" + rest if rest else "")


class _Reader:
    def __init__(self, program, data: bytes):
        self.p, self.r = program, _Blob(data)

    def u(self, fmt: str):
        size = struct.calcsize(fmt)
        if self.r.pos + size > len(self.r.data):
            raise NotReadable("the values of an attribute are cut short")
        value = struct.unpack_from(fmt, self.r.data, self.r.pos)[0]
        self.r.pos += size
        return value

    def ser_string(self):
        if self.r.pos < len(self.r.data) and self.r.data[self.r.pos] == 0xFF:
            self.r.pos += 1
            return None
        n = self.r.number()
        if self.r.pos + n > len(self.r.data):
            raise NotReadable("a text in an attribute runs past its end")
        raw = self.r.data[self.r.pos:self.r.pos + n]
        self.r.pos += n
        return raw.decode("utf-8", "replace")


def _type_from_text(text: str) -> str:
    """'Name.Space.Outer+Inner, Assembly, Version=...' -> Name.Space.Outer.Inner"""
    depth, cut = 0, len(text)
    for i, ch in enumerate(text):
        depth += ch == "["
        depth -= ch == "]"
        if ch == "," and depth == 0:
            cut = i
            break
    name = text[:cut].strip().replace("+", ".")
    return re.sub(r"`\d+", "", name)


_PRIM = {0x02: "?", 0x03: "<H", 0x04: "<b", 0x05: "<B", 0x06: "<h", 0x07: "<H", 0x08: "<i", 0x09: "<I", 0x0A: "<q", 0x0B: "<Q",
         0x0C: "<f", 0x0D: "<d"}
_ENUM_SIZE = {1: "<b", 2: "<h", 4: "<i", 8: "<q"}
_ENUM_KIND = {0x02: 1, 0x03: 2, 0x04: 1, 0x05: 1, 0x06: 2, 0x07: 2, 0x08: 4, 0x09: 4, 0x0A: 8, 0x0B: 8}


class Attributes:
    """Reads and writes the attributes of one program; made once per program (program.attribute_reader)."""

    def __init__(self, program):
        self.p = program
        self.by_parent = {}
        for i in range(1, program.rows[0x0C] + 1):
            try:
                parent, ctor, blob = program._row(0x0C, i)
            except NotReadable:
                continue
            self.by_parent.setdefault(parent, []).append((ctor, blob))
        self.enum_names = {}                         # full name of an enum in this file -> (its row, size)
        for index in range(1, program.rows[0x02] + 1):
            try:
                row = program._row(0x02, index)
                if row[3][1] and program._type_name(*row[3]) == "System.Enum":
                    self.enum_names[program._type_name(0x02, index).replace("/", ".")] = index
            except NotReadable:
                continue
        self.events_of, self.semantics = None, None

    # --- the type of a constructor parameter ---

    def _enum(self, name: str):
        """(size, {value: name}) of an enum of this file, or (4, {}) for one of another file: most enums are int."""
        index = self.enum_names.get(name.replace("/", "."))
        if index is None:
            return 4, {}, True
        size, names = 4, {}
        if not hasattr(self.p, "constants"):
            rows = (self.p._row(0x0B, i) for i in range(1, self.p.rows[0x0B] + 1))
            self.p.constants = {owner[1]: (kind & 255, blob) for kind, owner, blob in rows if owner[0] == 0x04}
        for k, owner in self.p.field_owner.items():
            if owner != index:
                continue
            flags, fname, sig = self.p._row(0x04, k)
            if not flags & 0x10:
                raw = self.p._heap_item("#Blob", sig)
                size = _ENUM_KIND.get(raw[1] if len(raw) > 1 else 0, 4)
                continue
            code, blob = self.p.constants.get(k, (0, 0))
            raw = self.p._heap_item("#Blob", blob) if blob else b""
            if raw and code in range(2, 12):
                names.setdefault(int.from_bytes(raw, "little", signed=code in (4, 6, 8, 10)), self.p._string(fname))
        return size, names, False

    def _param(self, r: _Blob, depth: int = 0):
        if depth > 4:
            raise NotReadable("an attribute parameter is nested too deeply")
        code = r.byte()
        while code in (0x1F, 0x20):                 # modifiers
            r.number()
            code = r.byte()
        if code in _PRIM or code == 0x0E:
            return ("prim", code)
        if code == 0x1C:
            return ("object",)
        if code == 0x1D:
            return ("array", self._param(r, depth + 1))
        if code in (0x11, 0x12):
            value = r.number()
            table = (0x02, 0x01, 0x1B)[value & 3] if value & 3 < 3 else None
            if table is None:
                raise NotReadable("an attribute parameter of an unknown kind")
            name = self.p._type_name(table, value >> 2)
            if code == 0x12:
                if name == "System.Type":
                    return ("type",)
                raise NotReadable("an attribute parameter of a class type")
            size, names, guessed = self._enum(name)
            return ("enum", size, names, name, guessed)
        raise NotReadable("an attribute parameter of an unknown kind")

    def _named_type(self, rd: _Reader, depth: int = 0):
        code = rd.r.byte()
        if code in _PRIM or code == 0x0E:
            return ("prim", code)
        if code == 0x50:
            return ("type",)
        if code == 0x51:
            return ("object",)
        if code == 0x1D:
            if depth > 4:
                raise NotReadable("an attribute value is nested too deeply")
            return ("array", self._named_type(rd, depth + 1))
        if code == 0x55:
            name = _type_from_text(rd.ser_string() or "")
            size, names, guessed = self._enum(name)
            return ("enum", size, names, name, guessed)
        raise NotReadable("an attribute value of an unknown kind")

    # --- values ---

    def _value(self, rd: _Reader, kind, depth: int = 0) -> str:
        if depth > 6:
            raise NotReadable("an attribute value is nested too deeply")
        if kind[0] == "prim":
            code = kind[1]
            if code == 0x0E:
                text = rd.ser_string()
                return "null" if text is None else _text(text)
            value = rd.u(_PRIM[code])
            if code == 0x02:
                return "true" if value else "false"
            if code == 0x03:
                return "'\\''" if value == 39 else "'\\\\'" if value == 92 else f"'{chr(value)}'" if 32 <= value < 127 else f"'\\u{value:04x}'"
            if code == 0x0C:
                return (repr(value) if value == value and abs(value) != float("inf") else "float.NaN" if value != value else
                        ("float.PositiveInfinity" if value > 0 else "float.NegativeInfinity")) + ("f" if value == value and abs(value) != float("inf") else "")
            if code == 0x0D:
                return repr(value) if value == value and abs(value) != float("inf") else "double.NaN" if value != value else \
                    ("double.PositiveInfinity" if value > 0 else "double.NegativeInfinity")
            return str(value) + {0x09: "u", 0x0A: "L", 0x0B: "UL"}.get(code, "")
        if kind[0] == "type":
            text = rd.ser_string()
            return "null" if text is None else f"typeof({_type_from_text(text)})"
        if kind[0] == "enum":
            _, size, names, name, _ = kind
            value = rd.u(_ENUM_SIZE[size])
            shown = name.replace("/", ".")
            return f"{shown}.{names[value]}" if value in names else f"({shown}){value}"
        if kind[0] == "object":
            return self._value(rd, self._named_type(rd), depth + 1)
        if kind[0] == "array":
            count = rd.u("<I")
            if count == 0xFFFFFFFF:
                return "null"
            if count > MAX_ARRAY:
                raise NotReadable("an array in an attribute is too long to show")
            items = [self._value(rd, kind[1], depth + 1) for _ in range(count)]
            return f"new {self._kind_name(kind[1])}[] {{ {', '.join(items)} }}" if items else f"new {self._kind_name(kind[1])}[0]"
        raise NotReadable("an attribute value of an unknown kind")

    @staticmethod
    def _kind_name(kind) -> str:
        if kind[0] == "prim":
            return {0x02: "bool", 0x03: "char", 0x04: "sbyte", 0x05: "byte", 0x06: "short", 0x07: "ushort", 0x08: "int", 0x09: "uint",
                    0x0A: "long", 0x0B: "ulong", 0x0C: "float", 0x0D: "double", 0x0E: "string"}[kind[1]]
        return {"type": "System.Type", "object": "object"}.get(kind[0]) or (kind[3].replace("/", ".") if kind[0] == "enum" else "object")

    # --- one attribute ---

    def _ctor(self, ctor):
        table, index = ctor
        if table == 0x06:
            blob = self.p._row(0x06, index)[4]
            owner = self.p._type_name(0x02, self.p.method_owner.get(index, 0))
        else:
            (t, i), _, blob = self.p._row(0x0A, index)
            if t not in (0x01, 0x02, 0x1B):
                raise NotReadable("an attribute made by an unexpected kind of method")
            owner = self.p._type_name(t, i)
        return owner, self.p._heap_item("#Blob", blob)

    def one(self, ctor, blob) -> tuple:
        """(full name of the attribute class, C# text) of one attribute."""
        owner, sig = self._ctor(ctor)
        from .dotnet_source import type_name
        name = type_name(owner)
        r = _Blob(sig)
        r.byte()
        count = r.number()
        if count > 64:
            raise NotReadable("an attribute constructor with too many parameters")
        if r.byte() != 0x01:
            raise NotReadable("an attribute constructor that returns something")
        kinds = [self._param(r) for _ in range(count)]
        data = self.p._heap_item("#Blob", blob)
        rd = _Reader(self.p, data)
        if not data and not kinds:
            return owner, short(name)
        if rd.u("<H") != 1:
            raise NotReadable("the values of an attribute do not start with their mark")
        values = [self._value(rd, k) for k in kinds]
        for _ in range(rd.u("<H")):
            what = rd.r.byte()
            if what not in (0x53, 0x54):
                raise NotReadable("a named value of an attribute is neither field nor property")
            kind = self._named_type(rd)
            key = rd.ser_string() or "?"
            values.append(f"{key} = {self._value(rd, kind)}")
        if rd.r.pos != len(data):
            raise NotReadable("the values of an attribute do not add up")
        return owner, short(name) + (f"({', '.join(values)})" if values else "")

    # --- attributes that C# writes for flags of the metadata ("pseudo attributes") ---

    def method_flags(self, index: int) -> tuple:
        """MethodImpl, DllImport and PreserveSig of one method row, as ILSpy and the compiler write them."""
        p, out = self.p, []
        _, impl, flags, _, _, _ = p._row(0x06, index)
        if not hasattr(self, "pinvoke"):
            self.pinvoke = {}
            for i in range(1, p.rows[0x1C] + 1):
                mapping, (table, row), name, scope = p._row(0x1C, i)
                if table == 0x06:
                    self.pinvoke[row] = (mapping, p._string(name), p._string(p._row(0x1A, scope)[0]) if scope else "?")
        options = [n for bit, n in ((0x8, "NoInlining"), (0x10, "ForwardRef"), (0x20, "Synchronized"), (0x40, "NoOptimization"),
                                    (0x100, "AggressiveInlining"), (0x200, "AggressiveOptimization"), (0x1000, "InternalCall"), (0x4, "Unmanaged")) if impl & bit]
        if impl & 3 == 0 and options:
            out.append("System.Runtime.CompilerServices.MethodImpl(" + " | ".join("System.Runtime.CompilerServices.MethodImplOptions." + o for o in options) + ")")
        if flags & 0x2000 and index in self.pinvoke:
            mapping, entry, module = self.pinvoke[index]
            name = p._string(p._row(0x06, index)[3])
            parts = [_text(module)]
            if entry and entry != name:
                parts.append(f"EntryPoint = {_text(entry)}")
            charset = {2: "Ansi", 4: "Unicode", 6: "Auto"}.get(mapping & 6)
            if charset:
                parts.append(f"CharSet = System.Runtime.InteropServices.CharSet.{charset}")
            if mapping & 1:
                parts.append("ExactSpelling = true")
            if mapping & 0x40:
                parts.append("SetLastError = true")
            conv = {0x200: "Cdecl", 0x300: "StdCall", 0x400: "ThisCall", 0x500: "FastCall"}.get(mapping & 0x700)
            if conv:
                parts.append(f"CallingConvention = System.Runtime.InteropServices.CallingConvention.{conv}")
            if not impl & 0x80:
                parts.append("PreserveSig = false")
            out.append("System.Runtime.InteropServices.DllImport(" + ", ".join(parts) + ")")
        elif impl & 0x80:
            out.append("System.Runtime.InteropServices.PreserveSig")
        return tuple(out)

    def type_flags(self, index: int, kind: str) -> tuple:
        """Serializable, ComImport and StructLayout of one type row."""
        p, out = self.p, []
        flags = p._row(0x02, index)[0]
        if flags & 0x2000:
            out.append("System.Serializable")
        if flags & 0x1000:
            out.append("System.Runtime.InteropServices.ComImport")
        if kind in ("class", "struct"):
            if not hasattr(self, "layouts"):
                self.layouts = {}
                for i in range(1, p.rows[0x0F] + 1):
                    pack, size, parent = p._row(0x0F, i)
                    self.layouts[parent] = (pack, size)
            layout = {0: "Auto", 8: "Sequential", 0x10: "Explicit"}.get(flags & 0x18, "Auto")
            charset = {0x10000: "Unicode", 0x20000: "Auto"}.get(flags & 0x30000)
            pack, size = self.layouts.get(index, (0, 0))
            if layout != ("Sequential" if kind == "struct" else "Auto") or pack or size or charset:
                parts = [f"System.Runtime.InteropServices.LayoutKind.{layout}"] + ([f"CharSet = System.Runtime.InteropServices.CharSet.{charset}"] if charset else []) + \
                    ([f"Pack = {pack}"] if pack else []) + ([f"Size = {size}"] if size else [])
                out.append("System.Runtime.InteropServices.StructLayout(" + ", ".join(parts) + ")")
        return tuple(out)

    def field_flags(self, index: int, flags: int) -> tuple:
        """NonSerialized and FieldOffset of one field row."""
        if not hasattr(self, "offsets"):
            self.offsets = {}
            for i in range(1, self.p.rows[0x10] + 1):
                offset, field = self.p._row(0x10, i)
                self.offsets[field] = offset
        return (("System.NonSerialized",) if flags & 0x80 else ()) + \
            ((f"System.Runtime.InteropServices.FieldOffset({self.offsets[index]})",) if index in self.offsets else ())

    # --- rx-26: MarshalAs (FieldMarshal table), declarative security (DeclSecurity table), parameters ---

    def marshal(self, parent: tuple) -> tuple:
        """The MarshalAs attribute of a field or parameter row, as C# writes it, or ()."""
        if not hasattr(self, "marshals"):
            self.marshals = {}
            for i in range(1, self.p.rows[0x0D] + 1):
                owner, blob = self.p._row(0x0D, i)
                self.marshals[owner] = blob
        if parent not in self.marshals:
            return ()
        r = _Blob(self.p._heap_item("#Blob", self.marshals[parent]))
        if not r.data:
            raise NotReadable("a MarshalAs entry is empty")
        code = r.byte()
        name = UNMANAGED.get(code)
        if name is None:
            raise NotReadable(f"a MarshalAs kind that is not known ({code:#x})")
        parts, more = [], lambda: r.pos < len(r.data)
        if name == "ByValTStr" and more():
            parts.append(f"SizeConst = {r.number()}")
        elif name == "ByValArray":
            if more():
                parts.append(f"SizeConst = {r.number()}")
            if more():
                sub = r.byte()
                if sub != 0x50 and sub in UNMANAGED:
                    parts.append(f"ArraySubType = {IOP}UnmanagedType.{UNMANAGED[sub]}")
        elif name == "LPArray":
            sub = r.byte() if more() else 0x50
            if sub != 0x50 and sub in UNMANAGED:
                parts.append(f"ArraySubType = {IOP}UnmanagedType.{UNMANAGED[sub]}")
            index = r.number() if more() else None
            size = r.number() if more() else None
            flag = r.number() if more() else 1
            if index is not None and flag & 1:
                parts.append(f"SizeParamIndex = {index}")
            if size:
                parts.append(f"SizeConst = {size}")
        elif name == "SafeArray" and more():
            parts.append(f"SafeArraySubType = (System.Runtime.InteropServices.VarEnum){r.number()}")
        elif name in ("Interface", "IUnknown", "IDispatch") and more():
            parts.append(f"IidParameterIndex = {r.number()}")
        elif name == "CustomMarshaler":
            rd = _Reader(self.p, r.data)
            rd.r.pos = r.pos
            texts = [rd.ser_string() or "" for _ in range(4)]          # GUID, native name, marshaler type, cookie
            if texts[2]:
                parts.append(f"MarshalType = {_text(texts[2])}")
            if texts[3]:
                parts.append(f"MarshalCookie = {_text(texts[3])}")
        return (f"{IOP}MarshalAs({IOP}UnmanagedType.{name}" + "".join(", " + x for x in parts) + ")",)

    def security(self, parent: tuple) -> list:
        """'[...]' lines of the declarative security of a type, method or the assembly (DeclSecurity table, binary form)."""
        if not hasattr(self, "permits"):
            self.permits = {}
            for i in range(1, self.p.rows[0x0E] + 1):
                action, owner, blob = self.p._row(0x0E, i)
                self.permits.setdefault(owner, []).append((action, blob))
        out = []
        for action, blob in self.permits.get(parent, ()):
            data = self.p._heap_item("#Blob", blob)
            what = f"System.Security.Permissions.SecurityAction.{ACTIONS[action]}" if action in ACTIONS else f"(System.Security.Permissions.SecurityAction){action}"
            if data and data[:2] == b"<\0":                                # reva-final-02: .NET 1.x kept the set as XML
                try:
                    out.append(f"[System.Security.Permissions.PermissionSet({what}, XML = {_text(data.decode('utf-16-le').rstrip(chr(0)))})]")
                    continue
                except UnicodeDecodeError:
                    pass
            if not data or data[:1] != b".":
                out.append(f"// a permission set written as XML or in an old form ({len(data)} bytes, {what}) is not shown")
                continue
            rd = _Reader(self.p, data)
            rd.r.pos = 1
            for _ in range(min(rd.r.number(), MAX_ATTRIBUTES)):
                from .dotnet_source import type_name
                name = short(type_name(_type_from_text(rd.ser_string() or "?")))
                size = rd.r.number()
                end = rd.r.pos + size
                values = [what]
                for _ in range(rd.r.number()):
                    kind_of = rd.r.byte()
                    if kind_of not in (0x53, 0x54):
                        raise NotReadable("a named value of a permission is neither field nor property")
                    kind = self._named_type(rd)
                    key = rd.ser_string() or "?"
                    values.append(f"{key} = {self._value(rd, kind)}")
                if rd.r.pos != end:
                    raise NotReadable("the values of a permission do not add up")
                out.append(f"[{name}({', '.join(values)})]")
        return out

    def assembly_flags(self) -> tuple:
        """rx-26: AssemblyVersion (Assembly row) and TypeForwardedTo (ExportedType rows that send a type to another assembly)."""
        p, out = self.p, []
        if p.rows[0x20]:
            _, major, minor, build, revision, *_ = p._row(0x20, 1)
            if (major, minor, build, revision) != (0, 0, 0, 0):          # 0.0.0.0 is the default (ILSpy writes it anyway)
                out.append(f'System.Reflection.AssemblyVersion("{major}.{minor}.{build}.{revision}")')
        for i in range(1, min(p.rows[0x27], 100000) + 1):
            flags, _, name, space, (table, _) = p._row(0x27, i)
            if flags & 0x00200000 and table == 0x23:                       # a type forwarder to an assembly reference
                text = p._string(name)
                m = re.fullmatch(r"(.*)`(\d+)", text)
                shown = (m[1] + "<" + "," * (int(m[2]) - 1) + ">") if m else text
                space = p._string(space)
                out.append(f"System.Runtime.CompilerServices.TypeForwardedTo(typeof({space + '.' if space else ''}{shown}))")
        return tuple(out)

    def parameters(self, item: dict) -> tuple:
        """([return: ...] lines, [text in front of each parameter]) of one method; In, Out and Optional come from the flags of its rows."""
        rows = item.get("param_rows", {})
        back = []
        if 0 in rows:
            row = rows[0][0]
            back = [x.replace("[", "[return: ", 1) if x.startswith("[") else x for x in
                    [f"[{m}]" for m in self.marshal((0x08, row))] + self.lines((0x08, row))]
        front = []
        for i, kind in enumerate(item.get("kinds", [])):
            row, flags = rows.get(i + 1, (None, 0))
            if row is None:
                front.append("")
                continue
            marks = []
            if not kind.endswith("&"):                                    # ref and out parameters carry In and Out by their kind
                marks += [f"{IOP}In"] if flags & 1 else []
                marks += [f"{IOP}Out"] if flags & 2 else []
            marks += [f"{IOP}Optional"] if flags & 0x10 and not flags & 0x1000 else []
            marks += list(self.marshal((0x08, row)))
            texts = [f"[{m}]" for m in marks] + [x if x.startswith("[") else f"/* {x[3:]} */" for x in self.lines((0x08, row))]
            front.append(" ".join(texts) + " " if texts else "")
        return back, front

    def lines(self, parent: tuple, extra: tuple = (), skip=lambda owner, text: False) -> list:
        """'[...]' lines for one row (table, index) of the metadata; the labels of the compiler are left out."""
        out = [f"[{x}]" for x in extra]
        rows = self.by_parent.get(parent, ())
        for ctor, blob in rows[:MAX_ATTRIBUTES]:
            try:
                owner, text = self.one(ctor, blob)
            except NotReadable as exc:
                try:
                    owner = self._ctor(ctor)[0]
                except NotReadable:
                    out.append(f"// an attribute could not be read: {exc}")
                    continue
                if owner.replace("/", ".") in HIDDEN:
                    continue
                from .dotnet_source import type_name
                out.append(f"[{short(type_name(owner))}] // its values could not be read: {exc}")
                continue
            if owner.replace("/", ".") not in HIDDEN and not skip(owner.replace("/", "."), text):
                out.append(f"[{text}]")
        if len(rows) > MAX_ATTRIBUTES:
            out.append(f"// {len(rows) - MAX_ATTRIBUTES} more attributes are not shown")
        return out

    def names(self, parent: tuple) -> list:
        """Full names of the attribute classes on one row, the hidden ones included (for decisions, not for showing)."""
        out = []
        for ctor, _ in self.by_parent.get(parent, ()):
            try:
                out.append(self._ctor(ctor)[0].replace("/", "."))
            except NotReadable:
                pass
        return out

    def properties(self, type_index: int) -> dict:
        """{name: row of the Property table} of one type."""
        if not hasattr(self, "props_of"):
            self.props_of, p = {}, self.p
            maps = [p._row(0x15, i) for i in range(1, p.rows[0x15] + 1)]
            for n, (parent, first) in enumerate(maps):
                last = maps[n + 1][1] if n + 1 < len(maps) else p.rows[0x17] + 1
                rows = [p._row(0x16, k)[0] if p.rows[0x16] else k for k in range(first, min(last, p.rows[0x17] + 1))]
                self.props_of[parent] = {p._string(p._row(0x17, k)[1]): k for k in rows}
        return self.props_of.get(type_index, {})

    # --- events ---

    def events(self, type_index: int) -> list:
        """[{name, type, add, remove, raise, index}] of one type; add and remove are method rows."""
        if self.events_of is None:
            self.events_of, self.semantics = {}, {}
            p = self.p
            for i in range(1, p.rows[0x18] + 1):
                kind, method, (table, row) = p._row(0x18, i)
                self.semantics.setdefault((table, row), {})[kind] = method
            maps = [p._row(0x12, i) for i in range(1, p.rows[0x12] + 1)]
            for n, (parent, first) in enumerate(maps):
                last = maps[n + 1][1] if n + 1 < len(maps) else p.rows[0x14] + 1
                self.events_of[parent] = [p._row(0x13, k)[0] if p.rows[0x13] else k for k in range(first, min(last, p.rows[0x14] + 1))]
        out = []
        for index in self.events_of.get(type_index, ()):
            flags, name, kind = self.p._row(0x14, index)
            accessors = self.semantics.get((0x14, index), {})
            from .dotnet_source import type_name
            out.append({"name": self.p._string(name), "type": type_name(self.p._type_name(*kind)) if kind[1] else "?", "index": index,
                        "add": accessors.get(0x08), "remove": accessors.get(0x10), "raise": accessors.get(0x20)})
        return out

    def field_like(self, event: dict) -> bool:
        """Both accessors written by the compiler: C# shows one line, "event T Name;", and the field of the same name belongs to it."""
        return bool(event["add"] and event["remove"]) and all(
            "System.Runtime.CompilerServices.CompilerGeneratedAttribute" in self.names((0x06, event[k])) for k in ("add", "remove"))


def reader(program) -> Attributes:
    if not hasattr(program, "attribute_reader"):
        program.attribute_reader = Attributes(program)
    return program.attribute_reader
