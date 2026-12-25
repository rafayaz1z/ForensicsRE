""".NET code listing: classes, methods and IL instructions of a .NET program (Code Viewer 0.1.0, plan Stage 1b).

Analogy: a .NET program carries its own table of contents (the metadata). This reads the table of contents and then
every method's instructions, like reading a recipe step by step. It does not cook: nothing is run. The steps are IL
(the .NET instruction language), not C# source code; turning IL back into C# is a later step.

Own reader for the ECMA-335 format, standard library only. Damaged data gives NotReadable, or one line "could not be
decoded" for that method; nothing is guessed. Text from the file is shown with visible codes (core/codes.py).
"""
from __future__ import annotations

import struct
import time

from forensicsre.core.codes import code_text

MAX_METHODS = 50_000
MAX_INSTRUCTIONS = 3_000_000
TIME_LIMIT = 60.0
MAX_TEXT = 2000        # characters shown of one string
MAX_DEPTH = 24         # nested types in one signature
MAX_LIST = 1024        # parameters of one method, clauses of one body


class NotReadable(ValueError):
    """The file, or the part being read, cannot be read as .NET."""


# --- instruction table ------------------------------------------------------------------
# name:operand letter, in opcode order from 0x00. Checked against System.Reflection.Emit.OpCodes.
# n none, v/V local or argument (1/2 bytes), b/i/l int (1/4/8), r/R float (4/8), j/J branch (1/4), s switch, t token

_ONE = {
    0x00: "nop break ldarg.0 ldarg.1 ldarg.2 ldarg.3 ldloc.0 ldloc.1 ldloc.2 ldloc.3 stloc.0 stloc.1 stloc.2 stloc.3 "
          "ldarg.s:v ldarga.s:v starg.s:v ldloc.s:v ldloca.s:v stloc.s:v ldnull ldc.i4.m1 ldc.i4.0 ldc.i4.1 ldc.i4.2 "
          "ldc.i4.3 ldc.i4.4 ldc.i4.5 ldc.i4.6 ldc.i4.7 ldc.i4.8 ldc.i4.s:b ldc.i4:i ldc.i8:l ldc.r4:r ldc.r8:R",
    0x25: "dup pop jmp:t call:t calli:t ret br.s:j brfalse.s:j brtrue.s:j beq.s:j bge.s:j bgt.s:j ble.s:j blt.s:j "
          "bne.un.s:j bge.un.s:j bgt.un.s:j ble.un.s:j blt.un.s:j br:J brfalse:J brtrue:J beq:J bge:J bgt:J ble:J blt:J "
          "bne.un:J bge.un:J bgt.un:J ble.un:J blt.un:J switch:s ldind.i1 ldind.u1 ldind.i2 ldind.u2 ldind.i4 ldind.u4 "
          "ldind.i8 ldind.i ldind.r4 ldind.r8 ldind.ref stind.ref stind.i1 stind.i2 stind.i4 stind.i8 stind.r4 stind.r8 "
          "add sub mul div div.un rem rem.un and or xor shl shr shr.un neg not conv.i1 conv.i2 conv.i4 conv.i8 conv.r4 "
          "conv.r8 conv.u4 conv.u8 callvirt:t cpobj:t ldobj:t ldstr:t newobj:t castclass:t isinst:t conv.r.un",
    0x79: "unbox:t throw ldfld:t ldflda:t stfld:t ldsfld:t ldsflda:t stsfld:t stobj:t conv.ovf.i1.un conv.ovf.i2.un "
          "conv.ovf.i4.un conv.ovf.i8.un conv.ovf.u1.un conv.ovf.u2.un conv.ovf.u4.un conv.ovf.u8.un conv.ovf.i.un "
          "conv.ovf.u.un box:t newarr:t ldlen ldelema:t ldelem.i1 ldelem.u1 ldelem.i2 ldelem.u2 ldelem.i4 ldelem.u4 "
          "ldelem.i8 ldelem.i ldelem.r4 ldelem.r8 ldelem.ref stelem.i stelem.i1 stelem.i2 stelem.i4 stelem.i8 stelem.r4 "
          "stelem.r8 stelem.ref ldelem:t stelem:t unbox.any:t",
    0xB3: "conv.ovf.i1 conv.ovf.u1 conv.ovf.i2 conv.ovf.u2 conv.ovf.i4 conv.ovf.u4 conv.ovf.i8 conv.ovf.u8",
    0xC2: "refanyval:t ckfinite",
    0xC6: "mkrefany:t",
    0xD0: "ldtoken:t conv.u2 conv.u1 conv.i conv.ovf.i conv.ovf.u add.ovf add.ovf.un mul.ovf mul.ovf.un sub.ovf "
          "sub.ovf.un endfinally leave:J leave.s:j stind.i conv.u",
}
_TWO = {
    0x00: "arglist ceq cgt cgt.un clt clt.un ldftn:t ldvirtftn:t",
    0x09: "ldarg:V ldarga:V starg:V ldloc:V ldloca:V stloc:V localloc",
    0x11: "endfilter unaligned.:b volatile. tail. initobj:t constrained.:t cpblk initblk no.:b rethrow",
    0x1C: "sizeof:t refanytype readonly.",
}


def _table(parts: dict) -> dict:
    out = {}
    for start, names in parts.items():
        for i, item in enumerate(names.split()):
            name, _, kind = item.partition(":")
            out[start + i] = (name, kind or "n")
    return out


ONE, TWO = _table(_ONE), _table(_TWO)

# --- metadata tables (ECMA-335, partition II, chapter 22) -------------------------------
# 2/4 = number, S string, G guid, B blob, a table number in "Txx", a coded index in "Cxx"

_CODED = {
    "TypeDefOrRef": (2, (0x02, 0x01, 0x1B)),
    "HasConstant": (2, (0x04, 0x08, 0x17)),
    "HasCustomAttribute": (5, (0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20,
                               0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B)),
    "HasFieldMarshal": (1, (0x04, 0x08)),
    "HasDeclSecurity": (2, (0x02, 0x06, 0x20)),
    "MemberRefParent": (3, (0x02, 0x01, 0x1A, 0x06, 0x1B)),
    "HasSemantics": (1, (0x14, 0x17)),
    "MethodDefOrRef": (1, (0x06, 0x0A)),
    "MemberForwarded": (1, (0x04, 0x06)),
    "Implementation": (2, (0x26, 0x23, 0x27)),
    "CustomAttributeType": (3, (None, None, 0x06, 0x0A, None)),
    "ResolutionScope": (2, (0x00, 0x1A, 0x23, 0x01)),
    "TypeOrMethodDef": (1, (0x02, 0x06)),
}
_SCHEMA = {
    0x00: "2 S G G G", 0x01: "ResolutionScope S S", 0x02: "4 S S TypeDefOrRef T04 T06", 0x03: "T04", 0x04: "2 S B",
    0x05: "T06", 0x06: "4 2 2 S B T08", 0x07: "T08", 0x08: "2 2 S", 0x09: "T02 TypeDefOrRef",
    0x0A: "MemberRefParent S B", 0x0B: "2 HasConstant B", 0x0C: "HasCustomAttribute CustomAttributeType B",
    0x0D: "HasFieldMarshal B", 0x0E: "2 HasDeclSecurity B", 0x0F: "2 4 T02", 0x10: "4 T04", 0x11: "B", 0x12: "T02 T14",
    0x13: "T14", 0x14: "2 S TypeDefOrRef", 0x15: "T02 T17", 0x16: "T17", 0x17: "2 S B", 0x18: "2 T06 HasSemantics",
    0x19: "T02 MethodDefOrRef MethodDefOrRef", 0x1A: "S", 0x1B: "B", 0x1C: "2 MemberForwarded S T1A", 0x1D: "4 T04",
    0x1E: "4 4", 0x1F: "4", 0x20: "4 2 2 2 2 4 B S S", 0x21: "4", 0x22: "4 4 4", 0x23: "2 2 2 2 4 B S S B", 0x24: "4 T23",
    0x25: "4 4 4 T23", 0x26: "4 S B", 0x27: "4 4 S S Implementation", 0x28: "4 4 S Implementation", 0x29: "T02 T02",
    0x2A: "2 2 TypeOrMethodDef S", 0x2B: "MethodDefOrRef B", 0x2C: "T2A TypeDefOrRef",
}
_PRIMITIVE = {0x01: "void", 0x02: "bool", 0x03: "char", 0x04: "sbyte", 0x05: "byte", 0x06: "short", 0x07: "ushort",
              0x08: "int", 0x09: "uint", 0x0A: "long", 0x0B: "ulong", 0x0C: "float", 0x0D: "double", 0x0E: "string",
              0x16: "typedref", 0x18: "nint", 0x19: "nuint", 0x1C: "object"}
_ACCESS = {1: "private", 2: "private protected", 3: "internal", 4: "protected", 5: "protected internal", 6: "public"}


def _show(text: str) -> str:
    return code_text(text, single_line=True)


CALL_WAYS = {1: "unmanaged cdecl ", 2: "unmanaged stdcall ", 3: "unmanaged thiscall ", 4: "unmanaged fastcall ", 9: "unmanaged "}      # how a function pointer is called


class _Blob:
    """A byte reader that refuses to run past its end."""

    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def byte(self) -> int:
        if self.pos >= len(self.data):
            raise NotReadable("a signature is cut short")
        self.pos += 1
        return self.data[self.pos - 1]

    def number(self) -> int:
        first = self.byte()
        if first < 0x80:
            return first
        if first < 0xC0:
            return (first & 0x3F) << 8 | self.byte()
        if first < 0xE0:
            return (first & 0x1F) << 24 | self.byte() << 16 | self.byte() << 8 | self.byte()
        raise NotReadable("a packed number could not be read")


class Program:
    """One .NET program: names first (types, methods), instructions only when listed."""

    def __init__(self, data: bytes, sections: list, time_limit: float, max_methods: int):
        self.data, self.sections = data, sections
        self.deadline = time.monotonic() + time_limit
        self.time_limit, self.max_methods = time_limit, max_methods
        self.runtime, self.assembly, self.references = "", None, []
        self.types, self.native, self.limits = [], [], []
        self.value_types = set()
        self.strings = {}
        self.counts = {"types": 0, "methods": 0, "with_code": 0, "instructions": 0, "not_decoded": 0}
        self._names = {}

    # --- file access ---

    def _offset(self, rva: int) -> int:
        for s in self.sections:
            va, raw_size = s["virtual_address"], s["raw_size"]
            if va <= rva < va + raw_size:
                return s["raw_offset"] + rva - va
        raise NotReadable(f"address {rva:#x} is not stored in the file")

    def _unpack(self, fmt: str, off: int):
        if off < 0 or off + struct.calcsize(fmt) > len(self.data):
            raise NotReadable("data is cut short")
        return struct.unpack_from(fmt, self.data, off)

    def _tick(self):
        if time.monotonic() > self.deadline:
            raise TimeoutError

    # --- metadata ---

    def _load(self, rva: int, size: int):
        base = self._offset(rva)
        if self.data[base:base + 4] != b"BSJB" or base + size > len(self.data):
            raise NotReadable("the .NET metadata does not start as it should")
        length = self._unpack("<I", base + 12)[0]
        if length > 255:
            raise NotReadable("the runtime version text is too long")
        self.runtime = _show(self.data[base + 16:base + 16 + length].split(b"\0")[0].decode("utf-8", "replace"))
        pos = base + 16 + length
        count = self._unpack("<HH", pos)[1]
        pos += 4
        self.heaps, tables = {}, None
        for _ in range(min(count, 32)):
            off, length = self._unpack("<II", pos)
            end = self.data.find(b"\0", pos + 8, pos + 8 + 32)
            if end < 0:
                raise NotReadable("a metadata stream has no name")
            name = self.data[pos + 8:end].decode("ascii", "replace")
            pos += 8 + ((end - pos - 8) // 4 + 1) * 4
            if base + off + length > len(self.data):
                raise NotReadable(f"the metadata stream {_show(name)} is not inside the file")
            if name in ("#~", "#-"):
                tables = base + off
            self.heaps.setdefault(name, self.data[base + off:base + off + length])
        if tables is None:
            raise NotReadable("the metadata has no table stream")
        self._load_tables(tables)

    def _load_tables(self, pos: int):
        sizes, valid = self._unpack("<B", pos + 6)[0], self._unpack("<Q", pos + 8)[0]
        pos += 24
        self.rows = [0] * 64
        for i in range(64):
            if valid >> i & 1:
                self.rows[i] = self._unpack("<I", pos)[0]
                pos += 4
        if sizes & 0x40:
            pos += 4
        if valid >> 0x2D:
            raise NotReadable("the metadata holds tables this reader does not know")
        width = {"2": 2, "4": 4, "S": 4 if sizes & 1 else 2, "G": 4 if sizes & 2 else 2, "B": 4 if sizes & 4 else 2}
        self.layout = {}
        for number, columns in _SCHEMA.items():
            fmt, kinds = "<", []
            for col in columns.split():
                if col in width:
                    w = width[col]
                elif col[0] == "T" and col[1:].isalnum() and len(col) == 3:
                    w = 4 if self.rows[int(col[1:], 16)] > 0xFFFF else 2
                else:
                    bits, targets = _CODED[col]
                    most = max((self.rows[t] for t in targets if t is not None), default=0)
                    w = 4 if most >= 1 << (16 - bits) else 2
                fmt += "I" if w == 4 else "H"
                kinds.append(col)
            size = struct.calcsize(fmt)
            self.layout[number] = (pos, fmt, size, kinds)
            pos += size * self.rows[number]
        if pos > len(self.data):
            raise NotReadable("the metadata tables are not inside the file")

    def _row(self, table: int, index: int) -> list:
        """Row (counted from 1): numbers as they are, coded indexes as (table, row)."""
        if not 1 <= index <= self.rows[table]:
            raise NotReadable(f"row {index} of metadata table {table:#04x} does not exist")
        pos, fmt, size, kinds = self.layout[table]
        values = list(self._unpack(fmt, pos + size * (index - 1)))
        for i, kind in enumerate(kinds):
            if kind in _CODED:
                values[i] = self._coded(kind, values[i])
        return values

    def _coded(self, kind: str, value: int):
        bits, targets = _CODED[kind]
        tag = value & ((1 << bits) - 1)
        if tag >= len(targets) or targets[tag] is None:
            raise NotReadable("a metadata reference points to an unknown kind of row")
        return targets[tag], value >> bits

    def _string(self, index: int) -> str:
        heap = self.heaps.get("#Strings", b"")
        if index >= len(heap):
            if index == 0:
                return ""
            raise NotReadable("a name is outside the name list")
        end = heap.find(b"\0", index, index + 4 * MAX_TEXT)
        return _show(heap[index:end if end >= 0 else index + 4 * MAX_TEXT].decode("utf-8", "replace")[:MAX_TEXT])

    def _heap_item(self, heap: str, index: int) -> bytes:
        data = self.heaps.get(heap, b"")
        r = _Blob(data)
        r.pos = index
        n = r.number()
        if r.pos + n > len(data):
            raise NotReadable("a stored value runs past its list")
        return data[r.pos:r.pos + n]

    # --- names ---

    def _type_name(self, table: int, index: int, depth: int = 0) -> str:
        key = (table, index)
        if key in self._names:
            return self._names[key]
        if depth > MAX_DEPTH:
            raise NotReadable("types are nested too deeply")
        if table == 0x1B:
            return self._type(_Blob(self._heap_item("#Blob", self._row(0x1B, index)[0])), depth + 1)
        if table not in (0x01, 0x02):
            raise NotReadable("a type reference points to something else")
        row = self._row(table, index)
        name, space = self._string(row[1]), self._string(row[2])
        full = f"{space}.{name}" if space else name
        outer = row[0] if table == 0x01 and row[0][0] == 0x01 else None
        if table == 0x02 and index in self.enclosing:
            outer = (0x02, self.enclosing[index])
        if outer and outer[1]:
            full = f"{self._type_name(*outer, depth + 1)}/{full}"
        self._names[key] = full
        return full

    def _generic(self, owner, number: int, sign: str) -> str:
        return self.generics.get((owner, number)) or f"{sign}{number}"

    def _type(self, r: _Blob, depth: int = 0) -> str:
        if depth > MAX_DEPTH:
            raise NotReadable("a type is nested too deeply")
        code = r.byte()
        if code in _PRIMITIVE:
            return _PRIMITIVE[code]
        if code == 0x0F:
            return self._type(r, depth + 1) + "*"
        if code == 0x10:
            return self._type(r, depth + 1) + "&"
        if code in (0x11, 0x12):
            name = self._type_name(*self._coded("TypeDefOrRef", r.number()), depth + 1)
            if code == 0x11:
                self.value_types.add(name)                      # a structure or an enum, never null
            return name
        if code == 0x13:
            return self._generic(self.owner_type, r.number(), "!")
        if code == 0x1E:
            return self._generic(self.owner_method, r.number(), "!!")
        if code == 0x14:
            item, rank = self._type(r, depth + 1), r.number()
            for _ in range(2):
                for _ in range(min(r.number(), MAX_LIST)):
                    r.number()
            return f"{item}[{',' * (min(rank, 32) - 1)}]"
        if code == 0x15:
            item, count = self._type(r, depth + 1), r.number()
            return f"{item}<{', '.join(self._type(r, depth + 1) for _ in range(min(count, MAX_LIST)))}>"
        if code == 0x1B:
            way = CALL_WAYS.get(r.data[r.pos] & 0x0F, "") if r.pos < len(r.data) else ""
            returns, params = self._method_signature(r, depth + 1)
            return f"method {way}{returns} *({', '.join(params)})"
        if code == 0x1D:
            return self._type(r, depth + 1) + "[]"
        if code in (0x1F, 0x20):
            r.number()
            return self._type(r, depth + 1)
        if code == 0x45:
            return self._type(r, depth + 1)
        raise NotReadable(f"type code {code:#04x} is not known")

    def blob(self, data: bytes) -> _Blob:
        return _Blob(data)

    def pointer_type(self, data: bytes) -> str:
        """The type of a function pointer from the signature that a calli names."""
        return self._type(_Blob(b"\x1b" + data))

    def _method_signature(self, r: _Blob, depth: int = 0) -> tuple:
        kind = r.byte()
        if kind & 0x10:
            r.number()
        count = r.number()
        if count > MAX_LIST:
            raise NotReadable("a method has too many parameters")
        returns, params = self._type(r, depth + 1), []
        while len(params) < count:
            if r.pos < len(r.data) and r.data[r.pos] == 0x41:     # where the extra arguments of a call start
                r.pos += 1
                params.append("...")
                count += 1
                continue
            params.append(self._type(r, depth + 1))
        return returns, params

    def _member(self, table: int, index: int, depth: int = 0) -> str:
        """A method or field as 'returns Type::Name(parameters)'."""
        if table == 0x2B:
            (t, i), blob = self._row(0x2B, index)
            r = _Blob(self._heap_item("#Blob", blob))
            r.byte()
            args = ", ".join(self._type(r) for _ in range(min(r.number(), MAX_LIST)))
            return self._member(t, i, depth + 1).replace("(", f"<{args}>(", 1) if depth < 3 else "?"
        if table == 0x0A:
            (t, i), name, blob = self._row(0x0A, index)
            owner = self._string(self._row(0x1A, i)[0]) if t == 0x1A else \
                self._member(0x06, i, depth + 1) if t == 0x06 and depth < 3 else self._type_name(t, i)
        elif table == 0x06:
            _, _, _, name, blob, _ = self._row(0x06, index)
            owner = self._type_name(0x02, self.method_owner.get(index, 0))
        elif table == 0x04:
            _, name, blob = self._row(0x04, index)
            owner = self._type_name(0x02, self.field_owner.get(index, 0))
        else:
            raise NotReadable("an instruction points to an unexpected kind of row")
        r = _Blob(self._heap_item("#Blob", blob))
        # "T" in this signature belongs to the member's own class or method, not to the method being listed
        before = self.owner_type, self.owner_method
        self.owner_type = {0x06: (0x02, self.method_owner.get(index)), 0x04: (0x02, self.field_owner.get(index))}.get(table)
        self.owner_method = (0x06, index) if table == 0x06 else None
        try:
            if r.data[:1] == b"\x06":
                r.pos = 1
                return f"{self._type(r)} {owner}::{self._string(name)}"
            returns, params = self._method_signature(r)
        finally:
            self.owner_type, self.owner_method = before
        return f"{returns} {owner}::{self._string(name)}({', '.join(params)})"

    def _token(self, value: int, name: str) -> str:
        table, index = value >> 24, value & 0xFFFFFF
        if name == "ldstr":
            if table != 0x70:
                raise NotReadable("a text instruction does not point to a text")
            raw = self._heap_item("#US", index)
            text = raw[:len(raw) & ~1].decode("utf-16-le", "surrogatepass")
            self.strings.setdefault(text[:MAX_TEXT])
            cut = f" (first {MAX_TEXT} of {len(text)} characters)" if len(text) > MAX_TEXT else ""
            return f"\"{code_text(text[:MAX_TEXT], single_line=True, quoted=True)}\"{cut}"
        if name == "calli":
            returns, params = self._method_signature(_Blob(self._heap_item("#Blob", self._row(0x11, index)[0])))
            return f"{returns} ({', '.join(params)})"
        if table in (0x01, 0x02, 0x1B):
            return self._type_name(table, index)
        return self._member(table, index)

    # --- types and methods ---

    def _read_names(self):
        self.enclosing, self.generics, self.method_owner, self.field_owner = {}, {}, {}, {}
        self.owner_type = self.owner_method = None
        for i in range(1, self.rows[0x29] + 1):
            inner, outer = self._row(0x29, i)
            self.enclosing[inner] = outer
        for i in range(1, self.rows[0x2A] + 1):
            number, _, owner, name = self._row(0x2A, i)
            self.generics[(owner, number)] = self._string(name)
        if self.rows[0x20]:
            row = self._row(0x20, 1)
            self.assembly = {"name": self._string(row[7]), "version": ".".join(map(str, row[1:5]))}
        for i in range(1, self.rows[0x23] + 1):
            row = self._row(0x23, i)
            self.references.append(f"{self._string(row[6])} {'.'.join(map(str, row[:4]))}")
        imports = {}
        for i in range(1, self.rows[0x1C] + 1):
            _, (table, index), name, module = self._row(0x1C, i)
            if table == 0x06:
                imports[index] = (self._string(name), self._string(self._row(0x1A, module)[0]))

        total = self.rows[0x02]
        starts = [self._row(0x02, i)[4:6] for i in range(1, total + 1)]
        starts.append([max(self.rows[0x04], self.rows[0x03]) + 1, max(self.rows[0x06], self.rows[0x05]) + 1])
        ranges = []
        for i in range(total):
            self._tick()
            f0, m0 = starts[i]
            f1, m1 = starts[i + 1]
            fields = range(f0, min(f1, starts[-1][0]))
            methods = range(m0, min(m1, starts[-1][1]))
            fields = [self._row(0x03, k)[0] for k in fields] if self.rows[0x03] else fields
            methods = [self._row(0x05, k)[0] for k in methods] if self.rows[0x05] else methods
            for k in fields:
                self.field_owner.setdefault(k, i + 1)
            for k in methods:
                self.method_owner.setdefault(k, i + 1)
            ranges.append(methods)
        for i, methods in enumerate(ranges):
            self._read_type(i + 1, methods, imports)

    def _read_type(self, index: int, methods, imports: dict):
        flags, _, _, extends, _, _ = self._row(0x02, index)
        base = self._type_name(*extends) if extends[1] else ""
        kind = "interface" if flags & 0x20 else {"System.Enum": "enum", "System.ValueType": "struct"}.get(base, "class")
        entry = {"token": f"0x{0x02000000 + index:08X}", "name": self._type_name(0x02, index), "kind": kind, "methods": []}
        self.types.append(entry)
        if entry["name"] != "<Module>":
            self.counts["types"] += 1
        for m in methods:
            if self.counts["methods"] >= self.max_methods:
                note = f"only the first {self.max_methods} methods were listed"
                if note not in self.limits:
                    self.limits.append(note)
                return
            self._tick()
            self.counts["methods"] += 1
            entry["methods"].append(self._read_method(index, m, imports))

    def _read_method(self, type_index: int, index: int, imports: dict) -> dict:
        rva, impl, flags, name, blob, first = self._row(0x06, index)
        self.owner_type, self.owner_method = (0x02, type_index), (0x06, index)
        item = {"token": f"0x{0x06000000 + index:08X}", "name": self._string(name), "rva": rva, "impl": impl,
                "static": bool(flags & 0x10), "params": [], "owner": (type_index, index), "native": None, "problem": None}
        try:
            returns, kinds = self._method_signature(_Blob(self._heap_item("#Blob", blob)))
        except NotReadable as exc:
            returns, kinds, item["problem"] = "?", [], str(exc)
        names, last = {}, self.rows[0x08]
        if index < self.rows[0x06]:
            last = min(last, self._row(0x06, index + 1)[5] - 1)
        rows = {}
        for k in range(first, min(last, first + MAX_LIST) + 1) if first and not self.rows[0x07] else ():
            pflags, order, param = self._row(0x08, k)
            names[order] = self._string(param)
            rows[order] = (k, pflags)                                     # rx-26: attributes, MarshalAs, In/Out/Optional of each parameter
        item["param_rows"] = rows
        item["params"] = [names.get(i + 1) or f"arg{i + 1}" for i in range(len(kinds))]
        words = [_ACCESS.get(flags & 7, "hidden")]
        words += [w for bit, w in ((0x10, "static"), (0x400, "abstract"), (0x40, "virtual")) if flags & bit]
        if index in imports:
            words.append("extern")
            item["native"] = imports[index]
            self.native.append({"method": f"{self._type_name(0x02, type_index)}::{item['name']}",
                                "library": imports[index][1], "function": imports[index][0]})
        shown = ", ".join(f"{k} {n}" for k, n in zip(kinds, item["params"]))
        item["returns"], item["kinds"] = returns, kinds
        item["declaration"] = f"{' '.join(words)} {returns} {item['name']}({shown})"
        return item

    # --- instructions ---

    def _body(self, rva: int) -> tuple:
        """(code offset, code size, exception clauses)."""
        pos = self._offset(rva)
        first = self._unpack("<B", pos)[0]
        if first & 3 == 2:
            code, size, sections = pos + 1, first >> 2, False
        elif first & 3 == 3:
            flags, _, size, _ = self._unpack("<HHII", pos)
            code, sections = pos + 4 * (flags >> 12), bool(flags & 8)
            if flags >> 12 != 3:
                raise NotReadable("the method header has an unexpected size")
        else:
            raise NotReadable("the method header is not known")
        if code + size > len(self.data):
            raise NotReadable("the instructions run past the end of the file")
        clauses = []
        # the clauses start at the next address that is a multiple of 4; sections are aligned the same way in the file
        at = (code + size + 3) & ~3
        while sections and len(clauses) < MAX_LIST:
            kind = self._unpack("<B", at)[0]
            if kind & 0x40:
                length = self._unpack("<I", at)[0] >> 8
                items = [self._unpack("<IIIIII", at + 4 + 24 * k) for k in range(min((length - 4) // 24, MAX_LIST))]
            else:
                length = self._unpack("<BB", at)[1]
                items = [self._unpack("<HHBHBI", at + 4 + 12 * k) for k in range((length - 4) // 12)]
            if kind & 1:
                clauses += items
            if not kind & 0x80 or length < 4:
                break
            at += (length + 3) & ~3
        return code, size, clauses

    def instructions(self, item: dict):
        """Yield (offset, name, operand text, operand value) for one method."""
        self.owner_type, self.owner_method = (0x02, item["owner"][0]), (0x06, item["owner"][1])
        start, size, _ = self._body(item["rva"])
        pos, end, data = start, start + size, self.data
        shift = 0 if item["static"] else 1
        while pos < end:
            at, entry = pos, ONE.get(data[pos])
            if data[pos] == 0xFE and pos + 1 < end:
                pos += 1
                entry = TWO.get(data[pos])
            if entry is None:
                raise NotReadable(f"unknown instruction at IL_{at - start:04X}")
            name, kind = entry
            pos += 1
            need = {"n": 0, "v": 1, "b": 1, "j": 1, "V": 2}.get(kind, 8 if kind in "lR" else 4)
            if pos + need > end:
                raise NotReadable(f"the instruction at IL_{at - start:04X} is cut short")
            value, shown = None, ""
            if kind in "vV":
                value = data[pos] if kind == "v" else self._unpack("<H", pos)[0]
                shown = self._argument(item, value, shift) if "arg" in name else f"V_{value}"
            elif kind == "b":
                value = self._unpack("<b" if name == "ldc.i4.s" else "<B", pos)[0]
                shown = str(value)
            elif kind in "ilrR":
                value = self._unpack({"i": "<i", "l": "<q", "r": "<f", "R": "<d"}[kind], pos)[0]
                shown = repr(value) if kind in "rR" else str(value)
            elif kind in "jJ":
                value = self._unpack("<b" if kind == "j" else "<i", pos)[0] + pos + need - start
                shown = self._label(value, size)
            elif kind == "s":
                count = self._unpack("<I", pos)[0]
                if count > (end - pos - 4) // 4:
                    raise NotReadable(f"the switch at IL_{at - start:04X} is cut short")
                need = 4 + 4 * count
                value = [v + pos + need - start for v in self._unpack(f"<{count}i", pos + 4)]
                shown = "(" + ", ".join(self._label(v, size) for v in value) + ")"
            elif kind == "t":
                value = self._unpack("<I", pos)[0]
                try:
                    shown = self._token(value, name)
                except NotReadable as exc:
                    shown = f"token 0x{value:08X} (name not read: {exc})"
            elif name.startswith("ldarg."):
                shown = ""
                value = int(name[-1])
                name = f"{name}    // {self._argument(item, value, shift)}"
            pos += need
            yield at - start, name, shown, value

    @staticmethod
    def _argument(item: dict, number: int, shift: int) -> str:
        if number < shift:
            return "this"
        return item["params"][number - shift] if number - shift < len(item["params"]) else f"argument {number}"

    @staticmethod
    def _label(value: int, size: int) -> str:
        return f"IL_{value:04X}" if 0 <= value <= size else f"outside the method ({value})"

    def method_lines(self, item: dict) -> list:
        """The declaration and every instruction of one method. Damage is said, the rest is still shown."""
        lines = [f"  {item['declaration']}    // token {item['token']}"]
        if item["problem"]:
            lines.append(f"    // the parameters could not be read: {item['problem']}")
        if not item["rva"] or item["impl"] & 3:
            lines.append(f"    // no IL: calls {item['native'][0]} in {item['native'][1]}" if item["native"] else
                         "    // no IL: declared only, or made by the runtime" if not item["rva"] else
                         "    // no IL: precompiled native code, not listed")
            return lines
        self.counts["with_code"] += 1
        try:
            _, _, clauses = self._body(item["rva"])
            for at, name, shown, _ in self.instructions(item):
                lines.append(f"    IL_{at:04X}: {name}{' ' if shown else ''}{shown}")
                self.counts["instructions"] += 1
            for flags, t0, tn, h0, hn, extra in clauses:
                what = {0: "catch", 1: "filter", 2: "finally", 4: "fault"}.get(flags, f"kind {flags}")
                if flags == 0:
                    try:
                        what += f" ({self._token(extra, '')})"
                    except NotReadable:
                        what += " (type not read)"
                lines.append(f"    // try IL_{t0:04X} to IL_{t0 + tn:04X}, {what} IL_{h0:04X} to IL_{h0 + hn:04X}")
        except (NotReadable, struct.error) as exc:
            self.counts["not_decoded"] += 1
            lines.append(f"    // could not be decoded further: {exc}")
        return lines

    def listing(self):
        """Yield every line of the listing. Stops at the time or size limit, and says so in self.limits."""
        for entry in self.types:
            if entry["name"] == "<Module>" and not entry["methods"]:
                continue
            yield f"{entry['kind']} {entry['name']}    // token {entry['token']}"
            for item in entry["methods"]:
                if time.monotonic() > self.deadline:
                    self.limits.append(f"stopped after {self.time_limit:.0f} seconds; later methods were not listed")
                    return
                if self.counts["instructions"] > MAX_INSTRUCTIONS:
                    self.limits.append(f"stopped after {MAX_INSTRUCTIONS} instructions; later methods were not listed")
                    return
                yield from self.method_lines(item)
            yield ""


def read(data: bytes, parsed: dict, time_limit: float = TIME_LIMIT, max_methods: int = MAX_METHODS,
         names: bool = True) -> Program:
    """Names of all types and methods (names=False: only the tables). Raises NotReadable when it is not a .NET program or the metadata is damaged."""
    clr = (parsed or {}).get("clr") or {}
    if not (parsed and parsed.get("ok") and parsed.get("format") == "pe") or not clr.get("present"):
        raise NotReadable("this is not a .NET program (no .NET header)")
    if not clr.get("valid"):
        raise NotReadable(f"the .NET header is not usable: {clr.get('problem')}")
    program = Program(data, parsed["sections"], time_limit, max_methods)
    directory = next(d for d in parsed["data_directories"] if d["index"] == 14)
    try:
        header = program._offset(directory["rva"])
        rva, size = program._unpack("<II", header + 8)
        program._load(rva, size)
        if names:
            program._read_names()
    except TimeoutError:
        program.limits.append(f"stopped after {time_limit:.0f} seconds while names were read; the list is not complete")
    except (struct.error, IndexError, OverflowError) as exc:
        raise NotReadable(f"the .NET metadata is damaged ({type(exc).__name__})") from exc
    return program
