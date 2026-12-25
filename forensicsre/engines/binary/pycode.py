"""Python bytecode of versions 3.8 to 3.14 (rx-12): instructions, listing, and one common form for the source builder (pysource.py).

Analogy: seven dialects of one language. The listing shows what was said word for word; the common form says it in one standard language.
Nothing is run. The numbers of the instructions come from data/python_ops.json.
"""
from __future__ import annotations

import json
from pathlib import Path

from .pymarshal import Code, Marked, NotRead, Slice, load

_TABLE = json.loads((Path(__file__).resolve().parents[2] / "data" / "python_ops.json").read_text(encoding="utf-8"))
VERSIONS = {tuple(map(int, v.split("."))): {**t, "names": {n: name for name, n in t["ops"].items()}} for v, t in _TABLE["versions"].items()}
BINARY = _TABLE["binary"]
MAGIC = {t["magic"]: v for v, t in VERSIONS.items()}
COMPARE = ("<", "<=", "==", "!=", ">", ">=")
MAX_INS = 400_000


def version_of(data: bytes) -> tuple | None:
    """(version, place of the code) of a .pyc file; None for anything else."""
    if len(data) < 17 or data[2:4] != b"\r\n":
        return None
    number = int.from_bytes(data[:2], "little")
    return (MAGIC[number], 16) if number in MAGIC else None


class Ins:
    __slots__ = ("op", "arg", "at", "to", "line", "end")

    def __init__(self, op, arg, at, to=None, line=None, end=0):
        self.op, self.arg, self.at, self.to, self.line, self.end = op, arg, at, to, line, end

    def __repr__(self):
        return f"{self.at} {self.op} {self.arg!r}" + (f" ->{self.to}" if self.to is not None else "")


JUMPS_ABS = {"JUMP_ABSOLUTE", "POP_JUMP_IF_FALSE", "POP_JUMP_IF_TRUE", "JUMP_IF_FALSE_OR_POP", "JUMP_IF_TRUE_OR_POP", "JUMP_IF_NOT_EXC_MATCH"}
JUMPS_REL = {"JUMP_FORWARD", "FOR_ITER", "SETUP_FINALLY", "SETUP_WITH", "SETUP_ASYNC_WITH", "CALL_FINALLY", "SEND"}


def lines_of(c: Code, version: tuple) -> dict:
    """{place: line number} where a new line begins."""
    out, d, line, at = {}, c.lines, c.firstline, 0
    if type(d) is not bytes:
        return out
    if version < (3, 10):
        for i in range(0, len(d) - 1, 2):
            step = d[i + 1] - 256 if d[i + 1] > 127 else d[i + 1]
            if d[i] and at not in out:
                out[at] = line
            at, line = at + d[i], line + step
        out.setdefault(at, line)
    elif version == (3, 10):
        for i in range(0, len(d) - 1, 2):
            step = d[i + 1] - 256 if d[i + 1] > 127 else d[i + 1]
            if step != -128:
                line += step
                out[at] = line
            at += d[i]
    else:
        p = 0

        def number():
            nonlocal p
            b = d[p]
            p += 1
            value, shift = b & 63, 6
            while b & 64:
                b = d[p]
                p += 1
                value |= (b & 63) << shift
                shift += 6
            return value

        def signed():
            n = number()
            return -(n >> 1) if n & 1 else n >> 1
        try:
            while p < len(d):
                head = d[p]
                p += 1
                form, size = head >> 3 & 15, (head & 7) + 1
                if form == 14:
                    line += signed()
                    number(), number(), number()
                elif form == 13:
                    line += signed()
                elif 10 <= form <= 12:
                    line += form - 10
                    p += 2
                elif form < 10:
                    p += 1
                if form != 15:
                    out[at] = line
                at += 2 * size
        except IndexError:
            pass
    return out


def raw(c: Code, version: tuple):
    """(place, name, argument, target of a jump, end) of every instruction as it stands in the file."""
    table = VERSIONS[version]
    names, caches, code, at, more = table["names"], table["cache"], c.code, 0, 0
    units = 1 if version < (3, 10) else 2
    while at + 1 < len(code):
        name, arg = names.get(code[at], f"<{code[at]}>"), code[at + 1] | more << 8
        end = at + 2 + 2 * caches.get(name, 0)
        to = None
        if version < (3, 11):
            to = arg * units if name in JUMPS_ABS else at + 2 + arg * units if name in JUMPS_REL else None
        elif "JUMP" in name or name in ("FOR_ITER", "SEND"):
            to = end - 2 * arg if "BACKWARD" in name else end + 2 * arg
        yield at, name, arg, to, end
        more = arg if name == "EXTENDED_ARG" else 0
        at = end


def table_of(c: Code) -> list:
    """The exception table (3.11 and later): [(from, to, target, depth, lasti)]."""
    d, p, out = c.table, 0, []

    def number():
        nonlocal p
        value = d[p] & 63
        while d[p] & 64:
            p += 1
            value = value << 6 | d[p] & 63
        p += 1
        return value
    try:
        while p < len(d):
            start, size, target, rest = number() * 2, number() * 2, number() * 2, number()
            out.append((start, start + size, target, rest >> 1, rest & 1))
    except IndexError:
        raise NotRead("the exception table is damaged") from None
    return out


def show(value) -> str:
    """A constant as text."""
    if type(value) is Code:
        return f"<code {value.name}, line {value.firstline}>"
    if type(value) is Marked:
        return f"{value[0]}({{{', '.join(map(show, value[1]))}}})"
    if type(value) is Slice:
        return f"slice({', '.join(map(show, value))})"
    if type(value) is tuple:
        return "(" + ", ".join(map(show, value)) + ("," if len(value) == 1 else "") + ")"
    text = repr(value)
    return text if len(text) <= 300 else text[:300] + "..."


def meaning(c: Code, version: tuple, name: str, arg: int) -> str:
    """What the argument of an instruction stands for."""
    try:
        if name in ("LOAD_CONST", "RETURN_CONST", "KW_NAMES"):
            return show(c.consts[arg])
        if name == "LOAD_GLOBAL" and version >= (3, 11):
            return c.names[arg >> 1]
        if name == "LOAD_ATTR" and version >= (3, 12):
            return c.names[arg >> 1]
        if name == "LOAD_SUPER_ATTR":
            return c.names[arg >> 2]
        if name in BY_NAME:
            return c.names[arg]
        slots = c.slots if version >= (3, 11) else c.varnames
        if name in BY_TWO:
            return f"{slots[arg >> 4]}, {slots[arg & 15]}"
        if name in BY_SLOT:
            return slots[arg]
        if name in BY_CELL:
            return c.slots[arg] if version >= (3, 11) else (c.cellvars + c.freevars)[arg]
        if name == "BINARY_OP":
            return BINARY[arg]
        if name == "COMPARE_OP":
            return (COMPARE + ("in", "not in", "is", "is not", "exception match"))[arg >> (5 if version >= (3, 13) else 4 if version == (3, 12) else 0)]
    except IndexError:
        return "?"
    return ""


BY_NAME = {"LOAD_NAME", "STORE_NAME", "DELETE_NAME", "LOAD_GLOBAL", "STORE_GLOBAL", "DELETE_GLOBAL", "LOAD_ATTR", "STORE_ATTR", "DELETE_ATTR", "LOAD_METHOD", "IMPORT_NAME", "IMPORT_FROM", "LOAD_FROM_DICT_OR_GLOBALS"}
BY_SLOT = {"LOAD_FAST", "STORE_FAST", "DELETE_FAST", "LOAD_FAST_CHECK", "LOAD_FAST_AND_CLEAR", "LOAD_FAST_BORROW"}
BY_TWO = {"LOAD_FAST_LOAD_FAST", "STORE_FAST_LOAD_FAST", "STORE_FAST_STORE_FAST", "LOAD_FAST_BORROW_LOAD_FAST_BORROW"}
BY_CELL = {"LOAD_DEREF", "STORE_DEREF", "DELETE_DEREF", "LOAD_CLOSURE", "LOAD_CLASSDEREF", "MAKE_CELL", "LOAD_FROM_DICT_OR_DEREF"}


def listing(c: Code, version: tuple, where: str = "", depth: int = 0):
    """Text lines of one code object and everything inside it."""
    name = f"{where}.{c.name}" if where else c.name
    params = list(c.varnames[:c.argcount + c.kwonly + bool(c.flags & 4) + bool(c.flags & 8)])
    yield f"code {name} (line {c.firstline}; parameters: {', '.join(params) or 'none'}; flags 0x{c.flags:x})"
    marks, goals = lines_of(c, version), set()
    rows = []
    for row in raw(c, version):
        rows.append(row)
        goals.add(row[3])
        if len(rows) > MAX_INS:
            raise NotRead("a function has too many instructions")
    for at, op, arg, to, _ in rows:
        text = f"-> {to}" if to is not None else meaning(c, version, op, arg)
        yield f"  {'line ' + str(marks[at]) if at in marks else '':<11}{'>>' if at in goals else '  '} {at:>5} {op:<28} {arg:<5} {text}".rstrip()
    if c.table:
        for start, end, target, _, _ in table_of(c):
            yield f"  an error between {start} and {end} goes on at {target}"
    yield ""
    if depth < 60:
        for k in c.consts:
            if type(k) is Code:
                yield from listing(k, version, name, depth + 1)


# ------------------------------------------------------------------------------------------------ the common form
SAME = {"LOAD_FAST_CHECK": "LOAD_FAST", "LOAD_FAST_BORROW": "LOAD_FAST", "LOAD_CLASSDEREF": "LOAD_DEREF", "LOAD_FROM_DICT_OR_DEREF": "LOAD_DEREF"}
SILENT = {"CACHE", "EXTENDED_ARG", "RESUME", "NOT_TAKEN", "GEN_START", "COPY_FREE_VARS", "MAKE_CELL", "SETUP_ANNOTATIONS", "PRECALL", "END_SEND", "ASYNC_GEN_WRAP", "EXIT_INIT_CHECK", "RETURN_GENERATOR"}


def common(c: Code, version: tuple) -> tuple:
    """(instructions, {place: place of the handler}) in the common form. Handlers that only clean up are not among them."""
    marks, out, line, i = lines_of(c, version), [], None, 0
    slots = c.slots if version >= (3, 11) else c.varnames
    cells = c.slots if version >= (3, 11) else c.cellvars + c.freevars

    def put(op, arg=None, to=None):
        out.append(Ins(op, arg, at, to, line, end))
    generator = version >= (3, 11) and bool(c.flags & (0x20 | 0x80 | 0x200))
    begun = False
    keys = ()
    try:
        for at, op, arg, to, end in raw(c, version):
            line = marks.get(at, line)
            i += 1
            if i > MAX_INS:
                raise NotRead("a function has too many instructions")
            op = SAME.get(op, op)
            if op in SILENT:
                put("NOP")
                begun = begun or op == "RETURN_GENERATOR"
            elif op == "POP_TOP" and generator and begun and out[-1].op == "NOP":
                begun = False
                put("NOP")                                                # the first value sent to a generator
            elif op == "LOAD_CONST":
                put("CONST", c.consts[arg])
            elif op == "LOAD_SMALL_INT":
                put("CONST", arg)
            elif op == "RETURN_CONST":
                put("CONST", c.consts[arg])
                put("RETURN_VALUE")
            elif op == "KW_NAMES":
                keys = c.consts[arg]
                put("NOP")
            elif op in BY_TWO:
                first, second = ("STORE" if op.startswith("STORE") else "LOAD"), ("STORE" if op.endswith("STORE_FAST") else "LOAD")
                put(first, (slots[arg >> 4], "fast"))
                put(second, (slots[arg & 15], "fast"))
            elif op == "LOAD_FAST_AND_CLEAR":
                put("SAVE", slots[arg])
            elif op in ("LOAD_FAST", "STORE_FAST", "DELETE_FAST"):
                put(op[:-5], (slots[arg], "fast"))
            elif op == "LOAD_GLOBAL" and version >= (3, 11):
                if arg & 1 and version < (3, 13):
                    put("NULL")
                put("LOAD", (c.names[arg >> 1], "global"))
                if arg & 1 and version >= (3, 13):
                    put("NULL")
            elif op in ("LOAD_GLOBAL", "STORE_GLOBAL", "DELETE_GLOBAL"):
                put(op[:-7], (c.names[arg], "global"))
            elif op == "LOAD_FROM_DICT_OR_GLOBALS":
                put("POP_LOCALS")
                put("LOAD", (c.names[arg], "name"))
            elif op in ("LOAD_NAME", "STORE_NAME", "DELETE_NAME"):
                put(op[:-5], (c.names[arg], "name"))
            elif op in ("LOAD_DEREF", "STORE_DEREF", "DELETE_DEREF"):
                if version >= (3, 12) and c.code[at] == VERSIONS[version]["ops"].get("LOAD_FROM_DICT_OR_DEREF"):
                    put("POP_LOCALS")
                put(op[:-6], (cells[arg], "deref"))
            elif op == "LOAD_CLOSURE":
                put("CLOSURE", cells[arg])
            elif op == "LOAD_METHOD":
                if version >= (3, 11):
                    put("NULL_UNDER")
                put("ATTR", c.names[arg])
            elif op == "LOAD_ATTR" and version >= (3, 12):
                if arg & 1 and version < (3, 13):
                    put("NULL_UNDER")
                put("ATTR", c.names[arg >> 1])
                if arg & 1 and version >= (3, 13):
                    put("NULL")
            elif op == "LOAD_SUPER_ATTR":
                if arg & 1 and version < (3, 13):
                    put("SUPER", (c.names[arg >> 2], arg >> 1 & 1, True))
                else:
                    put("SUPER", (c.names[arg >> 2], arg >> 1 & 1, False))
                    if arg & 1:
                        put("NULL")
            elif op == "LOAD_ATTR":
                put("ATTR", c.names[arg])
            elif op in ("STORE_ATTR", "DELETE_ATTR", "IMPORT_NAME", "IMPORT_FROM"):
                put(op, c.names[arg])
            elif op == "PUSH_NULL":
                put("NULL")
            elif op == "COMPARE_OP":
                n = arg >> (5 if version >= (3, 13) else 4 if version == (3, 12) else 0)
                if n == 10:
                    put("EXC_MATCH")
                else:
                    put("COMPARE", (COMPARE + ("in", "not in", "is", "is not"))[n])
            elif op == "IS_OP":
                put("COMPARE", "is not" if arg else "is")
            elif op == "CONTAINS_OP":
                put("COMPARE", "not in" if arg else "in")
            elif op == "CHECK_EXC_MATCH":
                put("EXC_MATCH")
            elif op == "JUMP_IF_NOT_EXC_MATCH":
                put("EXC_MATCH")
                put("IF_FALSE", None, to)
            elif op == "BINARY_OP":
                word = BINARY[arg]
                put("BINARY_SUBSCR") if word == "[]" else put("INPLACE", word[:-1]) if arg >= 13 else put("BINARY", word)
            elif op in OLD_BINARY:
                put("BINARY", OLD_BINARY[op])
            elif op in OLD_INPLACE:
                put("INPLACE", OLD_INPLACE[op])
            elif op == "TO_BOOL":
                put("UNARY", "BOOL")
            elif op.startswith("UNARY_"):
                put("UNARY", op[6:])
            elif op in ("DUP_TOP", "DUP_TOP_TWO"):
                put("COPY" if op == "DUP_TOP" else "COPY_TWO", 1)
            elif op in ("ROT_TWO", "ROT_THREE", "ROT_FOUR", "ROT_N"):
                put("ROT", {"ROT_TWO": 2, "ROT_THREE": 3, "ROT_FOUR": 4}.get(op, arg))
            elif op in ("CALL_FUNCTION", "CALL_METHOD"):
                put("CALL", (arg, (), False))
            elif op == "CALL_FUNCTION_KW":
                put("CALL", (arg, None, False))
            elif op == "CALL":
                put("CALL", (arg, keys, True))
                keys = ()
            elif op == "CALL_KW":
                put("CALL", (arg, None, True))
            elif op == "CALL_FUNCTION_EX":
                put("CALL_EX", arg & 1 if version < (3, 14) else 2)
            elif op in ("JUMP_ABSOLUTE", "JUMP_FORWARD", "JUMP_BACKWARD", "JUMP_BACKWARD_NO_INTERRUPT"):
                put("JUMP", None, to)
            elif op.startswith("POP_JUMP_"):
                put("IF_" + op.split("IF_")[1], None, to)
            elif op in ("JUMP_IF_FALSE_OR_POP", "JUMP_IF_TRUE_OR_POP"):
                put("OR_POP_FALSE" if "FALSE" in op else "OR_POP_TRUE", None, to)
            elif op == "FORMAT_VALUE":
                put("FORMAT", ({0: -1, 1: 115, 2: 114, 3: 97}[arg & 3], bool(arg & 4)))
            elif op == "CONVERT_VALUE":
                put("CONVERT", {1: 115, 2: 114, 3: 97}.get(arg, -1))
            elif op in ("FORMAT_SIMPLE", "FORMAT_WITH_SPEC"):
                put("FORMAT", (-1, op == "FORMAT_WITH_SPEC"))
            elif op == "LOAD_ASSERTION_ERROR":
                put("LOAD", ("AssertionError", "assert"))
            elif op == "LOAD_COMMON_CONSTANT":
                put("LOAD", (("AssertionError", "NotImplementedError", "tuple", "all", "any")[arg], "assert" if arg == 0 else "global"))
            elif op == "BEFORE_WITH":
                put("ENTER", False)
            elif op == "BEFORE_ASYNC_WITH":
                put("ENTER", True)
            elif op in ("SETUP_WITH", "SETUP_ASYNC_WITH"):
                if op == "SETUP_WITH":
                    put("ENTER", False)
                put("SETUP", "with", to)
            elif op == "SETUP_FINALLY":
                put("SETUP", "finally", to)
            else:
                put(op, None if op in ("FOR_ITER", "YIELD_VALUE") else arg, to)            # the width of a jump says nothing (two copies of one loop differ in it)
    except IndexError:
        raise NotRead("an instruction points outside its tables") from None
    for n, x in enumerate(out):                                           # bool(x) that no test asks for: not not x
        if x.op == "UNARY" and x.arg == "BOOL":
            y = next((y for y in out[n + 1:n + 12] if y.op != "NOP"), None)
            if y is not None and (y.op in ("IF_TRUE", "IF_FALSE") or y.op == "UNARY" and y.arg == "NOT"):
                out[n] = x._replace(op="NOP", arg=None) if hasattr(x, "_replace") else Ins("NOP", None, x.at, x.to, x.line, x.end)
    return out, version


OLD_BINARY = {f"BINARY_{k}": v for k, v in {"ADD": "+", "AND": "&", "FLOOR_DIVIDE": "//", "LSHIFT": "<<", "MATRIX_MULTIPLY": "@", "MULTIPLY": "*", "MODULO": "%", "OR": "|", "POWER": "**",
                                            "RSHIFT": ">>", "SUBTRACT": "-", "TRUE_DIVIDE": "/", "XOR": "^"}.items()}
OLD_INPLACE = {k.replace("BINARY", "INPLACE"): v for k, v in OLD_BINARY.items()}
__all__ = ["Code", "Ins", "NotRead", "common", "listing", "load", "raw", "show", "table_of", "version_of"]
