"""Compiled Python code as it lies in .pyc files and PyInstaller programs (rx-12): the marshal format, read by our own code.

Analogy: a flat-pack box with a parts list. We lay the parts out and name them; nothing is screwed together and nothing runs.
Python's own marshal module is not used: it is not made for foreign data. Read are code objects of Python 3.8 to 3.14.
"""
from __future__ import annotations

import struct

MAX_STEPS, MAX_DEPTH = 5_000_000, 400


class NotRead(ValueError):
    pass


class Code:
    """One code object: a module, class, function, lambda or comprehension."""

    __slots__ = ("argcount", "posonly", "kwonly", "flags", "code", "consts", "names", "varnames", "cellvars", "freevars", "filename", "name", "qualname", "firstline", "lines", "table", "slots", "stacksize")

    def __repr__(self):
        return f"<code {self.name}>"


class Marked(tuple):
    """A frozen set or a set, kept in the order of the file: ("frozenset", items)."""


class Slice(tuple):
    """A slice as a constant (3.14): start, stop, step."""


class Reader:
    def __init__(self, data: bytes, version: tuple, at: int = 0):
        self.data, self.at, self.version, self.refs, self.steps = data, at, version, [], 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.at + n > len(self.data):
            raise NotRead("the compiled code is cut short")
        self.at += n
        return self.data[self.at - n:self.at]

    def int(self) -> int:
        return struct.unpack("<i", self.take(4))[0]

    def many(self, n: int, depth: int) -> list:
        if not 0 <= n <= len(self.data):
            raise NotRead("a list in the compiled code is too long")
        return [self.value(depth + 1) for _ in range(n)]

    def value(self, depth: int = 0):
        self.steps += 1
        if depth > MAX_DEPTH or self.steps > MAX_STEPS:
            raise NotRead("the compiled code is nested too deeply or too long")
        mark = self.take(1)[0]
        kind, slot = chr(mark & 0x7F), None
        if mark & 0x80:
            slot = len(self.refs)
            self.refs.append(None)
        if kind == "c":
            out = self.code(depth, slot)
        elif kind == "r":
            n = self.int()
            if not 0 <= n < len(self.refs):
                raise NotRead("a reference in the compiled code leads nowhere")
            return self.refs[n]
        elif kind in "NTFS.":
            out = {"N": None, "T": True, "F": False, "S": StopIteration, ".": Ellipsis}[kind]
        elif kind == "i":
            out = self.int()
        elif kind == "l":
            n, out = self.int(), 0
            for i, part in enumerate(struct.unpack(f"<{abs(n)}H", self.take(2 * abs(n)))):
                out |= part << 15 * i
            out = -out if n < 0 else out
        elif kind == "g":
            out = struct.unpack("<d", self.take(8))[0]
        elif kind == "y":
            out = complex(*struct.unpack("<dd", self.take(16)))
        elif kind == "s":
            out = self.take(self.int())
        elif kind in "tu":
            part = self.take(self.int())
            try:
                out = part.decode("utf-8", "surrogatepass")
            except UnicodeDecodeError:
                raise NotRead("a text in the compiled code is damaged") from None
        elif kind in "aA":
            out = self.take(self.int()).decode("latin-1")
        elif kind in "zZ":
            out = self.take(self.take(1)[0]).decode("latin-1")
        elif kind == ")":
            out = tuple(self.many(self.take(1)[0], depth))
        elif kind == "(":
            out = tuple(self.many(self.int(), depth))
        elif kind == "[":
            out = self.many(self.int(), depth)
        elif kind in "<>":
            out = Marked(("set" if kind == "<" else "frozenset", tuple(self.many(self.int(), depth))))
        elif kind == ":":
            out = Slice(self.many(3, depth))
        else:
            raise NotRead(f"a value of an unknown kind ({mark & 0x7F:#x}) in the compiled code")
        if slot is not None:
            self.refs[slot] = out
        return out

    def code(self, depth: int, slot) -> Code:
        c = Code()
        if slot is not None:
            self.refs[slot] = c
        new = self.version >= (3, 11)
        c.argcount, c.posonly, c.kwonly = self.int(), self.int(), self.int()
        if not new:
            self.int()
        c.stacksize, c.flags = self.int(), self.int()
        if new:
            c.code, c.consts, c.names, slots, kinds, c.filename, c.name, c.qualname = (self.value(depth + 1) for _ in range(8))
            c.firstline, c.lines, c.table = self.int(), self.value(depth + 1), self.value(depth + 1)
            if type(slots) is not tuple or type(kinds) is not bytes or len(slots) != len(kinds):
                raise NotRead("the names of a function are damaged")
            c.slots = slots
            c.varnames = tuple(n for n, k in zip(slots, kinds) if k & 0x20)
            c.cellvars = tuple(n for n, k in zip(slots, kinds) if k & 0x40)
            c.freevars = tuple(n for n, k in zip(slots, kinds) if k & 0x80)
        else:
            c.code, c.consts, c.names, c.varnames, c.freevars, c.cellvars, c.filename, c.name = (self.value(depth + 1) for _ in range(8))
            c.firstline, c.lines, c.table, c.qualname = self.int(), self.value(depth + 1), b"", c.name
            c.slots = ()
        good = type(c.code) is bytes and type(c.table) is bytes and all(type(x) is tuple for x in (c.consts, c.names, c.varnames, c.freevars, c.cellvars)) and type(c.name) is str
        if not good or any(type(n) is not str for part in (c.names, c.varnames, c.freevars, c.cellvars) for n in part):
            raise NotRead("a function in the compiled code is damaged")
        return c


def load(data: bytes, version: tuple, at: int = 0) -> Code:
    c = Reader(data, version, at).value()
    if type(c) is not Code:
        raise NotRead("there is no compiled code in it")
    return c
