"""Simple pseudo-C from x86 and x86-64 machine code, as a reading aid (Level 3, re-16, G68). Own code; nothing is run.

Analogy: a recipe retold from watching the cook. What was done is told, the cook's own words are lost. Values keep the names of the
registers they came in (rdi, rsi ...), places on the stack are called s_8, s_10 ..., results in between t1, t2 ...

How: every instruction changes a table "register -> expression". Expressions become text only when something is stored, called or
handed to the next block. What nobody reads is left out, and the blocks are nested along their dominators (the last block every way
goes through), so if, while and switch appear; what does not fit stays a goto, which is correct C too.

Floating point and vector instructions: the common ones are in vectors.py (re-29, 32-bit code since re-35), the older x87 unit is in x87.py; the rest stays as ASM lines.

Not rebuilt: the kind of a variable (only its size), structures, names, functions whose stack height can not be followed. A function without a result looks as if it returned one.
"""
from __future__ import annotations

import re
import sys

from . import disasm, flow, pseudo_more, vectors, wide, x87
from .disasm import Imm, Mem, Target

MAX_INSTRUCTIONS = 4_000
SYSV = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
MS = ("rcx", "rdx", "r8", "r9")
# how many arguments well-known functions take
COUNTS = {name: n for n, row in enumerate((
    "abort rand fork getpid getchar GetLastError GetProcessHeap GetCurrentProcess GetCurrentProcessId GetCurrentThreadId GetTickCount __stack_chk_fail",
    "strlen puts free malloc exit _exit close fclose atoi putchar perror strdup getenv time srand usleep sleep system fflush ExitProcess CloseHandle "
    "LoadLibraryA LoadLibraryW GetModuleHandleA GetModuleHandleW Sleep SetLastError FreeLibrary lstrlenA lstrlenW DeleteFileA DeleteFileW "
    "EnterCriticalSection LeaveCriticalSection",
    "strcpy strcat strcmp strchr strrchr strstr calloc realloc fopen fputs putc fputc GetProcAddress WaitForSingleObject TerminateProcess",
    "memcpy memmove memset memcmp strncpy strncmp strncat read write socket connect bind strtol strtoul fgets VirtualFree HeapAlloc HeapFree",
    "fread fwrite send recv VirtualAlloc VirtualProtect MessageBoxA MessageBoxW", "ReadFile WriteFile", "", "CreateFileA CreateFileW")) for name in row.split()}
SIZES = {"ah": 1, "bh": 1, "ch": 1, "dh": 1}
for _size, _row in ((1, disasm.R8), (2, disasm.R16), (4, disasm.R32), (8, disasm.R64)):
    SIZES.update(dict.fromkeys(_row, _size))
HIGH = ("ah", "bh", "ch", "dh")
NEGATE = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}
FLAG_BITS = {"e": (0x40, 0), "ne": (0x40, 1), "b": (1, 0), "ae": (1, 1), "be": (0x41, 0), "a": (0x41, 1), "p": (4, 0), "np": (4, 1), "s": (0x80, 0), "ns": (0x80, 1), "o": (0x800, 0), "no": (0x800, 1)}
PLAIN = {"lfence", "nop", "endbr64", "endbr32", "nopw", "data16", "pause", "cld", "emms", "femms"}
JUMPS = ("goto", "return", "break", "continue", "__builtin_trap")
HEAD = ["/* fs_base, gs_base: where the data of the running thread starts; ASM(...): an instruction that was not rebuilt */",
        "typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64;",
        "typedef signed char i8; typedef short i16; typedef int i32; typedef long long i64;",
        "static inline u32 rol32(u32 a, u8 n) { return a << n | a >> (-n & 31); }  static inline u32 ror32(u32 a, u8 n) { return a >> n | a << (-n & 31); }",
        "static inline u64 rol64(u64 a, u8 n) { return a << n | a >> (-n & 63); }  static inline u64 ror64(u64 a, u8 n) { return a >> n | a << (-n & 63); }"]


class NotRebuilt(ValueError):
    pass


class _Plain(Exception):
    """This instruction is not rebuilt, it stays as assembly."""


_READS = ("set", "cmov", "adc", "sbb", "rcl", "rcr", "fcmov")
_SETS = set("kortestb kortestw kortestd kortestq add sub and or xor cmp test inc dec neg adc sbb shl shr sar sal imul mul div idiv bt bts btr btc bsf bsr tzcnt lzcnt popcnt call ucomiss ucomisd "
            "comiss comisd vucomiss vucomisd vcomiss vcomisd cmpxchg xadd shld shrd cmps scas andn blsr blsi blsmsk bextr bzhi rol ror rcl rcr syscall popf "
            "sahf ptest vptest vtestps vtestpd clc stc pcmpistri pcmpistrm pcmpestri pcmpestrm vpcmpistri vpcmpistrm vpcmpestri vpcmpestrm".split())


def reads_flags(word: str) -> bool:
    return (word[0] == "j" and word not in ("jmp", "jmpw", "jrcxz", "jecxz")) or word.startswith(_READS) or word in ("loope", "loopne", "lahf")


# -------------------------------------------------------------------------------------------------- expressions
# ("k", value, size) ("v", name, size) ("op", sign, a, b, size) ("un", sign, a, size) ("load", address, size) ("zx", a, size)
# ("sx", a, size) ("cut", a, size) ("ins", whole, low, size) ("if", condition, a, b, size); conditions: ("rel", sign, a, b, signed), ("not", c)
def size_of(e) -> int:
    return 1 if e[0] in ("rel", "not", "frel") else e[-1]


def k(value: int, size: int):
    return "k", value & (1 << 8 * size) - 1, size


def signed(value: int, size: int) -> int:
    value &= (1 << 8 * size) - 1
    return value - (1 << 8 * size) if value >> 8 * size - 1 else value


def cut(e, size: int):
    if size_of(e) == size:
        return e
    kind = e[0]
    if kind == "k":
        return k(e[1], size)
    if kind in ("zx", "sx", "ins"):
        low = e[2] if kind == "ins" else e[1]
        if size_of(low) >= size:
            return cut(low, size)
        return (kind, low, size) if kind != "ins" else ("cut", e, size)
    return "cut", e[1] if kind == "cut" else e, size


def zx(e, size: int):
    if size_of(e) == size:
        return e
    return k(e[1], size) if e[0] == "k" else ("zx", e[1] if e[0] == "zx" else e, size)


def sx(e, size: int):
    n = size_of(e)
    if n == size:
        return e
    if e[0] == "k":
        return k(signed(e[1], n), size)
    if e[0] == "zx":
        return zx(e[1], size)
    return "sx", e[1] if e[0] == "sx" else e, size


def op(sign: str, a, b, size: int):
    if a[0] == "k" and b[0] == "k" and sign in ("+", "-", "*", "&", "|", "^", "<<", ">>"):
        x, y = a[1], b[1]
        return k({"+": x + y, "-": x - y, "*": x * y, "&": x & y, "|": x | y, "^": x ^ y, "<<": x << (y & 63), ">>": x >> (y & 63)}[sign], size)
    if a[0] == "k" and sign in ("+", "*", "&", "|", "^"):
        a, b = b, a
    if b[0] == "k":
        if b[1] == 0 and sign in ("+", "-", "|", "^", "<<", ">>", ">>s") or b[1] == 1 and sign == "*":
            return a
        if sign in ("+", "-") and a[0] == "op" and a[1] in ("+", "-") and a[3][0] == "k":
            total = (a[3][1] if a[1] == "+" else -a[3][1]) + (b[1] if sign == "+" else -b[1])
            return op("+", a[2], k(total, size), size)
    if sign == "&" and a == b:
        return a
    return "op", sign, a, b, size


def weight(e) -> int:
    return 1 + sum(weight(x) for x in e[1:] if type(x) is tuple)


ROUNDING = {"set_mxcsr", "set_fpcr", "set_fpscr"}


def rounds(e) -> bool:
    return e[0] in ("fl", "fl2", "fma", "int>", "narrow", "fn", "un") or any(rounds(x) for x in e[1:] if type(x) is tuple)


def has_load(e) -> bool:
    return e[0] == "load" or any(has_load(x) for x in e[1:] if type(x) is tuple)


def names(e, out=None) -> list:
    out = [] if out is None else out
    if e[0] == "v":
        out.append(e[1])
    for x in e[1:]:
        if type(x) is tuple:
            names(x, out)
    return out


def used_names(e, out=None) -> list:
    """names() without registers of which only the upper part is kept unchanged."""
    out = [] if out is None else out
    if e[0] == "v":
        out.append(e[1])
    for x in e[2:] if e[0] == "ins" else e[1:]:
        if type(x) is tuple:
            used_names(x, out)
    return out


def replace(e, name: str, new):
    if e[0] == "v":
        return new if e[1] == name else e
    return tuple(replace(x, name, new) if type(x) is tuple else x for x in e)


def rel(sign: str, a, b, is_signed: bool = False):
    if sign in ("==", "!=") and b[0] == "k":
        if a[0] == "op" and a[1] == "+" and a[3][0] == "k":
            return rel(sign, a[2], k(b[1] - a[3][1], size_of(b)))
        if b[1] == 0:
            if a[0] == "op" and a[1] == "-":
                return rel(sign, a[2], a[3])
            if a[0] in ("zx", "sx"):
                return rel(sign, a[1], k(0, size_of(a[1])))
            if a[0] == "if" and a[2][0] == a[3][0] == "k" and a[2][1] and not a[3][1]:
                return a[1] if sign == "!=" else no(a[1])
    return "rel", sign, a, b, is_signed


def no(c):
    if c[0] == "rel":
        return "rel", NEGATE[c[1]], *c[2:]
    return c[1] if c[0] == "not" else ("not", c)


def number(value: int) -> str:
    return str(value) if value < 10 else hex(value)


VECTOR = (*vectors.FLOATS, "trunc", "fn", "frel")


def kind_of(size: int) -> str:
    return "f80" if size == 10 else f"u{8 * size}"


def text(e, top: bool = False) -> str:
    """C text of an expression; its C type is always the unsigned type of its size."""
    kind = e[0]
    if kind in VECTOR:
        return vectors.show(e, text)
    if kind in x87.KINDS:
        return x87.show(e, text)
    if kind == "k":
        return number(e[1])
    if kind == "v":
        return e[1]
    if kind == "load":
        return f"*({kind_of(e[2])} *){text(e[1])}"
    if kind in ("zx", "cut"):
        return f"(u{8 * e[2]}){text(e[1])}"
    if kind == "sx":
        return f"(u{8 * e[2]})(i{8 * e[2]})(i{8 * size_of(e[1])}){text(e[1])}"
    if kind == "not":
        return f"!{text(e[1])}"
    if kind == "un":
        return f"(u{8 * e[3]})({e[1]}{text(e[2])})" if e[3] < 4 else f"{e[1]}({text(e[2], True)})"
    if kind == "ins":
        out = f"({text(e[1])} & {number((1 << 8 * e[3]) - (1 << 8 * size_of(e[2])))}) | {text(e[2])}"
    elif kind == "if" and e[4] == 10:
        out = f"{text(e[1])} ? {text(e[2])} : {text(e[3])}"
    elif kind == "if":
        n = 8 * e[4]
        if e[2][0] == e[3][0] == "k" and (e[2][1], e[3][1]) == (1, 0):
            return f"(u{n}){text(e[1])}"
        out = f"{text(e[1])} ? (u{n}){text(e[2])} : (u{n}){text(e[3])}"
    elif kind == "rel":
        a, b, n = e[2], e[3], 8 * size_of(e[2])
        if e[4]:
            small = b[0] == "k" and -(1 << 31) < signed(b[1], b[2]) < 1 << 31
            out = f"(i{n}){text(a)} {e[1]} {signed(b[1], b[2]) if small else f'(i{n})' + text(b)}"
        else:
            out = f"{f'(u{n})' if a[0] == 'k' else ''}{text(a)} {e[1]} {text(b)}"
    else:
        _, sign, a, b, size = e
        n = 8 * size
        left = f"(u{n}){text(a)}" if a[0] == "k" else text(a)
        if sign == "high":
            return f"(u{n})(((unsigned __int128){text(a)} * {text(b)}) >> 64)"
        if sign == "highs":
            return f"(u{n})(((__int128)(i{n}){text(a)} * (i{n}){text(b)}) >> 64)"
        if sign in (">>s", "/s", "%s"):
            return f"(u{n})((i{n}){text(a)} {sign[:-1]} {text(b) if sign == '>>s' else f'(i{n})' + text(b)})"
        if sign in ("rol", "ror"):
            return f"{sign}{n}({text(a, True)}, {text(b, True)})"
        if sign == "+" and b[0] == "k" and b[1] >> n - 1:
            out = f"{left} - {number((1 << n) - b[1])}"
        else:
            out = f"{left} {sign} {text(b)}"
        if size < 4 and sign not in ("&", "|", "^", ">>"):
            return f"(u{n})({out})"
    return out if top else f"({out})"


def c_name(name: str) -> str:
    out = re.sub(r"\W", "_", name.split(" (fits")[0])
    return "f_" + out if out[:1].isdigit() else out


# -------------------------------------------------------------------------------------------------- one function
class Function(vectors.Vectors, x87.Pile, pseudo_more.Rest):
    """shapes: {address of another function: (its arguments, bytes it takes off the stack)}, as far as known."""

    Plain, SIZES = _Plain, SIZES
    k, cut, zx, sx, op, size_of = map(staticmethod, (k, cut, zx, sx, op, size_of))

    def __init__(self, program, start: int, steps: dict, tables: dict, shapes: dict | None = None, new: bool = True):
        if len(steps) > MAX_INSTRUCTIONS:
            raise NotRebuilt(f"more than {MAX_INSTRUCTIONS} instructions")
        self.program, self.start, self.steps, self.tables, self.shapes = program, start, steps, tables, shapes or {}
        self.w = program.bits // 8
        self.arguments = () if self.w == 4 else MS if program.windows else SYSV
        self.blocks = flow.blocks(steps, tables, start, program.note)
        self.graph = {a: b["next"] for a, b in self.blocks.items()}
        self.above, self.line = flow.dominators(self.graph, start)
        self.place = {b: i for i, b in enumerate(self.line)}
        self.parents = {b: [] for b in self.line}
        for b in self.line:
            for n in self.graph[b]:
                self.parents[n].append(b)
        self.temps = self.asm = self.pops = 0
        self.given, self.sizes = (), {}
        self.new, self.guess, self.settings, self.known_calls = new, set(), set(), set()      # new: also the x87 unit, and vectors in 32-bit code
        if wide.uses(steps.values()):
            self.trays = 8
        while True:
            try:
                self._heights()
                break
            except x87.Again:
                continue
        self._flag_readers()
        self.gives = self.w == 8 and self._gives_float()
        if new and self.ends:
            if len(self.ends) > 1 or not self.ends <= {0, 1}:
                raise x87.Fallback("the pile has different heights at the end")
            self.gives = "x87" if self.ends == {1} else self.gives
        self.body, self.end, self.turned, self.entered = {}, {}, {}, {}
        for b in self.line:
            self._block(b)
        if any(self.turned[p] != self.entered[b] for b in self.line for p in self.parents[b]):
            raise x87.Fallback("the rounding differs between two ways to the same place")
        self._leave_out()

    def _other(self, goal) -> tuple:
        """(vector registers another function takes, does it give a float) as far as known"""
        return (self.shapes[goal][2], self.shapes[goal][3] is True) if goal in self.shapes else ((), False)

    def _gives_float(self) -> bool:
        """Is the result in xmm0? The result register is the one written last and not read any more."""
        votes = []
        for b in self.line:
            last = self.blocks[b]["steps"][-1]
            word, goal = last.name.split(",")[0], last.operands[0] if last.operands else None
            if word == "jmp" and (type(goal) is Target and goal.value not in self.steps or self.program.note(last)):
                votes.append(self._other(goal.value)[1] if type(goal) is Target and goal.value in self.shapes else self.program.note(last) in vectors.MATH)
            if not word.startswith("ret"):
                continue
            found, read, seen, at, n = {}, {"rax": False, "xmm0": False}, set(), b, 0
            while at is not None and at not in seen and len(found) < 2 and len(seen) < 30:
                seen.add(at)
                for one in reversed(self.blocks[at]["steps"]):
                    name, ops, n = one.name.split(",")[0], one.operands, n + 1
                    if name == "call":
                        goal = ops[0].value if type(ops[0]) is Target else None
                        real = self._other(goal)[1] if goal in self.shapes else self.program.note(one) in vectors.MATH
                        found.setdefault("xmm0" if real else "rax", (n, read["xmm0" if real else "rax"]))
                        found.setdefault("rax" if real else "xmm0", None)
                        break
                    for i, o in enumerate(ops):
                        for r in ("rax", "xmm0"):
                            hit = flow.wide(o) == "rax" if r == "rax" else type(o) is str and o.split("{")[0] in ("xmm0", "ymm0", "zmm0")
                            if not i and hit and r not in found and not name.startswith(("cmp", "test", "push", "ucomi", "comi", "vucomi", "vcomi", "ptest", "vptest", "bt", "maskmov", "vmaskmovdqu", "vtestp", "pcmpistr", "pcmpestr", "vpcmpistr", "vpcmpestr")):
                                found[r] = n, read[r]
                            elif hit or type(o) is Mem and ("rax" in (flow.wide(o.base), flow.wide(o.index)) if r == "rax" else o.index in ("xmm0", "ymm0", "zmm0")):
                                read[r] = True
                at = self.parents[at][0] if self.parents[at] else None
            whole, real = found.get("rax"), found.get("xmm0")
            if whole or real:
                votes.append(not whole or bool(real) and (whole[1] and not real[1] or whole[1] == real[1] and real[0] < whole[0]))
        return bool(votes) and sum(votes) * 2 > len(votes)

    def named(self, reg: str):
        if reg not in disasm.R64:
            return "v", reg, 8
        return "v", reg if self.w == 8 else disasm.R32[disasm.R64.index(reg)], self.w

    # ---- the stack: how far registers stand from where the stack pointer was at the start
    def _heights(self):
        state, self.touched, again = {self.start: {"rsp": 0} | ({x87.PILE: 0} if self.new else {})}, {}, True
        while again:
            again, self.at, self.touched, self.taken, self.ends = False, {}, {}, [], set()
            for b in self.line:
                now = dict(state[b])
                for one in self.blocks[b]["steps"]:
                    self.at[one.address] = dict(now)
                    self._height(one, now)
                    if self.new and one.name.startswith("ret"):
                        self.ends.add(now[x87.PILE])
                    elif self.new and one.name == "jmp" and (type(one.operands[0]) is Target and one.operands[0].value not in self.steps or self.program.note(one)):
                        self.ends.add(now[x87.PILE] + self.call_gives(one))
                for n in self.graph[b]:
                    if n not in state:
                        state[n] = now
                        continue
                    if state[n]["rsp"] != now["rsp"]:
                        raise NotRebuilt("its stack height differs between two ways to the same place")
                    if state[n].get(x87.PILE) != now.get(x87.PILE):
                        raise x87.Fallback("the pile has different heights on two ways to the same place")
                    both = {r: v for r, v in state[n].items() if now.get(r) == v}
                    if both != state[n]:
                        state[n], again = both, True
        self.escaped, self.split, self.halved = min(self.taken, default=None), set(), set()
        for s, sizes in self.touched.items() if self.w == 4 and self.new else ():
            if 8 in sizes and sizes <= {4, 8} and self.touched.get(s + 4, {4}) == {4} and (4 in sizes or s + 4 in self.touched):
                self.halved.add(s)
        for s in self.halved:                                             # 8 bytes that are also used as two halves of 4
            self.touched[s] = {4}
            self.touched[s + 4] = {4}
        spots = sorted((s, n) for s, sizes in self.touched.items() for n in sizes)
        reach, owner = None, None
        for s, n in spots:
            if reach is not None and s < reach and s != owner:
                self.split |= {owner, s}
            if reach is None or s + n > reach:
                reach, owner = s + n, s
        first = self.blocks[self.start]["steps"]
        self.saved = {self.at[o.address]["rsp"] - self.w for o in first[:20] if o.name == "push"}

    def _height(self, one, now: dict):
        self._height_of(one, now)
        for r in pseudo_more.changes(one, one.name.split(",")[0]):
            now.pop(r, None)
        if one.name in ("xchg", "xadd", "mulx"):
            now.pop(flow.wide(one.operands[1]), None)

    def _height_of(self, one, now: dict):
        w, ops, name = self.w, one.operands, one.name
        first = flow.wide(ops[0]) if ops else None
        for o in ops:
            if type(o) is Mem and flow.wide(o.base) in now:
                spot = now[flow.wide(o.base)] + o.disp
                if o.index:
                    self.taken.append(spot)
                elif name != "lea":
                    self.touched.setdefault(spot, set()).add(o.size)
        if self.new and x87.is_x87(name):
            self.pile_height(one, now)
            return
        if name == "push":
            now["rsp"] -= w
            self.touched.setdefault(now["rsp"], set()).add(w)
            if flow.wide(ops[0]) in now and flow.wide(ops[0]) != "rbp":
                self.taken.append(now[flow.wide(ops[0])])
        elif name == "pop":
            self.touched.setdefault(now["rsp"], set()).add(w)
            now["rsp"] += w
            if first == "rsp":
                raise NotRebuilt("its stack height can not be followed")
            now.pop(first, None)
        elif name == "leave":
            if "rbp" not in now:
                raise NotRebuilt("its stack height can not be followed")
            now["rsp"] = now.pop("rbp") + w
            self.touched.setdefault(now["rsp"] - w, set()).add(w)
        elif name.startswith(("pusha", "popa", "pushf", "popf", "enter")):
            raise NotRebuilt(f"it uses {name}")
        elif name.startswith("call"):
            now["rsp"] += self._clean(one)
            for r in ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11") + (() if self.program.windows else ("rsi", "rdi")):
                now.pop(r, None)
            if self.new:
                self.pile_call(one, now)
        else:
            value = None
            if first and SIZES[ops[0]] == w and len(ops) > 1:
                other = flow.wide(ops[1])
                if name == "mov" and other in now:
                    value = now[other]
                elif name == "lea" and type(ops[1]) is Mem and flow.wide(ops[1].base) in now and not ops[1].index:
                    value = now[flow.wide(ops[1].base)] + ops[1].disp
                elif name in ("add", "sub") and first in now and type(ops[1]) is Imm:
                    value = now[first] + (1 if name == "add" else -1) * signed(ops[1].value, w)
                elif name == "and" and first == "rsp" and type(ops[1]) is Imm and -signed(ops[1].value, w) in (2, 4, 8, 16, 32, 64):
                    # at the start the stack pointer stands one word below a multiple of 16 (calling rules of Linux and 64-bit Windows); for 32 and 64 the same is assumed,
                    # because only the distances matter here
                    grid = -signed(ops[1].value, w)
                    value = (now[first] - w) // grid * grid + w
            if value is not None:
                if first not in ("rsp", "rbp"):
                    self.taken.append(value)
                now[first] = value
                return
            for o in ops:
                if type(o) is str and flow.wide(o) in now and not (o == ops[0] and name in ("mov", "lea", "movzx", "movsx", "movsxd", "xor")):
                    self.taken.append(now[flow.wide(o)])
            if first in now and not name.startswith(("cmp", "test", "nop")):
                if first == "rsp":
                    raise NotRebuilt("its stack height can not be followed")
                now.pop(first)

    def _clean(self, one) -> int:
        """Bytes a called function takes off the stack itself (32-bit Windows)."""
        if self.w == 8:
            return 0
        goal = one.operands[0]
        if type(goal) is Target and goal.value in self.shapes:
            return self.shapes[goal.value][1]
        name = self.program.note(one)
        return self.w * COUNTS[name] if name in COUNTS and name[0].isupper() else 0

    def variable(self, spot: int, size: int) -> str | None:
        """The name of a stack place that only this function can see. None: it is part of the memory block "stack"."""
        if spot in self.split or max(self.touched.get(spot, {size})) not in (1, 2, 4, 8):
            return None
        if self.escaped is not None and spot >= self.escaped and (spot < 0 or self.escaped >= 0) and spot not in self.saved:
            return None
        return f"s_{-spot:x}" if spot < 0 else "ret" if spot == 0 else f"a_{spot:x}"

    def _spot_size(self, name: str) -> int:
        if name.startswith(("xmm", "mm")) or name[0] == "k":
            return 8
        if name[:2] == "fp":
            return 10
        if name in SIZES:
            return SIZES[name]
        if name[:2] in ("fa", "fb"):
            return int(name[2:]) // 8
        spot = 0 if name == "ret" else int(name[2:], 16) * (-1 if name[0] == "s" else 1)
        return max(self.touched.get(spot, {self.w}) | ({self.w} if spot >= 0 else set()))

    def _flag_readers(self):
        """Blocks that read flags set in an earlier block."""
        self.wants, writes = set(), set()
        for b in self.line:
            for one in self.blocks[b]["steps"]:
                word = one.name.split(",")[0]
                if reads_flags(word):
                    self.wants.add(b)
                    break
                if word in _SETS:
                    writes.add(b)
                    break
        changed = True
        while changed:
            more = {b for b in self.line if b not in self.wants and b not in writes and any(n in self.wants for n in self.graph[b])}
            self.wants |= more
            changed = bool(more)

    # ---- one block: statements, and the values at its end
    def temp(self, e):
        self.temps += 1
        self.out.append(["set", f"t{self.temps}", e])
        return "v", f"t{self.temps}", size_of(e)

    def settle(self, name: str):
        """Before a call that changes how numbers are rounded, everything that rounds is worked out."""
        if name in ROUNDING:
            for r, e in self.env.items():
                if rounds(e):
                    self.env[r] = self.temp(e)

    def small(self, e):
        return self.temp(e) if weight(e) > 9 else e

    def full(self, reg: str):
        """The whole register; a register with a known stack height as an address in "stack"."""
        if reg in self.now:
            return op("+", ("v", "STACK", self.w), k(self.now[reg], self.w), self.w)
        return self.env.setdefault(reg, self.named(reg))

    def get(self, name: str):
        whole = self.full(flow.wide(name))
        return cut(op(">>", whole, k(8, 1), self.w), 1) if name in HIGH else cut(whole, SIZES[name])

    def put(self, name: str, e):
        reg, size = flow.wide(name), SIZES[name]
        if name in HIGH:
            e = op("|", op("&", self.full(reg), k(~0xFF00, self.w), self.w), op("<<", zx(e, self.w), k(8, 1), self.w), self.w)
        elif size == 4:
            e = zx(e, self.w)
        elif size < 4:
            whole = self.full(reg)
            if self.w == 4 and self.new:
                e = self.temp(e) if weight(e) > 3 else e
                if whole[0] == "ins" and size_of(whole[2]) <= size:
                    whole = whole[1]
                if whole == k(0, 4):
                    self.env[reg] = zx(e, 4)
                    self.fresh.add(reg)
                    return
                if weight(whole) + weight(e) < 16:                       # kept open, so that the new low part can be read again by itself
                    self.env[reg] = "ins", whole, e, self.w
                    self.fresh.add(reg)
                    return
            e = "ins", whole, e, self.w
        self.env[reg] = self.small(e)
        self.fresh.add(reg)

    def address(self, m: Mem):
        if m.base in ("rip", "eip"):
            e = k(m.target, self.w)
        else:
            e = k(m.disp, self.w)
            parts = None
            for reg, scale in ((m.base, 1), (m.index, m.scale)):
                if reg in (None, "eiz", "riz"):
                    continue
                part = op("*", zx(self.get(reg), self.w), k(scale, self.w), self.w)
                parts = part if parts is None else op("+", parts, part, self.w)
            e = e if parts is None else op("+", parts, e, self.w)
        return op("+", ("v", f"{m.seg}_base", self.w), e, self.w) if m.seg in ("fs", "gs") else e

    def place_of(self, m: Mem) -> str | None:
        if m.size not in (1, 2, 4, 8) or m.extra.strip("|"):
            raise _Plain
        base = flow.wide(m.base)
        return self.variable(self.now[base] + m.disp, m.size) if base in self.now and not m.index else None

    def spot_of(self, m: Mem, now: dict) -> int | None:
        base = flow.wide(m.base)
        return now[base] + m.disp if base in now and not m.index else None

    def parts(self, m: Mem) -> list | None:
        """8 bytes on the stack of 32-bit code that are kept as two variables of 4 bytes."""
        spot = self.spot_of(m, self.now) if m.size == 8 and self.halved else None
        if spot not in self.halved or not self.variable(spot, 4) or not self.variable(spot + 4, 4):
            return None
        return [self.on_stack(spot), self.on_stack(spot + 4)]

    def word(self, spot: int, size: int):
        """`size` bytes of an argument that stands on the stack for a call, however they were written."""
        have = max(self.touched.get(spot, {0}))
        if size == 8 and have < 8:
            return self.join(self.word(spot, 4), self.word(spot + 4, 4))
        if size == 4 and not have and max(self.touched.get(spot - 4, {0})) == 8:
            return cut(op(">>", self.word(spot - 4, 8), k(32, 1), 8), 4)
        return self.read(self.on_stack(spot, size))

    def read(self, o, size: int | None = None):
        if type(o) is Imm:
            return k(o.value, size)
        if type(o) is Mem:
            if two := self.parts(o):
                return self.join(*map(self.read, two))
            name = self.place_of(o)
            if not name:
                return self.temp(("load", self.address(o), o.size))
            return cut(self.env.setdefault(name, ("v", name, self._spot_size(name))), o.size)
        if o not in SIZES:
            raise _Plain
        return self.get(o)

    def write(self, o, e):
        if type(o) is Mem:
            if two := self.parts(o):
                e = self.small(e)
                self.write(two[0], cut(e, 4))
                self.write(two[1], cut(op(">>", e, k(32, 1), 8), 4))
                return
            name = self.place_of(o)
            if name:
                size = self._spot_size(name)
                self.env[name] = self.small(e if size == o.size else ("ins", self.env.get(name, ("v", name, size)), e, size))
            else:
                self.out.append(["store", self.address(o), e])
        elif o in SIZES:
            self.put(o, e)
        else:
            raise _Plain

    def on_stack(self, height: int, size: int = 0) -> Mem:
        """The word at a stack height, as a memory operand."""
        return Mem(size or self.w, "rsp" if self.w == 8 else "esp", None, 1, height - self.now["rsp"], None, None, (1 << 8 * self.w) - 1, True)

    def _block(self, b: int):
        self.out, self.env, self.fresh, self.flags = [], {}, set(), None
        before = {self.turned[p] for p in self.parents[b] if p in self.turned}
        self.entered[b] = self.rounding = min(before, default=0)
        self.compared = self.state = self.less = None
        ends = [self.end.get(p, {}).get("flags") for p in self.parents[b]]
        if b in self.wants and ends and all(ends) and len({f[1] for f in ends}) == 1 and (len({f[0] for f in ends}) == 1 or {f[0] for f in ends} <= {"result", "carry", "and"}):
            kind, size = ends[0][0] if len({f[0] for f in ends}) == 1 else "result", ends[0][1]
            self.flags = kind, size, ("v", f"fa{8 * size}", size), ("v", f"fb{8 * size}", size)
        last = None
        for one in self.blocks[b]["steps"]:
            self.now = dict(self.at[one.address])
            mark = len(self.out), dict(self.env), self.flags
            try:
                last = self._one(one)
            except _Plain:
                del self.out[mark[0]:]
                self.env, self.flags = mark[1], mark[2]
                last = self._plain(one)
        self.turned[b] = self.rounding
        if self.flags and any(n in self.wants for n in self.graph[b]):
            _, size, x, y = self.flags
            self.env[f"fa{8 * size}"], self.env[f"fb{8 * size}"] = x, y
        last = last or {"kind": "next", "e": []}
        last["outside"] = {}
        one = self.blocks[b]["steps"][-1]
        goals = [last["yes"], last["no"]] if last["kind"] == "if" else [one.address + one.size] if last["kind"] == "next" and not self.graph[b] else []
        for goal in goals:
            if goal not in self.steps:
                regs = [r for r in self.shapes.get(goal, ((), 0))[0] if r in disasm.R64]
                last["outside"][goal] = len(last["e"]), len(last["e"]) + len(regs)
                last["e"] += [self.full(r) for r in regs]
                if self.w == 8 and goal in self.shapes:
                    last["e"] += [("real", self.half(r, 0), 8) for r in self._other(goal)[0]]
                    last["outside"][goal] = last["outside"][goal][0], len(last["e"])
        shown = {n if n not in disasm.R64 else self.named(n)[1]: e for n, e in self.env.items()}
        self.body[b] = self.out
        self.end[b] = {"last": last, "set": {n: e for n, e in shown.items() if e != ("v", n, size_of(e))}, "flags": self.flags}

    def _plain(self, one):
        self.asm += 1
        ops, word = one.operands, one.name.split(",")[0]
        used = [r for o in ops for r in map(flow.wide, (o.base, o.index) if type(o) is Mem else (o,)) if r]
        trays = [o for t in ops if type(t) is str for o in [t.split("{")[0]] if vectors.is_vector(o)] if self.w == 8 or self.new else []
        texts = {"movs": ("rdi", "rsi"), "stos": ("rdi", "rax"), "scas": ("rdi", "rax"), "cmps": ("rdi", "rsi"), "lods": ("rsi", "rax")}
        extra = next((v for n, v in texts.items() if word.startswith(n) and ops and not one.name.startswith(("movsx", "movss"))
                      and any(type(o) is Mem and o.seg for o in ops)), ())
        extra += ("rcx",) if extra and "rep" in one.prefix else ()
        extra += {"cpuid": ("rax", "rcx"), "syscall": ("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"), "xgetbv": ("rcx",)}.get(word, ())
        values = [(r, self.full(r)) for r in dict.fromkeys((*used, *extra))]
        values += [(e[1] if e[0] == "v" else vectors.part_name(o, i), e) for o in dict.fromkeys(trays) for i in range(vectors.COUNT[o[0]]) for e in [self.half(o, i)]]
        values += [(o, self.mask(o)) for t in ops if type(t) is str for o in re.findall(r"\bk[0-7]\b", t)] if self.trays == 8 else []
        goal = flow.wide(ops[0]) if ops else None
        sets = ([goal] if goal and goal != "rsp" else []) + list(extra[:1] if word == "syscall" else extra)
        sets += {"cpuid": ["rbx", "rdx"], "rdtsc": ["rax", "rdx"], "xgetbv": ["rax", "rdx"]}.get(word, [])
        note = self.program.note(one)
        self.out.append(["asm", (one.text + (f"   ; {note}" if note else "")).replace("\\", "/").replace('"', "'"), values])
        for r in dict.fromkeys(sets):
            self.env[r] = self.temp(("after", self.named(r)[1], self.w))
            self.fresh.add(r)
        if trays and type(ops[0]) is str and ops[0].split("{")[0] == trays[0]:
            self.lose(trays[0])
        if ops and type(ops[0]) is str and wide.K.match(ops[0]) and self.trays == 8:
            self.lose_mask(ops[0])
        if "gather" in word or "scatter" in word:                                  # they count down their mask
            for o in {o for t in ops for o in re.findall(r"\bk[0-7]\b", str(t))}:
                self.lose_mask(o)
        if word in _SETS or one.prefix.strip():
            self.flags = None

    def quiet_condition(self, cc: str):
        """The condition when it is known, else None, without counting an unknown flag (adcx and adox keep the other flag as it was)."""
        before = self.asm
        found = self.condition(cc)
        if self.asm != before:
            self.asm = before
            return None
        return found

    def condition(self, cc: str):
        cc = {"z": "e", "nz": "ne", "c": "b", "nc": "ae"}.get(cc, cc)
        unsigned = {"b": "<", "ae": ">=", "be": "<=", "a": ">"}
        with_sign = {"l": "<", "ge": ">=", "le": "<=", "g": ">"}
        if self.flags:
            kind, size, a, b = self.flags
            zero = k(0, size)
            if kind == "split":                                                  # rx-18: after adcx, adox: carry and overflow known one by one
                bit = {"b": a, "ae": a, "o": b, "no": b}.get(cc)
                if bit is not None:
                    return rel("!=" if cc in ("b", "o") else "==", bit, k(0, 4))
                self.asm += 1
                return "v", f"flag_{cc}", 1
            if kind == "float" and cc in ("a", "ae", "b", "be", "e", "ne", "p", "np"):
                return self.float_condition(cc, size, a, b)
            if cc in ("e", "ne") and kind not in ("float", "mul", "eflags"):
                return rel("==" if cc == "e" else "!=", a, b if kind == "sub" else zero)
            if kind == "eflags" and cc in FLAG_BITS:                             # the flags themselves, at the places where the processor keeps them
                mask, opposite = FLAG_BITS[cc]
                return rel("==" if opposite else "!=", op("&", a, k(mask, 2), 2), zero)
            if kind == "carry" and cc in ("l", "ge") and self.less and self.less[0] is self.flags:     # two words compared: cmp, then sbb
                return rel("!=" if cc == "l" else "==", self.less[1], zero)
            if kind in ("carry", "mul") and cc in (("b", "ae") if kind == "carry" else ("b", "ae", "o", "no")):
                return rel("!=" if cc in ("b", "o") else "==", b, zero)
            if kind == "zero" and cc in ("b", "ae", "be", "a"):                    # ptest: b is what the second value has and the first has not
                c = rel("==", b, zero)
                if cc in ("be", "a"):
                    c = rel("!=", ("if", c, k(1, 1), ("if", rel("==", a, zero), k(1, 1), k(0, 1), 1), 1), k(0, 1))
                return no(c) if cc in ("ae", "a") else c
            if kind in ("add", "sub") and cc in ("o", "no"):
                made, other = (op("-", a, b, size), b) if kind == "sub" else (a, ("un", "~", op("-", a, b, size), size))
                first = a if kind == "sub" else b
                return rel("<" if cc == "o" else ">=", op("&", op("^", first, other, size), op("^", first, made, size), size), zero, True)
            if kind in ("sub", "add", "result", "carry") and cc in ("p", "np"):
                return rel("==" if cc == "p" else "!=", ("un", "__builtin_parity", cut(op("-", a, b, size) if kind == "sub" else a, 1), 4), k(0, 4))
            if cc in ("s", "ns") and kind not in ("float", "zero", "mul", "eflags"):
                return rel("<" if cc == "s" else ">=", op("-", a, b, size) if kind == "sub" else a, zero, True)
            if kind == "sub" and cc in unsigned | with_sign:
                return rel((unsigned | with_sign)[cc], a, b, cc in with_sign)
            if kind == "and" and cc in with_sign:
                return rel(with_sign[cc], a, zero, True)
            if kind == "and" and cc in ("p", "np") and self.new:
                return rel("==" if cc == "p" else "!=", ("un", "__builtin_parity", cut(a, 1), 4), k(0, 4))
            if kind == "and" and cc in ("be", "a"):
                return rel("==" if cc == "be" else "!=", a, zero)
            if kind == "and" and cc in ("b", "ae", "o", "no"):
                return rel("!=" if cc in ("b", "o") else "==", k(0, 4), k(0, 4))
            if kind == "add" and cc in ("b", "ae"):
                return rel(unsigned[cc], a, b)
            if kind == "mask" and cc in ("b", "ae"):
                return rel("==" if cc == "b" else "!=", a, b)
            if kind == "bit" and cc in ("b", "ae"):
                return rel("!=" if cc == "b" else "==", b, zero)
        self.asm += 1
        return "v", f"flag_{cc}", 1

    def call(self, one, tail: bool = False) -> dict | None:
        goal, note = one.operands[-1], self.program.note(one)
        inner = goal.value if type(goal) is Target else None
        if inner is not None and not tail:
            at = self.program.image.offset(inner)
            code = self.program.image.data[at:at + 4] if at is not None else b""
            if self.w == 4 and len(code) == 4 and code[0] == 0x8B and code[1] & 0xC7 == 4 and code[2:] == b"\x24\xc3":
                self.put(disasm.R32[code[1] >> 3 & 7], k(one.address + one.size, 4))      # the small helper that gives the own address
                return None
        name = note or (self.program.name(inner) if inner is not None else None)
        name = c_name(name) if name else ("at", self.read(goal))
        shape, values = self.shapes.get(inner), []
        count = len(shape[0]) if shape else COUNTS.get(note)
        if self.w == 8:
            if shape:
                regs = shape[0]
            elif count is not None:
                regs = self.arguments[:count]
            else:
                regs = self.arguments[:max((i for i, r in enumerate(self.arguments) if r in self.fresh), default=-1) + 1]
            values = [self.full(r) for r in regs]
            given, real = self._other(inner)
            if not shape and note in vectors.MATH:
                values, given, real = [], [f"xmm{i}" for i in range(vectors.MATH[note])], True
            elif not shape and count is None:
                given = [f"xmm{i}" for i in range(next(i for i in range(9) if i == 8 or f"xmm{i}" not in self.fresh))]
            for r in given:
                e = self.half(r, 0)
                values.append(("real", zx(e[2], 8) if e[0] == "ins" and size_of(e[2]) == 4 else e, 8))
            if shape and len(shape) > 4:
                values += [("real", self.read_long(self.now["rsp"] + (8 if tail else 0) + int(n[2:], 16) - 8), 10) for n in shape[4]]
        else:
            real = False
            here = self.now["rsp"] + (self.w if tail else 0)
            for r in shape[0] if shape else ():
                if self.new and r not in disasm.R64 and len(shape) > 4 and shape[4].get(r) == 10:
                    values.append(("real", self.read_long(here + int(r[2:], 16) - self.w), 10))
                    continue
                values.append(self.full(r) if r in disasm.R64 else self.word(here + int(r[2:], 16) - self.w, shape[4].get(r, 4)) if self.new and len(shape) > 4
                              else self.read(self.on_stack(here + int(r[2:], 16) - self.w)))
            spot = here
            if self.new and not shape and (how := self.math(note)):
                shape, size = (), how[1]
                for i in range(how[0]):
                    values.append(("real", self.word(spot, size) if size < 10 else self.read_long(spot), size))
                    spot += 12 if size == 10 else size
            while not shape and shape != () and (count is None or len(values) < count) and len(values) < 20:
                upper = self.new and spot not in self.touched and max(self.touched.get(spot - 4, {0})) == 8
                if count is None and (spot >= 0 or self.variable(spot - 4 * upper, self.w) not in self.env):
                    break
                values.append(self.word(spot, 4) if self.new else self.read(self.on_stack(spot)))
                spot += self.w
        if self.new and self.call_gives(one):
            real = "x87"
            if self.w == 8 and self.math(note):                          # long double: the arguments lie on the stack
                values = [("real", self.read_long(self.now["rsp"] + (8 if tail else 0) + 16 * i), 10) for i in range(self.math(note)[0])]
        self.temps += 1
        result = "v", f"t{self.temps}", 10 if real == "x87" else self.w
        self.out.append(["call", result[1], name, values, real])
        if tail:
            return {"kind": "return", "e": [result]}
        self.env[f"fp{self.now[x87.PILE]}" if real == "x87" else "xmm0" if real else "rax"], self.fresh, self.flags = result, set(), None
        return {"kind": "stop", "e": []} if note in flow.NO_RETURN else None

    def _one(self, one) -> dict | None:
        name, ops = one.name, one.operands
        word = name.split(",")[0]
        if self.new and one.prefix.strip() in ("rep", "repz") and word in ("movs", "stos") and type(ops[0]) is Mem and (ops[0].base in ("rdi", "edi")):
            return self._many(word, ops[0].size)
        if word == "int" and ops[0].value == 0x29:
            self.ask("fast_fail", [self.get("ecx")])
            return {"kind": "stop", "e": []}
        if self.special(one, word, ops):
            return None
        if one.prefix.strip() and not one.prefix.startswith(("notrack", "bnd", "data16", "cs", "lock", "rex")):
            raise _Plain
        if word in PLAIN or word.startswith(("nop", "prefetch")):
            return None
        if word == "call":
            return self.call(one)
        if word in ("ret", "retf"):
            if self.now["rsp"] != 0:
                raise NotRebuilt("its stack height at the end does not fit")
            self.pops = ops[0].value if ops else 0
            if self.gives == "x87":
                return {"kind": "return", "e": [self.look()]}
            if self.gives:
                e = self.half("xmm0", 0)
                return {"kind": "return", "e": [zx(e[2], 8) if e[0] == "ins" and size_of(e[2]) == 4 else e]}
            return {"kind": "return", "e": [self.full("rax")]}
        if word in ("hlt", "ud2", "int3", "(bad)"):
            self.out.append(["note", "bytes that could not be read as an instruction" if word == "(bad)" else word])
            return {"kind": "stop", "e": []}
        if word == "jmp":
            if type(ops[0]) is Target and ops[0].value in self.steps:
                return None
            if one.address in self.tables:
                return {"kind": "switch", "e": [self._choice(one)], "arms": self.tables[one.address]}
            if type(ops[0]) is Target or self.program.note(one):
                return self.call(one, True)
            self.out.append(["note", f"jump to a computed address, not followed: {one.text}"])
            return {"kind": "stop", "e": []}
        if word[0] == "j" or word.startswith("loop"):
            if word in ("jrcxz", "jecxz"):
                reg = word[1:-1]
                c = rel("==", self.get(reg), k(0, SIZES[reg]))
            elif word == "loop":
                reg = "rcx" if self.w == 8 else "ecx"
                self.put(reg, op("-", self.get(reg), k(1, self.w), self.w))
                c = rel("!=", self.get(reg), k(0, self.w))
            elif word.startswith("loop"):
                raise NotRebuilt(f"it uses {word}")
            else:
                c = self.condition(word[1:])
            return {"kind": "if", "e": [c], "yes": ops[0].value, "no": one.address + one.size}
        if word == "push":
            e = self.read(ops[0], self.w)
            self.write(self.on_stack(self.now["rsp"] - self.w), sx(e, self.w))
            return None
        if word == "pop":
            self.write(ops[0], self.read(self.on_stack(self.now["rsp"])))
            return None
        if word == "leave":
            self.env["rbp"] = self.read(self.on_stack(self.now["rbp"]))
            return None
        if self.new and x87.is_x87(word):
            try:
                self.x87(word, ops)
            except _Plain:
                raise x87.Fallback(word) from None
        elif word == "sahf" and self.new and self.state and self.state[0] == self.env.get("rax"):
            if self.state[1] is None:
                self.flags = "eflags", 2, self.small(op("&", op(">>", self.get("ax"), k(8, 1), 2), k(0xD5, 2), 2)), k(0, 2)
                return None
            self.flags = "float", 10, *self.state[1]                      # the state of the x87 unit that was put into ax just before
        elif not ((self.w == 8 or self.new) and self.vector(word, ops)):
            self._calculate(word, ops)
        return None

    def _many(self, word: str, size: int):
        """rep movs and rep stos: a copy or a fill, from the first to the last."""
        to, count = self.small(self.full("rdi")), self.small(self.full("rcx"))
        other = self.small(self.full("rsi")) if word == "movs" else zx(cut(self.full("rax"), size), 8)
        self.temps += 1
        self.out.append(["call", f"t{self.temps}", f"{'copy' if word == 'movs' else 'fill'}{8 * size}", [to, other, count], False])
        far = op("*", count, k(size, self.w), self.w)
        self.env["rdi"] = self.small(op("+", to, far, self.w))
        if word == "movs":
            self.env["rsi"] = self.small(op("+", other, far, self.w))
        self.env["rcx"] = k(0, self.w)
        self.fresh |= {"rdi", "rcx"}

    def _calculate(self, word: str, ops):
        size = next((o.size if type(o) is Mem else SIZES[o] for o in ops if (type(o) is Mem and o.size) or (type(o) is str and o in SIZES)), self.w)
        low, high = ("rax", "rdx") if size == 8 else ("eax", "edx")
        if word in ("mov", "movabs"):
            ops = [o if type(o) is not Mem or o.size else Mem(size, o.base, o.index, o.scale, o.disp, o.seg, o.target, o.wide, o.shown) for o in ops]
            self.write(ops[0], self.read(ops[1], size))
        elif word == "lea":
            self.put(ops[0], cut(self.address(ops[1]), size))
        elif word in ("movzx", "movsx", "movsxd"):
            self.put(ops[0], (zx if word == "movzx" else sx)(self.read(ops[1]), size))
        elif word in ("adcx", "adox"):                                           # rx-18: two carry chains; adcx uses and sets only the carry, adox only the overflow
            mine, other = ("b", "o") if word == "adcx" else ("o", "b")
            kept = self.quiet_condition(other)
            kept = self.temp(("if", kept, k(1, 4), k(0, 4), 4)) if kept is not None else None
            carry = self.small(("if", self.condition(mine), k(1, size), k(0, size), size))
            a, b = self.small(self.read(ops[0], size)), self.small(self.read(ops[1], size))
            r = self.small(op("+", op("+", a, b, size), carry, size))
            out = self.temp(("if", rel("<", r, a), k(1, 4), ("if", rel("==", r, a), cut(carry, 4), k(0, 4), 4), 4))
            self.write(ops[0], r)
            self.flags, self.less = ("split", size, out, kept) if word == "adcx" else ("split", size, kept, out), None
        elif word in ("adc", "sbb"):
            carry = "if", self.condition("b"), k(1, size), k(0, size), size
            if word == "sbb" and ops[0] == ops[1]:
                r = "if", carry[1], k(-1, size), k(0, size), size
            else:
                sign = "+" if word == "adc" else "-"
                carry, a, b = self.small(carry), self.small(self.read(ops[0], size)), self.small(self.read(ops[1], size))
                r = self.small(op(sign, op(sign, a, b, size), carry, size))
                one, two = (r, a) if word == "adc" else (a, b)                   # one step too far round the clock: smaller, or the same because of the carry
                less = rel("<", a, b, True) if word == "sbb" else None
                self.flags = "carry", size, r, self.temp(("if", rel("<", one, two), k(1, size), ("if", rel("==", one, two), carry, k(0, size), size), size))
                self.less = (self.flags, ("if", rel("==", a, b), carry, ("if", less, k(1, size), k(0, size), size), size)) if less else None
                self.write(ops[0], r)
                return
            self.write(ops[0], r)
            self.flags = None
        elif word in ("cmp", "sub"):
            a, b = self.small(self.read(ops[0], size)), self.small(self.read(ops[1], size))
            self.flags = "sub", size, a, b
            if word == "sub":
                self.write(ops[0], k(0, size) if type(ops[0]) is str and ops[0] == ops[1] else op("-", a, b, size))
        elif word in ("add", "and", "or", "xor", "test"):
            if word == "xor" and type(ops[0]) is str and ops[0] == ops[1] and ops[0] in SIZES:
                r = k(0, size)
                self.flags = "and", size, r, r
            else:
                a, b = self.read(ops[0], size), self.read(ops[1], size)
                r = self.small(op({"add": "+", "or": "|", "xor": "^"}.get(word, "&"), a, b, size))
                self.flags = ("add", size, r, self.small(a)) if word == "add" else ("and", size, r, k(0, size))
            if word != "test":
                self.write(ops[0], r)
        elif word in ("inc", "dec", "neg", "not"):
            a = self.read(ops[0])
            r = op("+" if word == "inc" else "-", a, k(1, size), size) if word in ("inc", "dec") else ("un", "-" if word == "neg" else "~", a, size)
            if word != "not":
                self.flags = ("sub", size, k(0, size), a) if word == "neg" else ("result", size, r, k(0, size))
            self.write(ops[0], r)
        elif word == "rorx":
            self.write(ops[0], op("ror", self.read(ops[1]), k(ops[2].value & 8 * size - 1, 1), size))
        elif word in ("shl", "shr", "sar", "sal", "rol", "ror") and len(ops) == 2:
            a, n, mask = self.read(ops[0]), k(1, 1) if ops[1] == "1" else self.read(ops[1], 1), 63 if size == 8 else 31
            n = op("&", n, k(mask, 1), 1)
            if size < 4 and (n[0] != "k" or n[1] >= 8 * size or word[0] == "r"):
                self.rest(word, ops, size)
                return
            a = self.small(a)
            r = self.small(op({"shl": "<<", "sal": "<<", "shr": ">>", "sar": ">>s"}.get(word, word), a, n, size))
            out = op("&", op(">>", a, k(8 * size - n[1] if word[2] == "l" else n[1] - 1, 1), size), k(1, size), size) if n[0] == "k" and n[1] and word[0] == "s" else None
            self.flags = ("carry", size, r, self.small(out)) if out else None
            self.write(ops[0], r)
        elif word == "imul" and len(ops) > 1:
            a, b = self.small(self.read(ops[-2], size)), self.small(self.read(ops[-1], size))
            r = self.small(op("*", a, b, size))
            if size == 8:
                over = rel("!=", op("highs", a, b, 8), op(">>s", r, k(63, 1), 8))
            else:
                full = op("*", sx(a, 2 * size), sx(b, 2 * size), 2 * size)
                over = rel("!=", full, sx(r, 2 * size))
            self.flags = "mul", size, r, self.small(("if", over, k(1, size), k(0, size), size))
            self.put(ops[0], r)
        elif word in ("mul", "imul") and size >= 4:
            a, b = self.get(low), self.read(ops[0])
            if size == 8:
                top = op("high" if word == "mul" else "highs", a, b, 8)
            else:
                grow = zx if word == "mul" else sx
                top = cut(op(">>", op("*", grow(a, 8), grow(b, 8), 8), k(32, 1), 8), 4)
            r, top = self.small(op("*", a, b, size)), self.small(top)
            self.put(low, r)
            self.put(high, top)
            self.flags = "mul", size, r, top if word == "mul" else self.small(("if", rel("!=", top, op(">>s", r, k(8 * size - 1, 1), size)), k(1, size), k(0, size), size))
        elif word in ("div", "idiv") and size >= 4:
            a, d, b = self.small(self.get(low)), self.get(high), self.small(self.read(ops[0]))
            if word == "div" and d == k(0, size):
                signs = "/", "%"
            elif word == "idiv" and d[0] == "op" and d[1] == ">>s" and d[3] == k(8 * size - 1, 1):
                signs = "/s", "%s"
            else:
                self._divide(word, ops, size)
                return
            self.put(low, self.temp(op(signs[0], a, b, size)))
            self.put(high, self.temp(op(signs[1], a, b, size)))
            self.flags = None
        elif word in ("cdq", "cqo"):
            reg, top = ("eax", "edx") if word == "cdq" else ("rax", "rdx")
            self.put(top, op(">>s", self.get(reg), k(8 * SIZES[reg] - 1, 1), SIZES[reg]))
        elif word in ("cwde", "cdqe", "cbw"):
            a, b = {"cwde": ("eax", "ax"), "cdqe": ("rax", "eax"), "cbw": ("ax", "al")}[word]
            self.put(a, sx(self.get(b), SIZES[a]))
        elif word == "xchg" and type(ops[0]) is str and type(ops[1]) is str:
            a, b = self.read(ops[0]), self.read(ops[1])
            self.put(ops[0], b)
            self.put(ops[1], a)
        elif word == "bswap":
            self.put(ops[0], ("un", f"__builtin_bswap{8 * size}", self.read(ops[0]), size))
        elif word == "bt" and type(ops[0]) is str:
            n = op("&", cut(self.read(ops[1], size), 1), k(8 * size - 1, 1), 1)
            self.flags = "bit", size, k(0, size), self.small(op("&", op(">>", self.read(ops[0]), n, size), k(1, size), size))
        elif word in ("bsr", "bsf", "tzcnt", "lzcnt", "popcnt") and size >= 4:
            a, end = self.small(self.read(ops[1])), "ll" if size == 8 else ""
            count = cut(("un", {"bsr": f"__builtin_clz{end}", "lzcnt": f"__builtin_clz{end}", "popcnt": f"__builtin_popcount{end}"}.get(
                word, f"__builtin_ctz{end}"), a, 4), 4)
            count = zx(op("-", k(8 * size - 1, 4), count, 4) if word == "bsr" else count, size)
            if word in ("tzcnt", "lzcnt"):                                # 0 has no highest or lowest bit: after bsr and bsf the result has no meaning
                count = "if", rel("==", a, k(0, size)), k(8 * size, size), count, size
            self.put(ops[0], self.small(count))
            self.flags = ("and", size, a, k(0, size)) if word in ("bsr", "bsf", "popcnt") else None
        elif word in ("shld", "shrd") and ops[2] != "cl" and size >= 4:
            n = self.read(ops[2], 1)[1] & (8 * size - 1)
            a, b = self.read(ops[0]), self.read(ops[1])
            one, two = ("<<", ">>") if word == "shld" else (">>", "<<")
            self.write(ops[0], self.small(op("|", op(one, a, k(n, 1), size), op(two, b, k(8 * size - n, 1), size), size)) if n else a)
            self.flags = None
        elif word in ("bts", "btr", "btc") and type(ops[0]) is str:
            a, n = self.read(ops[0]), op("&", cut(self.read(ops[1], size), 1), k(8 * size - 1, 1), 1)
            bit = op("<<", k(1, size), n, size)
            self.flags = "bit", size, k(0, size), self.small(op("&", op(">>", a, n, size), k(1, size), size))
            self.put(ops[0], self.small(op("&", a, ("un", "~", bit, size), size) if word == "btr" else op("|" if word == "bts" else "^", a, bit, size)))
        elif word.startswith("set"):
            self.write(ops[0], ("if", self.condition(word[3:]), k(1, 1), k(0, 1), 1))
        elif word.startswith("cmov"):
            self.put(ops[0], self.small(("if", self.condition(word[4:]), self.read(ops[1]), self.read(ops[0]), size)))
        else:
            self.rest(word, ops, size)

    def _choice(self, one):
        """The value a switch looks at: the row number in the expression that reads the table."""
        goal, values = one.operands[-1], {s[1]: s[2] for s in self.out if s[0] == "set"}

        def row(e, depth: int = 0):
            if depth > 12:
                return None
            if e[0] == "v" and e[1] in values:
                return row(values[e[1]], depth + 1)
            if e[0] == "load":
                parts = [e[1]]
                while parts:
                    p = parts.pop()
                    if p[0] == "v" and p[1] in values and not has_load(values[p[1]]):
                        p = values[p[1]]
                    if p[0] == "op" and p[1] == "+":
                        parts += [p[2], p[3]]
                    elif p[0] == "op" and p[1] in ("*", "<<") and p[3][0] == "k" and (p[3][1] if p[1] == "*" else 1 << p[3][1]) == e[2]:
                        return p[2]
                return None
            return next((r for r in (row(x, depth + 1) for x in e[1:] if type(x) is tuple) if r), None)

        e = self.get(goal.index) if type(goal) is Mem and goal.index else row(self.full(flow.wide(goal))) if type(goal) is str else None
        if e is None:
            raise NotRebuilt("the value of a switch was not found")
        small, x = None, e
        while x[0] in ("zx", "sx", "cut") or (x[0] == "v" and x[1] in values):
            x = values[x[1]] if x[0] == "v" else x[1]
        if x[0] == "load" and x[2] in (1, 2) and x[1][0] == "op" and x[1][3][0] == "k":
            small = x[1][2]                                               # a table of bytes stands in front: the arms are already put together
            if x[2] == 2:
                small = small[2] if small[0] == "op" and small[1] == "*" else None
        e = small or e
        while e[0] in ("zx", "sx") and size_of(e[1]) >= 4:
            e = e[1]
        return e

    # ---- leave out what nobody reads, put single results into their place
    def _leave_out(self):
        alive, behind = self._alive(names)
        first = self._alive(used_names)[0][self.start] if self.new and self.w == 4 else alive[self.start]
        for b in self.line:
            self._tidy(b, behind[b])
        if self.w == 8:
            self.takes = self.arguments[:max((i for i, r in enumerate(self.arguments) if r in first), default=-1) + 1]
            self.sizes = self._long_arguments(first) if self.new else {}
            self.given = tuple(f"xmm{i}" for i in range(max((i for i in range(8) if f"xmm{i}" in first), default=-1) + 1))
        else:
            if self.escaped is not None and self.escaped > 0:
                raise NotRebuilt("the address of an argument on the stack is used")
            spots = [int(n[2:], 16) for n in first if n.startswith("a_")]
            if self.new:
                if any(n.startswith("xmm") for n in first) or any(s >= 0 for s in self.split):
                    raise x87.Fallback("its arguments")
                at, row = 4, []
                while at <= max(spots, default=0):
                    size = max(self.touched.get(at, {4}) | {4})
                    row.append((f"a_{at:x}", size))
                    at += {8: 8, 10: 12}.get(size, 4)
                self.sizes = dict(row)
                if any(at not in [int(n[2:], 16) for n in self.sizes] for at in spots):
                    raise x87.Fallback("its arguments overlap")
                self.takes = tuple(r for r in ("rax", "rdx", "rcx") if self.named(r)[1] in first) + tuple(self.sizes)
                return
            self.takes = tuple(r for r in ("rax", "rdx", "rcx") if self.named(r)[1] in first and (r != "rax" or self.named("rdx")[1] in first)) + tuple(
                f"a_{i:x}" for i in range(4, max(spots, default=0) + 1, 4))

    def _long_arguments(self, first) -> dict:
        """64-bit code for Linux: arguments of 10 bytes (long double) always lie on the stack, one every 16 bytes."""
        spots = [s for s in (int(n[2:], 16) for n in first if n.startswith("a_")) if self.touched.get(s) == {10}]
        return {f"a_{s:x}": 10 for s in range(8, max(spots) + 1, 16)} if spots else {}

    def _alive(self, reads) -> tuple:
        alive, behind, changed = {b: set() for b in self.line}, {}, True
        while changed:
            changed = False
            for b in reversed(self.line):
                behind[b] = set().union(*(alive[n] for n in self.graph[b]))
                need = self._needs(b, behind[b], reads)
                if need != alive[b]:
                    alive[b], changed = need, True
        return alive, behind

    @staticmethod
    def _inside(s) -> list:
        """The expressions of a statement."""
        if s[0] == "set":
            return [s[2]] if s[2][0] != "after" else []
        if s[0] == "store":
            return [s[1], s[2]]
        if s[0] == "call":
            return s[3] + ([s[2][1]] if type(s[2]) is tuple else [])
        return [e for _, e in s[2]] if s[0] == "asm" else []

    @staticmethod
    def _swap(s, name: str, e):
        if s[0] == "set" and s[2][0] != "after":
            s[2] = replace(s[2], name, e)
        elif s[0] == "store":
            s[1], s[2] = replace(s[1], name, e), replace(s[2], name, e)
        elif s[0] == "call":
            s[3] = [replace(x, name, e) for x in s[3]]
            s[2] = ("at", replace(s[2][1], name, e)) if type(s[2]) is tuple else s[2]
        elif s[0] == "asm":
            s[2] = [(r, replace(x, name, e)) for r, x in s[2]]

    def _needs(self, b: int, after: set, reads=names) -> set:
        end = self.end[b]
        need = after - end["set"].keys()
        for e in [*(e for n, e in end["set"].items() if n in after), *end["last"]["e"]]:
            need.update(reads(e))
        for s in reversed(self.body[b]):
            if s[0] == "set" and s[1] not in need:
                continue
            if s[0] in ("set", "call"):
                need.discard(s[1])
            for e in self._inside(s):
                need.update(reads(e))
        return need

    def _tidy(self, b: int, after: set):
        end = self.end[b]
        end["set"] = {n: e for n, e in end["set"].items() if n in after}
        last, need, kept = end["last"], set(), []
        for e in [*end["set"].values(), *last["e"]]:
            need.update(names(e))
        for s in reversed(self.body[b]):
            if s[0] == "set" and s[1] not in need:
                continue
            for e in self._inside(s):
                need.update(names(e))
            kept.append(s)
        body, i = kept[::-1], 0
        turned = any(x[0] == "call" and type(x[2]) is str and x[2] in ROUNDING for x in body)
        # a result read once moves to its place when nothing in between can change what it reads
        while i < len(body):
            s = body[i]
            i += 1
            if s[0] != "set" or s[2][0] == "after":
                continue
            uses = sum(names(e).count(s[1]) for x in body[i:] for e in self._inside(x)) + sum(
                names(e).count(s[1]) for e in [*end["set"].values(), *last["e"]])
            if uses != 1 and s[2][0] not in ("v", "k"):
                continue
            if has_load(s[2]):
                goal = next((j for j in range(i, len(body)) if any(s[1] in names(e) for e in self._inside(body[j]))), len(body))
                if any(x[0] in ("store", "call", "asm") for x in body[i:goal]):
                    continue
            if turned and rounds(s[2]) and any(x[0] == "call" and type(x[2]) is str and x[2] in ROUNDING for x in body[i:]):
                continue
            for x in body[i:]:
                self._swap(x, s[1], s[2])
            end["set"] = {n: replace(e, s[1], s[2]) for n, e in end["set"].items()}
            last["e"] = [replace(e, s[1], s[2]) for e in last["e"]]
            i -= 1
            del body[i]
        self.body[b] = body

    # ------------------------------------------------------------------------------------------------ text
    def lines(self, name: str) -> list:
        """The function as C text."""
        self.shown, self.labels = set(), set()
        before = {b: sum(self.place[p] < self.place[b] for p in self.parents[b]) for b in self.line}
        self.joined = {b for b in self.line if before[b] > 1}
        self.heads = {n for b in self.line for n in self.graph[b] if self.place[n] <= self.place[b]}
        self.kids = {b: [] for b in self.line}
        for b in self.line[1:]:
            self.kids[self.above[b]].append(b)
        self.follow = {}
        for head in sorted(self.heads, key=self.place.get, reverse=True):
            # a loop with one way out: what comes after it is written behind it, not inside
            inside = self._members(head)
            ways = {n for m in inside for n in self.graph[m] if n not in inside}
            if len(ways) == 1 and head != self.start:
                n = ways.pop()
                if n not in self.joined and self.place[n] > self.place[head] and n not in self.follow.values():
                    self.joined.add(n)
                    self.kids[self.above[n]].remove(n)
                    self.kids[head].append(n)
        out, limit = [], sys.getrecursionlimit()
        sys.setrecursionlimit(max(limit, 6 * len(self.line) + 2_000))
        try:
            self._nest(self.start, None, None, None, 1, out)
        except RecursionError:
            raise NotRebuilt("its blocks are nested too deeply") from None
        finally:
            sys.setrecursionlimit(limit)
        rows = []
        for depth, line in out:
            if line.startswith("L_"):
                if int(line[2:-1], 16) in self.labels:
                    rows.append(f"  {line};")
            else:
                rows.append("    " * depth + line)
        return self._frame(name, "\n".join(rows))

    def _frame(self, name: str, body: str) -> list:
        u, bare = f"u{8 * self.w}", re.sub(r'"(?:[^"\\]|\\.)*"', '""', body)
        takes = [t if t not in disasm.R64 else self.named(t)[1] for t in self.takes]
        bare += " ".join(("", *self.given))
        groups = {}
        for n in sorted(set(re.findall(r"[A-Za-z_]\w*", bare)) - set(takes) - set(self.sizes), key=lambda x: (len(x), x)):
            if n in (disasm.R64 if self.w == 8 else disasm.R32) or re.fullmatch(r"[sa]_[0-9a-f]+|ret|f[ab](8|16|32|64|80)|fp\d|xmm\d+(h|_[2-7])?|mm[0-7]|k[0-7]", n):
                groups.setdefault(self._spot_size(n), []).append(n)
            elif n.startswith("flag_"):
                groups.setdefault(1, []).append(n)
        real = [f"f64 {r}_" for r in self.given]
        if self.w == 8:
            real += [f"f80 {n}" for n in self.sizes]
        head = [f"{'f80' if self.gives == 'x87' else 'f64' if self.gives else u} {c_name(name)}({', '.join([f'{kind_of(self.sizes.get(t, self.w))} {t}' for t in takes] + real) or 'void'})", "{"]
        body = "".join(f"    {r} = b64({r}_);\n" for r in self.given) + body
        head += [f"    {kind_of(size)} {', '.join(ns)};" for size, ns in sorted(groups.items(), reverse=True)]
        if "STACK" in bare:
            low = max([-s for s in self.touched] + [-(self.escaped or 0), 0])
            zero = (low + self.w + 15) // 16 * 16 - self.w
            head.append(f"    _Alignas(16) u8 stack[{(zero + 64 + 15) // 16 * 16}];")

            def spot(m):
                step = int(m[2], 0) * (1 if m[1] == "+" else -1) if m[1] else 0
                return f"({u})&stack[{zero + step}]"
            body = re.sub(r"\(STACK(?: ([+-]) (0x[0-9a-f]+|\d+))\)", spot, body)
            body = re.sub(r"\bSTACK(?: ([+-]) (0x[0-9a-f]+|\d+)\b)?", spot, body)
        return head + body.split("\n") + ["}"]

    def _members(self, head: int) -> set:
        found, ways = {head}, [p for p in self.parents[head] if self.place[p] >= self.place[head]]
        while ways:
            x = ways.pop()
            if x not in found:
                found.add(x)
                ways += self.parents[x]
        return found

    def _goto(self, goal: int, after, loop, leave, depth: int, out: list):
        """The way to a block: nothing when it comes next anyway, else continue, break, goto, or the block itself."""
        if goal == after:
            return
        if goal == loop:
            out.append((depth, "continue;"))
        elif goal == leave:
            out.append((depth, "break;"))
        elif goal in self.joined or goal in self.shown:
            self.labels.add(goal)
            out.append((depth, f"goto L_{goal:x};"))
        else:
            self._nest(goal, after, loop, leave, depth, out)

    def _nest(self, b: int, after, loop, leave, depth: int, out: list):
        out.append((depth, f"L_{b:x}:"))
        self.shown.add(b)
        later = sorted((n for n in self.kids[b] if n in self.joined), key=self.place.get)
        if b not in self.heads:
            self._row(b, later, after, loop, leave, depth, out)
            return
        inside = self._members(b)
        behind = [n for n in later if n not in inside]
        out.append((depth, "while (1) {"))
        self._row(b, [n for n in later if n in inside], b, b, behind[0] if behind else after, depth + 1, out)
        out.append((depth, "}"))
        for i, n in enumerate(behind):
            self._nest(n, behind[i + 1] if i + 1 < len(behind) else after, loop, leave, depth, out)

    def _row(self, b: int, later: list, after, loop, leave, depth: int, out: list):
        self._content(b, later[0] if later else after, loop, leave, depth, out)
        for i, n in enumerate(later):
            self._nest(n, later[i + 1] if i + 1 < len(later) else after, loop, leave, depth, out)

    def _statement(self, s) -> list:
        u = f"u{8 * self.w}"
        if s[0] == "set":
            if s[2][0] == "after":
                return [f"{u} {s[1]} = AFTER({s[2][1]});"]
            return [f"{kind_of(size_of(s[2]))} {s[1]} = {text(s[2], True)};"]
        if s[0] == "store":
            return [f"*({kind_of(size_of(s[2]))} *){text(s[1])} = {text(s[2], True)};"]
        if s[0] == "note":
            return [f"__builtin_trap();    /* {s[1]} */"]
        if s[0] == "asm":
            given = [f"{self.named(r)[1]} = {text(e, True)}" for r, e in s[2] if e != self.named(r)]
            return [f'ASM("{s[1]}");' + (f"    /* with {', '.join(given)} */" if given else "")]
        shown = []
        for e in s[3]:
            if e[0] == "real":
                shown.append(vectors.number(e[1], text))
                continue
            words = self.program.text_at(e[1]) if e[0] == "k" else None
            shown.append(f"({u}){words}" if words else text(e, True))
        called = s[2] if type(s[2]) is str else f"(({'f80' if s[4:] == ['x87'] else u} (*)()){text(s[2][1])})"
        if type(s[4]) is str and s[4][0] == "u":
            return [f"{s[4]} {s[1]} = {called}({', '.join(shown)});"]
        if s[4:] == ["x87"]:
            return [f"f80 {s[1]} = {called}({', '.join(shown)});"]
        if s[4:] == [True]:
            return [f"{u} {s[1]} = b64({called}({', '.join(shown)}));"]
        return [f"{u} {s[1]} = {called}({', '.join(shown)});"]

    def _content(self, b: int, after, loop, leave, depth: int, out: list):
        end, body = self.end[b], self.body[b]
        last, used = end["last"], set()
        for e in [*end["set"].values(), *last["e"], *(e for s in body for e in self._inside(s))]:
            used.update(names(e))
        direct = bool(body) and body[-1][0] == "call" and last["kind"] == "return" and last["e"] in ([("v", body[-1][1], self.w)], [("v", body[-1][1], 10)])
        for s in body:
            for line in self._statement(s):
                if s[0] == "call" and (direct and s is body[-1] or s[1] not in used):
                    line = line.split(" = ", 1)[1]
                    if s[4:] == [True] and (self.gives is True or not (direct and s is body[-1])):
                        line = line[4:-2] + ";"                           # the number itself, not its bits
                    elif self.gives is True and direct and s is body[-1]:
                        line = f"f64_({line[:-1]});"
                    line = ("return " if direct and s is body[-1] else "") + line
                out.append((depth, line))
        if direct:
            return
        e = list(last["e"])
        out += [(depth, line) for line in self._hand_over(end["set"], e)]
        kind = last["kind"]
        self.outside = {goal: ", ".join(vectors.number(x[1], text) if x[0] == "real" else text(x, True) for x in e[i:j]) for goal, (i, j) in last["outside"].items()}
        if kind == "return":
            out.append((depth, f"return {vectors.number(e[0], text) if self.gives is True else text(e[0], True)};"))
        elif kind == "switch":
            arms = {}
            for i, goal in enumerate(last["arms"]):
                arms.setdefault(goal, []).append(i)
            out.append((depth, f"switch ({text(e[0], True)}) {{"))
            for goal, rows in arms.items():
                out.append((depth, " ".join(f"case {i}:" for i in rows)))
                self._goto(goal, None, loop, after, depth + 1, out)
                if not out[-1][1].startswith(JUMPS):
                    out.append((depth + 1, "break;" if after is not None else ";"))
            out += [(depth, "default: __builtin_unreachable();"), (depth, "}")]
        elif kind == "if":
            self._if(e[0], last["yes"], last["no"], after, loop, leave, depth, out)
        elif kind == "next":
            if self.graph[b]:
                self._goto(self.graph[b][0], after, loop, leave, depth, out)
            else:
                out.append((depth, self._leave(next(iter(self.outside))) if self.outside else "__builtin_trap();    /* what comes next is not known */"))

    def _leave(self, goal: int) -> str:
        return f"return {c_name(self.program.name(goal))}({self.outside[goal]});"

    @staticmethod
    def _opposite(c):
        return no(c)

    @staticmethod
    def _words(c) -> str:
        return text(c, True)

    def _if(self, c, yes: int, other: int, after, loop, leave, depth: int, out: list):
        if yes == other:
            self._goto(yes, after, loop, leave, depth, out)
            return
        parts, outside = [], self.outside
        for goal in (yes, other):
            part = []
            if goal in self.steps:
                self._goto(goal, after, loop, leave, depth + 1, part)
                self.outside = outside
            else:
                part.append((depth + 1, self._leave(goal)))
            parts.append(part)
        one, two = parts
        if not one and not two:
            return
        if not one or (len(two) == 1 and two[0][1].startswith(JUMPS) and len(one) > 1):
            c, one, two = self._opposite(c), two, one
        out += [(depth, f"if ({self._words(c)}) {{"), *one]
        if two and one[-1][1].startswith(JUMPS) and one[-1][0] == depth + 1:
            out.append((depth, "}"))
            out += [(d - 1, line) for d, line in two]
        else:
            out += [(depth, "} else {"), *two] if two else []
            out.append((depth, "}"))

    def _hand_over(self, sets: dict, e: list) -> list:
        """The values the next block reads, in an order in which none is overwritten too early, with a copy where needed. Changes e."""
        out, left = [], dict(sets)
        for i, x in enumerate(e):
            if any(n in left for n in names(x)):
                self.temps += 1
                out.append(f"{kind_of(size_of(x))} t{self.temps} = {text(x, True)};")
                e[i] = "v", f"t{self.temps}", size_of(x)
                if x[0] in ("rel", "not"):
                    e[i] = "rel", "!=", e[i], k(0, 1), False
        while left:
            free = next((n for n in left if not any(n in names(x) for m, x in left.items() if m != n)), None)
            if free is None:
                n = next(iter(left))
                self.temps += 1
                size = self._spot_size(n)
                out.append(f"{kind_of(size)} t{self.temps} = {n};")
                left = {m: x if m == n else replace(x, n, ("v", f"t{self.temps}", size)) for m, x in left.items()}
                free = n
            out.append(f"{free} = {text(left.pop(free), True)};")
        return out
