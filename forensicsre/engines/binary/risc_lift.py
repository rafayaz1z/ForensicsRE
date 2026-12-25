"""What an instruction of ARM64, ARM/Thumb or MIPS does, in one common form (rx-05, gap G68). Used by risc.py. Nothing is run.

Analogy: three interpreters who all translate into the same simple language. The rest of the work (blocks, loops, text) is then done once.

The common form is a list of effects; all of them read the state BEFORE the instruction:
  ("set", register, value)   ("pair", low register, high register, value of 8 bytes)   ("store", address, value)
  ("flags", kind, size, a, b)   ("pick", condition, flags, flags or the four bits)   ("fcmp", size, a, b)   ("take fcmp",)
Values are the expressions of pseudo.py, with ("cond", name) for a condition of the processor.
way() says where the program goes next: ("next",) ("jump", address) ("if", condition, address) ("call", value) ("ret",) ("go", value) ("stop",).
Other raises Unlifted: the instruction stays an ASM line.
"""
from __future__ import annotations

import re

from . import arm32, arm64, mips, mips_vectors, risc_more, risc_vectors
from .arm64 import Place
from .disasm import Imm, Target
from .pseudo import cut, k, op, rel, sx, zx


class Unlifted(Exception):
    pass


class Step:
    """One instruction as the translators see it: the bare name, and the condition apart from it (32-bit ARM)."""
    __slots__ = ("address", "size", "name", "operands", "cond", "text", "thumb")

    def __init__(self, one, name=None, cond="", thumb=False):
        self.address, self.size, self.name, self.operands, self.text = one.address, one.size, name or one.name, tuple(str(o) if isinstance(o, str) else o for o in one.operands), one.text
        self.cond, self.thumb = cond, thumb


def trays(work, arch, step) -> list:
    try:
        return work(arch, step)
    except (risc_vectors.Wrong, TypeError, AttributeError, IndexError, KeyError, ValueError) as exc:
        raise Unlifted from exc


def load(address, size: int):
    return "load", address, size


def if_(c, a, b, size: int):
    return "if", c, a, b, size


def field(a, low: int, width: int, size: int, sign: bool = False):
    """width bits of a, from bit low on."""
    n = 8 * size
    if sign:
        return op(">>s", op("<<", a, k(n - low - width, 1), size), k(n - width, 1), size)
    a = op(">>", a, k(low, 1), size)
    return a if low + width >= n else op("&", a, k((1 << width) - 1, size), size)


def insert(old, new, low: int, width: int, size: int):
    mask = (1 << width) - 1
    return op("|", op("&", old, k(~(mask << low), size), size), op("<<", op("&", new, k(mask, size), size), k(low, 1), size), size)


def count_zeros(a, size: int):
    return if_(rel("==", a, k(0, size)), k(8 * size, size), zx(("un", f"__builtin_clz{'ll' if size == 8 else ''}", a, 4), size), size)


def joined(a, b):
    """Two values of 4 bytes as one of 8."""
    if a[0] == "cut" and b[0] == "cut" and b[1] == ("op", ">>", a[1], k(32, 1), 8):
        return a[1]
    return op("|", zx(a, 8), op("<<", zx(b, 8), k(32, 1), 8), 8)


FLOAT_COND = {"eq": ("==", 0), "ne": ("==", 1), "mi": ("<", 0), "cc": ("<", 0), "ls": ("<=", 0), "gt": (">", 0), "ge": (">=", 0), "lt": (">=", 1), "le": (">", 1), "hi": ("<=", 1), "pl": ("<", 1), "cs": ("<", 1),
              "vs": ("?", 0), "vc": ("?", 1)}


SCALABLE = re.compile(r"\{?(?:z|p|pn|za|zt)\d|\{?za\b")


# ================================================================================================ ARM64
class Arm64:
    name, w, sp, link, big = "ARM64", 8, "sp", "x30", False
    args = tuple(f"x{i}" for i in range(8))
    floats = tuple(f"V{i}" for i in range(8))
    result, real = "x0", ("V0",)
    frame = {"x29"}
    saved = {f"x{i}" for i in range(19, 31)} | {f"V{i}" for i in range(8, 16)}
    lost = tuple(f"x{i}" for i in range(1, 19))
    stack_args, float_size = 0, 8
    LOGIC = {"and": ("&", 0), "orr": ("|", 0), "eor": ("^", 0), "bic": ("&", 1), "orn": ("|", 1), "eon": ("^", 1), "ands": ("&", 0), "bics": ("&", 1)}
    NOTHING = {"nop", "bti", "paciasp", "autiasp", "pacibsp", "autibsp", "xpaclri", "prfm", "prfum", "dmb", "dsb", "isb", "yield", "csdb", "hint", "sb"}
    FLOAT = {"fadd": "+", "fsub": "-", "fmul": "*", "fdiv": "/", "fnmul": "*"}
    SVE = {"rdvl", "addvl", "addpl"} | {f"{w}{t}" for w in ("cnt", "inc", "dec") for t in "bhwd"}   # rx-17: SVE stays ASM(...)

    def size_of(self, name: str) -> int:
        return 8

    def is_register(self, name: str) -> bool:
        return re.fullmatch(r"x\d+|V\d+h?", name) is not None

    def step(self, code, at, address, state):
        return Step(arm64.decode(code, at, address)), state

    def registers(self, step) -> list:
        """The registers an ASM line talks about (reads)."""
        return list(dict.fromkeys(f"x{n}" for n in re.findall(r"\b[wx](\d+)\b", step.text)))

    def written(self, step) -> list:
        """The registers an unknown instruction may have changed."""
        first = str(step.operands[0]) if step.operands else ""
        if step.name.startswith(("st", "prf", "rprfm", "cmp", "cterm", "dc", "ic", "msr", "svc", "tl", "sys ", "rmif", "setf8", "setf16", "wfe", "wfi")) and not step.name.startswith(("stxr", "stlxr", "stxp", "stlxp")):
            found = []
        else:
            found = re.findall(r"^([wxvzqdshb])(\d+)", first) + (re.findall(r"v(\d+)", first) and [("v", n) for n in re.findall(r"v(\d+)", first)] if first.startswith("{") else [])
            if m := re.match(r"\{z(\d+)(?:\.\w)?-z(\d+)", first):          # a row of SVE registers: their first 128 bits are the V registers
                found += [("z", str((int(m[1]) + i) % 32)) for i in range((int(m[2]) - int(m[1])) % 32 + 1)]
            elif first.startswith("{"):
                found += [("z", x) for x in re.findall(r"\bz(\d+)", first)]
        found += [("x", x) for o in step.operands for x in re.findall(r"^\[?x(\d+)\]?!$", str(o))]     # memory copy moves its own pointers
        if step.name.startswith(("ldp", "ldxp", "ldaxp", "ldnp", "cas", "swp", "ldadd", "ldclr", "ldeor", "ldset", "ldtadd", "ldtclr", "ldtset", "rcw", "mrrs", "ldap", "ldiapp")) and len(step.operands) > 1:
            found += re.findall(r"^([wxqdshb])(\d+)", str(step.operands[1]))
        if step.name == "svc":
            found = [("x", "0")]
        out = []
        for kind, n in found:
            if n != "31" or kind not in "wx":
                out += [f"x{n}"] if kind in "wx" else [f"V{n}", f"V{n}h"]
        place = step.operands[-1] if step.operands else None
        if type(place) is Place and place.mode and place.base != "sp":
            out.append(place.base)
        return out

    # ---- operands
    def reg(self, o: str):
        if o in ("xzr", "wzr"):
            return k(0, 8 if o[0] == "x" else 4)
        if o in ("sp", "wsp"):
            return cut(("v", "sp", 8), 8 if o == "sp" else 4)
        if o[0] in "xw" and o[1:].isdigit():
            return cut(("v", f"x{o[1:]}", 8), 8 if o[0] == "x" else 4)
        raise Unlifted

    def real_reg(self, o: str):
        if o[0] in "dsqhb" and o[1:].isdigit():
            return cut(("v", f"V{o[1:]}", 8), {"d": 8, "s": 4}[o[0]]) if o[0] in "ds" else self.bad()
        raise Unlifted

    def bad(self):
        raise Unlifted

    def put(self, o: str, e) -> list:
        if o in ("xzr", "wzr"):
            return []
        if o in ("sp", "wsp"):
            return [("set", "sp", zx(e, 8))]
        if o[0] in "xw" and o[1:].isdigit():
            return [("set", f"x{o[1:]}", zx(e, 8))]
        if o[0] in "ds" and o[1:].isdigit():
            return [("set", f"V{o[1:]}", zx(e, 8)), ("set", f"V{o[1:]}h", k(0, 8))]
        raise Unlifted

    def any(self, o):
        if isinstance(o, Imm):
            raise Unlifted
        return self.reg(o) if o[0] in "xw" or o in ("sp", "wsp") else self.real_reg(o)

    def last(self, ops: list, i: int, size: int):
        """Operand i with the shift or the stretching behind it."""
        o, how = ops[i], str(ops[i + 1]) if len(ops) > i + 1 else ""
        if isinstance(o, Imm):
            a = k(o.value, size)
        else:
            a = self.reg(o)
        return self.turned(a, how, size)

    @staticmethod
    def turned(a, how: str, size: int):
        if not how:
            return a if a[0] == "k" or a[-1] == size else zx(a, size)
        word, _, by = how.partition(" #")
        n = int(by or 0)
        if word[:3] in ("uxt", "sxt"):
            small = {"b": 1, "h": 2, "w": 4, "x": 8}[word[3]]
            a = cut(a, min(small, a[-1]))
            a = (zx if word[0] == "u" else sx)(a, size) if a[-1] < size else a
            word = "lsl"
        return op({"lsl": "<<", "lsr": ">>", "asr": ">>s", "ror": "ror"}[word], a, k(n, 1), size) if n else a

    def place(self, p: Place) -> tuple:
        """(address, effects that move the base)."""
        base = self.reg(p.base)
        if p.index:
            if p.mode:
                return base, [("set", p.base, op("+", base, self.reg(p.index), 8))]
            i = self.reg(p.index)
            i = self.turned(i, (p.how or "lsl") + f" #{p.amount or 0}", 8) if p.how or p.amount else zx(i, 8)
            return op("+", base, i, 8), []
        moved = op("+", base, k(p.disp, 8), 8)
        if p.mode == "post":
            return base, [("set", p.base, moved)]
        return moved, [("set", p.base, moved)] if p.mode else []

    # ---- where it goes
    def way(self, step) -> tuple:
        n, ops = step.name, step.operands
        if n == "b":
            return "jump", ops[0].value
        if n[:2] == "b." or n[:3] == "bc.":
            return "if", ("cond", n.partition(".")[2]), ops[0].value
        if n in ("cbz", "cbnz"):
            a = self.reg(ops[0])
            return "if", rel("==" if n == "cbz" else "!=", a, k(0, a[-1])), ops[1].value
        if (m := re.fullmatch(r"cb([bh]?)(eq|ne|gt|ge|lt|hi|hs|lo)", n)) and type(ops[-1]) is Target:   # compare and branch in one word (2024)
            a = self.reg(ops[0])
            b = self.reg(ops[1]) if str(ops[1])[0] in "xw" else k(int(str(ops[1])[1:], 0), a[-1])
            a, b = (cut(x, {"b": 1, "h": 2}[m[1]]) if m[1] else x for x in (a, b))
            sign, how = {"eq": ("==", 0), "ne": ("!=", 0), "gt": (">", 1), "ge": (">=", 1), "lt": ("<", 1), "hi": (">", 0), "hs": (">=", 0), "lo": ("<", 0)}[m[2]]
            return "if", rel(sign, a, b, bool(how)), ops[2].value
        if n in ("tbz", "tbnz"):
            a = self.reg(ops[0])
            return "if", rel("==" if n == "tbz" else "!=", op("&", a, k(1 << ops[1].value, a[-1]), a[-1]), k(0, a[-1])), ops[2].value
        if n == "bl":
            return "call", k(ops[0].value, 8)
        if n in ("blr", "blraa", "blrab", "blraaz", "blrabz"):
            return "call", self.reg(ops[0])
        if n in ("ret", "retaa", "retab"):
            return ("ret",) if not ops else ("go", self.reg(ops[0]))
        if n in ("br", "braa", "brab", "braaz", "brabz"):
            return "go", self.reg(ops[0])
        if n in ("brk", "hlt", "udf", "(bad)", "eret"):
            return ("stop",)
        return ("next",)

    def lift(self, step) -> list:
        try:
            return self._lift(step)
        except Unlifted:
            pass
        try:
            return trays(risc_vectors.arm64, self, step)
        except Unlifted:
            return trays(risc_more.arm64, self, step)

    def _lift(self, step) -> list:
        n, ops = step.name, step.operands
        if n in self.SVE or n in ("ldraa", "ldrab") or any(SCALABLE.match(str(x)) for x in ops):       # rx-17: scalable vectors are not rebuilt
            raise Unlifted
        if self.way(step)[0] != "next" or n in self.NOTHING:
            return []
        if n in ("fccmp", "fccmpe"):
            size = {"d": 8, "s": 4}.get(ops[0][0]) or self.bad()
            return [("pick", ("cond", str(ops[3])), ("float", size, self.real_reg(ops[0]), self.real_reg(ops[1])), ops[2].value)]
        p = ops[-1] if ops else None
        if type(p) is Place or n[:3] == "ldr" and type(p) is Target:
            return self.memory(n, ops, p)
        o = ops[0] if ops and type(ops[0]) is str and not re.search(r"[.\[{]", ops[0]) else ""
        if o and o[0] in "dsqhb" and o != "sp" or any(type(x) is str and x[0] in "ds" and x[1:].isdigit() for x in ops):
            return self.number(n, ops)
        if not o:
            if n in ("mov", "movi") and re.fullmatch(r"v\d+\.(16b|2d|4s)", str(ops[0])):
                reg = f"V{str(ops[0]).partition('.')[0][1:]}"
                if n == "mov" and re.fullmatch(r"v\d+\.16b", str(ops[1])):
                    other = f"V{str(ops[1]).partition('.')[0][1:]}"
                    return [("set", reg, ("v", other, 8)), ("set", reg + "h", ("v", other + "h", 8))]
                if n == "movi" and isinstance(ops[1], Imm) and ops[1].value == 0:
                    return [("set", reg, k(0, 8)), ("set", reg + "h", k(0, 8))]
            raise Unlifted
        size = 4 if o[0] == "w" else 8
        if n in ("mov", "movz"):
            return self.put(o, k(ops[1].value, size) if isinstance(ops[1], Imm) else self.reg(ops[1]))
        if n == "movk":
            at = int(str(ops[2]).split("#")[1]) if len(ops) > 2 else 0
            return self.put(o, insert(self.reg(o), k(ops[1].value, size), at, 16, size))
        if n in ("adr", "adrp"):
            return self.put(o, k(ops[1].value, 8))
        if n in ("add", "sub", "adds", "subs", "cmp", "cmn", "neg", "negs"):
            two = n in ("cmp", "cmn", "neg", "negs")
            a = k(0, size) if n[:3] == "neg" else self.reg(ops[0 if two else 1])
            b = self.last(ops, 1 if two else 2, size)
            minus = n[:3] in ("sub", "cmp", "neg")
            out = [] if n[:2] == "cm" else self.put(o, op("-" if minus else "+", a, b, size))
            if n in ("cmp", "cmn", "adds", "subs", "negs"):
                out.append(added(a, b, size, minus))
            return out
        if n in self.LOGIC or n in ("tst", "mvn"):
            a = self.reg(ops[0 if n == "tst" else 1]) if n != "mvn" else k(0, size)
            b = self.last(ops, 1 if n in ("tst", "mvn") else 2, size)
            sign, turn = self.LOGIC.get(n, ("&", 0) if n == "tst" else ("|", 1))
            b = ("un", "~", b, size) if turn and b[0] != "k" else k(~b[1], size) if turn else b
            r = b if n == "mvn" else op(sign, a, b, size)
            out = [] if n == "tst" else self.put(o, r)
            return out + ([("flags", "and", size, r, k(0, size))] if n in ("tst", "ands", "bics") else [])
        if n in ("lsl", "lsr", "asr", "ror"):
            a, b = self.reg(ops[1]), k(ops[2].value, 1) if isinstance(ops[2], Imm) else op("&", cut(self.reg(ops[2]), 1), k(8 * size - 1, 1), 1)
            return self.put(o, op({"lsl": "<<", "lsr": ">>", "asr": ">>s", "ror": "ror"}[n], a, b, size))
        if n in ("ubfx", "sbfx", "ubfiz", "sbfiz", "bfi", "bfxil", "bfc"):
            low, width = ops[-2].value, ops[-1].value
            if n == "bfc":
                return self.put(o, insert(self.reg(o), k(0, size), low, width, size))
            a = self.reg(ops[1])
            if n == "bfi":
                return self.put(o, insert(self.reg(o), a, low, width, size))
            if n == "bfxil":
                return self.put(o, insert(self.reg(o), op(">>", a, k(low, 1), size), 0, width, size))
            if n.endswith("iz"):
                return self.put(o, op("<<", field(a, 0, width, size, n[0] == "s"), k(low, 1), size))
            return self.put(o, field(a, low, width, size, n[0] == "s"))
        if n in ("uxtb", "uxth", "sxtb", "sxth", "sxtw"):
            small = cut(self.reg(ops[1]), {"b": 1, "h": 2, "w": 4}[n[3]])
            return self.put(o, (zx if n[0] == "u" else sx)(small, size))
        if n in ("mul", "mneg", "madd", "msub"):
            r = op("*", self.reg(ops[1]), self.reg(ops[2]), size)
            if n == "mneg":
                r = op("-", k(0, size), r, size)
            elif len(ops) > 3:
                r = op("+" if n == "madd" else "-", self.reg(ops[3]), r, size)
            return self.put(o, r)
        if n in ("smull", "umull", "smaddl", "umaddl", "smsubl", "umsubl", "smnegl", "umnegl"):
            grow = sx if n[0] == "s" else zx
            r = op("*", grow(self.reg(ops[1]), 8), grow(self.reg(ops[2]), 8), 8)
            if len(ops) > 3:
                r = op("+" if n[2] == "a" else "-", self.reg(ops[3]), r, 8)
            elif "neg" in n:
                r = op("-", k(0, 8), r, 8)
            return self.put(o, r)
        if n in ("smulh", "umulh"):
            return self.put(o, op("highs" if n[0] == "s" else "high", self.reg(ops[1]), self.reg(ops[2]), 8))
        if n in ("udiv", "sdiv"):
            return self.put(o, divided(self.reg(ops[1]), self.reg(ops[2]), size, n[0] == "s"))
        if n in ("csel", "csinc", "csinv", "csneg"):
            b = self.reg(ops[2])
            b = {"csel": b, "csinc": op("+", b, k(1, size), size), "csinv": ("un", "~", b, size), "csneg": op("-", k(0, size), b, size)}[n]
            return self.put(o, if_(("cond", str(ops[3])), self.reg(ops[1]), b, size))
        if n in ("cset", "csetm"):
            return self.put(o, if_(("cond", str(ops[1])), k(1 if n == "cset" else -1, size), k(0, size), size))
        if n in ("cinc", "cinv", "cneg"):
            a = self.reg(ops[1])
            b = {"cinc": op("+", a, k(1, size), size), "cinv": ("un", "~", a, size), "cneg": op("-", k(0, size), a, size)}[n]
            return self.put(o, if_(("cond", str(ops[2])), b, a, size))
        if n in ("ccmp", "ccmn"):
            b = k(ops[1].value, size) if isinstance(ops[1], Imm) else self.reg(ops[1])
            return [("pick", ("cond", str(ops[3])), added(self.reg(o), b, size, n == "ccmp")[1:], ops[2].value)]
        if n in ("adc", "sbc", "adcs", "sbcs", "ngc"):
            a, b = (k(0, size), self.reg(ops[1])) if n == "ngc" else (self.reg(ops[1]), self.reg(ops[2]))
            return self.put(o, with_carry(a, b, size, n[:3] != "adc")) + ([("flags", "none", size, a, b)] if n[-1] == "s" else [])
        if n == "extr":
            at = ops[3].value
            return self.put(o, op("|", op(">>", self.reg(ops[2]), k(at, 1), size), op("<<", self.reg(ops[1]), k(8 * size - at, 1), size), size))
        if n == "rev":
            return self.put(o, ("un", f"__builtin_bswap{8 * size}", self.reg(ops[1]), size))
        if n in ("rev16", "rev32"):
            return self.put(o, halves_turned(self.reg(ops[1]), size, n[3:]))
        if n == "clz":
            return self.put(o, count_zeros(self.reg(ops[1]), size))
        if n == "rbit":
            return self.put(o, ("un", f"bits_turned{8 * size}", self.reg(ops[1]), size))
        if n == "mrs" and str(ops[1]) == "tpidr_el0":
            return self.put(o, ("v", "tp_base", 8))
        raise Unlifted

    def memory(self, n: str, ops: tuple, p) -> list:
        address, moved = (k(p.value, 8), []) if type(p) is Target else self.place(p)
        o = ops[0]
        if n in ("ldar", "ldarb", "ldarh", "ldapr", "stlr", "stlrb", "stlrh", "ldaprb", "ldaprh"):
            n = n.replace("ldapr", "ldr").replace("ldar", "ldr").replace("stlr", "str")
        n = n.replace("ldur", "ldr").replace("stur", "str").replace("ldnp", "ldp").replace("stnp", "stp").replace("ldtr", "ldr").replace("sttr", "str")
        if n in ("ldp", "stp", "ldpsw"):
            size = 4 if n == "ldpsw" else {"w": 4, "x": 8, "s": 4, "d": 8, "q": 16}.get(ops[0][0], 0)
            if not size or ops[0][0] != ops[1][0] and "zr" not in ops[0] + ops[1]:
                raise Unlifted
            out = []
            for i, o in enumerate(ops[:2]):
                out += self.one(n[:2] == "ld", o, op("+", address, k(i * size, 8), 8), size, n == "ldpsw")
            return out + moved
        if n[:3] not in ("ldr", "str") or len(ops) != 2:
            raise Unlifted
        size = {"b": 1, "h": 2, "w": 4}.get(n.rstrip("s")[-1] if len(n) > 3 else "", 0) or {"w": 4, "x": 8, "s": 4, "d": 8, "q": 16, "h": 2, "b": 1}[str(o)[0]]
        return self.one(n[0] == "l", str(o), address, size, len(n) > 3 and n[3] == "s") + moved

    def one(self, is_load: bool, o: str, address, size: int, sign: bool) -> list:
        if o[0] == "q":
            reg, up = f"V{o[1:]}", op("+", address, k(8, 8), 8)
            return [("set", reg, load(address, 8)), ("set", reg + "h", load(up, 8))] if is_load else [("store", address, ("v", reg, 8)), ("store", up, ("v", reg + "h", 8))]
        if o[0] in "hb":
            raise Unlifted
        if is_load:
            return self.put(o, (sx if sign else zx)(load(address, size), 8 if o[0] == "x" else 4) if o[0] in "xw" else load(address, size))
        return [("store", address, cut(self.any(o), size))]

    def number(self, n: str, ops: tuple) -> list:
        """Single numbers with a point."""
        o = ops[0]
        if re.fullmatch(r"fcvt[nmpaz][su]|[su]cvtf", n) and len(ops) == 2 and {str(x)[0] for x in ops} <= {"h", "s", "d"} and str(o)[0] != str(ops[1])[0]:
            raise Unlifted                                                # two sizes: risc_new.py
        if type(o) is not str:
            raise Unlifted
        size = {"d": 8, "s": 4}.get(next((x[0] for x in ops if type(x) is str and x[0] in "ds" and x != "sp"), ""), 0)
        if n in ("fcmp", "fcmpe"):
            return [("flags", "float", size, self.real_reg(o), k(0, size) if str(ops[1]) == "#0.0" else self.real_reg(ops[1]))]
        if n == "fmov":
            x = str(ops[1])
            if x[0] == "#":
                return self.put(o, bits_of(float(x[1:]), size))
            return self.put(o, self.any(ops[1]))
        if n == "movi" and isinstance(ops[1], Imm):
            return self.put(o, k(ops[1].value, 8))
        if n in self.FLOAT:
            r = "fl", self.FLOAT[n], self.real_reg(ops[1]), self.real_reg(ops[2]), size
            return self.put(o, op("^", r, k(1 << 8 * size - 1, size), size) if n == "fnmul" else r)
        if n in ("fabs", "fneg", "fsqrt"):
            a = self.real_reg(ops[1])
            return self.put(o, {"fabs": op("&", a, k((1 << 8 * size - 1) - 1, size), size), "fneg": op("^", a, k(1 << 8 * size - 1, size), size), "fsqrt": ("fl", "__builtin_sqrt", a, a, size)}[n])
        if n in ("fmadd", "fmsub", "fnmadd", "fnmsub"):
            a, b, c = (self.real_reg(x) for x in ops[1:4])
            return self.put(o, fused(a, b, c, size, n in ("fmsub", "fnmadd"), n in ("fnmadd", "fnmsub")))
        if n == "fcvt":
            a, to = self.real_reg(ops[1]), {"d": 8, "s": 4}.get(o[0], 0)
            if not to:
                raise Unlifted
            return self.put(o, ("flt>", a, 8) if to == 8 else ("narrow", a, 4))
        if n in ("scvtf", "ucvtf") and len(ops) == 2:
            a = self.any(ops[1])
            if type(ops[1]) is str and ops[1][0] in "ds" and n[0] == "u":
                raise Unlifted
            return self.put(o, from_int(a, size, n[0] == "s"))
        if n in ("fcvtzs", "fcvtzu") and len(ops) == 2:
            to = 4 if o[0] in "ws" else 8
            return self.put(o, ("un", f"{n[5]}{8 * to}_of{8 * size}", self.real_reg(ops[1]), to))
        if n == "fcsel":
            return self.put(o, if_(("cond", str(ops[3])), self.real_reg(ops[1]), self.real_reg(ops[2]), size))
        if n in ("fmaxnm", "fminnm"):
            return self.put(o, ("fl2", f"__builtin_f{n[1:4]}", self.real_reg(ops[1]), self.real_reg(ops[2]), size))
        if n in ("frintm", "frintp", "frintz", "frinta"):
            a = self.real_reg(ops[1])
            return self.put(o, ("fl", {"m": "__builtin_floor", "p": "__builtin_ceil", "z": "__builtin_trunc", "a": "__builtin_round"}[n[-1]], a, a, size))
        raise Unlifted


def bits_of(x: float, size: int):
    import struct
    return k(int.from_bytes(struct.pack("<d" if size == 8 else "<f", x), "little"), size)


def added(a, b, size: int, minus: bool) -> tuple:
    """The flags after a + b or a - b."""
    if minus:
        return "flags", "sub", size, a, b
    if b[0] == "k" and b[1]:
        return "flags", "sub", size, a, k(-b[1], size)                    # a + n sets the flags like a compared with -n
    return "flags", "add", size, op("+", a, b, size), a


def with_carry(a, b, size: int, minus: bool):
    carry = if_(("cond", "cs"), k(1, size), k(0, size), size)
    if minus:                                                             # the carry flag means "nothing borrowed"
        return op("-", op("-", a, b, size), if_(("cond", "cc"), k(1, size), k(0, size), size), size)
    return op("+", op("+", a, b, size), carry, size)


def divided(a, b, size: int, sign: bool):
    """ARM gives 0 for a division by zero."""
    r = op("/s" if sign else "/", a, b, size)
    return r if b[0] == "k" and b[1] else if_(rel("==", b, k(0, size)), k(0, size), r, size)


def halves_turned(a, size: int, what: str):
    if what == "16":
        mask = 0x00FF00FF00FF00FF
        return op("|", op("<<", op("&", a, k(mask, size), size), k(8, 1), size), op("&", op(">>", a, k(8, 1), size), k(mask, size), size), size)
    if what == "32":
        return op("ror", ("un", "__builtin_bswap64", a, 8), k(32, 1), 8)
    raise Unlifted


def fused(a, b, c, size: int, minus_product: bool, minus_sum: bool):
    top = k(1 << 8 * size - 1, size)
    a = op("^", a, top, size) if minus_product else a
    c = op("^", c, top, size) if minus_sum else c
    return "fma", a, b, c, size


def from_int(a, size: int, sign: bool):
    if sign:
        return "int>", a, size
    if a[-1] == 4:
        return "int>", zx(a, 8), size
    return "un", f"f{8 * size}_of_u64", a, size


# ================================================================================================ ARM and Thumb
class Arm32:
    name, w, sp, link, big = "ARM", 4, "sp", "lr", False
    args = ("r0", "r1", "r2", "r3")
    floats = tuple(f"S{i}" for i in range(16))
    result, real = "r0", ("S0", "S1")
    frame = {"fp", "r7"}
    saved = {"r4", "r5", "r6", "r7", "r8", "r9", "sl", "fp", "lr"} | {f"S{i}" for i in range(16, 32)}
    lost = ("r1", "r2", "r3", "ip", "lr")
    stack_args, float_size = 0, 4
    TWO = {"and": "&", "eor": "^", "orr": "|", "bic": "&", "orn": "|"}
    BASE = set("and eor sub rsb add adc sbc rsc orr orn mov bic mvn lsl lsr asr ror rrx mul mla umull smull umlal smlal neg".split())
    NOTHING = {"nop", "dmb", "dsb", "isb", "pld", "pldw", "pli", "yield", "hint", "it", "csdb", "sb"}

    def size_of(self, name: str) -> int:
        return 8 if name[0] == "D" else 4                                 # "GE": the four bits that uadd8 and its family leave for sel

    def is_register(self, name: str) -> bool:
        return name in arm32.REG or re.fullmatch(r"S\d+|D\d+|GE", name) is not None

    def step(self, code, at, address, state):
        """state: (Thumb?, conditions left over from an IT instruction)."""
        thumb, ways = state
        one = arm32.decode(code, at, address, thumb, ways)
        cond = ""
        bare = one
        if thumb:
            if ways:
                cond, bare = ways[0], arm32.decode(code, at, address, True)
                flags = len(bare.name) > 1 and bare.name[:-1] in self.BASE and bare.name[-1] == "s"
                bare = type(one)(one.address, one.size, bare.name[:-1] if flags and one.size == 2 else bare.name, bare.operands)
            ways = arm32.following(one, ways)
            if one.name == "cbz" or one.name == "cbnz":
                pass
            elif re.fullmatch(r"b(eq|ne|cs|cc|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)", one.name):
                cond, bare = one.name[1:], type(one)(one.address, one.size, "b", one.operands)
        elif len(code) >= at + 4:
            top = code[at + 3] >> 4
            if top < 14:
                cond = arm32.COND[top]
                bare = arm32.decode(code[at:at + 3] + bytes([code[at + 3] & 15 | 0xE0]), 0, address)
        step = Step(bare, None, cond, thumb)
        step.text = one.text
        if step.name.startswith("it") and step.name.strip("ite") == "":
            step.name = "it"
        return step, (thumb, ways)

    def registers(self, step) -> list:
        return [r for r in dict.fromkeys(re.findall(r"\b(r\d|sl|fp|ip|lr)\b", step.text.split(" ", 1)[-1]))]

    def written(self, step) -> list:
        ops = step.operands
        if step.name.startswith(("str", "stm", "vst", "cmp", "cmn", "tst", "teq", "push", "vpush", "mcr", "svc")) and not step.name.startswith(("strex", "stlex")):
            found = ["r0"] if step.name == "svc" else []
        elif step.name.startswith(("ldm", "pop", "vldm", "vld", "vpop")):
            found = re.findall(r"\b(r\d|sl|fp|ip|lr|s\d+|d\d+|q\d+)\b", " ".join(map(str, ops[-1:] if step.name[0] == "l" or step.name == "pop" else ops)))
        else:
            found = [str(o) for o in (ops[:2] if step.name.startswith(("umull", "smull", "umlal", "smlal", "ldrd", "umaal", "mrrc", "ldrexd")) or step.name == "vmov" and len(ops) > 2 else ops[2:3] if step.name in ("mrc", "mrc2") else ops[:1])]
        out = []
        for r in found:
            r = r.partition("[")[0]
            if r in arm32.REG[:13] or r == "lr":
                out.append(r)
            elif re.fullmatch(r"[sdq]\d+", r):
                out += self.parts(r)
        place = ops[-1] if ops else None
        if type(place) is Place and place.mode and place.base != "sp":
            out.append(place.base)
        return out

    @staticmethod
    def parts(o: str) -> list:
        """The variables a floating point register consists of."""
        n = int(o[1:])
        if o[0] == "s":
            return [f"S{n}"]
        if o[0] == "q":
            return Arm32.parts(f"d{2 * n}") + Arm32.parts(f"d{2 * n + 1}")
        return [f"S{2 * n}", f"S{2 * n + 1}"] if n < 16 else [f"D{n}"]

    def reg(self, o, step=None):
        if isinstance(o, Imm):
            return k(o.value, 4)
        if o == "pc" and step is None:
            raise Unlifted
        if o == "pc":
            return k((step.address + 4 & ~3) if step.thumb else step.address + 8, 4)
        if o not in arm32.REG:
            raise Unlifted
        return "v", o, 4

    def real_reg(self, o: str):
        if type(o) is not str or not re.fullmatch(r"[sd]\d+", o):
            raise Unlifted
        p = [("v", r, self.size_of(r)) for r in self.parts(o)]
        return joined(*p) if len(p) == 2 else p[0]

    def put(self, o: str, e) -> list:
        if o in arm32.REG:
            if o == "pc":
                raise Unlifted
            return [("set", o, e)]
        if re.fullmatch(r"[sd]\d+", str(o)):
            p = self.parts(o)
            return [("pair", *p, e)] if len(p) == 2 else [("set", p[0], e)]
        raise Unlifted

    def last(self, ops, i: int, step):
        a, how = self.reg(ops[i], step), str(ops[i + 1]) if len(ops) > i + 1 else ""
        if how and how[0].isdigit():                                      # a constant written with its rotation
            n = int(how)
            return k(a[1] >> n | a[1] << 32 - n, 4)
        return self.turned(a, how)

    @staticmethod
    def turned(a, how: str):
        if not how:
            return a
        word, _, by = how.partition(" ")
        if word == "rrx":
            return op("|", op(">>", a, k(1, 1), 4), if_(("cond", "cs"), k(1 << 31, 4), k(0, 4), 4), 4)
        if by[0] == "#":
            n = int(by[1:])
            return (k(0, 4) if word != "asr" else op(">>s", a, k(31, 1), 4)) if n == 32 else op({"lsl": "<<", "lsr": ">>", "asr": ">>s", "ror": "ror"}[word], a, k(n, 1), 4)
        return by_register(word, a, ("v", by, 4))

    def place(self, p: Place, step) -> tuple:
        base = k((step.address + 4 & ~3) if step.thumb else step.address + 8, 4) if p.base == "pc" else ("v", p.base, 4)
        if p.index:
            how, minus = p.how, False
            if how[:1] == "-":
                how, minus = how[1:], True
            moved = op("-" if minus else "+", base, self.turned(self.reg(p.index, step), how), 4)
        else:
            moved = op("+", base, k(p.disp, 4), 4)
        if p.mode == "post":
            return base, [("set", p.base, moved)]
        return moved, [("set", p.base, moved)] if p.mode else []

    def way(self, step) -> tuple:
        n, ops = step.name, step.operands
        if n == "b":
            return "jump", ops[0].value
        if n in ("cbz", "cbnz"):
            return "if", rel("==" if n == "cbz" else "!=", self.reg(ops[0]), k(0, 4)), ops[1].value
        if n == "bl":
            return "call", k(ops[0].value | step.thumb, 4)
        if n == "blx":
            return "call", k(ops[0].value | (not step.thumb), 4) if type(ops[0]) is Target else self.reg(ops[0])
        if n == "bx":
            return ("ret",) if ops[0] == "lr" else ("go", self.reg(ops[0], step) if ops[0] != "pc" else k((step.address + 4 & ~3) if step.thumb else step.address + 8, 4))
        if n in ("pop", "ldm", "ldmia", "ldmdb", "ldmda", "ldmib") and "pc" in ops[-1]:
            return ("ret",)
        if n in ("tbb", "tbh"):
            p = ops[0]
            size = 1 if n == "tbb" else 2
            base = k(step.address + 4, 4) if p.base == "pc" else ("v", p.base, 4)
            row = load(op("+", base, op("*", ("v", p.index, 4), k(size, 4), 4), 4), size)
            return "go", op("+", k(step.address + 4, 4), op("*", zx(row, 4), k(2, 4), 4), 4)
        first = ops[0] if ops and type(ops[0]) is str else ""
        if first == "pc" and n not in ("cmp", "tst", "cmn", "teq") and not n.startswith(("str", "push")):
            if n == "ldr":
                p = ops[1]
                if p.base == "sp" and p.mode == "post":
                    return ("ret",)
                return "go", load(self.place(p, step)[0], 4)
            if n == "mov":
                return ("ret",) if ops[1] == "lr" else ("go", self.reg(ops[1], step))
            if n in ("add", "sub"):
                a = ops[1:] if len(ops) > 2 and not str(ops[2]).startswith(("lsl", "lsr", "asr")) else ("pc", *ops[1:])
                x, y = self.reg(a[0], step), self.last(a, 1, step)
                return "go", op("+" if n == "add" else "-", x, y, 4)
            raise Unlifted
        if n in ("udf", "(bad)", "bkpt", "hlt"):
            return ("stop",)
        return ("next",)

    def lift(self, step) -> list:
        try:
            return self._lift(step)
        except Unlifted:
            pass
        try:
            return trays(risc_vectors.arm32 if step.name[0] == "v" else risc_more.arm32, self, step)
        except Unlifted:
            if step.name[0] != "v":
                raise
            return trays(risc_more.arm32, self, step)

    def _lift(self, step) -> list:
        n, ops = step.name, step.operands
        if n in self.NOTHING:
            return []
        if n in ("pop", "push", "ldm", "ldmia", "ldmdb", "ldmda", "ldmib", "stm", "stmia", "stmdb", "stmda", "stmib"):
            return self.many(n, ops)
        if self.way(step)[0] != "next":
            if n == "ldr" and ops[1].mode:
                return self.place(ops[1], step)[1]
            return []
        if n[0] == "v":
            return self.number(n, ops, step)
        p = ops[-1] if ops else None
        if type(p) is Place:
            address, moved = self.place(p, step)
            if n in ("lda", "ldab", "ldah", "stl", "stlb", "stlh"):
                n = n.replace("lda", "ldr").replace("stl", "str")
            if n in ("ldrd", "strd"):
                pair = ops[:2]
                if n == "ldrd":
                    return [x for i, o in enumerate(pair) for x in self.put(o, load(op("+", address, k(4 * i, 4), 4), 4))] + moved
                return [("store", op("+", address, k(4 * i, 4), 4), self.reg(o, step)) for i, o in enumerate(pair)] + moved
            how = {"ldr": (4, 0), "ldrb": (1, 0), "ldrh": (2, 0), "ldrsb": (1, 1), "ldrsh": (2, 1), "str": (4, 0), "strb": (1, 0), "strh": (2, 0), "ldrt": (4, 0), "ldrbt": (1, 0), "strt": (4, 0), "strbt": (1, 0)}.get(n)
            if not how:
                raise Unlifted
            if n[0] == "l":
                return self.put(ops[0], (sx if how[1] else zx)(load(address, how[0]), 4)) + moved
            return [("store", address, cut(self.reg(ops[0], step), how[0]))] + moved
        flags = n not in self.BASE and n[:-1] in self.BASE and n[-1] == "s"
        n = n[:-1] if flags else n
        if n in ("addw", "subw"):
            n = n[:3]
        if n in ("cmp", "cmn", "tst", "teq"):
            a, b = self.reg(ops[0], step), self.last(ops, 1, step)
            if n in ("cmp", "cmn"):
                return [added(a, b, 4, n == "cmp")]
            return [("flags", "and", 4, op("&" if n == "tst" else "^", a, b, 4), k(0, 4))]
        o = ops[0] if ops else ""
        if n in ("mov", "movw", "mvn", "neg"):
            b = self.last(ops, 1, step)
            r = b if n[:3] == "mov" else op("-", k(0, 4), b, 4) if n == "neg" else k(~b[1], 4) if b[0] == "k" else ("un", "~", b, 4)
            how = added(k(0, 4), b, 4, True) if n == "neg" else ("flags", "and", 4, r, k(0, 4))
            return self.put(o, r) + ([how] if flags else [])
        if n == "movt":
            return self.put(o, insert(self.reg(o), k(ops[1].value, 4), 16, 16, 4))
        if n in ("add", "sub", "rsb", "adc", "sbc", "rsc") or n in self.TWO:
            three = len(ops) > 2 and (isinstance(ops[2], Imm) and type(ops[1]) is str or ops[2] in arm32.REG)
            a, b = self.reg(ops[1] if three else o, step), self.last(ops, 2 if three else 1, step)
            if n in ("rsb", "rsc"):
                a, b = b, a
            if n in ("add", "sub", "rsb"):
                return self.put(o, op("+" if n == "add" else "-", a, b, 4)) + ([added(a, b, 4, n != "add")] if flags else [])
            if n in ("adc", "sbc", "rsc"):
                r = with_carry(a, b, 4, n != "adc")
                return self.put(o, r) + ([("wide flags", a, b if n != "adc" else k(~b[1], 4) if b[0] == "k" else ("un", "~", b, 4))] if flags else [])
            b = (k(~b[1], 4) if b[0] == "k" else ("un", "~", b, 4)) if n in ("bic", "orn") else b
            r = op(self.TWO[n], a, b, 4)
            return self.put(o, r) + ([("flags", "and", 4, r, k(0, 4))] if flags else [])
        if n in ("lsl", "lsr", "asr", "ror", "rrx"):
            a, by = (self.reg(ops[1]), ops[2]) if len(ops) > 2 else (self.reg(o), ops[1]) if n != "rrx" else (self.reg(ops[1]), None)
            if n == "rrx":
                return self.put(o, self.turned(a, "rrx")) + ([("flags", "shift", 4, self.turned(a, "rrx"), op("&", a, k(1, 4), 4))] if flags else [])
            r = self.turned(a, f"{n} #{by.value}") if isinstance(by, Imm) else by_register(n, a, self.reg(by))
            if flags and isinstance(by, Imm) and 0 < by.value < 32:
                out = op("&", op(">>", a, k(32 - by.value if n == "lsl" else by.value - 1, 1), 4), k(1, 4), 4)
                return self.put(o, r) + [("flags", "shift", 4, r, out)]
            return self.put(o, r) + ([("flags", "and", 4, r, k(0, 4))] if flags else [])
        if n in ("mul", "mla", "mls"):
            a, b = (self.reg(ops[1]), self.reg(ops[2])) if len(ops) > 2 else (self.reg(o), self.reg(ops[1]))
            r = op("*", a, b, 4)
            r = op("+" if n == "mla" else "-", self.reg(ops[3]), r, 4) if len(ops) > 3 else r
            return self.put(o, r) + ([("flags", "and", 4, r, k(0, 4))] if flags else [])
        if n in ("umull", "smull", "umlal", "smlal"):
            grow = zx if n[0] == "u" else sx
            r = op("*", grow(self.reg(ops[2]), 8), grow(self.reg(ops[3]), 8), 8)
            r = op("+", joined(self.reg(o), self.reg(ops[1])), r, 8) if n[2] == "l" else r
            return [("pair", o, ops[1], r)]
        if n in ("smmul", "smmla"):
            r = cut(op(">>", op("*", sx(self.reg(ops[1]), 8), sx(self.reg(ops[2]), 8), 8), k(32, 1), 8), 4)
            return self.put(o, op("+", self.reg(ops[3]), r, 4)) if n == "smmla" and False else self.put(o, r) if n == "smmul" else self.bad()
        if re.fullmatch(r"smul[bt][bt]|smla[bt][bt]", n):
            a, b = (sx(cut(self.reg(x) if t == "b" else op(">>", self.reg(x), k(16, 1), 4), 2), 4) for x, t in ((ops[1], n[4]), (ops[2], n[5])))
            r = op("*", a, b, 4)
            return self.put(o, op("+", r, self.reg(ops[3]), 4) if n[2:4] == "la" else r)
        if n in ("sdiv", "udiv"):
            return self.put(o, divided(self.reg(ops[1]), self.reg(ops[2]), 4, n[0] == "s"))
        if n in ("uxtb", "uxth", "sxtb", "sxth", "uxtab", "uxtah", "sxtab", "sxtah"):
            plus = n[3] == "a"
            at = 2 if plus else 1
            a = self.last(ops, at, step)
            r = (zx if n[0] == "u" else sx)(cut(a, 1 if n[-1] == "b" else 2), 4)
            return self.put(o, op("+", self.reg(ops[1]), r, 4) if plus else r)
        if n in ("ubfx", "sbfx"):
            return self.put(o, field(self.reg(ops[1]), ops[2].value, ops[3].value, 4, n[0] == "s"))
        if n == "bfi":
            return self.put(o, insert(self.reg(o), self.reg(ops[1]), ops[2].value, ops[3].value, 4))
        if n == "bfc":
            return self.put(o, insert(self.reg(o), k(0, 4), ops[1].value, ops[2].value, 4))
        if n == "clz":
            return self.put(o, count_zeros(self.reg(ops[1]), 4))
        if n == "rbit":
            return self.put(o, ("un", "bits_turned32", self.reg(ops[1]), 4))
        if n == "rev":
            return self.put(o, ("un", "__builtin_bswap32", self.reg(ops[1]), 4))
        if n == "rev16":
            return self.put(o, halves_turned(self.reg(ops[1]), 4, "16"))
        if n == "revsh":
            return self.put(o, sx(cut(halves_turned(self.reg(ops[1]), 4, "16"), 2), 4))
        if n == "mrc" and [str(x) for x in ops[:2]] == ["15", "0"] and [str(x) for x in ops[3:]] == ["cr13", "cr0", "{3}"]:
            return self.put(str(ops[2]), ("v", "tp_base", 4))
        raise Unlifted

    def bad(self):
        raise Unlifted

    def many(self, n: str, ops: tuple) -> list:
        mask = ops[-1]
        if type(mask) is not arm32.Regs:
            raise Unlifted
        base, back = ("sp", True) if n in ("push", "pop") else (str(ops[0]).rstrip("!"), str(ops[0])[-1] == "!")
        way = {"push": "db", "pop": "ia"}.get(n) or n[3:] or "ia"
        b, total = ("v", base, 4), 4 * len(mask)
        first = {"ia": 0, "ib": 4, "db": -total, "da": 4 - total}[way]
        out = []
        for i, r in enumerate(mask):
            at = op("+", b, k(first + 4 * i, 4), 4)
            if n[0] in "pl" and n != "push":
                if r not in ("pc", base):
                    out.append(("set", r, load(at, 4)))
                elif r == base and not back:
                    out.append(("set", r, load(at, 4)))
            else:
                out.append(("store", at, self.reg(r) if r != "pc" else k(0, 4)))
        if back:
            out.append(("set", base, op("+", b, k(total if way[0] == "i" else -total, 4), 4)))
        return out

    def number(self, n: str, ops: tuple, step) -> list:
        name, _, kind = n.partition(".")
        if "f16" in kind or kind == "16" and name in ("vldr", "vstr"):                                                 # half-size numbers: risc_new.py, risc_more.py
            raise Unlifted
        if name in ("vpush", "vpop", "vldmia", "vstmia", "vldmdb", "vstmdb"):
            m = re.fullmatch(r"\{([sd])(\d+)(?:-[sd](\d+))?\}", str(ops[-1]))
            if not m:
                raise Unlifted
            size, lo, hi = 4 if m[1] == "s" else 8, int(m[2]), int(m[3] or m[2])
            base, back = ("sp", True) if len(ops) == 1 else (str(ops[0]).rstrip("!"), str(ops[0])[-1] == "!")
            down, b, total = name in ("vpush", "vldmdb", "vstmdb"), ("v", base, 4), size * (hi - lo + 1)
            out = []
            for i in range(hi - lo + 1):
                at, o = op("+", b, k(size * i - (total if down else 0), 4), 4), f"{m[1]}{lo + i}"
                out += self.put(o, load(at, size)) if name in ("vpop", "vldmia", "vldmdb") else [("store", at, self.real_reg(o))]
            return out + ([("set", base, op("+", b, k(-total if down else total, 4), 4))] if back else [])
        if name in ("vldr", "vstr"):
            address, _ = self.place(ops[1], step)
            size = 4 if ops[0][0] == "s" else 8
            return self.put(ops[0], load(address, size)) if name == "vldr" else [("store", address, self.real_reg(ops[0]))]
        if name == "vmrs":
            return [("take fcmp",)] if str(ops[0]) == "APSR_nzcv" else self.bad()
        o = ops[0] if ops else ""
        if name == "vmov" and not kind:
            if len(ops) == 2:
                a, b = (str(x) for x in ops)
                if a[0] == "q" or b[0] == "q" or "[" in a + b:
                    raise Unlifted
                return self.put(a, self.real_reg(b) if re.fullmatch(r"[sd]\d+", b) else self.reg(b))
            if len(ops) == 3 and ops[0] in arm32.REG:
                return [("pair", ops[0], ops[1], self.real_reg(ops[2]))]
            if len(ops) == 3:
                return self.put(ops[0], joined(self.reg(ops[1]), self.reg(ops[2])))
            raise Unlifted
        if name == "vmov" and kind == "32":                               # one half of a d register
            m = re.fullmatch(r"d(\d+)\[([01])\]", str(ops[0]) if "[" in str(ops[0]) else str(ops[1]))
            if not m or int(m[1]) > 15:
                raise Unlifted
            half = f"S{2 * int(m[1]) + int(m[2])}"
            return [("set", half, self.reg(ops[1]))] if "[" in str(ops[0]) else self.put(ops[0], ("v", half, 4))
        size = {"f64": 8, "f32": 4}.get(kind.rpartition(".")[2], 0)
        if type(o) is not str or not re.fullmatch(r"[sd]\d+", o) or o[0] == "d" and kind == "f32":
            raise Unlifted                                                # vectors
        if name == "vcvt":
            to, frm = kind.split(".")
            if len(ops) != 2:
                raise Unlifted
            a = self.real_reg(ops[1])
            if frm[0] == "f" and to[0] == "f":
                return self.put(o, ("flt>", a, 8) if to == "f64" else ("narrow", a, 4))
            if frm[0] == "f":
                return self.put(o, ("un", f"{to[0]}32_of{frm[1:]}", a, 4))
            return self.put(o, from_int(a, 8 if to == "f64" else 4, frm[0] == "s"))
        if not size:
            raise Unlifted
        if name in ("vcmp", "vcmpe"):
            return [("fcmp", size, self.real_reg(o), k(0, size) if str(ops[1]) == "#0.0" else self.real_reg(ops[1]))]
        if name == "vmov":
            if str(ops[1])[0] == "#":
                from .neon import _float
                return self.put(o, bits_of(_float(int(str(ops[1])[1:])), size))
            return self.put(o, self.real_reg(ops[1]))
        top = k(1 << 8 * size - 1, size)
        if name in ("vadd", "vsub", "vmul", "vdiv", "vnmul"):
            a, b = self.real_reg(ops[1]), self.real_reg(ops[2])
            r = "fl", {"vadd": "+", "vsub": "-", "vmul": "*", "vdiv": "/", "vnmul": "*"}[name], a, b, size
            return self.put(o, op("^", r, top, size) if name == "vnmul" else r)
        if name in ("vmla", "vmls", "vnmla", "vnmls"):                    # two roundings
            r = "fl", "*", self.real_reg(ops[1]), self.real_reg(ops[2]), size
            r = op("^", r, top, size) if name in ("vmls", "vnmla") else r
            c = self.real_reg(o)
            return self.put(o, ("fl", "+", op("^", c, top, size) if name[1] == "n" else c, r, size))
        if name in ("vfma", "vfms", "vfnma", "vfnms"):
            return self.put(o, fused(self.real_reg(ops[1]), self.real_reg(ops[2]), self.real_reg(o), size, name in ("vfms", "vfnma"), name[2] == "n"))
        if name in ("vabs", "vneg", "vsqrt"):
            a = self.real_reg(ops[1])
            return self.put(o, op("&", a, k((1 << 8 * size - 1) - 1, size), size) if name == "vabs" else op("^", a, top, size) if name == "vneg" else ("fl", "__builtin_sqrt", a, a, size))
        raise Unlifted


def by_register(word: str, a, n):
    """Shifts by a register: the lowest byte counts, 32 and more empties the register."""
    n = op("&", n, k(255, 4), 4)
    if word == "ror":
        return op("ror", a, op("&", cut(n, 1), k(31, 1), 1), 4)
    r = op({"lsl": "<<", "lsr": ">>", "asr": ">>s"}[word], a, cut(n, 1), 4)
    return if_(rel("<", n, k(32, 4)), r, op(">>s", a, k(31, 1), 4) if word == "asr" else k(0, 4), 4)


# ================================================================================================ MIPS
class Mips:
    name, sp, link = "MIPS", "sp", "ra"
    frame = {"s8"}
    saved = {f"s{i}" for i in range(9)} | {"ra", "gp"}
    result = "v0"
    NOTHING = {"nop", "ssnop", "ehb", "sync", "pref", "pause", "synci", "sync_wmb", "sync_mb", "sync_acquire", "sync_release", "sync_rmb", "prefx"}

    def __init__(self, bits: int, big: bool, wide_floats: bool = False):
        self.w, self.big, self.bits = bits // 8, big, bits
        self.names = [n.upper() if n[0] == "t" else n for n in (mips.N64 if bits == 64 else mips.O32)]
        self.args = tuple(f"a{i}" for i in range(8 if bits == 64 else 4))
        self.floats = tuple(f"F{i}" for i in (range(12, 20) if bits == 64 else (12, 13, 14, 15)))
        self.saved = Mips.saved | {f"F{i}" for i in range(20, 32)}
        self.real = ("F0",) if bits == 64 or wide_floats else ("F0", "F1")
        self.lost = ("at", "v1", *self.args, *(f"T{i}" for i in range(10)))  # capitals: t1, t2 ... are the names of values in the text
        self.stack_args, self.float_size = (0, 8) if bits == 64 else (16, 8 if wide_floats else 4)     # reva-more-04: 32-bit programs with whole 64-bit registers

    def size_of(self, name: str) -> int:
        return self.float_size if re.fullmatch(r"F\d+", name) else 8 if name[0] == "W" else 4 if name.startswith(("fcc", "dsp")) else self.w

    def is_register(self, name: str) -> bool:
        return name in self.names or name in ("hi", "lo") or re.fullmatch(r"F\d+|fcc\d|W\d+h|dspctrl|(lo|hi)[123]", name) is not None

    def step(self, code, at, address, state):
        step = Step(mips.decode(code, at, address, self.bits, self.big))
        if step.name in ("lwl", "ldl", "swl", "sdl", "lwr", "ldr", "swr", "sdr"):
            step.name = self.partner(code, at, address, step)
        step.operands = tuple(o.upper() if type(o) is str and re.fullmatch(r"t\d", o) else o for o in step.operands)
        return step, state

    def partner(self, code, at: int, address: int, step) -> str:
        """Two steps (lwl and lwr, swl and swr, ...) move one value whose address may be anything. The second one is read as the whole."""
        n, reg, p = step.name, *step.operands
        size, left = 8 if n[1] == "d" else 4, n[2] == "l"
        low = p.disp - (size - 1 if left != self.big else 0)              # the lowest address of the value
        want = n[:2] + ("r" if left else "l"), low + (size - 1 if left == self.big else 0)
        for way in (-1, 1):
            for i in range(1, 9):
                if not 0 <= at + way * 4 * i <= len(code) - 4:
                    break
                one = mips.decode(code, at + way * 4 * i, address, self.bits, self.big)
                if one.name == want[0] and one.operands[0] == reg and one.operands[1].base == p.base and one.operands[1].disp == want[1]:
                    step.operands = reg, Place(p.base, low)
                    return "whole " + n[:2] if way < 0 else "half"
                if one.name[0] in "bj" or way > 0 and one.operands and one.operands[0] == reg and n[0] == "l":
                    break
        return n

    def registers(self, step) -> list:
        return [r for r in dict.fromkeys((x.upper() if x[0] == "t" else x for x in re.findall(r"\b([a-z]\w?\w?)\b", step.text.split(" ", 1)[-1]))) if r in self.names and r != "zero"]

    def written(self, step) -> list:
        if step.name[0] == "s" and step.name[:3] not in ("seb", "seh", "sll", "srl", "sra", "slt", "sub", "sc", "sqr") or step.name in ("break", "teq", "tne", "mtc0", "ctc1", "cache") or not step.operands:
            return ["v0", "a3"] if step.name == "syscall" else []
        first = str(step.operands[0])
        return [first] if first in self.names and first != "zero" else self.parts(first) if first.startswith("$f") and first[2:].isdigit() else []

    def parts(self, o: str) -> list:
        n = int(str(o)[2:])
        return [f"F{n}"]

    def reg(self, o, size: int = 0):
        if isinstance(o, Imm):
            return k(o.value, self.w)
        if o == "zero":
            return k(0, size or self.w)
        o = o.upper() if o[0] == "t" else o                               # the base of a place
        if o not in self.names:
            raise Unlifted
        return cut(("v", str(o), self.w), size or self.w)

    def real_reg(self, o, size: int):
        n = int(str(o)[2:])
        if self.float_size == 8 or size == 4:
            return cut(("v", f"F{n}", self.float_size), size)
        if n & 1:
            raise Unlifted
        return joined(("v", f"F{n}", 4), ("v", f"F{n + 1}", 4))

    def put(self, o, e) -> list:
        """A register. Values of 4 bytes are kept with their sign on 64-bit processors."""
        if str(o) == "zero":
            return []
        return [("set", str(o), sx(e, self.w))]

    def put_real(self, o, e, size: int) -> list:
        n = int(str(o)[2:])
        if self.float_size == 8:
            return [("set", f"F{n}", zx(e, 8))]
        if size == 4:
            return [("set", f"F{n}", e)]
        if n & 1:
            raise Unlifted
        return [("pair", f"F{n}", f"F{n + 1}", e)]

    def place(self, p: Place):
        b = self.reg(p.base)
        return op("+", b, self.reg(p.index) if p.index else k(p.disp, self.w), self.w)

    def way(self, step) -> tuple:
        n, ops = step.name, step.operands
        if n[:1] == "b" and (found := mips_vectors.branch(self, step)):
            return "if", *found, False
        likely = n[-1] == "l" and n[:1] == "b" and n not in ("bal", "bgezal", "bltzal")
        n = n[:-1] if likely else n
        if n in ("b", "j"):
            return "jump", ops[0].value
        if n in ("beq", "bne"):
            return "if", rel("==" if n == "beq" else "!=", self.reg(ops[0]), self.reg(ops[1])), ops[2].value, likely
        if n in ("beqz", "bnez"):
            return "if", rel("==" if n == "beqz" else "!=", self.reg(ops[0]), k(0, self.w)), ops[1].value, likely
        if n in ("blez", "bgtz", "bltz", "bgez"):
            return "if", rel({"blez": "<=", "bgtz": ">", "bltz": "<", "bgez": ">="}[n], self.reg(ops[0]), k(0, self.w), True), ops[1].value, likely
        if n in ("bc1t", "bc1f"):
            cc = str(ops[0])[4:] if len(ops) > 1 else "0"
            return "if", rel("!=" if n == "bc1t" else "==", ("v", f"fcc{cc}", 4), k(0, 4)), ops[-1].value, likely
        if n in ("jal", "bal"):
            if n == "bal" and ops[0].value == step.address + 8:
                return ("next",)                                          # only fetches the own address
            return "call", k(ops[0].value, self.w)
        if n in ("jalr", "jalr.hb"):
            if len(ops) > 1:
                raise Unlifted
            return "call", self.reg(ops[0])
        if n in ("jr", "jr.hb"):
            return ("ret",) if ops[0] == "ra" else ("go", self.reg(ops[0]))
        if n in ("break", "(bad)", "eret", "sdbbp"):
            return ("stop",)
        if n in ("bgezal", "bltzal", "bc2f", "bc2t", "jalx"):
            raise Unlifted
        return ("next",)

    slots = True

    def has_slot(self, step) -> bool:
        return step.name[0] in "bj" and step.name != "break"

    def lift(self, step) -> list:
        n, ops, w = step.name, step.operands, self.w
        if n == "bal" and self.way(step)[0] == "next":
            return self.put("ra", k(step.address + 8, w))
        if n in self.NOTHING or self.way(step)[0] != "next":
            return []
        o = ops[0] if ops else ""
        for work in (mips_vectors.msa, mips_vectors.dsp):
            if (out := trays(work, self, step)) is not None:
                return out
        if "." in n or n in ("lwc1", "ldc1", "swc1", "sdc1", "mtc1", "mfc1", "dmtc1", "dmfc1", "mthc1", "mfhc1", "lwxc1", "ldxc1", "swxc1", "sdxc1", "movf", "movt"):
            return self.number(n, ops)
        p = ops[-1] if ops else None
        if n == "half":
            return []
        n = n.removeprefix("whole ")
        if type(p) is Place:
            how = {"lb": (1, 1), "lbu": (1, 0), "lh": (2, 1), "lhu": (2, 0), "lw": (4, 1), "lwu": (4, 0), "ld": (8, 1), "sb": (1, 0), "sh": (2, 0), "sw": (4, 0), "sd": (8, 0), "lw?": (4, 1), "ld?": (8, 1), "sw?": (4, 0), "sd?": (8, 0)}.get(n)
            if not how:
                raise Unlifted
            if n[0] == "l":
                return self.put(o, (sx if how[1] else zx)(load(self.place(p), how[0]), w))
            return [("store", self.place(p), self.reg(o, how[0]))]
        if n in ("move", "li"):
            return self.put(o, self.reg(ops[1]))
        if n == "lui":
            return self.put(o, sx(k(ops[1].value << 16, 4), w))
        two = {"addu": "+", "addiu": "+", "add": "+", "addi": "+", "subu": "-", "sub": "-", "daddu": "+", "daddiu": "+", "daddi": "+", "dadd": "+", "dsubu": "-", "dsub": "-", "mul": "*"}
        if n in two:
            size = 8 if n[0] == "d" else 4
            return self.put(o, op(two[n], cut(self.reg(ops[1]), size), cut(self.reg(ops[2]), size), size))
        if n in ("negu", "neg", "dneg", "dnegu"):
            size = 8 if n[0] == "d" else 4
            return self.put(o, op("-", k(0, size), self.reg(ops[1], size), size))
        logic = {"and": "&", "andi": "&", "or": "|", "ori": "|", "xor": "^", "xori": "^"}
        if n in logic:
            return self.put(o, op(logic[n], self.reg(ops[1]), self.reg(ops[2]), w))
        if n in ("nor", "not"):
            return self.put(o, ("un", "~", self.reg(ops[1]) if n == "not" else op("|", self.reg(ops[1]), self.reg(ops[2]), w), w))
        if n in ("slt", "slti", "sltu", "sltiu"):
            return self.put(o, if_(rel("<", self.reg(ops[1]), self.reg(ops[2]), n in ("slt", "slti")), k(1, w), k(0, w), w))
        if n in ("movz", "movn"):
            return self.put(o, if_(rel("==" if n == "movz" else "!=", self.reg(ops[2]), k(0, w)), self.reg(ops[1]), self.reg(o), w))
        m = re.fullmatch(r"(d?)(sll|srl|sra|ror)(v|32)?", n)
        if m:
            size = 8 if m[1] else 4
            by = op("&", self.reg(ops[2], 1), k(8 * size - 1, 1), 1) if m[3] == "v" else k(ops[2].value + (32 if m[3] == "32" else 0), 1)
            return self.put(o, op({"sll": "<<", "srl": ">>", "sra": ">>s", "ror": "ror"}[m[2]], self.reg(ops[1], size), by, size))
        if n in ("seb", "seh"):
            return self.put(o, sx(self.reg(ops[1], 1 if n == "seb" else 2), w))
        if n in ("ext", "dext"):
            size = 4 if n == "ext" else 8
            return self.put(o, field(self.reg(ops[1], size), ops[2].value, ops[3].value, size))
        if n in ("ins", "dins"):
            size = 4 if n == "ins" else 8
            return self.put(o, insert(self.reg(o, size), self.reg(ops[1], size), ops[2].value, ops[3].value, size))
        if n == "wsbh":
            return self.put(o, halves_turned(self.reg(ops[1], 4), 4, "16"))
        if n == "dsbh":
            return self.put(o, halves_turned(self.reg(ops[1]), 8, "16"))
        if n == "dshd":                                                   # the four halves in turned order
            a = self.reg(ops[1])
            return self.put(o, halves_turned(("un", "__builtin_bswap64", a, 8), 8, "16"))
        if n in ("clz", "dclz"):
            size = 4 if n == "clz" else 8
            return self.put(o, count_zeros(self.reg(ops[1], size), size))
        if n in ("mfhi", "mflo"):
            return self.put(o, ("v", n[2:], w))
        if n in ("mthi", "mtlo"):
            return [("set", n[2:], self.reg(o))]
        if n in ("mult", "multu"):
            grow = sx if n == "mult" else zx
            r = op("*", grow(self.reg(o, 4), 8), grow(self.reg(ops[1], 4), 8), 8)
            if w == 4:
                return [("pair", "lo", "hi", r)]
            return [("set", "lo", sx(cut(r, 4), 8)), ("set", "hi", op(">>s", r, k(32, 1), 8))]
        if n in ("dmult", "dmultu"):
            a, b = self.reg(o), self.reg(ops[1])
            return [("set", "lo", op("*", a, b, 8)), ("set", "hi", op("highs" if n == "dmult" else "high", a, b, 8))]
        if n in ("div", "divu", "ddiv", "ddivu"):
            size, sign = 8 if n[0:2] == "dd" else 4, "" if n[-1] == "u" else "s"
            a, b = self.reg(ops[1], size), self.reg(ops[2], size)
            return [("set", "lo", sx(op("/" + sign, a, b, size), w)), ("set", "hi", sx(op("%" + sign, a, b, size), w))]
        if n in ("madd", "maddu", "msub", "msubu") and w == 4:
            grow = zx if n[-1] == "u" else sx
            r = op("*", grow(self.reg(o), 8), grow(self.reg(ops[1]), 8), 8)
            return [("pair", "lo", "hi", op("+" if n[1:3] == "ad" else "-", joined(("v", "lo", 4), ("v", "hi", 4)), r, 8))]
        if n in ("teq", "tne", "tge", "tgeu", "tlt", "tltu"):
            if n == "teq" and ops[1] == "zero":
                return []                                                 # a compiler puts it behind a division
            raise Unlifted
        if n == "rdhwr" and str(ops[1]) == "$29":
            return self.put(o, ("v", "tp_base", w))
        raise Unlifted

    def number(self, n: str, ops: tuple) -> list:
        o, p = ops[0], ops[-1]
        if n in ("lwc1", "lwxc1", "ldc1", "ldxc1"):
            size = 4 if n[1] == "w" else 8
            return self.put_real(o, load(self.place(p), size), size)
        if n in ("swc1", "swxc1", "sdc1", "sdxc1"):
            return [("store", self.place(p), self.real_reg(o, 4 if n[1] == "w" else 8))]
        if n in ("mtc1", "dmtc1"):
            return self.put_real(ops[1], self.reg(o, 4 if n[0] == "m" else 8), 4 if n[0] == "m" else 8)
        if n in ("mfc1", "dmfc1"):
            return self.put(o, self.real_reg(ops[1], 4 if n[0] == "m" else 8))
        if n in ("mthc1", "mfhc1"):
            reg = int(str(ops[1])[2:])
            if self.float_size == 8:
                old = ("v", f"F{reg}", 8)
                return [("set", f"F{reg}", joined(cut(old, 4), self.reg(o, 4)))] if n == "mthc1" else self.put(o, cut(op(">>", old, k(32, 1), 8), 4))
            return [("set", f"F{reg + 1}", self.reg(o))] if n == "mthc1" else self.put(o, ("v", f"F{reg + 1}", 4))
        if n in ("movf", "movt"):
            c = rel("!=" if n == "movt" else "==", ("v", f"fcc{str(ops[2])[4:]}", 4), k(0, 4))
            return self.put(o, if_(c, self.reg(ops[1]), self.reg(o), self.w))
        parts = n.split(".")
        size = {"d": 8, "s": 4}.get(parts[-1], 0)
        if parts[0] == "c":
            if not size:
                raise Unlifted
            cc, a, b = (str(ops[0])[4:], *ops[1:]) if len(ops) > 2 else ("0", *ops)
            a, b = self.real_reg(a, size), self.real_reg(b, size)
            how = {"f": None, "un": ("?", 0), "eq": ("==", 0), "ueq": ("<>", 1), "olt": ("<", 0), "ult": (">=", 1), "ole": ("<=", 0), "ule": (">", 1), "sf": None, "ngle": ("?", 0), "seq": ("==", 0), "ngl": ("<>", 1),
                   "lt": ("<", 0), "nge": (">=", 1), "le": ("<=", 0), "ngt": (">", 1)}[parts[1]]
            if how is None:
                return [("set", f"fcc{cc}", k(0, 4))]
            c = "frel", how[0], a, b, size
            return [("set", f"fcc{cc}", if_(("not", c) if how[1] else c, k(1, 4), k(0, 4), 4))]
        if parts[0] == "cvt" or parts[0] == "trunc":
            to, frm = parts[1], parts[2]
            if frm in "wl" and parts[0] == "cvt":
                n1 = 4 if frm == "w" else 8
                return self.put_real(o, ("int>", self.real_reg(ops[1], n1), 8 if to == "d" else 4), 8 if to == "d" else 4)
            a = self.real_reg(ops[1], 8 if frm == "d" else 4)
            if to in "wl":
                if parts[0] == "cvt":
                    raise Unlifted                                        # rounds as the mode says
                n1 = 4 if to == "w" else 8
                return self.put_real(o, ("un", f"m{8 * n1}_of{64 if frm == 'd' else 32}", a, n1), n1)
            return self.put_real(o, ("flt>", a, 8) if to == "d" else ("narrow", a, 4), 8 if to == "d" else 4)
        if not size:
            raise Unlifted
        top, how = k(1 << 8 * size - 1, size), parts[0]
        if how in ("movz", "movn"):
            return self.put_real(o, if_(rel("==" if how == "movz" else "!=", self.reg(ops[2]), k(0, self.w)), self.real_reg(ops[1], size), self.real_reg(o, size), size), size)
        if how in ("movf", "movt"):
            c = rel("!=" if how == "movt" else "==", ("v", f"fcc{str(ops[2])[4:]}", 4), k(0, 4))
            return self.put_real(o, if_(c, self.real_reg(ops[1], size), self.real_reg(o, size), size), size)
        a = [self.real_reg(x, size) for x in ops[1:]]
        if how in ("add", "sub", "mul", "div"):
            r = "fl", {"add": "+", "sub": "-", "mul": "*", "div": "/"}[how], *a, size
        elif how in ("madd", "msub", "nmadd", "nmsub"):                   # two roundings on MIPS32 and MIPS64 before release 6
            r = "fl", "+" if how.endswith("madd") else "-", ("fl", "*", a[1], a[2], size), a[0], size
            r = op("^", r, top, size) if how[0] == "n" else r
        elif how in ("mov", "neg", "abs", "sqrt"):
            r = {"mov": a[0], "neg": op("^", a[0], top, size), "abs": op("&", a[0], k(top[1] - 1, size), size), "sqrt": ("fl", "__builtin_sqrt", a[0], a[0], size)}[how]
        else:
            raise Unlifted
        return self.put_real(o, r, size)
