"""The older floating point unit (x87) for the pseudo-C of x86 code (re-35, gap G68). Nothing is run.

Analogy: the unit works like a pile of plates: a number is put on top, calculations use the top plates. Here the height of the pile is followed through
the function, so that every plate gets a fixed name: fp0 is the lowest one, fp1 the next.

Numbers are f80 (long double), as in the unit itself. Assumed: the usual settings (full precision, round to nearest) when the function starts.
Sin, cos, logarithms and the like of the unit itself are calls of small helpers that use the same instruction (rx-09).
Not rebuilt: saved states (fnstenv, fnsave), fincstp, ffree, a pile whose height can not be followed.
"""
from __future__ import annotations

from . import vectors
from .disasm import Imm, Mem, Target

WHOLE = {f"fi{n[1:]}" for n in ("fadd", "fsub", "fsubr", "fmul", "fdiv", "fdivr", "fcom", "fcomp")}                # the second number is a whole number in memory
ONE = {"fsin": "sin_fpu", "fcos": "cos_fpu", "f2xm1": "exp2_less1_fpu"}          # the top plate becomes something else
TWO = {"fprem": "rest_fpu", "fprem1": "rest_near_fpu", "fscale": "scale_fpu"}      # from the two top plates; both stay
JOIN = {"fpatan": "atan2_fpu", "fyl2x": "y_log2_fpu", "fyl2xp1": "y_log2_plus1_fpu"}                     # both go, the result comes
SPLIT = {"fsincos": ("sin_fpu", "cos_fpu"), "fptan": ("tan_fpu", None), "fxtract": ("exponent_fpu", "mantissa_fpu")}            # one goes, two come
PUSH = {"fld", "fild", "fld1", "fldz", "fldpi", "fldl2e", "fldl2t", "fldlg2", "fldln2", *SPLIT}
POP = {*JOIN, "fstp", "fistp", "fisttp", "faddp", "fmulp", "fsubp", "fsubrp", "fdivp", "fdivrp", "fcomp", "fucomp", "fcomip", "fucomip", "ficomp", "ffreep"}
POP2 = {"fcompp", "fucompp"}
STAY = {"fst", "fist", "fchs", "fabs", "fsqrt", "frndint", "fxch", "fadd", "fsub", "fsubr", "fmul", "fdiv", "fdivr", "fcom", "fucom", "ftst", "fcomi", "fucomi",
        "fnstsw", "fnstcw", "fldcw", "fcmovb", "fcmove", "fcmovbe", "fcmovu", "fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu", "fwait", "fnop", "fnclex", "fxam", *ONE, *TWO} | WHOLE - {"ficomp"}
KNOWN = PUSH | POP | POP2 | STAY
NUMBERS = {"fld1": "1.0L", "fldz": "0.0L", "fldpi": "3.14159265358979323851L", "fldl2e": "1.44269504088896340739L", "fldl2t": "3.32192809488736234781L",
           "fldlg2": "0.301029995663981195226L", "fldln2": "0.693147180559945309429L"}
SIGNS = {"fadd": "+", "fsub": "-", "fsubr": "-", "fmul": "*", "fdiv": "/", "fdivr": "/"}
ROUND = ("__builtin_rintl", "__builtin_floorl", "__builtin_ceill", "__builtin_truncl")
PILE = "#pile"                                                           # key of the height in the table of stack heights
HEAD = ["/* f80: numbers of the older floating point unit; fp0, fp1 ...: its places, the lowest first */",
        "typedef long double f80;",
        "static inline u64 whole64(f80 a) { return a >= -0x1p63L && a < 0x1p63L ? (u64)(i64)a : 1ull << 63; }",
        "static inline u32 whole32(f80 a) { return a >= -0x1p31L && a < 0x1p31L ? (u32)(i32)a : 1u << 31; }",
        "static inline u16 whole16(f80 a) { return a >= -0x1p15L && a < 0x1p15L ? (u16)(i16)a : 1u << 15; }",
        "static inline u16 fpu_status(f80 a, f80 b) { return a < b ? 0x100 : a > b ? 0 : a == b ? 0x4000 : 0x4500; }"]


def _with(name: str, code: str, kind: str = "") -> str:
    """A helper that uses the instruction of the unit itself."""
    if kind == "two":
        return f'static inline f80 {name}(f80 a, f80 b) {{ __asm__("{code}" : "+t"(a) : "u"(b) : "cc"); return a; }}'
    if kind == "join":
        return f'static inline f80 {name}(f80 a, f80 b) {{ __asm__("{code}" : "+t"(a) : "u"(b) : "st(1)"); return a; }}'
    if kind == "state":
        return f'static inline u16 {name}(f80 a, f80 b) {{ u16 r; (void)b; __asm__("{code}; fnstsw %1" : "+t"(a), "=a"(r) : "u"(b) : "cc"); return r & 0x4500; }}'
    return f'static inline f80 {name}(f80 a) {{ __asm__("{code}" : "+t"(a) : : "cc"); return a; }}'


HELPERS = {"sin_fpu": _with("sin_fpu", "fsin"), "cos_fpu": _with("cos_fpu", "fcos"), "exp2_less1_fpu": _with("exp2_less1_fpu", "f2xm1"), "tan_fpu": _with("tan_fpu", "fptan; fstp %%st(0)"),
           "exponent_fpu": _with("exponent_fpu", "fxtract; fstp %%st(0)"), "mantissa_fpu": _with("mantissa_fpu", "fxtract; fstp %%st(1)"),
           "rest_fpu": _with("rest_fpu", "fprem", "two"), "rest_near_fpu": _with("rest_near_fpu", "fprem1", "two"), "scale_fpu": _with("scale_fpu", "fscale", "two"),
           "atan2_fpu": _with("atan2_fpu", "fpatan", "join"), "y_log2_fpu": _with("y_log2_fpu", "fyl2x", "join"), "y_log2_plus1_fpu": _with("y_log2_plus1_fpu", "fyl2xp1", "join"),
           "rest_fpu_state": _with("rest_fpu_state", "fprem", "state"), "rest_near_fpu_state": _with("rest_near_fpu_state", "fprem1", "state"),
           "kind_fpu": 'static inline u16 kind_fpu(f80 a) { u16 r; __asm__("fxam; fnstsw %0" : "=a"(r) : "t"(a) : "cc"); return r & 0x4700; }'}


def helpers(words) -> list:
    return HEAD + [t for n, t in HELPERS.items() if n in words]


def is_x87(word: str) -> bool:
    return word[0] == "f" and word not in ("fxsave", "fxrstor", "femms")


def show(e, text) -> str:
    """("x", sign, a, b) two numbers, ("x1", function, a), ("ext", bits) and ("xint", whole number) become an f80; ("status", a, b) and ("whole", a) leave it."""
    kind = e[0]
    if kind == "xk":
        return e[1]
    if kind == "x":
        return f"({text(e[2])} {e[1]} {text(e[3])})"
    if kind == "x1":
        return f"(-{text(e[2])})" if e[1] == "-" else f"{e[1]}({text(e[2], True)})"
    if kind == "x2":
        return f"{e[1]}({text(e[2], True)}, {text(e[3], True)})"
    if kind == "ext":
        return f"(f80){vectors.number(e[1], text)}"
    if kind == "xint":
        return f"(f80)(i{8 * e[1][-1]}){text(e[1])}"
    if kind == "whole":
        return f"whole{8 * e[2]}({text(e[1], True)})"
    return f"fpu_status({text(e[1], True)}, {text(e[2], True)})"


KINDS = ("xk", "x", "x1", "x2", "ext", "xint", "whole", "status")


class Fallback(Exception):
    """This function can not be followed with the pile; it is rebuilt the older way, with ASM lines."""


class Pile:
    """The part of pseudo.Function for the unit; uses its tables env, out, flags, now."""

    def pile_height(self, one, now: dict):
        """Follows how many plates lie on the pile."""
        word = one.name.split(",")[0]
        if word not in KNOWN:
            raise Fallback(word)
        step = 1 if word in PUSH else -1 if word in POP else -2 if word in POP2 else 0
        need = {"fxch": 1, "fnstsw": 0, "fnstcw": 0, "fldcw": 0, "fwait": 0, "fnop": 0, "fnclex": 0, **dict.fromkeys(("fscale", "fprem", "fprem1", *JOIN), 2), **dict.fromkeys(SPLIT, 1)}.get(word, 0 if step > 0 else 1)
        for o in one.operands:
            if type(o) is str and o.startswith("st("):
                need = max(need, int(o[3]) + 1)
        if now[PILE] < max(need, -step):
            caller = now.get("#call")                                    # a function that was called before gave a number after all
            if caller is None or caller in self.guess:
                raise Fallback("the pile is empty")
            self.guess.add(caller)
            raise Again
        now[PILE] += step
        if not 0 <= now[PILE] <= 8:
            raise Fallback("the pile is too high")
        if word == "fnstcw" and type(one.operands[0]) is Mem:
            self.settings.add(self.spot_of(one.operands[0], now))

    def pile_call(self, one, now: dict):
        if self.call_gives(one):
            now[PILE] += 1
        elif one.address not in self.known_calls:
            now["#call"] = one.address

    def call_gives(self, one) -> bool:
        """Does the called function leave a number on the pile?"""
        goal, note = one.operands[-1], self.program.note(one)
        inner = goal.value if type(goal) is Target else None
        if inner in self.shapes:
            self.known_calls.add(one.address)
            return self.shapes[inner][3] == "x87"
        if self.math(note):
            self.known_calls.add(one.address)
            return self.w == 4 or note not in vectors.MATH
        return one.address in self.guess

    def math(self, note: str):
        """(number of arguments, size of each) of a function of the C library that calculates."""
        if note in vectors.MATH:
            return vectors.MATH[note], 4 if note.endswith("f") else 8
        return (vectors.MATH[note[:-1]], 10) if note[-1:] == "l" and note[:-1] in vectors.MATH and not note.endswith("fl") else None

    def read_long(self, spot: int):
        return self.temp(("load", self.address(self.on_stack(spot, 10)), 10))

    # --- the plates
    def plate(self, i: int) -> str:
        return f"fp{self.now[PILE] - 1 - i}"

    def look(self, i: int = 0):
        name = self.plate(i)
        return self.env.setdefault(name, ("v", name, 10))

    def lay(self, i: int, e):
        """i = -1: a new plate on top."""
        self.env[self.plate(i)] = self.small(e)

    def number(self, o):
        """An operand as f80."""
        if type(o) is str:
            return self.look(0 if o == "st" else int(o[3]))
        if o.size == 10:
            return self.long(o)
        e = self.low(o, o.size)
        return "ext", e, 10

    def long(self, o: Mem):
        name = self.long_name(o)
        return self.env.setdefault(name, ("v", name, 10)) if name else self.temp(("load", self.address(o), 10))

    def long_name(self, o: Mem):
        """An argument of 10 bytes has a name; other places of 10 bytes are part of the memory block."""
        spot = self.spot_of(o, self.now)
        if spot is None or spot <= 0:
            return None
        if self.w == 8 and (spot % 16 != 8 or any(s > 0 and 10 not in sizes for s, sizes in self.touched.items())) or self.escaped is not None and spot >= self.escaped or self.touched.get(spot) != {10}:
            raise Fallback("a long double argument")
        return f"a_{spot:x}"

    def save(self, o, e):
        """e, an f80, goes to a place of 4, 8 or 10 bytes or to another plate."""
        if type(o) is str:
            self.lay(int(o[3]) if o != "st" else 0, e)
        elif o.size == 10:
            name = self.long_name(o)
            if name:
                self.env[name] = self.small(e)
            else:
                self.out.append(["store", self.address(o), e])
        elif e[0] == "ext" and e[1][-1] == o.size:
            self.write(o, e[1])                                            # loaded and stored in the same size: the same bits
        else:
            self.write(o, ("narrow", e, o.size))

    def control(self, o: Mem):
        """A new setting: 0 to 3, how numbers are rounded."""
        e = self.read(o)
        if e[0] == "k":
            if e[1] >> 8 & 3 != 3:
                raise Fallback("another precision")
            return e[1] >> 10 & 3
        if self.spot_of(o, self.now) in self.settings:
            return 0
        modes = {one.operands[1].value >> (2 if one.operands[0] in ("ah", "bh", "ch", "dh") else 10) & 3 for one in self.steps.values()
                 if one.name == "or" and len(one.operands) == 2 and type(one.operands[1]) is Imm and one.operands[0] not in ("al", "bl", "cl", "dl")} - {0}
        if len(modes) != 1:
            raise Fallback("a setting that is not known")
        return modes.pop()

    def x87(self, word: str, ops) -> bool:
        """Rebuilds one instruction of the unit."""
        if not is_x87(word) or word in ("fwait", "fnop", "fnclex"):
            return word in ("fwait", "fnop", "fnclex")
        if word in WHOLE:
            word, b = "f" + word[2:], ("xint", self.read(ops[0]), 10)
            if word in ("fcom", "fcomp"):
                self.compared = self.small(self.look()), self.small(b)
            else:
                a = self.look()
                self.lay(0, ("x", SIGNS[word], *((b, a) if word.endswith("r") else (a, b)), 10))
        elif word == "ffreep":
            if ops[0] != "st(0)":
                raise Fallback(word)
        elif word == "fld":
            self.lay(-1, self.number(ops[0]))
        elif word == "fild":
            self.lay(-1, ("xint", self.read(ops[0]), 10))
        elif word in NUMBERS:
            self.lay(-1, ("xk", NUMBERS[word], 10))
        elif word in ("fst", "fstp"):
            self.save(ops[0], self.look())
        elif word in ("fist", "fistp", "fisttp"):
            how = ROUND[3 if word == "fisttp" else self.rounding]
            self.write(ops[0], ("whole", ("x1", how, self.look(), 10), ops[0].size))
        elif word == "fxch":
            i = int(ops[0][3]) if ops else 1
            a, b = self.look(), self.look(i)
            self.lay(0, b)
            self.lay(i, a)
        elif word in ("fchs", "fabs", "fsqrt", "frndint"):
            self.lay(0, ("x1", {"fchs": "-", "fabs": "__builtin_fabsl", "fsqrt": "__builtin_sqrtl"}.get(word, ROUND[self.rounding]), self.look(), 10))
        elif word in ONE:
            self.lay(0, ("x1", ONE[word], self.look(), 10))
        elif word in JOIN:
            self.lay(1, ("x2", JOIN[word], self.look(), self.look(1), 10))
        elif word in TWO:
            a, b = self.small(self.look()), self.small(self.look(1))
            self.lay(0, ("x2", TWO[word], a, b, 10))
            if word != "fscale":
                self.compared = ("x2", TWO[word] + "_state", a, b, 2)
        elif word == "fxam":
            self.compared = ("x1", "kind_fpu", self.small(self.look()), 2)
        elif word in SPLIT:
            a, (low, high) = self.small(self.look()), SPLIT[word]
            self.lay(0, ("x1", low, a, 10))
            self.lay(-1, ("x1", high, a, 10) if high else ("xk", "1.0L", 10))
        elif word.rstrip("p") in SIGNS:
            name = word.rstrip("p")
            if len(ops) == 2:
                i, a, b = int(ops[0][3]) if ops[0] != "st" else 0, self.number(ops[0]), self.number(ops[1])
            else:
                i, a = 0, self.look()
                b = self.number(ops[0])
            if name.endswith("r"):
                a, b = b, a
            self.lay(i, ("x", SIGNS[name], a, b, 10))
        elif word in ("fcomi", "fucomi", "fcomip", "fucomip"):
            self.flags = "float", 10, self.small(self.look()), self.small(self.number(ops[1]))
        elif word in ("fcom", "fucom", "fcomp", "fucomp", "fcompp", "fucompp", "ftst"):
            b = ("xk", "0.0L", 10) if word == "ftst" else self.number(ops[0]) if ops else self.look(1)
            self.compared = self.small(self.look()), self.small(b)
        elif word == "fnstsw":
            if not self.compared:
                raise Fallback("the state of the unit is read")
            other = type(self.compared[0]) is str                             # not a comparison: the state itself
            self.write(ops[0], self.temp(self.compared) if other else ("status", *self.compared, 2))
            self.state = (self.env["rax"], None if other else self.compared) if ops[0] == "ax" else None
        elif word == "fnstcw":
            self.write(ops[0], self.k(0x37F, 2))
        elif word == "fldcw":
            self.rounding = self.control(ops[0])
        elif word.startswith("fcmov"):
            self.lay(0, ("if", self.condition(word[5:].replace("u", "p").replace("nbe", "a").replace("nb", "ae")), self.number(ops[1]), self.look(), 10))
        else:
            raise Fallback(word)
        return True


class Again(Exception):
    """The heights have to be followed once more with a new assumption."""
