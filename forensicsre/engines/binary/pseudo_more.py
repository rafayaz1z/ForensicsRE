"""The rarer whole-number instructions for the pseudo-C of x86 code (rx-09, gap G68): steps that other threads can not interrupt (lock ...), searches through
memory, bit tricks, divisions of 128 bits, questions to the processor. Nothing is run.

Analogy: "lock" is the sign "occupied" on a door: nobody else comes in until the step is finished. The helpers keep that: they use the atomic functions of the compiler.

Not rebuilt (they stay ASM lines): saving and loading the whole state of the processor (fxsave, xsave), privileged instructions, calls of the Windows kernel (syscall), rdtscp,
rcl and rcr by more than one place.
"""
from __future__ import annotations

import re
from functools import cache

from .disasm import Imm, Mem

SIGN = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^"}
BITS = {"bts": "or", "btr": "and", "btc": "xor"}
STRINGS = {"movs", "stos", "lods", "scas", "cmps"}
# registers that an instruction changes although its text does not name them first
CHANGES = {"movs": ("rdi", "rsi"), "stos": ("rdi",), "lods": ("rsi", "rax"), "scas": ("rdi",), "cmps": ("rsi", "rdi"), "cpuid": ("rax", "rbx", "rcx", "rdx"), "xgetbv": ("rax", "rdx"), "rdtsc": ("rax", "rdx"),
           "cmpxchg": ("rax",), "cmpxchg8b": ("rax", "rdx"), "cmpxchg16b": ("rax", "rdx"), "mul": ("rax", "rdx"), "div": ("rax", "rdx"), "idiv": ("rax", "rdx"), "syscall": ("rax", "rcx", "r11"),
           "cdq": ("rdx",), "cqo": ("rdx",), "cwd": ("rdx",), "cdqe": ("rax",), "cwde": ("rax",), "cbw": ("rax",), "int": ("rax",)}

_I = "static inline"
_HELPERS = {
    "atomic_fence": f"{_I} void atomic_fence(void) {{ __atomic_thread_fence(__ATOMIC_SEQ_CST); }}",
    "atomic_cas128": ("typedef unsigned __int128 u128; static inline u128 atomic_cas128(u64 to, u128 old, u128 new) { u64 a = old, d = old >> 64; __asm__(\"lock cmpxchg16b %0\" : \"+m\"(*(u128 *)to), \"+a\"(a), \"+d\"(d) "
                      ": \"b\"((u64)new), \"c\"((u64)(new >> 64)) : \"cc\"); return a | (u128)d << 64; }"),
    "fast_fail": f'{_I} void fast_fail(u32 why) {{ __asm__("int $0x29" : : "c"(why)); __builtin_unreachable(); }}',
    "linux_call": (f'{_I} u64 linux_call(u64 number, u64 a, u64 b, u64 c, u64 d, u64 e, u64 f) {{ register u64 r10 __asm__("r10") = d; register u64 r8 __asm__("r8") = e; register u64 r9 __asm__("r9") = f; '
                   '__asm__("syscall" : "+a"(number) : "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory"); return number; }'),
    "linux_call32": (f'{_I} u32 linux_call32(u32 number, u32 a, u32 b, u32 c, u32 d, u32 e, u32 f) {{ u32 six[2] = {{a, f}}; __asm__("push %%ebx; push %%ebp; mov 4(%1), %%ebp; mov (%1), %%ebx; int $0x80; pop %%ebp; pop %%ebx" '
                     ': "+a"(number) : "r"(six), "c"(b), "d"(c), "S"(d), "D"(e) : "memory"); return number; }'),
    "cpuid_ab": f'{_I} u64 cpuid_ab(u32 a, u32 c) {{ u32 b, d; __asm__("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d)); return a | (u64)b << 32; }}',
    "cpuid_cd": f'{_I} u64 cpuid_cd(u32 a, u32 c) {{ u32 b, d; __asm__("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d)); return c | (u64)d << 32; }}',
    "read_xcr": f'{_I} u64 read_xcr(u32 c) {{ u32 a, d; __asm__("xgetbv" : "=a"(a), "=d"(d) : "c"(c)); return a | (u64)d << 32; }}',
    "read_tsc": f"{_I} u64 read_tsc(void) {{ return __builtin_ia32_rdtsc(); }}",
    "read_mxcsr": f"{_I} u32 read_mxcsr(void) {{ return __builtin_ia32_stmxcsr(); }}", "set_mxcsr": f"{_I} void set_mxcsr(u32 a) {{ __builtin_ia32_ldmxcsr(a); }}",
    "rol8": f"{_I} u8 rol8(u8 a, u8 n) {{ return a << (n & 7) | a >> (-n & 7); }}", "ror8": f"{_I} u8 ror8(u8 a, u8 n) {{ return a >> (n & 7) | a << (-n & 7); }}",
    "rol16": f"{_I} u16 rol16(u16 a, u8 n) {{ return a << (n & 15) | a >> (-n & 15); }}", "ror16": f"{_I} u16 ror16(u16 a, u8 n) {{ return a >> (n & 15) | a << (-n & 15); }}",
    "div128": f"{_I} u64 div128(u64 high, u64 low, u64 by) {{ return ((unsigned __int128)high << 64 | low) / by; }}", "mod128": f"{_I} u64 mod128(u64 high, u64 low, u64 by) {{ return ((unsigned __int128)high << 64 | low) % by; }}",
    "div128s": f"{_I} u64 div128s(u64 high, u64 low, u64 by) {{ return (__int128)((unsigned __int128)high << 64 | low) / (i64)by; }}",
    "mod128s": f"{_I} u64 mod128s(u64 high, u64 low, u64 by) {{ return (__int128)((unsigned __int128)high << 64 | low) % (i64)by; }}",
    "take_bits": f"{_I} u64 take_bits(u64 a, u64 mask) {{ u64 r = 0; for (int i = 0, at = 0; i < 64; i++) if (mask >> i & 1) r |= (a >> i & 1) << at++; return r; }}",
    "spread_bits": f"{_I} u64 spread_bits(u64 a, u64 mask) {{ u64 r = 0; for (int i = 0, at = 0; i < 64; i++) if (mask >> i & 1) r |= (a >> at++ & 1) << i; return r; }}",
    "low_bits": f"{_I} u64 low_bits(u64 a, u64 n) {{ return (u8)n > 63 ? a : a & ((1ull << (u8)n) - 1); }}"}


@cache
def helper(name: str) -> str | None:
    if name in _HELPERS:
        return _HELPERS[name]
    if m := re.fullmatch(r"atomic_(add|sub|and|or|xor)(8|16|32|64)", name):
        return f"{_I} u{m[2]} {name}(u64 to, u{m[2]} a) {{ return __atomic_fetch_{m[1]}((u{m[2]} *)to, a, __ATOMIC_SEQ_CST); }}"
    if m := re.fullmatch(r"atomic_swap(8|16|32|64)", name):
        return f"{_I} u{m[1]} {name}(u64 to, u{m[1]} a) {{ return __atomic_exchange_n((u{m[1]} *)to, a, __ATOMIC_SEQ_CST); }}"
    if m := re.fullmatch(r"atomic_cas(8|16|32|64)", name):
        return f"{_I} u{m[1]} {name}(u64 to, u{m[1]} old, u{m[1]} new) {{ __atomic_compare_exchange_n((u{m[1]} *)to, &old, new, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST); return old; }}"
    if m := re.fullmatch(r"crc32c(8|16|32|64)", name):
        return f"{_I} u32 {name}(u32 crc, u64 a) {{ for (int i = 0; i < {m[1]}; i++) {{ crc = crc >> 1 ^ (0x82f63b78 & -((crc ^ a) & 1)); a >>= 1; }} return crc; }}"
    if m := re.fullmatch(r"left_after(8|16|32|64)", name):                 # repne scas: how much of the count is left
        return f"{_I} u64 {name}(u64 at, u{m[1]} what, u64 count, int equal) {{ u{m[1]} *p = (void *)at; while (count) {{ count--; if ((*p++ == what) == equal) break; }} return count; }}"
    if m := re.fullmatch(r"left_after_both(8|16|32|64)", name):
        return f"{_I} u64 {name}(u64 at, u64 other, u64 count, int equal) {{ u{m[1]} *p = (void *)at, *q = (void *)other; while (count) {{ count--; if ((*p++ == *q++) == equal) break; }} return count; }}"
    return None


def helpers(words) -> list:
    return [t for t in map(helper, sorted(words)) if t]


class Rest:
    """A part of pseudo.Function."""

    def join_words(self, low, high, size: int):
        """Two words of `size` bytes as one of twice the size."""
        return self.op("|", self.zx(low, 2 * size), self.op("<<", self.zx(high, 2 * size), self.k(8 * size, 1), 2 * size), 2 * size)

    def special(self, one, word: str, ops) -> bool:
        """Instructions that are handled before all others. True: done; Plain is raised when a form is not known."""
        k, op, w = self.k, self.op, self.w
        rep = one.prefix.strip()
        if word in STRINGS and ops and rep in ("", "rep", "repz", "repnz") and all(o.base in ("rdi", "rsi", "edi", "esi") and not o.seg for o in ops if type(o) is Mem):
            return self._string(word, ops, rep)
        if rep.startswith("lock") or word == "xchg" and type(ops[0]) is Mem:
            return self._locked(word, ops)
        if word in ("bt", *BITS) and type(ops[0]) is Mem:
            return self._bit_in_memory(word, ops, False)
        if word == "cpuid":
            a, c = self.get("eax"), self.get("ecx")
            for name, low, high in (("cpuid_ab", "eax", "ebx"), ("cpuid_cd", "ecx", "edx")):
                e = self.ask(name, [a, c])
                self.put(low, self.cut(e, 4))
                self.put(high, self.cut(op(">>", e, k(32, 1), 8), 4))
        elif word in ("xgetbv", "rdtsc"):
            e = self.ask("read_tsc", []) if word == "rdtsc" else self.ask("read_xcr", [self.get("ecx")])
            self.put("eax", self.cut(e, 4))
            self.put("edx", self.cut(op(">>", e, k(32, 1), 8), 4))
        elif word.lstrip("v") == "stmxcsr":
            self.write(ops[0], self.ask("read_mxcsr", [], 4))
        elif word.lstrip("v") == "ldmxcsr":
            self.ask("set_mxcsr", [self.read(ops[0])])
        elif word in ("mfence", "sfence"):
            self.ask("atomic_fence", [])
        elif word == "syscall" and w == 8 and not self.program.windows:
            e = self.ask("linux_call", [self.full(r) for r in ("rax", "rdi", "rsi", "rdx", "r10", "r8", "r9")])
            self.put("rax", e)
        elif word == "int" and ops[0].value == 0x80 and w == 4:
            self.put("eax", self.ask("linux_call32", [self.get(r) for r in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp")], 4))
        elif word in ("clc", "stc"):
            self.flags = "eflags", 2, k(word == "stc", 2), k(0, 2)
        elif word == "movnti":
            self.write(ops[0], self.read(ops[1]))
        else:
            return False
        return True

    def _string(self, word: str, ops, rep: str) -> bool:
        """One step of movs, stos, lods, scas, cmps, or the search with repz and repnz."""
        k, op, w = self.k, self.op, self.w
        size = next(o.size for o in ops if type(o) is Mem)
        if rep and word in ("movs", "stos", "lods"):
            raise self.Plain
        regs = [("rdi" if o.base[-2:] == "di" else "rsi") for o in ops if type(o) is Mem]
        at = {r: self.small(self.full(r)) for r in regs}
        if not rep:
            def look(o):
                return self.temp(("load", at["rdi" if o.base[-2:] == "di" else "rsi"], size)) if type(o) is Mem else self.read(o)
            if word in ("movs", "stos"):
                self.out.append(["store", at["rdi"], look(ops[1])])
            elif word == "lods":
                self.put(ops[0], look(ops[1]))
            else:
                self.flags = "sub", size, self.small(look(ops[0])), self.small(look(ops[1]))
            for r in regs:
                self.env[r] = op("+", at[r], k(size, w), w)
            return True
        count, before = self.small(self.full("rcx")), None
        sure = count[0] == "k" and count[1] != 0
        if not sure:                                                        # with a count of 0 nothing is compared and the flags stay as they were
            if not self.flags or self.flags[0] == "float":
                raise self.Plain
            before = ("if", self.condition("e"), k(0, size), k(1, size), size)
        one = [self.read(o) if type(o) is str else at[r] for o, r in zip(ops, ("", "rdi") if word == "scas" else regs)]
        if word == "scas":
            one = [at["rdi"], one[0]]
        left = self.ask(f"left_after{'_both' if word == 'cmps' else ''}{8 * size}", [*one, count, k(rep == "repnz", 4)], w)
        moved = op("*", op("-", count, left, w), k(size, w), w)
        for r in regs:
            self.env[r] = self.small(op("+", at[r], moved, w))
        self.env["rcx"] = left
        self.fresh |= {"rcx", *regs}

        def last(r):
            return ("load", op("-", self.env[r], k(size, w), w), size)
        pair = (last(regs[0]), last(regs[1])) if word == "cmps" else (one[1], last("rdi"))
        if not sure:
            pair = ("if", ("rel", "!=", count, k(0, w), False), pair[0], before, size), ("if", ("rel", "!=", count, k(0, w), False), pair[1], k(0, size), size)
        self.flags = "sub", size, *map(self.temp, pair)
        return True

    def _locked(self, word: str, ops) -> bool:
        """lock ...: one step that no other thread can interrupt."""
        k, op, to = self.k, self.op, ops[0]
        if type(to) is not Mem:
            raise self.Plain
        if word in ("cmpxchg8b", "cmpxchg16b"):
            return self._both_words(to, word == "cmpxchg16b")
        size = to.size
        if word in ("or", "add") and type(ops[1]) is Imm and not ops[1].value:     # changes nothing: only a fence between reads and writes
            self.ask("atomic_fence", [])
            self.flags = None
            return True
        if word in BITS:
            return self._bit_in_memory(word, ops, True)
        own = self.place_of(to) is not None                                   # a place that only this function can see

        def step(how: str, value):
            if not own:
                return self.ask(f"atomic_{how}{8 * size}", [self.address(to), value], size)
            old = self.small(self.read(to))
            self.write(to, value if how == "swap" else op(SIGN[how], old, value, size))
            return old
        if word in SIGN or word == "xadd":
            b = self.small(self.read(ops[1], size))
            old = step(word if word in SIGN else "add", b)
            if word == "sub":
                self.flags = "sub", size, old, b
            else:
                r = self.small(op(SIGN.get(word, "+"), old, b, size))
                self.flags = ("add", size, r, old) if word in ("add", "xadd") else ("and", size, r, k(0, size))
            if word == "xadd":
                self.put(ops[1], old)
        elif word in ("inc", "dec"):
            old = step("add" if word == "inc" else "sub", k(1, size))
            self.flags = "result", size, self.small(op("+" if word == "inc" else "-", old, k(1, size), size)), k(0, size)
        elif word == "not":
            step("xor", k(-1, size))
        elif word == "xchg":
            self.put(ops[1], step("swap", self.small(self.read(ops[1]))))
        elif word == "cmpxchg":
            reg = {1: "al", 2: "ax", 4: "eax", 8: "rax"}[size]
            hope, new = self.small(self.get(reg)), self.small(self.read(ops[1]))
            if own:
                old = self.small(self.read(to))
                self.write(to, self.temp(("if", ("rel", "==", old, hope, False), new, old, size)))
            else:
                old = self.ask(f"atomic_cas{8 * size}", [self.address(to), hope, new], size)
            self.flags = "sub", size, hope, old
            self.put(reg, old)
        else:
            raise self.Plain
        return True

    def _both_words(self, to, wide: bool) -> bool:
        """cmpxchg8b and cmpxchg16b: compare and write two words at once."""
        size = 8 if wide else 4
        a, d, b, c = ("rax", "rdx", "rbx", "rcx") if wide else ("eax", "edx", "ebx", "ecx")
        if not wide and self.parts(to) or self.place_of(Mem(size, to.base, to.index, to.scale, to.disp, to.seg, to.target, to.wide, to.shown)):
            raise self.Plain
        hope, new = self.small(self.join_words(self.get(a), self.get(d), size)), self.join_words(self.get(b), self.get(c), size)
        old = self.ask("atomic_cas128" if wide else "atomic_cas64", [self.address(to), hope, new], 2 * size)
        self.put(a, self.cut(old, size))
        self.put(d, self.cut(self.op(">>", old, self.k(8 * size, 1), 2 * size), size))
        self.flags = "result", 1, self.temp(("if", ("rel", "!=", old, hope, False), self.k(1, 1), self.k(0, 1), 1)), self.k(0, 1)
        return True

    def _bit_in_memory(self, word: str, ops, locked: bool) -> bool:
        """bt, bts, btr, btc: a register as bit number can point far beyond the place itself."""
        k, op, to = self.k, self.op, ops[0]
        size = to.size
        if type(ops[1]) is Imm:
            n, at = k(ops[1].value & 8 * size - 1, 1), None
        else:
            number = self.small(self.read(ops[1]))
            n = op("&", self.cut(number, 1), k(8 * size - 1, 1), 1)
            far = self.sx(op(">>s", number, k({2: 4, 4: 5, 8: 6}[size], 1), size), self.w)
            at = self.small(op("+", self.address(to), op("*", far, k(size, self.w), self.w), self.w))
        own = at is None and self.place_of(to) is not None
        at = self.small(self.address(to)) if at is None and not own else at
        bit = op("<<", k(1, size), n, size)
        value = ("un", "~", bit, size) if word == "btr" and bit[0] != "k" else k(~bit[1], size) if word == "btr" else bit
        if word == "bt":
            old = self.read(to) if own else self.temp(("load", at, size))
        elif locked and not own:
            old = self.ask(f"atomic_{BITS[word]}{8 * size}", [at, value], size)
        else:
            old = self.small(self.read(to) if own else self.temp(("load", at, size)))
            new = op(SIGN[BITS[word]], old, value, size)
            if own:
                self.write(to, new)
            else:
                self.out.append(["store", at, new])
        self.flags = "bit", size, k(0, size), self.small(op("&", op(">>", old, n, size), k(1, size), size))
        return True

    def rest(self, word: str, ops, size: int):
        """What _calculate does not know."""
        k, op, cut, zx, sx = self.k, self.op, self.cut, self.zx, self.sx
        none = k(0, size)

        def flags(r, carry=None):
            self.flags = ("carry", size, r, self.small(carry)) if carry is not None else ("and", size, r, none)
        if word in ("shlx", "shrx", "sarx"):
            n = op("&", cut(self.read(ops[2]), 1), k(8 * size - 1, 1), 1)
            self.put(ops[0], op({"shlx": "<<", "shrx": ">>", "sarx": ">>s"}[word], self.read(ops[1]), n, size))
        elif word == "andn":
            r = self.small(op("&", ("un", "~", self.read(ops[1]), size), self.read(ops[2]), size))
            self.put(ops[0], r)
            flags(r)
        elif word in ("blsr", "blsi", "blsmsk"):
            a = self.small(self.read(ops[1]))
            r = self.small(op("&", a, ("un", "-", a, size), size) if word == "blsi" else op("&" if word == "blsr" else "^", a, op("-", a, k(1, size), size), size))
            self.put(ops[0], r)
            flags(r, ("if", ("rel", "!=" if word == "blsi" else "==", a, none, False), k(1, size), none, size))
        elif word == "bzhi":
            a, n = self.read(ops[1]), self.small(self.read(ops[2]))
            r = self.small(cut(("fn", "low_bits", zx(a, 8), zx(n, 8), 8), size))
            self.put(ops[0], r)
            flags(r, ("if", ("rel", ">", cut(n, 1), k(8 * size - 1, 1), False), k(1, size), none, size))
        elif word == "bextr":
            a, c = self.read(ops[1]), self.small(self.read(ops[2]))
            start = cut(c, 1)
            a = ("if", ("rel", "<", start, k(8 * size, 1), False), op(">>", a, op("&", start, k(8 * size - 1, 1), 1), size), none, size)
            r = self.small(cut(("fn", "low_bits", zx(a, 8), zx(cut(op(">>", c, k(8, 1), size), 1), 8), 8), size))
            self.put(ops[0], r)
            flags(r)
        elif word in ("pext", "pdep"):
            self.put(ops[0], self.small(cut(("fn", "take_bits" if word == "pext" else "spread_bits", zx(self.read(ops[1]), 8), zx(self.read(ops[2]), 8), 8), size)))
        elif word == "mulx":
            a, b = self.small(self.get("rdx" if size == 8 else "edx")), self.small(self.read(ops[2]))
            low = self.small(op("*", a, b, size))
            high = self.small(op("high", a, b, 8) if size == 8 else cut(op(">>", op("*", zx(a, 8), zx(b, 8), 8), k(32, 1), 8), 4))
            self.put(ops[1], low)
            self.put(ops[0], high)
        elif word == "crc32":
            value = self.read(ops[1])
            self.put(ops[0], zx(self.temp(("fn", f"crc32c{8 * self.size_of(value)}", cut(self.read(ops[0]), 4), zx(value, 8), 4)), size))
        elif word in ("rcl", "rcr") and ops[1] == "1":
            a = self.small(self.read(ops[0]))
            carry = self.temp(("if", self.condition("b"), k(1, size), none, size))
            left = word == "rcl"
            r = self.small(op("|", op("<<", a, k(1, 1), size), carry, size) if left else op("|", op(">>", a, k(1, 1), size), op("<<", carry, k(8 * size - 1, 1), size), size))
            self.write(ops[0], r)
            self.flags = "carry", size, r, self.small(op(">>", a, k(8 * size - 1, 1), size) if left else op("&", a, k(1, size), size))
        elif word in ("shl", "sal", "shr", "sar", "rol", "ror") and size < 4:   # by a number that can be larger than the operand
            a, n = self.read(ops[0]), op("&", self.read(ops[1], 1), k(31, 1), 1)
            if word[0] == "r":
                self.write(ops[0], self.small(op(word, a, n, size)))
            else:
                e = op({"shr": ">>", "sar": ">>s"}.get(word, "<<"), (sx if word == "sar" else zx)(a, 4), n, 4)
                self.write(ops[0], self.small(cut(e, size)))
            self.flags = None
        elif word in ("shld", "shrd"):
            n = op("&", self.read(ops[2], 1), k(8 * size - 1, 1), 1)
            if size < 4:
                raise self.Plain
            a, b, n = self.small(self.read(ops[0])), self.small(self.read(ops[1])), self.small(n)
            one, two = ("<<", ">>") if word == "shld" else (">>", "<<")
            r = op("|", op(one, a, n, size), op(two, b, op("&", ("un", "-", n, 1), k(8 * size - 1, 1), 1), size), size)
            self.write(ops[0], self.temp(("if", ("rel", "!=", n, k(0, 1), False), r, a, size)))
            self.flags = None
        elif word in ("mul", "imul") and size < 4:
            grow = zx if word == "mul" else sx
            low, high = ("al", "ah") if size == 1 else ("ax", "dx")
            r = self.temp(op("*", grow(self.get(low), 4), grow(self.read(ops[0]), 4), 4))
            if size == 1:
                self.put("ax", cut(r, 2))
            else:
                self.put(low, cut(r, 2))
                self.put(high, cut(op(">>", r, k(16, 1), 4), 2))
            self.flags = None
        elif word in ("div", "idiv"):
            self._divide(word, ops, size)
        elif word == "cwd":
            self.put("dx", op(">>s", self.get("ax"), k(15, 1), 2))
        else:
            raise self.Plain

    def _divide(self, word: str, ops, size: int):
        """The full form: the number that is divided has twice the size."""
        op, cut, signed = self.op, self.cut, word == "idiv"
        low, high = {1: ("al", "ah"), 2: ("ax", "dx"), 4: ("eax", "edx"), 8: ("rax", "rdx")}[size]
        b = self.small(self.read(ops[0]))
        if size == 8:
            a, d = self.small(self.get(low)), self.small(self.get(high))
            made = [self.temp(("fn", f"{n}128{'s' if signed else ''}", d, a, b, 8)) for n in ("div", "mod")]
        else:
            a = self.get("ax") if size == 1 else self.join_words(self.get(low), self.get(high), size)
            grow, n = self.sx if signed else self.zx, max(4, 2 * size)           # a value of 1 or 2 bytes is calculated with 4
            a, b = self.small(grow(a, n)), grow(b, n)
            made = [cut(self.temp(op(sign + "s" * signed, a, b, n)), size) for sign in "/%"]
        self.put(low, made[0])
        self.put(high, made[1])
        self.flags = None


def changes(one, word: str) -> tuple:
    """Registers (with their full names) that the instruction changes without naming them first."""
    out = CHANGES.get(word, ())
    if word == "imul" and len(one.operands) != 1:
        return ()
    if word == "imul":
        return "rax", "rdx"
    if word in STRINGS and "rep" in one.prefix:
        out += ("rcx",)
    return out
