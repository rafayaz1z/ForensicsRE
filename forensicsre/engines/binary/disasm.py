"""x86 and x86-64 disassembler (plan Level 3, re-15). Own code, standard library only; nothing is run.

Analogy: machine code is a text without spaces between the words. Each instruction says itself how long it is, so one wrong
reading shifts everything after it. This reads word by word and writes each one the way Intel's manuals do.

decode(data, at, address, bits) gives one Instruction. Operands stay structured (register, memory, number, target), so that the
later steps (control flow, pseudo code) do not have to read text again. Bytes that are no instruction give "(bad)", one byte long.

Covered: general, x87, MMX, SSE to SSE4.2, AES, SHA, AVX, AVX2, FMA, FMA4, BMI, AVX-512 (disasm_evex.py), AMD's XOP, TBM and 3DNow!.
Not covered: 16-bit code, AMX, APX, and rare system instructions; they give "(bad)".
The text follows objdump -M intel, the answer key (lab/oracle_disasm.py).
"""
from __future__ import annotations

from . import disasm_evex

R64 = "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15".split()
R32 = "eax ecx edx ebx esp ebp esi edi r8d r9d r10d r11d r12d r13d r14d r15d".split()
R16 = "ax cx dx bx sp bp si di r8w r9w r10w r11w r12w r13w r14w r15w".split()
R8 = "al cl dl bl spl bpl sil dil r8b r9b r10b r11b r12b r13b r14b r15b".split()
R8OLD = "al cl dl bl ah ch dh bh".split()
SEG = ["es", "cs", "ss", "ds", "fs", "gs", "?", "?"]
GPR = {1: R8, 2: R16, 4: R32, 8: R64}
SIZE = {1: "BYTE PTR ", 2: "WORD PTR ", 4: "DWORD PTR ", 6: "FWORD PTR ", 8: "QWORD PTR ", 10: "TBYTE PTR ", 16: "XMMWORD PTR ",
        32: "YMMWORD PTR ", 64: "ZMMWORD PTR ", 0: ""}
CC = "o no b ae e ne be a s ns p np l ge le g".split()
PREFIX = {0x66: "data16", 0x67: "addr32", 0xF3: "repz", 0xF2: "repnz", 0x2E: "cs", 0x36: "ss", 0x3E: "ds", 0x26: "es", 0x64: "fs", 0x65: "gs", 0xF0: "lock"}
SEGMENT = {0x2E: "cs", 0x36: "ss", 0x3E: "ds", 0x26: "es", 0x64: "fs", 0x65: "gs"}


class Bad(Exception):
    pass


class Mem:
    """A memory operand: [base + index*scale + disp], its size in bytes, a segment when it matters, the address when it is fixed."""
    __slots__ = ("size", "base", "index", "scale", "disp", "seg", "target", "wide", "shown", "extra")

    def __init__(self, size, base, index, scale, disp, seg, target, wide, shown):
        self.size, self.base, self.index, self.scale, self.disp, self.seg = size, base, index, scale, disp, seg
        self.target, self.wide, self.shown, self.extra = target, wide, shown, ""

    def __str__(self):
        head = self.extra.split("|")[0] if "|" in self.extra else SIZE[self.size]
        tail = self.extra.split("|")[-1]
        seg = f"{self.seg}:" if self.seg else ""
        if self.base is None and self.index is None:
            return f"{head}{seg or 'ds:'}{self.disp & self.wide:#x}{tail}"
        inside = self.base or ""
        if self.index:
            inside += f"{'+' if inside else ''}{self.index}*{self.scale}"
        if self.shown and self.base in ("rip", "eip"):
            inside += f"+{self.disp & self.wide:#x}"
        elif self.shown:
            inside += f"-{-self.disp:#x}" if self.disp < 0 else f"+{self.disp:#x}"
        return f"{head}{seg}[{inside}]{tail}"


class Imm:
    __slots__ = ("value",)

    def __init__(self, value):
        self.value = value

    def __str__(self):
        return f"{self.value:#x}"


class Target:
    """The address a jump or call goes to."""
    __slots__ = ("value",)

    def __init__(self, value):
        self.value = value

    def __str__(self):
        return f"{self.value:#x}"


class Instruction:
    __slots__ = ("address", "size", "name", "operands", "prefix")

    def __init__(self, address, size, name, operands=(), prefix=""):
        self.address, self.size, self.name, self.operands, self.prefix = address, size, name, operands, prefix

    @property
    def text(self) -> str:
        return f"{self.prefix}{self.name}{' ' if self.operands else ''}{','.join(map(str, self.operands))}"


def _table(text: str) -> dict:
    """Lines "opcode: form | form | form | form" for no prefix, 66, F3, F2. A form is "name operands"."""
    out = {}
    for line in text.strip().splitlines():
        code, _, rest = line.partition(":")
        for pp, form in enumerate(rest.split("|")):
            form = form.split()
            if form:
                out[(int(code, 16), pp)] = (form[0], tuple(form[1].split(",")) if len(form) > 1 else ())
    return out


def _run(first: int, names: str, *forms: str) -> str:
    """Lines for neighbouring opcodes with the same operands; * stands for the name."""
    return "\n".join(f"{first + i:x}: " + " | ".join(f.replace("*", n) for f in forms) for i, n in enumerate(names.split()) if n != "-") + "\n"


# Operands: E/G general (b w d v y), M memory only, V/W vector (by length) and o (16 bytes), d, q, w, b (that much memory), h (half),
# H the extra source of AVX (left out in the old form), h the same but only between registers, P/Q/N MMX, U vector register only.
ONE = {}
for _i, _n in enumerate("add or adc sbb and sub xor cmp".split()):
    for _k, _f in enumerate(("Eb,Gb", "Ev,Gv", "Gb,Eb", "Gv,Ev", "AL,Ib", "rAX,Iz")):
        ONE[_i * 8 + _k] = (_n, tuple(_f.split(",")))
for _i in range(8):
    ONE[0x50 + _i], ONE[0x58 + _i] = ("push", ("Zs",)), ("pop", ("Zs",))
    ONE[0x90 + _i], ONE[0xB0 + _i], ONE[0xB8 + _i] = ("xchg", ("Zv", "rAX")), ("mov", ("Zb", "Ib")), ("mov", ("Zv", "Iv"))
for _i, _c in enumerate(CC):
    ONE[0x70 + _i] = ("j" + _c, ("Jb",))
ONE.update({k: (v.split()[0], tuple(v.split()[1].split(",")) if " " in v else ()) for k, v in {
    0x63: "movsxd Gv,Ed", 0x68: "push Is", 0x69: "imul Gv,Ev,Iz", 0x6A: "push bs", 0x6B: "imul Gv,Ev,sb", 0x84: "test Eb,Gb", 0x85: "test Ev,Gv",
    0x86: "xchg Eb,Gb", 0x87: "xchg Ev,Gv", 0x88: "mov Eb,Gb", 0x89: "mov Ev,Gv", 0x8A: "mov Gb,Eb", 0x8B: "mov Gv,Ev", 0x8C: "mov Es,Sw",
    0x8D: "lea Gv,M", 0x8E: "mov Sw,Et", 0x9B: "fwait", 0x9E: "sahf", 0x9F: "lahf", 0xA8: "test AL,Ib", 0xA9: "test rAX,Iz", 0xC2: "ret Iw",
    0xC3: "ret", 0xC8: "enter Iw,Ib", 0xC9: "leave", 0xCA: "retf Iw", 0xCB: "retf", 0xCC: "int3", 0xCD: "int Ib", 0xE4: "in AL,Ib", 0xE5: "in eAX,Ib",
    0xE6: "out Ib,AL", 0xE7: "out Ib,eAX", 0xE8: "call Jz", 0xE9: "jmp Jz", 0xEB: "jmp Jb", 0xEC: "in AL,DX", 0xED: "in eAX,DX", 0xEE: "out DX,AL",
    0xEF: "out DX,eAX", 0xF1: "int1", 0xF4: "hlt", 0xF5: "cmc", 0xF8: "clc", 0xF9: "stc", 0xFA: "cli", 0xFB: "sti", 0xFC: "cld", 0xFD: "std"}.items()})
OLD = {0x06: "push es", 0x07: "pop es", 0x0E: "push cs", 0x16: "push ss", 0x17: "pop ss", 0x1E: "push ds", 0x1F: "pop ds", 0x27: "daa", 0x2F: "das",
       0x37: "aaa", 0x3F: "aas", 0xCE: "into"}
GROUP = {1: "add or adc sbb and sub xor cmp".split(), 2: "rol ror rcl rcr shl shr shl sar".split(), 3: "test test not neg mul imul div idiv".split()}

PS = "* V,H,W | * V,H,W"
TWO = _table("""
10: movups V,W | movupd V,W | movss Vo,h,Wd | movsd Vo,h,Wq
11: movups W,V | movupd W,V | movss Wd,h,Vo | movsd Wq,h,Vo
12: movlps Vo,H,Mq | movlpd Vo,H,Mq | movsldup V,W | movddup V,We
13: movlps Mq,Vo | movlpd Mq,Vo
14: unpcklps V,H,W | unpcklpd V,H,W
15: unpckhps V,H,W | unpckhpd V,H,W
16: movhps Vo,H,Mq | movhpd Vo,H,Mq | movshdup V,W
17: movhps Mq,Vo | movhpd Mq,Vo
28: movaps V,W | movapd V,W
29: movaps W,V | movapd W,V
2a: cvtpi2ps Vo,Q | cvtpi2pd Vo,Q | cvtsi2ss Vo,H,Ey | cvtsi2sd Vo,H,Ey
2b: movntps Mx,V | movntpd Mx,V | movntss Md,Vo | movntsd Mq,Vo
2c: cvttps2pi P,Wq | cvttpd2pi P,Wo | cvttss2si Gy,Wd | cvttsd2si Gy,Wq
2d: cvtps2pi P,Wq | cvtpd2pi P,Wo | cvtss2si Gy,Wd | cvtsd2si Gy,Wq
2e: ucomiss Vo,Wd | ucomisd Vo,Wq
2f: comiss Vo,Wd | comisd Vo,Wq
50: movmskps Gd,U | movmskpd Gd,U
51: sqrtps V,W | sqrtpd V,W | sqrtss Vo,H,Wd | sqrtsd Vo,H,Wq
52: rsqrtps V,W | | rsqrtss Vo,H,Wd
53: rcpps V,W | | rcpss Vo,H,Wd
54: andps V,H,W | andpd V,H,W
55: andnps V,H,W | andnpd V,H,W
56: orps V,H,W | orpd V,H,W
57: xorps V,H,W | xorpd V,H,W
5a: cvtps2pd V,Wh | cvtpd2ps Vo,W | cvtss2sd Vo,H,Wd | cvtsd2ss Vo,H,Wq
5b: cvtdq2ps V,W | cvtps2dq V,W | cvttps2dq V,W
6c: | punpcklqdq V,H,W
6d: | punpckhqdq V,H,W
6e: movd P,Ey | movd Vo,Ey
6f: movq P,Q | movdqa V,W | movdqu V,W
70: pshufw P,Q,Ib | pshufd V,W,Ib | pshufhw V,W,Ib | pshuflw V,W,Ib
7c: | haddpd V,H,W | | haddps V,H,W
7d: | hsubpd V,H,W | | hsubps V,H,W
7e: movd Ey,P | movd Ey,Vo | movq Vo,Wq
7f: movq Q,P | movdqa W,V | movdqu W,V
c2: cmpps V,H,W,Ib | cmppd V,H,W,Ib | cmpss Vo,H,Wd,Ib | cmpsd Vo,H,Wq,Ib
c4: pinsrw P,Rw,Ib | pinsrw Vo,H,Rw,Ib
c5: pextrw Gd,N,Ib | pextrw Gd,Uo,Ib
c6: shufps V,H,W,Ib | shufpd V,H,W,Ib
d0: | addsubpd V,H,W | | addsubps V,H,W
d6: | movq Wq,Vo | movq2dq Vo,N | movdq2q P,Uo
d7: pmovmskb Gd,N | pmovmskb Gd,U
e6: | cvttpd2dq Vo,W | cvtdq2pd V,Wh | cvtpd2dq Vo,W
e7: movntq Mq,P | movntdq Mx,V
f0: | | | lddqu V,Mx
f7: maskmovq P,N | maskmovdqu Vo,Uo
""" + _run(0x58, "add mul - - sub min div max", "*ps V,H,W", "*pd V,H,W", "*ss Vo,H,Wd", "*sd Vo,H,Wq")
    + _run(0x60, "punpcklbw punpcklwd punpckldq", "* P,Qd", "* V,H,W")
    + _run(0x63, "packsswb pcmpgtb pcmpgtw pcmpgtd packuswb punpckhbw punpckhwd punpckhdq packssdw", "* P,Q", "* V,H,W")
    + _run(0x74, "pcmpeqb pcmpeqw pcmpeqd", "* P,Q", "* V,H,W")
    + _run(0xD1, "psrlw psrld psrlq", "* P,Q", "* V,H,Wo") + _run(0xD4, "paddq pmullw", "* P,Q", "* V,H,W")
    + _run(0xD8, "psubusb psubusw pminub pand paddusb paddusw pmaxub pandn pavgb", "* P,Q", "* V,H,W")
    + _run(0xE1, "psraw psrad", "* P,Q", "* V,H,Wo") + _run(0xE3, "pavgw pmulhuw pmulhw", "* P,Q", "* V,H,W")
    + _run(0xE8, "psubsb psubsw pminsw por paddsb paddsw pmaxsw pxor", "* P,Q", "* V,H,W")
    + _run(0xF1, "psllw pslld psllq", "* P,Q", "* V,H,Wo") + _run(0xF4, "pmuludq pmaddwd psadbw", "* P,Q", "* V,H,W")
    + _run(0xF8, "psubb psubw psubd psubq paddb paddw paddd", "* P,Q", "* V,H,W"))

FMA = "\n".join(f"{base + i:x}: | {n} {'V,H,W' if n[-2] == 'p' else 'Vo,H,We'}" for base, order in ((0x96, 132), (0xA6, 213), (0xB6, 231)) for i, n in enumerate(
    f"vfmaddsub{order}p vfmsubadd{order}p vfmadd{order}p vfmadd{order}s vfmsub{order}p vfmsub{order}s vfnmadd{order}p vfnmadd{order}s vfnmsub{order}p vfnmsub{order}s"
    .replace("p ", "pw ").replace("s ", "sw ").split() if False else
    [f"vfmaddsub{order}pF", f"vfmsubadd{order}pF", f"vfmadd{order}pF", f"vfmadd{order}sF", f"vfmsub{order}pF", f"vfmsub{order}sF",
     f"vfnmadd{order}pF", f"vfnmadd{order}sF", f"vfnmsub{order}pF", f"vfnmsub{order}sF"]))
MAP38 = _table(_run(0x00, "pshufb phaddw phaddd phaddsw pmaddubsw phsubw phsubd phsubsw psignb psignw psignd pmulhrsw", "* P,Q", "* V,H,W")
               + _run(0x1C, "pabsb pabsw pabsd", "* P,Q", "* V,W")
               + _run(0x20, "pmovsxbw pmovsxbd pmovsxbq pmovsxwd pmovsxwq pmovsxdq", "| * V,W*").replace("W*", "W?")
               + _run(0x30, "pmovzxbw pmovzxbd pmovzxbq pmovzxwd pmovzxwq pmovzxdq", "| * V,W*").replace("W*", "W?")
               + _run(0x37, "pcmpgtq pminsb pminsd pminuw pminud pmaxsb pmaxsd pmaxuw pmaxud pmulld", "| * V,H,W")
               + _run(0xDC, "aesenc aesenclast aesdec aesdeclast", "| * V,H,W") + """
10: | pblendvb Vo,Wo,X0
14: | blendvps Vo,Wo,X0
15: | blendvpd Vo,Wo,X0
17: | ptest V,W
28: | pmuldq V,H,W
29: | pcmpeqq V,H,W
2a: | movntdqa V,Mx
2b: | packusdw V,H,W
41: | phminposuw Vo,Wo
80: | invept Gs,Mi
81: | invvpid Gs,Mi
82: | invpcid Gs,M
c8: sha1nexte Vo,Wo
c9: sha1msg1 Vo,Wo
ca: sha1msg2 Vo,Wo
cb: sha256rnds2 Vo,Wo,X0
cc: sha256msg1 Vo,Wo
cd: sha256msg2 Vo,Wo
cf: | gf2p8mulb V,H,W
db: | aesimc Vo,Wo
f0: movbe Gv,Mv | movbe Gv,Mv | | crc32 Gy,Eb
f1: movbe Mv,Gv | movbe Mv,Gv | | crc32 Gy,Ev
f6: wrssd M,Gy | adcx Gy,Ey | adox Gy,Ey
f5: | wrussd M,Gy
f9: movdiri My,Gy
""")
for _k, _w in enumerate("h f 8 h f h".split()):              # pmovsx/pmovzx read a half, a fourth or an eighth
    for _b in (0x20, 0x30):
        MAP38[(_b + _k, 1)] = (MAP38[(_b + _k, 1)][0], ("V", "W" + _w))
VEX38 = _table(FMA + """
0c: | vpermilps V,H,W
0d: | vpermilpd V,H,W
0e: | vtestps V,W
0f: | vtestpd V,W
13: | vcvtph2ps V,Wh
16: | vpermps V,H,W
18: | vbroadcastss V,Wd
19: | vbroadcastsd V,Wq
1a: | vbroadcastf128 V,Mo
2c: | vmaskmovps V,H,Mx
2d: | vmaskmovpd V,H,Mx
2e: | vmaskmovps Mx,H,V
2f: | vmaskmovpd Mx,H,V
36: | vpermd V,H,W
45: | vpsrlvI V,H,W
46: | vpsravd V,H,W
47: | vpsllvI V,H,W
50: | vpdpbusd V,H,W
51: | vpdpbusds V,H,W
52: | vpdpwssd V,H,W
53: | vpdpwssds V,H,W
58: | vpbroadcastd V,Wd
59: | vpbroadcastq V,Wq
5a: | vbroadcasti128 V,Mo
78: | vpbroadcastb V,Wb
79: | vpbroadcastw V,Ww
8c: | vpmaskmovI V,H,Mx
8e: | vpmaskmovI Mx,H,V
b4: | vpmadd52luY V,H,W
b5: | vpmadd52huY V,H,W
90: | vpgatherdI Vg,Xd,Hg
91: | vpgatherqI Vg,Xq,Hg
92: | vgatherdpF Vg,Xd,Hg
93: | vgatherqpF Vg,Xq,Hg
f2: andn Gy,By,Ey
f5: bzhi Gy,Ey,By | | pext Gy,By,Ey | pdep Gy,By,Ey
f6: | | | mulx Gy,By,Ey
f7: bextr Gy,Ey,By | shlx Gy,Ey,By | sarx Gy,Ey,By | shrx Gy,Ey,By
""")
FMA4 = {base + i: f"v{name}{kind}" for base, name, kinds in ((0x5C, "fmaddsub", "ps pd"), (0x5E, "fmsubadd", "ps pd"), (0x68, "fmadd", "ps pd ss sd"),
        (0x6C, "fmsub", "ps pd ss sd"), (0x78, "fnmadd", "ps pd ss sd"), (0x7C, "fnmsub", "ps pd ss sd")) for i, kind in enumerate(kinds.split())}
MAP3A = _table("""
08: | roundps V,W,Ib
09: | roundpd V,W,Ib
0a: | roundss Vo,H,Wd,Ib
0b: | roundsd Vo,H,Wq,Ib
0c: | blendps V,H,W,Ib
0d: | blendpd V,H,W,Ib
0e: | pblendw V,H,W,Ib
0f: palignr P,Q,Ib | palignr V,H,W,Ib
14: | pextrb Rb,Vo,Ib
15: | pextrw Rw,Vo,Ib
16: | pextrd Ey,Vo,Ib
17: | extractps Rd,Vo,Ib
20: | pinsrb Vo,H,Rb,Ib
21: | insertps Vo,H,Wd,Ib
22: | pinsrd Vo,H,Ey,Ib
40: | dpps V,H,W,Ib
41: | dppd Vo,H,Wo,Ib
42: | mpsadbw V,H,W,Ib
44: | pclmulqdq V,H,W,Ib
60: | pcmpestrm Vo,Wo,Ib
61: | pcmpestri Vo,Wo,Ib
62: | pcmpistrm Vo,Wo,Ib
63: | pcmpistri Vo,Wo,Ib
cc: sha1rnds4 Vo,Wo,Ib
ce: | gf2p8affineqb V,H,W,Ib
cf: | gf2p8affineinvqb V,H,W,Ib
df: | aeskeygenassist Vo,Wo,Ib
""")
VEX3A = _table("""
00: | vpermq V,W,Ib
01: | vpermpd V,W,Ib
02: | vpblendd V,H,W,Ib
04: | vpermilps V,W,Ib
05: | vpermilpd V,W,Ib
06: | vperm2f128 V,H,W,Ib
18: | vinsertf128 V,H,Wo,Ib
19: | vextractf128 Wo,V,Ib
1d: | vcvtps2ph Wh,V,Ib
38: | vinserti128 V,H,Wo,Ib
39: | vextracti128 Wo,V,Ib
46: | vperm2i128 V,H,W,Ib
4a: | vblendvps V,H,W,L
4b: | vblendvpd V,H,W,L
4c: | vpblendvb V,H,W,L
30: | kshiftrA K,U,Ib
31: | kshiftrB K,U,Ib
32: | kshiftlA K,U,Ib
33: | kshiftlB K,U,Ib
f0: | | | rorx Gy,Ey,Ib
""")
NO_VEX = {"pblendvb", "blendvps", "blendvpd", "invept", "invvpid", "invpcid", "movbe", "crc32", "adcx", "adox", "wrssd", "wrussd", "movdiri", "movntq", "movntss", "movntsd",
          "sha1nexte", "sha1msg1", "sha1msg2", "sha256rnds2", "sha256msg1", "sha256msg2", "sha1rnds4", "movq2dq", "movdq2q", "maskmovq"}
CMP = "eq lt le unord neq nlt nle ord eq_uq nge ngt false neq_oq ge gt true eq_os lt_oq le_oq unord_s neq_us nlt_uq nle_uq ord_s eq_us nge_uq ngt_uq " \
      "false_os neq_os ge_oq gt_oq true_us".split()
CLMUL = {0: "pclmullqlqdq", 1: "pclmulhqlqdq", 0x10: "pclmullqhqdq", 0x11: "pclmulhqhqdq"}
FPU = "fadd fmul fcom fcomp fsub fsubr fdiv fdivr".split()
FPU_MEM = {0xD9: [("fld", 4), None, ("fst", 4), ("fstp", 4), ("fldenv", 0), ("fldcw", 2), ("fnstenv", 0), ("fnstcw", 2)],
           0xDB: [("fild", 4), ("fisttp", 4), ("fist", 4), ("fistp", 4), None, ("fld", 10), None, ("fstp", 10)],
           0xDD: [("fld", 8), ("fisttp", 8), ("fst", 8), ("fstp", 8), ("frstor", 0), None, ("fnsave", 0), ("fnstsw", 2)],
           0xDF: [("fild", 2), ("fisttp", 2), ("fist", 2), ("fistp", 2), ("fbld", 10), ("fild", 8), ("fbstp", 10), ("fistp", 8)]}
FPU_D9 = dict(zip(range(0xE0, 0x100), "fchs fabs - - ftst fxam - - fld1 fldl2t fldl2e fldpi fldlg2 fldln2 fldz - f2xm1 fyl2x fptan fpatan fxtract fprem1 "
                                      "fdecstp fincstp fprem fyl2xp1 fsqrt fsincos frndint fscale fsin fcos".split()))
SYSTEM = {0xC0: "enclv", 0xC1: "vmcall", 0xC2: "vmlaunch", 0xC3: "vmresume", 0xC4: "vmxoff", 0xC8: "monitor", 0xC9: "mwait", 0xCA: "clac", 0xCB: "stac", 0xCF: "encls",
          0xD0: "xgetbv", 0xD1: "xsetbv", 0xD4: "vmfunc", 0xD5: "xend", 0xD6: "xtest", 0xD7: "enclu", 0xD8: "vmrun", 0xD9: "vmmcall", 0xDA: "vmload",
          0xDB: "vmsave", 0xDC: "stgi", 0xDD: "clgi", 0xDE: "skinit", 0xDF: "invlpga", 0xEE: "rdpkru", 0xEF: "wrpkru", 0xF8: "swapgs", 0xF9: "rdtscp",
          0xFA: "monitorx", 0xFB: "mwaitx", 0xFC: "clzero", 0xFD: "rdpru"}
STRING = {0x6C: "ins", 0x6E: "outs", 0xA4: "movs", 0xA6: "cmps", 0xAA: "stos", 0xAC: "lods", 0xAE: "scas"}


# AMD only: XOP (a prefix 8F that looks like the long AVX form) and 3DNow! (the last byte says which instruction it is)
XOP8 = {0x85: "ssww", 0x86: "sswd", 0x87: "ssdql", 0x8E: "ssdd", 0x8F: "ssdqh", 0x95: "sww", 0x96: "swd", 0x97: "sdql", 0x9E: "sdd", 0x9F: "sdqh"}
XOP8 = {**{k: "vpmac" + v for k, v in XOP8.items()}, 0xA6: "vpmadcsswd", 0xB6: "vpmadcswd"}
XOP9 = dict(zip((0xC1, 0xC2, 0xC3, 0xC6, 0xC7, 0xCB, 0xD1, 0xD2, 0xD3, 0xD6, 0xD7, 0xDB, 0xE1, 0xE2, 0xE3), (
    "vphadd" + x for x in "bw bd bq wd wq dq ubw ubd ubq uwd uwq udq".split()))) | {0xE1: "vphsubbw", 0xE2: "vphsubwd", 0xE3: "vphsubdq"}
TBM = {(1, i + 1): n for i, n in enumerate("blcfill blsfill blcs tzmsk blcic blsic t1mskc".split())} | {(2, 1): "blcmsk", (2, 6): "blci"}
NOW = {0x0C: "pi2fw", 0x0D: "pi2fd", 0x1C: "pf2iw", 0x1D: "pf2id", 0x8A: "pfnacc", 0x8E: "pfpnacc", 0x90: "pfcmpge",
       0x94: "pfmin", 0x96: "pfrcp", 0x97: "pfrsqrt", 0x9A: "pfsub", 0x9E: "pfadd", 0xA0: "pfcmpgt", 0xA4: "pfmax", 0xA6: "pfrcpit1", 0xA7: "pfrsqit1",
       0xAA: "pfsubr", 0xAE: "pfacc", 0xB0: "pfcmpeq", 0xB4: "pfmul", 0xB6: "pfrcpit2", 0xB7: "pmulhrw", 0xBB: "pswapd", 0xBF: "pavgusb"}


class _Reader:
    def __init__(self, data, at: int, address: int, bits: int):
        self.d, self.start, self.p, self.address, self.bits = data, at, at, address, bits
        self.prefixes, self.unused, self.rex, self.rep, self.op16, self.a32, self.seg = [], [], 0, 0, False, False, None
        self.vex = None                          # (length in bytes, vvvv, W, pp) for AVX forms
        self.mod = None
        self.opcode = 0
        self.rex_used = 0

    def u8(self) -> int:
        if self.p - self.start >= 15 or self.p >= len(self.d):
            raise Bad
        self.p += 1
        return self.d[self.p - 1]

    def number(self, size: int, signed: bool = True) -> int:
        if self.p + size - self.start > 15 or self.p + size > len(self.d):
            raise Bad
        self.p += size
        return int.from_bytes(self.d[self.p - size:self.p], "little", signed=signed)

    # --- sizes ---
    def use66(self):
        if 0x66 in self.unused:
            self.unused.reverse()
            self.unused.remove(0x66)             # the last one counts
            self.unused.reverse()

    def wide(self) -> bool:
        self.rex_used |= 8
        return bool(self.rex & 8) and self.bits == 64

    def v(self) -> int:
        if self.wide():
            return 8
        if self.op16:
            self.use66()
            return 2
        return 4

    def stack_size(self) -> int:
        if self.rex & 8:
            self.rex_used |= 8
            return 8
        if self.op16:
            self.use66()
            return 2
        return self.bits // 8

    def gpr(self, number: int, size: int) -> str:
        if size == 1 and number < 8:
            if self.rex or self.vex:
                self.rex_used |= 0x40
                return R8[number]
            return R8OLD[number]
        return GPR[size][number]

    # --- mod r/m ---
    def modrm(self):
        if self.mod is None:
            b = self.u8()
            self.rex_used |= 5
            self.mod, self.reg, self.rm = b >> 6, (b >> 3 & 7) | (self.rex & 4) << 1, (b & 7) | (self.rex & 1) << 3
            self.memory = self.address_part() if self.mod != 3 else None

    def address_part(self) -> Mem:
        if self.bits == 32 and self.a32:
            return self.old_address()
        names = R32 if self.bits == 32 or self.a32 else R64
        if self.a32 and 0x67 in self.unused:
            self.unused.remove(0x67)
        base = index = None
        scale, disp, shown, rip = 1, 0, False, False
        if self.rm & 7 == 4:
            sib = self.u8()
            self.rex_used |= 2
            scale, number, low = 1 << (sib >> 6), (sib >> 3 & 7) | (self.rex & 2) << 2, sib & 7
            self.sib_index = number
            if number != 4:
                index = names[number]
            if low == 5 and self.mod == 0:
                disp, shown = self.number(4), True
                if index is None and sib >> 6 == 0 and self.bits == 64:
                    pass
                elif index is None:
                    index = "riz" if names is R64 else "eiz"
                if index is None and names is R32 and self.bits == 64:
                    index = "eiz"
            else:
                base = names[low | (self.rex & 1) << 3]
                if index is None and (low != 4 or sib >> 6):
                    index = "riz" if names is R64 else "eiz"
        elif self.mod == 0 and self.rm & 7 == 5:
            disp, shown = self.number(4), True
            if self.bits == 64:
                base, rip = "eip" if self.a32 else "rip", True
        else:
            base = names[self.rm]
        if self.mod == 1:
            disp, shown = self.number(1), True
        elif self.mod == 2:
            disp, shown = self.number(4), True
        return Mem(0, base, index, scale, disp, self.segment(), "rip" if rip else None, (1 << (32 if names is R32 else 64)) - 1, shown)

    def old_address(self) -> Mem:
        """32-bit programs can use the address form of 16-bit code (prefix 67)."""
        self.unused.remove(0x67)
        pair = [("bx", "si"), ("bx", "di"), ("bp", "si"), ("bp", "di"), ("si", None), ("di", None), ("bp", None), ("bx", None)][self.rm]
        disp, shown = 0, False
        if self.mod == 0 and self.rm == 6:
            pair, disp, shown = (None, None), self.number(2), True
        elif self.mod:
            disp, shown = self.number(self.mod), True
        m = Mem(0, pair[0] + "+" + pair[1] if pair[1] else pair[0], None, 1, disp, self.segment(), None, 0xFFFF, shown)
        return m

    def segment(self, default=None):
        if self.seg is None:
            return default
        name = SEGMENT[self.seg]
        if self.bits == 64 and name not in ("fs", "gs"):
            return default
        if self.seg in self.unused:
            self.unused.remove(self.seg)
        return name

    def mem(self, size: int) -> Mem:
        if self.memory is None:
            raise Bad
        self.memory.size = size
        return self.memory

    # --- operands ---
    def operand(self, code: str):
        kind, how = code[0], code[1:]
        if kind == "E":
            self.modrm()
            size = {"b": 1, "w": 2, "d": 4, "q": 8, "y": 0, "v": 0, "s": 0, "t": 0, "n": self.bits // 8}[how]
            if how in "st":                                   # segment register moves: memory is always 2 bytes
                if self.mod != 3:
                    return self.mem(2)
                size = self.v() if how == "s" or self.op16 or self.rex & 8 else 4
            if how == "y":
                size = 8 if self.wide() else 4
            elif how == "v":
                size = self.v()
            return self.mem(size) if self.mod != 3 else self.gpr(self.rm, size)
        if kind == "G":
            self.modrm()
            size = {"b": 1, "w": 2, "d": 4, "q": 8}.get(how) or (self.v() if how == "v" else self.bits // 8 if how == "s" else 8 if self.wide() else 4)
            return self.gpr(self.reg, size)
        if kind == "R":                                       # a 32-bit register, or that much memory
            self.modrm()
            return R32[self.rm] if self.mod == 3 else self.mem({"b": 1, "w": 2, "d": 4}[how])
        if kind == "M":
            self.modrm()
            if how == "i":
                self.mem(16).extra = "OWORD PTR |"
            size = {"": 0, "b": 1, "w": 2, "d": 4, "q": 8, "o": 16, "i": 16, "v": 0, "y": 0, "x": 0}[how]
            if how == "v":
                size = self.v()
            elif how == "y":
                size = 8 if self.wide() else 4
            elif how == "x":
                size = self.length()
            return self.mem(size)
        if kind in "VU":
            self.modrm()
            number = self.reg if kind == "V" else self.rm
            if kind == "U" and self.mod != 3:
                raise Bad
            size = 16 if how == "o" else self.length()
            if how == "g":
                size = self.gather_size
            return f"{'x' if size == 16 else 'y'}mm{number}"
        if kind == "W":
            self.modrm()
            length = self.length()
            size = {"": length, "o": 16, "b": 1, "w": 2, "d": 4, "q": 8, "h": length // 2, "f": length // 4, "8": length // 8,
                    "e": 0}[how]
            if how == "e":
                size = (8 if length == 16 else 32) if not self.scalar else 8 if self.vex[2] else 4
            if self.mod != 3:
                return self.mem(size)
            return f"{'y' if size == 32 else 'x'}mm{self.rm}"
        if kind in "Hh":
            if self.vex is None:
                return None
            if kind == "h":
                self.modrm()
                if self.mod != 3:
                    if self.vex[1]:
                        raise Bad
                    return None
            self.vvvv = True
            size = self.gather_size if how == "g" else 16 if self.small else self.length()
            return f"{'x' if size == 16 else 'y'}mm{self.vex[1]}"
        if kind == "B":
            self.vvvv = True
            return GPR[8 if self.wide() else 4][self.vex[1]]
        if kind in "PQN":
            if self.vex:
                raise Bad
            self.modrm()
            if kind == "P":
                return f"mm{self.reg & 7}"
            if self.mod == 3:
                return f"mm{self.rm & 7}"
            if kind == "N":
                raise Bad
            return self.mem(4 if how == "d" else 8)
        if kind == "I":
            if how == "b":
                return Imm(self.number(1, False))
            if how == "w":
                return Imm(self.number(2, False))
            size = self.stack_size() if how == "s" else self.v()
            value = self.number(size if how == "v" else min(size, 4))
            return Imm(value & ((1 << 8 * size) - 1))
        if code in ("sb", "bs"):
            size = self.v() if code == "sb" else self.stack_size()
            return Imm(self.number(1) & ((1 << 8 * size) - 1))
        if kind == "J":
            size = 1 if how == "b" else 2 if self.op16 and self.bits == 32 else 4
            if size == 2:
                self.use66()
            value = self.number(size)
            return Target((self.address + self.p - self.start + value) & (0xFFFF if size == 2 else (1 << self.bits) - 1))
        if kind == "Z":
            self.rex_used |= 1
            number = (self.opcode & 7) | (self.rex & 1) << 3
            return self.gpr(number, 1 if how == "b" else self.v() if how == "v" else self.stack_size())
        if kind == "S":
            self.modrm()
            if self.reg & 7 > 5:
                return "?"
            return SEG[self.reg & 7]
        if code == "AL":
            return "al"
        if code == "rAX":
            return GPR[self.v()][0]
        if code == "eAX":
            return "ax" if self.op16 and not self.rex & 8 and not self.use66() else "eax"
        if code == "CL":
            return "cl"
        if code == "DX":
            return "dx"
        if code == "X0":
            return "xmm0"
        if code == "L":
            return f"{'x' if self.length() == 16 else 'y'}mm{self.u8() >> 4}"
        if kind == "X":                                       # gather: the index is a vector register
            self.modrm()
            return self.gather(how)
        raise Bad

    def gather(self, how: str):
        m = self.mem(8 if self.vex[2] else 4)
        if self.rm & 7 != 4:
            raise Bad
        narrow = how == "q" and not self.vex[2]               # 64-bit places, 32-bit values
        size = 32 if self.vex[0] == 32 and not (how == "d" and self.vex[2]) else 16
        m.index = f"{'y' if size == 32 else 'x'}mm{self.sib_index}"
        self.gather_size = 16 if narrow else self.vex[0]
        return m

    def length(self) -> int:
        return self.vex[0] if self.vex else 16

    # --- whole instruction ---
    def read(self) -> Instruction:
        while True:
            b = self.u8()
            if b not in PREFIX:
                break
            self.prefixes.append(b)
            self.unused.append(b)
            if b in SEGMENT:
                self.seg = b
        self.op16, self.a32 = 0x66 in self.prefixes, 0x67 in self.prefixes
        self.rep = next((x for x in reversed(self.prefixes) if x in (0xF2, 0xF3)), 0)
        if self.bits == 64 and 0x40 <= b < 0x50:
            self.rex, b = b, self.u8()
            if 0x40 <= b < 0x50 or b in PREFIX:
                self.p -= 1
                return self.done("rex" + ("." + "".join(n for k, n in ((8, "W"), (4, "R"), (2, "X"), (1, "B")) if self.rex & k) if self.rex & 15 else ""), [])
        self.opcode = b
        self.scalar = self.small = self.vvvv = False
        self.gather_size = 16
        if b == 0x0F:
            return self.two()
        if b in (0xC4, 0xC5, 0x62) and (self.bits == 64 or self.p < len(self.d) and self.d[self.p] >= 0xC0):
            if b == 0x62:
                return disasm_evex.read(self)
            return self.avx(b)
        return self.one(b)

    def done(self, name: str, operands: list) -> Instruction:
        operands = [o for o in operands if o is not None]
        for o in operands:
            if type(o) is Mem and o.target == "rip":
                o.target = (self.address + self.p - self.start + o.disp) & o.wide
                o.disp, o.shown = o.disp, True
        words = []
        lock = 0xF0 in self.unused
        for x in self.unused:
            if x == 0xF3 and self.rep == 0xF3 and name.split()[0] in ("ins", "outs", "movs", "stos", "lods"):
                words.append("rep")
            elif x in (0xF2, 0xF3) and lock and operands and type(operands[0]) is Mem or x in (0xF2, 0xF3) and name == "xchg" and type(operands[0]) is Mem:
                words.append("xacquire" if x == 0xF2 else "xrelease")
            elif x == 0xF3 and name == "mov" and operands and type(operands[0]) is Mem and self.opcode in (0x88, 0x89, 0xC6, 0xC7):
                words.append("xrelease")
            elif x == 0xF2 and (name in ("call", "jmp", "ret") or name[0] == "j" and self.opcode != 0xE3):
                words.append("bnd")
            elif x == 0x3E and self.opcode == 0xFF and name in ("call", "jmp"):
                words.append("notrack")
            else:
                words.append(PREFIX[x] if x != 0x67 or self.bits == 64 else "addr16")
        left = self.rex & ~self.rex_used & 15
        if self.rex and (left or self.rex == 0x40 and not self.rex_used & 0x40):
            words.append("rex" + ("." if self.rex & 15 else "") + "".join(n for k, n in ((8, "W"), (4, "R"), (2, "X"), (1, "B")) if self.rex & k))
        return Instruction(self.address, self.p - self.start, name, operands, "".join(w + " " for w in words))

    def take(self, name: str, codes) -> Instruction:
        return self.done(name, [self.operand(c) for c in codes])

    def one(self, b: int) -> Instruction:
        long_ = self.bits == 64
        if b == 0x90:
            if self.rep == 0xF3:
                self.unused.remove(0xF3)
                return self.done("pause", [])
            if not self.rex & 1:
                if self.op16 and not self.rex & 8:
                    self.use66()
                    return self.done("xchg", ["ax", "ax"])
                return self.done("nop", [])
        if not long_:
            if b in OLD:
                name, _, reg = OLD[b].partition(" ")
                return self.done(name + ("w" if self.op16 and reg and not self.use66() else ""), [reg] if reg else [])
            if 0x40 <= b < 0x50:
                return self.done("inc" if b < 0x48 else "dec", [GPR[self.v()][b & 7]])
            if b in (0x60, 0x61):
                return self.done(("pusha" if b == 0x60 else "popa") + ("w" if self.op16 and not self.use66() else ""), [])
            if b == 0x62:
                g = self.operand("Gv")
                return self.done("bound", [g, self.mem(4 if self.op16 else 8)])
            if b == 0xD6:
                return self.done("salc", [])
            if b == 0x63:
                return self.take("arpl", ("Es", "Gv"))
            if b in (0x9A, 0xEA):
                value = self.number(2 if self.op16 else 4, False)
                if self.op16:
                    self.use66()
                return self.done("call" if b == 0x9A else "jmp", [f"{self.number(2, False):#x}:{value:#x}"])
            if b in (0xC4, 0xC5):
                g = self.operand("Gv")
                return self.done("les" if b == 0xC4 else "lds", [g, self.mem(4 if self.op16 else 6)])
            if b in (0xD4, 0xD5):
                return self.take("aam" if b == 0xD4 else "aad", ("Ib",))
            if b == 0x82:
                b = 0x80
        elif b in OLD or b in (0x60, 0x61, 0x82, 0x9A, 0xEA, 0xD4, 0xD5) or b == 0x62:
            raise Bad
        if 0x80 <= b <= 0x83:
            self.modrm()
            return self.take(GROUP[1][self.reg & 7], ("Eb", "Ib") if b == 0x80 else ("Ev", "Iz") if b == 0x81 else ("Ev", "sb"))
        if b in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):
            self.modrm()
            e = self.operand("Ev" if b & 1 else "Eb")
            return self.done(GROUP[2][self.reg & 7], [e, self.operand("Ib") if b < 0xD0 else "1" if b < 0xD2 else "cl"])
        if b in (0xF6, 0xF7):
            self.modrm()
            e, which = self.operand("Ev" if b & 1 else "Eb"), self.reg & 7
            return self.done(GROUP[3][which], [e] + ([self.operand("Iz" if b & 1 else "Ib")] if which < 2 else []))
        if b == 0xFE or b == 0xFF:
            self.modrm()
            which = self.reg & 7
            if which > (1 if b == 0xFE else 6):
                raise Bad
            if which < 2:
                return self.take("inc" if which == 0 else "dec", ("Eb" if b == 0xFE else "Ev",))
            if which in (3, 5):
                size = 4 if self.op16 else 10 if self.wide() else 6
                if self.op16:
                    self.use66()
                return self.done("call" if which == 3 else "jmp", [self.mem(size)])
            size = self.stack_size() if which == 6 or not long_ else 8
            return self.done({2: "call", 4: "jmp", 6: "push"}[which], [self.mem(size) if self.mod != 3 else GPR[size][self.rm]])
        if b == 0x8F:
            if self.u8() & 31 >= 8:
                self.p -= 1
                return self.xop()
            self.p -= 1
            self.modrm()
            if self.reg & 7:
                raise Bad
            size = self.stack_size()
            return self.done("pop", [self.mem(size) if self.mod != 3 else GPR[size][self.rm]])
        if b in (0xC6, 0xC7):
            self.modrm()
            if self.reg & 7:
                if b == 0xC6 and self.mod == 3 and self.reg == 7 and self.rm == 0:
                    return self.done("xabort", [self.operand("Ib")])
                if b == 0xC7 and self.mod == 3 and self.reg == 7 and self.rm == 0:
                    return self.done("xbegin", [self.operand("Jz")])
                raise Bad
            return self.take("mov", ("Eb", "Ib") if b == 0xC6 else ("Ev", "Iz"))
        if 0xD8 <= b <= 0xDF:
            return self.fpu(b)
        if b in STRING or b - 1 in STRING:
            return self.string(b)
        if b in (0x98, 0x99):
            size = self.v()
            return self.done({2: "cbw", 4: "cwde", 8: "cdqe"}[size] if b == 0x98 else {2: "cwd", 4: "cdq", 8: "cqo"}[size], [])
        if b in (0x9C, 0x9D):
            return self.done(("pushf" if b == 0x9C else "popf") + ("w" if self.op16 and not self.rex & 8 and not self.use66() else ""), [])
        if 0xA0 <= b <= 0xA3:
            size = self.v() if b & 1 else 1
            width = 4 if not long_ or self.a32 else 8
            if self.a32:
                self.unused.remove(0x67)
            m = Mem(0, None, None, 1, self.number(width, False), self.segment(), None, (1 << 8 * width) - 1, True)
            a = GPR[size][0] if size > 1 else "al"
            return self.done("movabs" if width == 8 else "mov", [a, m] if b < 0xA2 else [m, a])
        if 0xB8 <= b <= 0xBF and self.rex & 8:
            return self.take("movabs", ("Zv", "Iv"))
        if b == 0xCF:
            size = self.v()
            return self.done({2: "iretw", 4: "iret", 8: "iretq"}[size], [])
        if b == 0xD7:
            return self.done("xlat", [Mem(1, "rbx" if long_ else "ebx", None, 1, 0, self.segment("ds" if not long_ else None), None, 0, False)])
        if 0xE0 <= b <= 0xE3:
            name = {0xE0: "loopne", 0xE1: "loope", 0xE2: "loop", 0xE3: "jrcxz" if long_ and not self.a32 else "jecxz" if long_ or not self.a32 else "jcxz"}[b]
            if b == 0xE3 and self.a32:
                self.unused.remove(0x67)
            return self.take(name, ("Jb",))
        if b == 0x63 and not self.rex & 8:
            return self.take("movsxd", ("Gv", "Ew" if self.op16 else "Ed"))
        if b in (0xE8, 0xE9, 0xEB) and self.op16 and not long_:
            self.use66()
            name, codes = ONE[b]
            return self.take(name + ("w" if b != 0xEB else ""), codes)
        if b in (0xCA, 0xCB) and self.wide():
            return self.take("retfq", ONE[b][1])
        if b not in ONE:
            raise Bad
        name, codes = ONE[b]
        if b in (0x68, 0x6A, 0xC2, 0xC3, 0xC8, 0xC9, 0xCA, 0xCB) and self.op16 and not self.rex & 8:
            self.use66()
            name += "w"
        return self.take(name, codes)

    def string(self, b: int) -> Instruction:
        name = STRING[b & ~1]
        size = 1 if not b & 1 else self.v() if b > 0x6F else 2 if self.op16 and not self.rex & 8 and not self.use66() else 4
        names = R32 if (self.bits == 32) != self.a32 or self.bits == 32 else R64
        if self.a32:
            self.unused.remove(0x67)
            names = R32 if self.bits == 64 else R16
        to = Mem(size, names[7], None, 1, 0, "es" if self.bits == 32 else None, None, 0, False)
        source = Mem(size, names[6], None, 1, 0, None, None, 0, False)
        if name in ("outs", "movs", "cmps", "lods"):
            source.seg = self.segment("ds" if self.bits == 32 else None)
        a = GPR[size][0] if size > 1 else "al"
        return self.done(name, {"ins": [to, "dx"], "outs": ["dx", source], "movs": [to, source], "cmps": [source, to], "stos": [to, a],
                                "lods": [a, source], "scas": [a, to]}[name])

    def fpu(self, b: int) -> Instruction:
        self.modrm()
        which, i = self.reg & 7, f"st({self.rm & 7})"
        if self.mod != 3:
            if not b & 1:
                return self.done(FPU[which] if b in (0xD8, 0xDC) else "fi" + FPU[which][1:], [self.mem({0xD8: 4, 0xDA: 4, 0xDC: 8, 0xDE: 2}[b])])
            entry = FPU_MEM[b][which]
            if entry is None:
                raise Bad
            return self.done(entry[0], [self.mem(entry[1])])
        full = 0xC0 | which << 3 | self.rm & 7
        if b == 0xD8:
            return self.done(FPU[which], [i] if which in (2, 3) else ["st", i])
        if b == 0xD9:
            if which < 2:
                return self.done("fld" if which == 0 else "fxch", [i])
            if full == 0xD0:
                return self.done("fnop", [])
            if which >= 4 and FPU_D9.get(full, "-") != "-":
                return self.done(FPU_D9[full], [])
            raise Bad
        if b in (0xDA, 0xDB) and which < 4:
            return self.done("fcmov" + ("" if b == 0xDA else "n") + ("b", "e", "be", "u")[which], ["st", i])
        if b == 0xDA and full == 0xE9:
            return self.done("fucompp", [])
        if b == 0xDB and full in (0xE0, 0xE1, 0xE2, 0xE3, 0xE4):
            return self.done({0xE2: "fnclex", 0xE3: "fninit", 0xE0: "fneni(8087 only)", 0xE1: "fndisi(8087 only)", 0xE4: "fnsetpm(287 only)"}[full], [])
        if b == 0xDB and which in (5, 6):
            return self.done("fucomi" if which == 5 else "fcomi", ["st", i])
        if b == 0xDC and which not in (2, 3):
            return self.done([*FPU[:4], "fsubr", "fsub", "fdivr", "fdiv"][which], [i, "st"])
        if b == 0xDD and which in (0, 2, 3, 4, 5):
            return self.done({0: "ffree", 2: "fst", 3: "fstp", 4: "fucom", 5: "fucomp"}[which], [i])
        if b == 0xDE and (which not in (2, 3) or full == 0xD9):
            return self.done("fcompp", []) if full == 0xD9 else self.done(["faddp", "fmulp", "", "", "fsubrp", "fsubp", "fdivrp", "fdivp"][which], [i, "st"])
        if b == 0xDF and full == 0xE0:
            return self.done("fnstsw", ["ax"])
        if b == 0xDF and which in (5, 6):
            return self.done("fucomip" if which == 5 else "fcomip", ["st", i])
        if b == 0xDF and which == 0:
            return self.done("ffreep", [i])
        raise Bad

    def two(self) -> Instruction:
        b = self.opcode = self.u8()
        if b in (0x38, 0x3A):
            self.opcode = code = self.u8()
            return self.vector(MAP38 if b == 0x38 else MAP3A, code)
        if b == 0x0F:
            operands = [self.operand("P"), self.operand("Q")]
            name = NOW.get(self.u8())
            if name is None:
                raise Bad
            return self.done(name, operands)
        if b == 0x0E:
            return self.done("femms", [])
        cc = CC[b & 15]
        kind = b & 0xF0
        if kind == 0x40:
            return self.take("cmov" + cc, ("Gv", "Ev"))
        if kind == 0x80:
            return self.take("j" + cc, ("Jz",))
        if kind == 0x90:
            return self.take("set" + cc, ("Eb",))
        if 0xC8 <= b:
            if b < 0xD0:
                return self.take("bswap", ("Zv",))
            if b == 0xFF:
                return self.take("ud0", ("Gv", "Ev"))
        f3, f2 = self.rep == 0xF3, self.rep == 0xF2
        if b in (0xBC, 0xBD) and f3:
            self.unused.remove(0xF3)
            return self.take("tzcnt" if b == 0xBC else "lzcnt", ("Gv", "Ev"))
        if b == 0xB8 and f3:
            self.unused.remove(0xF3)
            return self.take("popcnt", ("Gv", "Ev"))
        if b == 0x09 and f3:
            self.unused.remove(0xF3)
            return self.done("wbnoinvd", [])
        if b in (0x07, 0x35):
            return self.done(("sysret" if b == 7 else "sysexit") + (("q" if self.wide() else "d") if self.bits == 64 or b == 7 else ""), [])
        plain = TWO_PLAIN.get(b)
        if plain:
            return self.take(plain[0], plain[1])
        if b == 0x00:
            self.modrm()
            which = self.reg & 7
            if which > 5:
                raise Bad
            return self.take("sldt str lldt ltr verr verw".split()[which], ("Es" if which < 2 else "Et",))
        if b == 0x01:
            return self.system()
        if b in (0x0D, 0x18):
            self.modrm()
            which = self.reg & 7
            if self.mod == 3:
                return self.take("nop", ("Ev",)) if b == 0x18 else self.take("nop", ("Ev",))
            if b == 0x0D:
                return self.done(("prefetch", "prefetchw", "prefetchwt1")[which] if which < 3 else "prefetch", [self.mem(1)])
            if which > 3:
                return self.take("nop", ("Ev",)) if which < 6 else self.done("prefetchit1" if which == 6 else "prefetchit0", [self.mem(1)]) \
                    if self.memory.target else self.take("nop", ("Ev",))
            return self.done(("prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2")[which], [self.mem(1)])
        if 0x19 <= b <= 0x1F:
            self.modrm()
            if b == 0x1E and f3 and self.mod == 3:
                full = 0xC0 | (self.reg & 7) << 3 | self.rm & 7
                if full in (0xFA, 0xFB):
                    self.unused.remove(0xF3)
                    return self.done("endbr64" if full == 0xFA else "endbr32", [])
                if self.reg & 7 == 1:
                    self.unused.remove(0xF3)
                    return self.done("rdsspq" if self.wide() else "rdsspd", [GPR[8 if self.rex & 8 else 4][self.rm]])
            return self.take("nop", ("Ev",))
        if 0x20 <= b <= 0x23:
            self.modrm()
            special = f"{'cr' if not b & 1 else 'db' if self.bits == 0 else 'dr'}{self.reg}"
            reg = (R64 if self.bits == 64 else R32)[self.rm]
            return self.done("mov", [reg, special] if b < 0x22 else [special, reg])
        if b in (0xA0, 0xA1, 0xA8, 0xA9):
            return self.done(("push" if not b & 1 else "pop") + ("w" if self.stack_size() == 2 else ""), ["fs" if b < 0xA8 else "gs"])
        if b in (0xB2, 0xB4, 0xB5):
            g = self.operand("Gv")
            return self.done({0xB2: "lss", 0xB4: "lfs", 0xB5: "lgs"}[b], [g, self.mem({2: 4, 4: 6, 8: 10}[self.v()])])
        if b == 0xAE:
            return self.state()
        if b == 0xBA:
            self.modrm()
            if self.reg & 7 < 4:
                raise Bad
            return self.take(("bt", "bts", "btr", "btc")[(self.reg & 7) - 4], ("Ev", "Ib"))
        if b == 0xC7:
            return self.exchange()
        if 0x71 <= b <= 0x73:
            self.modrm()
            name = {0x71: {2: "psrlw", 4: "psraw", 6: "psllw"}, 0x72: {2: "psrld", 4: "psrad", 6: "pslld"},
                    0x73: {2: "psrlq", 3: "psrldq", 6: "psllq", 7: "pslldq"}}[b].get(self.reg & 7)
            if name is None or self.mod != 3 or name.endswith("dq") and not self.op16:
                raise Bad
            if self.op16:
                self.use66()
            return self.done(name, [f"xmm{self.rm}" if self.op16 else f"mm{self.rm & 7}", self.operand("Ib")])
        if b == 0x77:
            return self.done("emms", [])
        if b in (0x12, 0x16) and not self.op16 and not self.rep:
            self.modrm()
            if self.mod == 3:
                return self.take("movhlps" if b == 0x12 else "movlhps", ("Vo", "Uo"))
        if b == 0x78 or b == 0x79:
            if self.op16 or self.rep:
                raise Bad
            return self.take("vmread" if b == 0x78 else "vmwrite", ("En", "Gs") if b == 0x78 else ("Gs", "En"))
        return self.vector(TWO, b)

    def vector(self, table: dict, b: int) -> Instruction:
        """SSE and MMX: the prefixes 66, F3 and F2 are part of the opcode."""
        pp = 2 if self.rep == 0xF3 else 3 if self.rep == 0xF2 else 1 if self.op16 else 0
        entry = table.get((b, pp))
        if entry is None and pp and (b, 0) in table and table is MAP38 and b not in (0xF0, 0xF1, 0xF6):
            entry = table.get((b, 1)) if self.op16 else None
        if entry is None:
            raise Bad
        if pp >= 2:
            self.unused.remove(self.rep)
        elif pp == 1:
            self.use66()
        name, codes = entry
        self.scalar = False
        operands = [self.operand(c) for c in codes]
        if name in ("movd", "pextrd", "pinsrd", "wrssd", "wrussd") and self.wide():
            name = name[:-1] + "q"
        if name == "pextrw" and self.mod == 3 and table is MAP3A or name == "extractps" or name == "pextrb":
            pass
        return self.pseudo(name, operands)

    def pseudo(self, name: str, operands: list) -> Instruction:
        """Some instructions have their own name for each number at the end: cmpps with 1 is cmpltps."""
        last = operands[-1]
        head, base = ("v", name[1:]) if name[0] == "v" and self.vex else ("", name)
        if type(last) is Imm:
            if base in ("cmpps", "cmppd", "cmpss", "cmpsd") and last.value < (32 if head else 8):
                return self.done(f"{head}cmp{CMP[last.value]}{base[3:]}", operands[:-1])
            if base == "pclmulqdq" and last.value in CLMUL:
                return self.done(head + CLMUL[last.value], operands[:-1])
        return self.done(name, operands)

    def system(self) -> Instruction:
        self.modrm()
        which = self.reg & 7
        if self.mod == 3:
            full = 0xC0 | which << 3 | self.rm & 7
            if full == 0xCA or full == 0xCB or which not in (4, 6):
                if self.rep == 0xF3 and full in (0xE8, 0xEA, 0xE9):
                    self.unused.remove(0xF3)
                    return self.done({0xE8: "setssbsy", 0xEA: "saveprevssp", 0xE9: "(bad)"}[full], [])
                name = SYSTEM.get(full)
                if name is None:
                    raise Bad
                a = "rax" if self.bits == 64 else "eax"
                c, d = ("rcx", "rdx") if False else ("ecx", "edx")
                args = {"monitor": [a, c, d], "mwait": ["eax", "ecx"], "monitorx": [a, "ecx", "edx"], "mwaitx": ["eax", "ecx", "ebx"], "vmrun": [a],
                        "vmload": [a], "vmsave": [a], "skinit": ["eax"], "invlpga": [a, "ecx"]}.get(name, [])
                return self.done(name, args)
            return self.take("smsw" if which == 4 else "lmsw", ("Es" if which == 4 else "Ew",))
        if which == 5:
            if self.rep == 0xF3:
                self.unused.remove(0xF3)
                return self.done("rstorssp", [self.mem(8)])
            raise Bad
        if which in (4, 6):
            return self.done("smsw" if which == 4 else "lmsw", [self.mem(2)])
        return self.done(("sgdt", "sidt", "lgdt", "lidt", "", "", "", "invlpg")[which], [self.mem(1 if which == 7 else 0)])

    def state(self) -> Instruction:
        """0F AE: saving the state of the processor, fences, cache lines."""
        self.modrm()
        which, f3 = self.reg & 7, self.rep == 0xF3
        if self.mod == 3:
            if f3 and which < 4 and self.bits == 64:
                self.unused.remove(0xF3)
                return self.done(("rdfsbase", "rdgsbase", "wrfsbase", "wrgsbase")[which], [GPR[8 if self.wide() else 4][self.rm]])
            if f3 and which == 5:
                self.unused.remove(0xF3)
                return self.done("incsspq" if self.wide() else "incsspd", [GPR[8 if self.rex & 8 else 4][self.rm]])
            if which == 6 and (f3 or self.rep == 0xF2):
                self.unused.remove(self.rep)
                return self.done("umonitor" if f3 else "umwait", [(R64 if self.bits == 64 else R32)[self.rm] if f3 else R32[self.rm]])
            if which == 6 and self.op16:
                self.use66()
                return self.done("tpause", [R32[self.rm]])
            if which < 5:
                raise Bad
            return self.done(("lfence", "mfence", "sfence")[which - 5], [])
        if self.op16 and which in (6, 7):
            self.use66()
            return self.done("clwb" if which == 6 else "clflushopt", [self.mem(1)])
        if f3 and which == 6:
            self.unused.remove(0xF3)
            return self.done("clrssbsy", [self.mem(8)])
        name, size = (("fxsave", 0), ("fxrstor", 0), ("ldmxcsr", 4), ("stmxcsr", 4), ("xsave", 0), ("xrstor", 0), ("xsaveopt", 0), ("clflush", 1))[which]
        if f3 and which == 4:
            raise Bad
        return self.done(name + ("64" if name[0] in "fx" and self.wide() else ""), [self.mem(size)])

    def exchange(self) -> Instruction:
        self.modrm()
        which = self.reg & 7
        if self.mod == 3:
            if which == 6:
                return self.take("rdrand", ("Ev",))
            if which == 7:
                if self.rep == 0xF3:
                    self.unused.remove(0xF3)
                    return self.done("rdpid", [(R64 if self.bits == 64 else R32)[self.rm]])
                return self.take("rdseed", ("Ev",))
            raise Bad
        wide = self.wide()
        if which == 1:
            return self.done("cmpxchg16b" if wide else "cmpxchg8b", [self.mem(16 if wide else 8)])
        if which in (3, 4, 5):
            return self.done({3: "xrstors", 4: "xsavec", 5: "xsaves"}[which] + ("64" if wide else ""), [self.mem(0)])
        if which == 6:
            if self.op16:
                self.use66()
            elif self.rep == 0xF3:
                self.unused.remove(0xF3)
                return self.done("vmxon", [self.mem(8)])
            return self.done("vmclear" if self.op16 else "vmptrld", [self.mem(8)])
        if which == 7:
            return self.done("vmptrst", [self.mem(8)])
        raise Bad

    def avx(self, b: int) -> Instruction:
        if self.rex or any(x in self.prefixes for x in (0x66, 0xF2, 0xF3, 0xF0)):
            raise Bad
        first = self.u8()
        number, second = 1, first
        self.rex = 0 if first & 0x80 else 4
        if b == 0xC4:
            second = self.u8()
            number = first & 31
            self.rex |= (0 if first & 0x40 else 2) | (0 if first & 0x20 else 1) | (8 if second & 0x80 else 0)
        if self.bits == 32:
            self.rex &= 8
        wide = b == 0xC4 and bool(second & 0x80)
        pp, self.rex_used = second & 3, 15
        vvvv = ~second >> 3 & (15 if self.bits == 64 else 7)
        self.vex = (32 if second & 4 else 16, vvvv, wide, pp)
        self.opcode = code = self.u8()
        if number == 1:
            return self.avx_two(code, pp, vvvv)
        if number not in (2, 3):
            raise Bad
        own, shared = (VEX38, MAP38) if number == 2 else (VEX3A, MAP3A)
        if number == 2 and code == 0xF3:
            self.modrm()
            name = {1: "blsr", 2: "blsmsk", 3: "blsi"}.get(self.reg & 7)
            if name is None or pp:
                raise Bad
            return self.take(name, ("By", "Ey"))
        if number == 3 and pp == 1 and code in FMA4:              # AMD: four operands; W says which of the last two can be memory
            name = FMA4[code]
            single = name[-2] == "s"
            if single:
                self.vex, self.small = (16, *self.vex[1:]), True
            a = [self.operand(x) for x in (("Vo", "H", "Wd" if name[-1] == "s" else "Wq", "L") if single else ("V", "H", "W", "L"))]
            return self.done(name, [a[0], a[1], a[3], a[2]] if wide else a)
        entry = own.get((code, pp))
        if entry is None:
            entry = shared.get((code, pp))
            if entry is None or entry[0] in NO_VEX:
                raise Bad
            entry = ("v" + entry[0], entry[1])
        name, codes = entry
        if name[:6] == "kshift":
            self.modrm()
            if self.mod != 3 or vvvv or self.vex[0] == 32:
                raise Bad
            return self.done(name[:-1] + ("bw" if name[-1] == "A" else "dq")[wide], [f"k{self.reg & 7}", f"k{self.rm & 7}", self.operand("Ib")])
        if name[-1] == "Y":
            if not wide:
                raise Bad
            name = "{vex} " + name[:-1] + "q"
        name = name.replace("F", "d" if wide else "s") if name[-1] == "F" else name[:-1] + ("q" if wide else "d") if name[-1] == "I" else name
        self.scalar = name[:2] == "vf" and name[-2] == "s"
        if name in ("vpextrd", "vpinsrd") and self.wide():
            name = name[:-1] + "q"
        if code in (0x50, 0x51, 0x52, 0x53) and number == 2:
            name = "{vex} " + name
        return self.avx_done(name, codes, vvvv)

    def xop(self) -> Instruction:
        if self.rex or any(x in self.prefixes for x in (0x66, 0xF2, 0xF3, 0xF0)):
            raise Bad
        first, second = self.u8(), self.u8()
        self.rex = (0 if first & 0x80 else 4) | (0 if first & 0x40 else 2) | (0 if first & 0x20 else 1) | (8 if second & 0x80 else 0)
        if self.bits == 32:
            self.rex &= 8
        wide, long_, self.rex_used = bool(second & 0x80), bool(second & 4), 15
        self.vex = 32 if long_ else 16, ~second >> 3 & (15 if self.bits == 64 else 7), wide, second & 3
        if second & 3:
            raise Bad
        part, code = first & 31, self.u8()
        self.opcode, last = code, "bwdq"[code & 3]
        if part == 8:
            if code == 0xA2 or code == 0xA3:
                if code == 0xA3 and long_:
                    raise Bad
                a = [self.operand(x) for x in ("V", "H", "W", "L")]
                return self.done("vpcmov" if code == 0xA2 else "vpperm", [a[0], a[1], a[3], a[2]] if wide else a)
            if long_ or wide:
                raise Bad
            if code in XOP8:
                return self.take(XOP8[code], ("Vo", "H", "Wo", "L"))
            if 0xC0 <= code <= 0xC3:
                return self.avx_done("vprot" + last, ("Vo", "Wo", "Ib"), self.vex[1])
            if code & 0xDC == 0xCC:
                a, sign = [self.operand(x) for x in ("Vo", "H", "Wo", "Ib")], "u" if code & 0x20 else ""
                if a[3].value < 8:
                    return self.done("vpcom" + "lt le gt ge eq neq false true".split()[a[3].value] + sign + last, a[:3])
                return self.done("vpcom" + sign + last, a)
        elif part == 9:
            if code in (1, 2):
                self.modrm()
                name = TBM.get((code, self.reg & 7))
                if name and not long_:
                    return self.take(name, ("By", "Ey"))
            elif code == 0x12:
                self.modrm()
                if self.reg & 7 < 2 and self.mod == 3 and not long_:
                    return self.avx_done("slwpcb" if self.reg & 7 else "llwpcb", ("Ey",), self.vex[1])
            elif 0x80 <= code <= 0x83 and not wide:
                if code < 0x82 or not long_:
                    return self.avx_done("vfrczp" + "sd"[code & 1] if code < 0x82 else "vfrczs" + "sd"[code & 1],
                                         ("V", "W") if code < 0x82 else ("Vo", "Wd" if code == 0x82 else "Wq"), self.vex[1])
            elif 0x90 <= code <= 0x9B and not long_:
                a = [self.operand(x) for x in ("Vo", "Wo", "H")]
                name = ("vprot", "vpshl", "vpsha")[code - 0x90 >> 2] + last
                return self.done(name, [a[0], a[2], a[1]] if wide else a)
            elif code in XOP9 and not long_ and not wide:
                return self.avx_done(XOP9[code], ("Vo", "Wo"), self.vex[1])
        elif part == 10:
            if code == 0x10:
                a = [self.operand("Gy"), self.operand("Ey"), Imm(self.number(4, False))]
                if not self.vex[1]:
                    return self.done("bextr", a)
            elif code == 0x12:
                self.modrm()
                if self.reg & 7 < 2 and not long_:
                    return self.done("lwpval" if self.reg & 7 else "lwpins", [self.operand("By"), self.operand("Ed"), Imm(self.number(4, False))])
        raise Bad

    def avx_done(self, name: str, codes, vvvv: int) -> Instruction:
        self.small = codes[0] in ("Vo", "Wd", "Wq", "Gy")
        operands = [self.operand(c) for c in codes]
        if codes[0] == "Vg":
            operands[0], operands[2] = (f"{'x' if self.gather_size == 16 else 'y'}mm{n}" for n in (self.reg, vvvv))
        elif vvvv and not self.vvvv:
            raise Bad
        return self.pseudo(name, operands)

    def avx_two(self, code: int, pp: int, vvvv: int) -> Instruction:
        if code == 0x77:
            return self.done("vzeroall" if self.vex[0] == 32 else "vzeroupper", [])
        if code == 0xAE:
            self.modrm()
            if self.reg & 7 not in (2, 3) or pp:
                raise Bad
            return self.done("vldmxcsr" if self.reg & 7 == 2 else "vstmxcsr", [self.mem(4)])
        if 0x71 <= code <= 0x73:
            self.modrm()
            name = {0x71: {2: "psrlw", 4: "psraw", 6: "psllw"}, 0x72: {2: "psrld", 4: "psrad", 6: "pslld"},
                    0x73: {2: "psrlq", 3: "psrldq", 6: "psllq", 7: "pslldq"}}[code].get(self.reg & 7)
            if name is None or self.mod != 3 or pp != 1:
                raise Bad
            return self.take("v" + name, ("H", "U", "Ib"))
        if code in (0x12, 0x16) and pp == 0:
            self.modrm()
            if self.mod == 3:
                return self.avx_done("vmovhlps" if code == 0x12 else "vmovlhps", ("Vo", "H", "Uo"), vvvv)
        mask = MASK.get(code)
        if mask:
            return self.mask(code, pp)
        entry = TWO.get((code, pp))
        if entry is None or entry[0] in NO_VEX:
            raise Bad
        name, codes = entry
        if name == "movd" and self.wide():
            name = "movq"
        return self.avx_done("v" + name, codes, vvvv)

    def mask(self, code: int, pp: int) -> Instruction:
        """The k registers of AVX-512 are handled with the short AVX form."""
        wide = self.vex[2]
        letter = {(0, False): "w", (0, True): "q", (1, False): "b", (1, True): "d"}.get((pp, wide))
        self.modrm()
        k = lambda n: f"k{n & 7}"  # noqa: E731
        if code in (0x92, 0x93):
            letter = {0: "w", 1: "b", 3: "q" if self.wide() else "d"}.get(pp)
            if letter is None or self.mod != 3:
                raise Bad
            regs = R64 if letter == "q" else R32
            return self.done("kmov" + letter, [k(self.reg), regs[self.rm]] if code == 0x92 else [regs[self.reg], k(self.rm)])
        if letter is None:
            raise Bad
        if code in (0x90, 0x91):
            m = self.mem({"b": 1, "w": 2, "d": 4, "q": 8}[letter]) if self.mod != 3 else k(self.rm)
            return self.done("kmov" + letter, [k(self.reg), m] if code == 0x90 else [m, k(self.reg)])
        if self.mod != 3:
            raise Bad
        name = MASK[code]
        if code in (0x44, 0x98, 0x99):
            return self.done(name + letter, [k(self.reg), k(self.rm)])
        if code == 0x4B:
            letter = {(1, False): "bw", (0, False): "wd", (0, True): "dq"}[(pp, wide)]
        return self.done(name + letter, [k(self.reg), k(self.vex[1]), k(self.rm)])


MASK = {0x41: "kand", 0x42: "kandn", 0x44: "knot", 0x45: "kor", 0x46: "kxnor", 0x47: "kxor", 0x4A: "kadd", 0x4B: "kunpck", 0x90: "kmov", 0x91: "kmov",
        0x92: "kmov", 0x93: "kmov", 0x98: "kortest", 0x99: "ktest"}
TWO_PLAIN = {k: (v.split()[0], tuple(v.split()[1].split(",")) if " " in v else ()) for k, v in {
    0x02: "lar Gv,Et", 0x03: "lsl Gv,Et", 0x05: "syscall", 0x06: "clts", 0x07: "sysretd", 0x08: "invd", 0x09: "wbinvd", 0x0B: "ud2", 0x30: "wrmsr",
    0x31: "rdtsc", 0x32: "rdmsr", 0x33: "rdpmc", 0x34: "sysenter", 0x35: "sysexit", 0xA2: "cpuid", 0xA3: "bt Ev,Gv", 0xA4: "shld Ev,Gv,Ib",
    0xA5: "shld Ev,Gv,CL", 0xAA: "rsm", 0xAB: "bts Ev,Gv", 0xAC: "shrd Ev,Gv,Ib", 0xAD: "shrd Ev,Gv,CL", 0xAF: "imul Gv,Ev", 0xB0: "cmpxchg Eb,Gb",
    0xB1: "cmpxchg Ev,Gv", 0xB3: "btr Ev,Gv", 0xB6: "movzx Gv,Eb", 0xB7: "movzx Gv,Ew", 0xB9: "ud1 Gv,Ev", 0xBB: "btc Ev,Gv", 0xBC: "bsf Gv,Ev",
    0xBD: "bsr Gv,Ev", 0xBE: "movsx Gv,Eb", 0xBF: "movsx Gv,Ew", 0xC0: "xadd Eb,Gb", 0xC1: "xadd Ev,Gv", 0xC3: "movnti My,Gy"}.items()}


def decode(data, at: int = 0, address: int = 0, bits: int = 64) -> Instruction:
    """The instruction at data[at:], which the program sees at address. Never raises for strange bytes."""
    try:
        return _Reader(data, at, address, bits).read()
    except (Bad, IndexError, KeyError, ValueError):
        return Instruction(address, 1, "(bad)")


def sweep(data, address: int = 0, bits: int = 64):
    """One instruction after the other from the start to the end."""
    at, end = 0, len(data)
    while at < end:
        one = decode(data, at, address + at, bits)
        yield one
        at += one.size
