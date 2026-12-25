"""AVX-512 instructions for disasm.py: the form that starts with byte 62 (re-15).

Own table, one line per instruction: opcode, prefix number (0 none, 1 66, 2 F3, 3 F2), W bit (- both), name, operands, rounding.
A capital letter at the end of a name is chosen by the W bit: I d/q, F s/d, N b/w, Z 32/64, Y 8/16.
Operands: V from reg, H the extra source, W from r/m, K mask register. After the letter: nothing the whole vector, b the same and one value can
be repeated, o 16 bytes, h half, f a fourth, 8 an eighth, s one value. r: rounding can be given, s: only {sae}.
Not covered: half precision (FP16, maps 5 and 6), AVX10.2, APX, Knights Landing only instructions; they give "(bad)".
"""
from __future__ import annotations


def _lines(text: str) -> dict:
    out = {}
    for line in filter(None, text.splitlines()):
        code, pp, w, name, operands, *more = line.split()
        for one in (0, 1) if w == "-" else (int(w),):
            out[(int(code, 16), int(pp), one)] = (name, operands.split(","), more[0] if more else "")
    return out


def _many(first: int, names: str, rest: str, w="-") -> str:
    return "".join(f"{first + i:x} 1 {w} v{n} {rest}\n" for i, n in enumerate(names.split()) if n != "-")


def _float(code: str, name: str, scalar: bool = True, extra: str = "r") -> str:
    out = f"{code} 0 0 v{name}ps V,H,Wb {extra}\n{code} 1 1 v{name}pd V,H,Wb {extra}\n"
    return out + (f"{code} 2 0 v{name}ss Vo,Ho,Ws {extra}\n{code} 3 1 v{name}sd Vo,Ho,Ws {extra}\n" if scalar else "")


ONE = _lines("""
10 0 0 vmovups V,W
10 1 1 vmovupd V,W
10 2 0 vmovss Vo,ho,Ws
10 3 1 vmovsd Vo,ho,Ws
11 0 0 vmovups W,V
11 1 1 vmovupd W,V
11 2 0 vmovss Ws,ho,Vo
11 3 1 vmovsd Ws,ho,Vo
12 0 0 vmovlps Vo,Ho,Wq
12 1 1 vmovlpd Vo,Ho,Mq
12 2 0 vmovsldup V,W
12 3 1 vmovddup V,We
13 0 0 vmovlps Mq,Vo
13 1 1 vmovlpd Mq,Vo
16 0 0 vmovhps Vo,Ho,Wq
16 1 1 vmovhpd Vo,Ho,Mq
16 2 0 vmovshdup V,W
17 0 0 vmovhps Mq,Vo
17 1 1 vmovhpd Mq,Vo
28 0 0 vmovaps V,W
28 1 1 vmovapd V,W
29 0 0 vmovaps W,V
29 1 1 vmovapd W,V
2a 2 - vcvtsi2ss Vo,Ho,Ey r
2a 3 - vcvtsi2sd Vo,Ho,Ey r
2b 0 0 vmovntps M,V
2b 1 1 vmovntpd M,V
2c 2 - vcvttss2si Gy,Wd s
2c 3 - vcvttsd2si Gy,Wq s
2d 2 - vcvtss2si Gy,Wd r
2d 3 - vcvtsd2si Gy,Wq r
2e 0 0 vucomiss Vo,Ws s
2e 1 1 vucomisd Vo,Ws s
2f 0 0 vcomiss Vo,Ws s
2f 1 1 vcomisd Vo,Ws s
51 0 0 vsqrtps V,Wb r
51 1 1 vsqrtpd V,Wb r
51 2 0 vsqrtss Vo,Ho,Ws r
51 3 1 vsqrtsd Vo,Ho,Ws r
5a 0 0 vcvtps2pd V,Whb s
5a 1 1 vcvtpd2ps Vh,Wb r
5a 2 0 vcvtss2sd Vo,Ho,Ws s
5a 3 1 vcvtsd2ss Vo,Ho,Ws r
5b 0 0 vcvtdq2ps V,Wb r
5b 0 1 vcvtqq2ps Vh,Wb r
5b 1 0 vcvtps2dq V,Wb r
5b 2 0 vcvttps2dq V,Wb s
6e 1 - vmovI Vo,Ey
7e 1 - vmovI Ey,Vo
7e 2 1 vmovq Vo,Wq
d6 1 1 vmovq Wq,Vo
6f 1 - vmovdqaZ V,W
6f 2 - vmovdquZ V,W
6f 3 - vmovdquY V,W
7f 1 - vmovdqaZ W,V
7f 2 - vmovdquZ W,V
7f 3 - vmovdquY W,V
70 1 0 vpshufd V,Wb,Ib
70 2 - vpshufhw V,W,Ib
70 3 - vpshuflw V,W,Ib
74 1 - vpcmpeqb K,H,W
75 1 - vpcmpeqw K,H,W
76 1 0 vpcmpeqd K,H,Wb
64 1 - vpcmpgtb K,H,W
65 1 - vpcmpgtw K,H,W
66 1 0 vpcmpgtd K,H,Wb
78 0 0 vcvttps2udq V,Wb s
78 0 1 vcvttpd2udq Vh,Wb s
78 1 0 vcvttps2uqq V,Whb s
78 1 1 vcvttpd2uqq V,Wb s
78 2 - vcvttss2usi Gy,Wd s
78 3 - vcvttsd2usi Gy,Wq s
79 0 0 vcvtps2udq V,Wb r
79 0 1 vcvtpd2udq Vh,Wb r
79 1 0 vcvtps2uqq V,Whb r
79 1 1 vcvtpd2uqq V,Wb r
79 2 - vcvtss2usi Gy,Wd r
79 3 - vcvtsd2usi Gy,Wq r
7a 1 0 vcvttps2qq V,Whb s
7a 1 1 vcvttpd2qq V,Wb s
7a 2 0 vcvtudq2pd V,Whb
7a 2 1 vcvtuqq2pd V,Wb r
7a 3 0 vcvtudq2ps V,Wb r
7a 3 1 vcvtuqq2ps Vh,Wb r
7b 1 0 vcvtps2qq V,Whb r
7b 1 1 vcvtpd2qq V,Wb r
7b 2 - vcvtusi2ss Vo,Ho,Ey r
7b 3 - vcvtusi2sd Vo,Ho,Ey r
c2 0 0 vcmpps K,H,Wb,Ib s
c2 1 1 vcmppd K,H,Wb,Ib s
c2 2 0 vcmpss K,Ho,Ws,Ib s
c2 3 1 vcmpsd K,Ho,Ws,Ib s
c4 1 - vpinsrw Vo,Ho,Rw,Ib
c5 1 - vpextrw Gd,Uo,Ib
c6 0 0 vshufps V,H,Wb,Ib
c6 1 1 vshufpd V,H,Wb,Ib
e6 1 1 vcvttpd2dq Vh,Wb s
e6 2 0 vcvtdq2pd V,Whb
e6 2 1 vcvtqq2pd V,Wb r
e6 3 1 vcvtpd2dq Vh,Wb r
e7 1 0 vmovntdq M,V
d1 1 - vpsrlw V,H,Wo
d2 1 0 vpsrld V,H,Wo
d3 1 1 vpsrlq V,H,Wo
e1 1 - vpsraw V,H,Wo
e2 1 - vpsraI V,H,Wo
f1 1 - vpsllw V,H,Wo
f2 1 0 vpslld V,H,Wo
f3 1 1 vpsllq V,H,Wo
62 1 0 vpunpckldq V,H,Wb
6a 1 0 vpunpckhdq V,H,Wb
6b 1 0 vpackssdw V,H,Wb
6c 1 1 vpunpcklqdq V,H,Wb
6d 1 1 vpunpckhqdq V,H,Wb
d4 1 1 vpaddq V,H,Wb
db 1 - vpandI V,H,Wb
df 1 - vpandnI V,H,Wb
eb 1 - vporI V,H,Wb
ef 1 - vpxorI V,H,Wb
f4 1 1 vpmuludq V,H,Wb
fa 1 0 vpsubd V,H,Wb
fb 1 1 vpsubq V,H,Wb
fe 1 0 vpaddd V,H,Wb
14 0 0 vunpcklps V,H,Wb
14 1 1 vunpcklpd V,H,Wb
15 0 0 vunpckhps V,H,Wb
15 1 1 vunpckhpd V,H,Wb
54 0 0 vandps V,H,Wb
54 1 1 vandpd V,H,Wb
55 0 0 vandnps V,H,Wb
55 1 1 vandnpd V,H,Wb
56 0 0 vorps V,H,Wb
56 1 1 vorpd V,H,Wb
57 0 0 vxorps V,H,Wb
57 1 1 vxorpd V,H,Wb
""" + _float("58", "add") + _float("59", "mul") + _float("5c", "sub") + _float("5d", "min", extra="s") + _float("5e", "div") + _float("5f", "max", extra="s")
             + _many(0x60, "punpcklbw punpcklwd", "V,H,W") + _many(0x63, "packsswb", "V,H,W") + _many(0x67, "packuswb punpckhbw punpckhwd", "V,H,W")
             + _many(0xD5, "pmullw - - psubusb psubusw pminub - paddusb paddusw pmaxub - pavgb", "V,H,W") + _many(0xE3, "pavgw pmulhuw pmulhw", "V,H,W")
             + _many(0xE8, "psubsb psubsw pminsw - paddsb paddsw pmaxsw", "V,H,W") + _many(0xF5, "pmaddwd psadbw - psubb psubw", "V,H,W")
             + _many(0xFC, "paddb paddw", "V,H,W"))

_FMA = ""
for _base, _order in ((0x90, 132), (0xA0, 213), (0xB0, 231)):
    for _i, _n in enumerate(("fmaddsub", "fmsubadd", "fmadd", "fmadd", "fmsub", "fmsub", "fnmadd", "fnmadd", "fnmsub", "fnmsub")):
        _s = _i >= 3 and _i % 2
        _FMA += f"{_base + 6 + _i:x} 1 - v{_n}{_order}{'s' if _s else 'p'}F {'Vo,Ho,Ws' if _s else 'V,H,Wb'} r\n"
TWO = _lines(_FMA + """
00 1 - vpshufb V,H,W
04 1 - vpmaddubsw V,H,W
0b 1 - vpmulhrsw V,H,W
0c 1 0 vpermilps V,H,Wb
0d 1 1 vpermilpd V,H,Wb
10 1 1 vpsrlvw V,H,W
11 1 1 vpsravw V,H,W
12 1 1 vpsllvw V,H,W
13 1 0 vcvtph2ps V,Wh s
14 1 - vprorvI V,H,Wb
15 1 - vprolvI V,H,Wb
16 1 - vpermpF V,H,Wb
18 1 0 vbroadcastss V,Wd
19 1 0 vbroadcastf32x2 V,Wq
19 1 1 vbroadcastsd V,Wq
1a 1 0 vbroadcastf32x4 V,Mo
1a 1 1 vbroadcastf64x2 V,Mo
1b 1 0 vbroadcastf32x8 V,My
1b 1 1 vbroadcastf64x4 V,My
1c 1 - vpabsb V,W
1d 1 - vpabsw V,W
1e 1 0 vpabsd V,Wb
1f 1 1 vpabsq V,Wb
20 1 - vpmovsxbw V,Wh
21 1 - vpmovsxbd V,Wf
22 1 - vpmovsxbq V,W8
23 1 - vpmovsxwd V,Wh
24 1 - vpmovsxwq V,Wf
25 1 0 vpmovsxdq V,Wh
30 1 - vpmovzxbw V,Wh
31 1 - vpmovzxbd V,Wf
32 1 - vpmovzxbq V,W8
33 1 - vpmovzxwd V,Wh
34 1 - vpmovzxwq V,Wf
35 1 0 vpmovzxdq V,Wh
10 2 0 vpmovuswb Wh,V
11 2 0 vpmovusdb Wf,V
12 2 0 vpmovusqb W8,V
13 2 0 vpmovusdw Wh,V
14 2 0 vpmovusqw Wf,V
15 2 0 vpmovusqd Wh,V
20 2 0 vpmovswb Wh,V
21 2 0 vpmovsdb Wf,V
22 2 0 vpmovsqb W8,V
23 2 0 vpmovsdw Wh,V
24 2 0 vpmovsqw Wf,V
25 2 0 vpmovsqd Wh,V
30 2 0 vpmovwb Wh,V
31 2 0 vpmovdb Wf,V
32 2 0 vpmovqb W8,V
33 2 0 vpmovdw Wh,V
34 2 0 vpmovqw Wf,V
35 2 0 vpmovqd Wh,V
26 1 - vptestmN K,H,W
27 1 - vptestmI K,H,Wb
26 2 - vptestnmN K,H,W
27 2 - vptestnmI K,H,Wb
28 1 1 vpmuldq V,H,Wb
29 1 1 vpcmpeqq K,H,Wb
37 1 1 vpcmpgtq K,H,Wb
28 2 - vpmovm2N V,Kr
38 2 - vpmovm2I V,Kr
29 2 - vpmovN2m K,U
39 2 - vpmovI2m K,U
2a 1 0 vmovntdqa V,M
2a 2 1 vpbroadcastmb2q V,Kr
3a 2 0 vpbroadcastmw2d V,Kr
2b 1 0 vpackusdw V,H,Wb
2c 1 - vscalefpF V,H,Wb r
2d 1 - vscalefsF Vo,Ho,Ws r
36 1 - vpermI V,H,Wb
38 1 - vpminsb V,H,W
39 1 - vpminsI V,H,Wb
3a 1 - vpminuw V,H,W
3b 1 - vpminuI V,H,Wb
3c 1 - vpmaxsb V,H,W
3d 1 - vpmaxsI V,H,Wb
3e 1 - vpmaxuw V,H,W
3f 1 - vpmaxuI V,H,Wb
40 1 - vpmullI V,H,Wb
42 1 - vgetexppF V,Wb s
43 1 - vgetexpsF Vo,Ho,Ws s
44 1 - vplzcntI V,Wb
45 1 - vpsrlvI V,H,Wb
46 1 - vpsravI V,H,Wb
47 1 - vpsllvI V,H,Wb
4c 1 - vrcp14pF V,Wb
4d 1 - vrcp14sF Vo,Ho,Ws
4e 1 - vrsqrt14pF V,Wb
4f 1 - vrsqrt14sF Vo,Ho,Ws
50 1 0 vpdpbusd V,H,Wb
51 1 0 vpdpbusds V,H,Wb
52 1 0 vpdpwssd V,H,Wb
53 1 0 vpdpwssds V,H,Wb
52 2 0 vdpbf16ps V,H,Wb
72 2 0 vcvtneps2bf16 Vh,Wb
72 3 0 vcvtne2ps2bf16 V,H,Wb
54 1 - vpopcntN V,W
55 1 - vpopcntI V,Wb
58 1 0 vpbroadcastd V,Wd
59 1 0 vbroadcasti32x2 V,Wq
59 1 1 vpbroadcastq V,Wq
5a 1 0 vbroadcasti32x4 V,Mo
5a 1 1 vbroadcasti64x2 V,Mo
5b 1 0 vbroadcasti32x8 V,My
5b 1 1 vbroadcasti64x4 V,My
62 1 - vpexpandN V,WN
63 1 - vpcompressN WN,V
64 1 - vpblendmI V,H,Wb
65 1 - vblendmpF V,H,Wb
66 1 - vpblendmN V,H,W
68 3 - vp2intersectI K,H,Wb
70 1 1 vpshldvw V,H,W
71 1 - vpshldvI V,H,Wb
72 1 1 vpshrdvw V,H,W
73 1 - vpshrdvI V,H,Wb
75 1 - vpermi2N V,H,W
76 1 - vpermi2I V,H,Wb
77 1 - vpermi2pF V,H,Wb
7d 1 - vpermt2N V,H,W
7e 1 - vpermt2I V,H,Wb
7f 1 - vpermt2pF V,H,Wb
78 1 0 vpbroadcastb V,Wc
79 1 0 vpbroadcastw V,Ww
7a 1 0 vpbroadcastb V,Rr
7b 1 0 vpbroadcastw V,Rr
7c 1 - vpbroadcastI V,Er
83 1 1 vpmultishiftqb V,H,Wb
88 1 - vexpandpF V,Wn
89 1 - vpexpandI V,Wn
8a 1 - vcompresspF Wn,V
8b 1 - vpcompressI Wn,V
8d 1 - vpermN V,H,W
8f 1 0 vpshufbitqmb K,H,W
90 1 - vpgatherdI Vg,Xd
91 1 - vpgatherqI Vg,Xq
92 1 - vgatherdpF Vg,Xd
93 1 - vgatherqpF Vg,Xq
a0 1 - vpscatterdI Xd,Vg
a1 1 - vpscatterqI Xq,Vg
a2 1 - vscatterdpF Xd,Vg
a3 1 - vscatterqpF Xq,Vg
b4 1 1 vpmadd52luq V,H,Wb
b5 1 1 vpmadd52huq V,H,Wb
c4 1 - vpconflictI V,Wb
cf 1 0 vgf2p8mulb V,H,W
dc 1 - vaesenc V,H,W
dd 1 - vaesenclast V,H,W
de 1 - vaesdec V,H,W
df 1 - vaesdeclast V,H,W
""")
THREE = _lines("""
00 1 1 vpermq V,Wb,Ib
01 1 1 vpermpd V,Wb,Ib
03 1 - valignI V,H,Wb,Ib
04 1 0 vpermilps V,Wb,Ib
05 1 1 vpermilpd V,Wb,Ib
08 1 0 vrndscaleps V,Wb,Ib s
09 1 1 vrndscalepd V,Wb,Ib s
0a 1 0 vrndscaless Vo,Ho,Ws,Ib s
0b 1 1 vrndscalesd Vo,Ho,Ws,Ib s
0f 1 - vpalignr V,H,W,Ib
14 1 - vpextrb Rb,Vo,Ib
15 1 - vpextrw Rw,Vo,Ib
16 1 - vpextrI Ey,Vo,Ib
17 1 - vextractps Rd,Vo,Ib
18 1 0 vinsertf32x4 V,H,Wo,Ib
18 1 1 vinsertf64x2 V,H,Wo,Ib
19 1 0 vextractf32x4 Wo,V,Ib
19 1 1 vextractf64x2 Wo,V,Ib
1a 1 0 vinsertf32x8 V,H,Wy,Ib
1a 1 1 vinsertf64x4 V,H,Wy,Ib
1b 1 0 vextractf32x8 Wy,V,Ib
1b 1 1 vextractf64x4 Wy,V,Ib
1d 1 0 vcvtps2ph Wh,V,Ib s
1e 1 - vpcmpuI K,H,Wb,Ib
1f 1 - vpcmpI K,H,Wb,Ib
20 1 - vpinsrb Vo,Ho,Rb,Ib
21 1 0 vinsertps Vo,Ho,Wd,Ib
22 1 - vpinsrI Vo,Ho,Ey,Ib
23 1 0 vshuff32x4 V,H,Wb,Ib
23 1 1 vshuff64x2 V,H,Wb,Ib
25 1 - vpternlogI V,H,Wb,Ib
26 1 - vgetmantpF V,Wb,Ib s
27 1 - vgetmantsF Vo,Ho,Ws,Ib s
38 1 0 vinserti32x4 V,H,Wo,Ib
38 1 1 vinserti64x2 V,H,Wo,Ib
39 1 0 vextracti32x4 Wo,V,Ib
39 1 1 vextracti64x2 Wo,V,Ib
3a 1 0 vinserti32x8 V,H,Wy,Ib
3a 1 1 vinserti64x4 V,H,Wy,Ib
3b 1 0 vextracti32x8 Wy,V,Ib
3b 1 1 vextracti64x4 Wy,V,Ib
3e 1 - vpcmpuN K,H,W,Ib
3f 1 - vpcmpN K,H,W,Ib
42 1 0 vdbpsadbw V,H,W,Ib
43 1 0 vshufi32x4 V,H,Wb,Ib
43 1 1 vshufi64x2 V,H,Wb,Ib
44 1 - vpclmulqdq V,H,W,Ib
50 1 - vrangepF V,H,Wb,Ib s
51 1 - vrangesF Vo,Ho,Ws,Ib s
54 1 - vfixupimmpF V,H,Wb,Ib s
55 1 - vfixupimmsF Vo,Ho,Ws,Ib s
56 1 - vreducepF V,Wb,Ib s
57 1 - vreducesF Vo,Ho,Ws,Ib s
66 1 - vfpclasspF K,Wb,Ib
67 1 - vfpclasssF K,Ws,Ib
70 1 1 vpshldw V,H,W,Ib
71 1 - vpshldI V,H,Wb,Ib
72 1 1 vpshrdw V,H,W,Ib
73 1 - vpshrdI V,H,Wb,Ib
ce 1 1 vgf2p8affineqb V,H,Wb,Ib
cf 1 1 vgf2p8affineinvqb V,H,Wb,Ib
""")
SHIFT = {(0x71, 2): ("vpsrlw", "-"), (0x71, 4): ("vpsraw", "-"), (0x71, 6): ("vpsllw", "-"), (0x72, 0): ("vprorI", "b"), (0x72, 1): ("vprolI", "b"),
         (0x72, 2): ("vpsrld", "b"), (0x72, 4): ("vpsraI", "b"), (0x72, 6): ("vpslld", "b"), (0x73, 2): ("vpsrlq", "b"), (0x73, 3): ("vpsrldq", "-"),
         (0x73, 6): ("vpsllq", "b"), (0x73, 7): ("vpslldq", "-")}
LETTER = {"I": "dq", "F": "sd", "N": "bw", "Z": ("32", "64"), "Y": ("8", "16")}
ROUND = ("{rn-sae}", "{rd-sae}", "{ru-sae}", "{rz-sae}")
COMPARE = {0: "eq", 1: "lt", 2: "le", 4: "neq", 5: "nlt", 6: "nle"}


def _vector(size: int, number: int) -> str:
    return f"{'x' if size <= 16 else 'y' if size == 32 else 'z'}mm{number}"


def read(r):
    from .disasm import GPR, R32, SIZE, Bad, Imm, Mem, _Reader
    if r.rex or any(x in r.prefixes for x in (0x66, 0xF2, 0xF3, 0xF0)):
        raise Bad
    a, b, c = r.u8(), r.u8(), r.u8()
    table = {1: ONE, 2: TWO, 3: THREE}.get(a & 7)
    if table is None or a & 8 or not b & 4:
        raise Bad
    wide, pp, repeat, zero, k = b >> 7, b & 3, bool(c & 16), bool(c & 128), c & 7
    long_ = r.bits == 64
    r.rex = ((0 if a & 0x80 else 4) | (0 if a & 0x40 else 2) | (0 if a & 0x20 else 1)) if long_ else 0
    r.rex |= wide << 3
    r.rex_used = 15
    up_reg, up_rm, up_v = (0 if a & 0x10 else 16, 0 if a & 0x40 else 16, 0 if c & 8 else 16) if long_ else (0, 0, 0)
    vvvv = (~b >> 3 & (15 if long_ else 7)) | up_v
    which = c >> 5 & 3
    r.opcode = code = r.u8()
    r.vex = (32, 0, wide, pp)                                # only for the parts shared with disasm.py
    r.modrm()
    element = 8 if wide else 4
    if a & 7 == 1 and 0x71 <= code <= 0x73:
        name, kind = SHIFT.get((code, r.reg & 7), (None, None))
        if name is None or pp != 1:
            raise Bad
        operands, how = ["H", "Wb" if kind == "b" else "W", "Ib"], ""
    else:
        entry = table.get((code, pp, wide))
        if entry is None:
            raise Bad
        name, operands, how = entry
    if name[-1] in LETTER:
        name = name[:-1] + LETTER[name[-1]][wide and (long_ or not {"Ey", "Er"} & set(operands))]
    elif "N2m" in name or "I2m" in name:
        name = name.replace("N2m", LETTER["N"][wide] + "2m").replace("I2m", LETTER["I"][wide] + "2m")
    rounding = ""
    if repeat and r.mod == 3:
        if not how:
            raise Bad
        rounding, which = ROUND[which] if how == "r" else "{sae}", 2
    if which == 3:
        raise Bad
    length = 16 << which
    sizes = {"": length, "b": length, "o": 16, "h": length // 2, "hb": length // 2, "f": length // 4, "8": length // 8, "s": element, "n": element,
             "d": 4, "q": 8, "y": 32, "c": 1, "w": 2, "N": 1 + wide, "e": 8 if length == 16 else length}
    out, used, gathers = [], False, False
    for code_ in operands:
        kind, tail = code_[0], code_[1:]
        if kind == "V":
            size = sizes[tail] if tail != "g" else length // 2 if "Xq" in operands and not wide else length
            out.append(_vector(size, r.reg | up_reg))
        elif kind in "Hh":
            if kind == "h" and r.mod != 3:
                continue
            used = True
            out.append(_vector(16 if tail else length, vvvv))
        elif kind == "K":
            if tail:
                if r.mod != 3:
                    raise Bad
                out.append(f"k{r.rm & 7}")
            else:
                out.append(f"k{r.reg & 7}")
        elif kind in "WMU":
            if r.mod == 3:
                if kind == "M":
                    raise Bad
                size = length if tail in ("n", "N", "e") else sizes[tail]
                out.append(_vector(size, r.rm | up_rm))
            else:
                if kind == "U":
                    raise Bad
                m = r.mem(sizes[tail])
                if repeat:
                    if "b" not in tail:
                        raise Bad
                    m.size = element
                    m.extra = SIZE[element].replace("PTR", "BCST") + "|"
                out.append(m)
        elif kind == "X":
            if r.mod == 3 or r.rm & 7 != 4:
                raise Bad
            gathers = True
            m = r.mem(element)
            size = length // 2 if tail == "d" and wide else length
            m.index = _vector(size, r.sib_index | up_v)
            out.append(m)
        elif code_ == "Rr":
            out.append(R32[r.rm])
        elif code_ == "Er":
            out.append(GPR[element if long_ else 4][r.rm])
        elif kind in "EGR":
            out.append(_Reader.operand(r, code_))
        elif kind == "I":
            out.append(Imm(r.number(1, False)))
        else:
            raise Bad
    if not used and not gathers and vvvv:
        raise Bad
    for o in out:
        if type(o) is Mem:
            if r.mod == 1:
                o.disp *= max(1, o.size)
            if "Wn" in operands or "WN" in operands:
                o.size = length                              # counted in single values, written as the whole vector
            if repeat and not o.extra:
                raise Bad
    if a & 7 == 1 and r.mod == 3 and name in ("vmovlps", "vmovhps"):
        name = "vmovhlps" if name == "vmovlps" else "vmovlhps"
    if k or zero:
        tail = (f"{{k{k}}}" if k else "") + ("{z}" if zero else "")
        if type(out[0]) is Mem:
            out[0].extra = (out[0].extra or "") + tail
        else:
            out[0] += tail
    if repeat and r.mod != 3 and (length < 64 and operands[0] == "Vh" or name.startswith("vfpclassp")):
        at = operands.index("Wb")
        out[at].extra += f"{{1to{length // element}}}"
    if rounding and not (name in ("vcvtsi2sd", "vcvtusi2sd") and not wide):
        at = len(out) - 1 if type(out[-1]) is not Imm else len(out) - 2
        out[at] = f"{out[at]}{rounding}"
    if name.startswith("vpcmp") and type(out[-1]) is Imm and out[-1].value in COMPARE:
        return r.done("vpcmp" + COMPARE[out[-1].value] + name[5:], out[:-1])
    return r.pseudo(name, out)
