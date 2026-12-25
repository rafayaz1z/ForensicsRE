"""LAB ONLY (rx-09): writes the C test program for rarer ARM instructions, one function per instruction, for lab/oracle_pseudo_neon.py.
    python3 lab/pseudo_neon.py 64|32 > test.c
Every function gets two places with 64 random bytes and one place for the result: f(in, in2, out)."""
import sys

ARM64 = sys.argv[1] == "64"
T = {"s8": (8, 16), "u8": (8, 16), "s16": (4, 8), "u16": (4, 8), "s32": (2, 4), "u32": (2, 4), "s64": (1, 2), "u64": (1, 2), "f32": (2, 4), "f64": (1, 2), "p8": (8, 16)}
BITS = {t: int(t[1:]) for t in T}
rows, used = [], set()


def vec(t, q=True):
    return f"{ {'s': 'int', 'u': 'uint', 'f': 'float', 'p': 'poly'}[t[0]]}{t[1:]}x{T[t][q]}_t"


def get(t, n, q=True):
    """The n-th input."""
    return f"vreinterpret{'q' if q else ''}_{t}_u8(vld1{'q' if q else ''}_u8((u8 *){'ab'[n % 2]} + {16 * (n // 2)}))"


def put(t, e, q=True, at=0):
    low = "" if t == "u8" else f"vreinterpret{'q' if q else ''}_u8_{t}"
    return f"vst1{'q' if q else ''}_u8((u8 *)o + {at}, {low}({e}));"


def add(name, body):
    name = "n_" + name
    if name not in used:
        used.add(name)
        rows.append((name, body))


def simple(names, types, n, out=None, tail="", both=True):
    """vNAME_T(x, y): n inputs of the same type."""
    for name in names.split():
        for t in types.split():
            for q in ((0, 1) if both and BITS[t] < 64 else (1,)):
                o = out or t
                add(f"{name}{'q' if q else ''}_{t}{tail.strip(', ').replace('-', 'm')}", put(o, f"{name}{'q' if q else ''}_{t}({', '.join(get(t, i, q) for i in range(n))}{tail})", q))


ALL, SMALL, INT = "s8 u8 s16 u16 s32 u32 s64 u64", "s8 u8 s16 u16 s32 u32", "s8 s16 s32"
simple("vqadd vqsub", ALL, 2)
simple("vhadd vhsub vrhadd", SMALL, 2)
simple("vqdmulh vqrdmulh", "s16 s32", 2)
simple("vcls vqabs vqneg", INT, 1)
simple("vclz", SMALL, 1)
simple("vmul", "p8", 2)
for t in ALL.split():
    s = "s" + t[1:]
    for n in ("vshl", "vrshl", "vqshl", "vqrshl"):
        add(f"{n}q_{t}", put(t, f"{n}q_{t}({get(t, 0)}, {get(s, 1)})"))
        add(f"{n}q_{t}_small", put(t, f"{n}q_{t}({get(t, 0)}, vshrq_n_{s}({get(s, 1)}, {BITS[t] - 5}))"))
    w = BITS[t]
    for n in (1, w // 2 + 1, w):
        add(f"vrshrq_{t}_{n}", put(t, f"vrshrq_n_{t}({get(t, 0)}, {n})"))
        add(f"vrsraq_{t}_{n}", put(t, f"vrsraq_n_{t}({get(t, 1)}, {get(t, 0)}, {n})"))
    for n in (1, w // 2):
        add(f"vqshlq_{t}_{n}", put(t, f"vqshlq_n_{t}({get(t, 0)}, {n})"))
        if t[0] == "s":
            add(f"vqshluq_{t}_{n}", put("u" + t[1:], f"vqshluq_n_{t}({get(t, 0)}, {n})"))
for t, half in (("16", "8"), ("32", "16"), ("64", "32")):
    for s in "su":
        a, b = s + t, s + half
        for n in (1, int(half) // 2 + 1, int(half)):
            for how in ("vrshrn", "vqshrn", "vqrshrn"):
                add(f"{how}_{a}_{n}", put(b, f"{how}_n_{a}({get(a, 0)}, {n})", 0))
            if s == "s":
                for how in ("vqshrun", "vqrshrun"):
                    add(f"{how}_{a}_{n}", put("u" + half, f"{how}_n_{a}({get(a, 0)}, {n})", 0))
        add(f"vqmovn_{a}", put(b, f"vqmovn_{a}({get(a, 0)})", 0))
        if s == "s":
            add(f"vqmovun_{a}", put("u" + half, f"vqmovun_{a}({get(a, 0)})", 0))
        for how in ("vaddhn", "vraddhn", "vsubhn", "vrsubhn"):
            add(f"{how}_{a}", put(b, f"{how}_{a}({get(a, 0)}, {get(a, 1)})", 0))
        add(f"vabdl_{b}", put(a, f"vabdl_{b}({get(b, 0, 0)}, {get(b, 1, 0)})"))
        add(f"vabal_{b}", put(a, f"vabal_{b}({get(a, 2)}, {get(b, 0, 0)}, {get(b, 1, 0)})"))
for b, a in (("s16", "s32"), ("s32", "s64")):
    add(f"vqdmull_{b}", put(a, f"vqdmull_{b}({get(b, 0, 0)}, {get(b, 1, 0)})"))
    add(f"vqdmlal_{b}", put(a, f"vqdmlal_{b}({get(a, 2)}, {get(b, 0, 0)}, {get(b, 1, 0)})"))
    add(f"vqdmlsl_{b}", put(a, f"vqdmlsl_{b}({get(a, 2)}, {get(b, 0, 0)}, {get(b, 1, 0)})"))
    add(f"vqdmulhq_lane_{b}", put(b, f"vqdmulhq_lane_{b}({get(b, 0)}, {get(b, 1, 0)}, 1)"))
    add(f"vqrdmulhq_lane_{b}", put(b, f"vqrdmulhq_lane_{b}({get(b, 0)}, {get(b, 1, 0)}, 1)"))
add("vmull_p8", "vst1q_u8((u8 *)o, vreinterpretq_u8_p16(vmull_p8(vreinterpret_p8_u8(vld1_u8((u8 *)a)), vreinterpret_p8_u8(vld1_u8((u8 *)b)))));")
for t in "u8 u16 u32 f32".split():
    for q in (0, 1):
        Q, size = "q" if q else "", (16 if q else 8)
        for n in (2, 3, 4):
            add(f"vld{n}{Q}_{t}", f"{vec(t, q)[:-2]}x{n}_t r = vld{n}{Q}_{t}((void *)a); " + " ".join(put(t, f"r.val[{i}]", q, size * i) for i in range(n)))
            add(f"vst{n}{Q}_{t}", f"{vec(t, q)[:-2]}x{n}_t r = {{{{{', '.join(get(t, i, q) for i in range(n))}}}}}; vst{n}{Q}_{t}((void *)o, r);")
    for n in (2, 3, 4):
        add(f"vld{n}_lane_{t}", f"{vec(t, 0)[:-2]}x{n}_t r = {{{{{', '.join(get(t, i, 0) for i in range(n))}}}}}; r = vld{n}_lane_{t}((void *)((u8 *)a + 40), r, 1); " + " ".join(put(t, f"r.val[{i}]", 0, 8 * i) for i in range(n)))
        add(f"vst{n}_lane_{t}", f"{vec(t, 0)[:-2]}x{n}_t r = {{{{{', '.join(get(t, i, 0) for i in range(n))}}}}}; vst{n}_lane_{t}((void *)o, r, 1);")
        add(f"vld{n}_dup_{t}", f"{vec(t, 0)[:-2]}x{n}_t r = vld{n}_dup_{t}((void *)((u8 *)a + 8)); " + " ".join(put(t, f"r.val[{i}]", 0, 8 * i) for i in range(n)))
for n in (1, 2, 3, 4):
    many = f"uint8x8{f'x{n}' if n > 1 else ''}_t r = {'{{' if n > 1 else ''}{', '.join(f'vld1_u8((u8 *)a + {8 * i})' for i in range(n))}{'}}' if n > 1 else ''}; uint8x8_t i = vand_u8(vld1_u8((u8 *)b), vdup_n_u8(47));"
    add(f"vtbl{n}", f"{many} vst1_u8((u8 *)o, vtbl{n}_u8(r, i));")
    add(f"vtbx{n}", f"{many} vst1_u8((u8 *)o, vtbx{n}_u8(vld1_u8((u8 *)b + 8), r, i));")
F = "f32 f64" if ARM64 else "f32"
simple("vabd vmax vmin vrecps vrsqrts", F, 2, both=False)
simple("vrecpe vrsqrte", F, 1, both=False)
for t in F.split():
    u = "u" + t[1:]
    for n in ("vcage", "vcagt", "vcale", "vcalt"):
        add(f"{n}q_{t}", put(u, f"{n}q_{t}({get(t, 0)}, {get(t, 1)})"))
    w = BITS[t]
    for s in "su":
        for n in (1, w // 2):
            add(f"vcvtq_{t}_{s}{w}_{n}", put(t, f"vcvtq_n_{t}_{s}{w}({get(f'{s}{w}', 0)}, {n})"))
            add(f"vcvtq_{s}{w}_{t}_{n}", put(f"{s}{w}", f"vcvtq_n_{s}{w}_{t}({get(t, 0)}, {n})"))
simple("vrecpe vrsqrte", "u32", 1, both=False)
add("half_to", "vst1q_f32(o, vcvt_f32_f16(vreinterpret_f16_u8(vld1_u8((u8 *)a))));")
add("half_of", "vst1_u8((u8 *)o, vreinterpret_u8_f16(vcvt_f16_f32(vreinterpretq_f32_u8(vld1q_u8((u8 *)a)))));")
add("half_scalar", "float16x4_t h = vreinterpret_f16_u8(vld1_u8((u8 *)a)); __fp16 x = vget_lane_f16(h, 1); *(float *)o = (float)x * 3; ((__fp16 *)o)[4] = *(float *)b;")
for n in ("aese", "aesd"):
    add(n, put("u8", f"v{n}q_u8({get('u8', 0)}, {get('u8', 1)})"))
for n in ("aesmc", "aesimc"):
    add(n, put("u8", f"v{n}q_u8({get('u8', 0)})"))
for n in ("sha1c", "sha1m", "sha1p"):
    add(n, put("u32", f"v{n}q_u32({get('u32', 0)}, *(u32 *)a, {get('u32', 1)})"))
for n, c in (("sha1su0", 3), ("sha1su1", 2), ("sha256h", 3), ("sha256h2", 3), ("sha256su0", 2), ("sha256su1", 3)):
    add(n, put("u32", f"v{n}q_u32({', '.join(get('u32', i) for i in range(c))})"))
add("sha1h", "*(u32 *)o = vsha1h_u32(*(u32 *)a);")
add("pmull", "*(poly128_t *)o = vmull_p64(*(u64 *)a, *(u64 *)b);" if ARM64 else "vst1q_u8((u8 *)o, vreinterpretq_u8_p128(vmull_p64(*(u64 *)a, *(u64 *)b)));")
add("dot_u", put("u32", f"vdotq_u32({get('u32', 2)}, {get('u8', 0)}, {get('u8', 1)})"))
add("dot_s", put("s32", f"vdotq_s32({get('s32', 2)}, {get('s8', 0)}, {get('s8', 1)})"))
add("dot_lane", put("s32", f"vdotq_lane_s32({get('s32', 2)}, {get('s8', 0)}, {get('s8', 1, 0)}, 1)"))
for w, t in (("b", "u8"), ("h", "u16"), ("w", "u32"), *((("d", "u64"),) if ARM64 else ())):
    for c in ("", "c"):
        add(f"crc32{c}{w}", f"*(u32 *)o = __crc32{c}{w}(*(u32 *)a, *({t} *)b);")
# whole numbers and memory shared between threads
for t in "u8 u16 u32 u64".split():
    add(f"swap_{t}", f"*({t} *)o = *({t} *)a; (({t} *)o)[3] = __atomic_exchange_n(({t} *)o, *({t} *)b, 5);")
    add(f"cas_{t}", f"{t} old = *({t} *)b; *({t} *)o = *({t} *)a & 1 ? old : *({t} *)a; (({t} *)o)[4] = __atomic_compare_exchange_n(({t} *)o, &old, 77, 0, 5, 5); (({t} *)o)[5] = old;")
    for how in "add sub and or xor".split():
        add(f"{how}_{t}", f"*({t} *)o = *({t} *)a; (({t} *)o)[3] = __atomic_fetch_{how}(({t} *)o, *({t} *)b, 5);")
for n, c in (("rounding", "fesetround(FE_UPWARD); volatile double x = *(u32 *)a, y = 3; *(double *)o = x / y; fesetround(FE_TONEAREST);"),
             ("pid", "long r; *(u32 *)o = syscall(SYS_getpid) == getpid();")):
    add(n, c)
if ARM64:
    simple("vqrshl", "s8", 2)
    for n in ("vrnd", "vrndn", "vrndm", "vrndp", "vrnda", "vrndx", "vrndi"):
        simple(n, F, 1, both=False)
        add(f"{n}_one", f"*(double *)o = {n}_f64(*(float64x1_t *)a)[0]; ((float *)o)[4] = vget_lane_f32({n}_f32(vld1_f32(b)), 1);")
    for t in F.split():
        w = t[1:]
        for s in "su":
            for how in "anmp":
                add(f"vcvt{how}q_{s}{w}", put(f"{s}{w}", f"vcvt{how}q_{s}{w}_{t}({get(t, 0)})"))
                add(f"vcvt{how}_one_{s}{w}", f"*({s[0].replace('s', 'i')}{w} *)o = vcvt{how}{'d' if w == '64' else 's'}_{s}{w}_{t}(*({t} *)a);")
        simple("vmulx", t, 2, both=False)
        add(f"one_fabd_{t}", f"*({t} *)o = __builtin_fabs(*({t} *)a - *({t} *)b);")
    for t in INT.split():
        add(f"vuqaddq_{t}", put(t, f"vuqaddq_{t}({get(t, 0)}, {get('u' + t[1:], 1)})"))
        add(f"vsqaddq_{t}", put("u" + t[1:], f"vsqaddq_u{t[1:]}({get('u' + t[1:], 0)}, {get(t, 1)})"))
    for w, c in ((8, "b"), (16, "h"), (32, "s"), (64, "d")):
        for s in "su":
            p = "i" if s == "s" else "u"
            for n in ("vqadd", "vqsub"):
                add(f"{n}{c}_{s}{w}", f"*({p}{w} *)o = {n}{c}_{s}{w}(*({p}{w} *)a, *({p}{w} *)b);")
            add(f"vqshl{c}_{s}{w}", f"*({p}{w} *)o = vqshl{c}_{s}{w}(*({p}{w} *)a, (i8)((*(i8 *)b) % 12));")
            if w > 8:
                add(f"vqmovn{c}_{s}{w}", f"*({p}{w // 2} *)o = vqmovn{c}_{s}{w}(*({p}{w} *)a);")
                add(f"vqshrn{c}_{s}{w}", f"*({p}{w // 2} *)o = vqrshrn{c}_n_{s}{w}(*({p}{w} *)a, 5);")
    add("rbit", put("u8", f"vrbitq_u8({get('u8', 0)})"))
    add("pmull2", "*(poly128_t *)o = vmull_high_p64(vreinterpretq_p64_u8(vld1q_u8((u8 *)a)), vreinterpretq_p64_u8(vld1q_u8((u8 *)b)));")
    add("cls", "*(u64 *)o = __builtin_clrsbll(*(u64 *)a) + 100 * __builtin_clrsb(*(u32 *)b);")
    add("cas16", "unsigned __int128 old = *(unsigned __int128 *)b; *(unsigned __int128 *)o = *(u64 *)a & 1 ? old : 5; u64 lo = *(u64 *)o, hi = ((u64 *)o)[1], s; "
        "__asm__(\"1: ldaxp %0, %1, [%3]; stlxp %w2, %4, %5, [%3]; cbnz %w2, 1b\" : \"=&r\"(lo), \"=&r\"(hi), \"=&r\"(s) : \"r\"(o), \"r\"(*(u64 *)a), \"r\"(*(u64 *)b) : \"memory\"); ((u64 *)o)[4] = lo ^ hi;")
else:
    P = {"qadd": 2, "qsub": 2, "qdadd": 2, "qdsub": 2, "smulwb": 2, "smulwt": 2, "smuad": 2, "smuadx": 2, "smusd": 2, "smusdx": 2, "qadd16": 2, "qsub16": 2, "qadd8": 2, "qsub8": 2, "shadd16": 2, "uhadd8": 2,
         "uqadd8": 2, "uqsub8": 2, "uqadd16": 2, "uqsub16": 2, "usad8": 2, "smmul": 2, "smmulr": 2, "sdiv": 2}
    for t, n in (("u8", "b"), ("u16", "h"), ("u32", "")):
        add(f"ldrex{n}", f"*({t} *)o = *({t} *)a; u32 old, no; __asm__(\"1: ldrex{n} %0, [%2]; strex{n} %1, %3, [%2]; cmp %1, #0; bne 1b\" : \"=&r\"(old), \"=&r\"(no) : \"r\"(o), \"r\"(*(u32 *)b) : \"cc\", \"memory\"); ((u32 *)o)[4] = old + no;")
    add("ldrexd", "*(u64 *)o = *(u64 *)a; u64 old; u32 no; __asm__(\"1: ldrexd %Q0, %R0, [%2]; strexd %1, %Q3, %R3, [%2]; cmp %1, #0; bne 1b\" : \"=&r\"(old), \"=&r\"(no) : \"r\"(o), \"r\"(*(u64 *)b) : \"cc\", \"memory\"); ((u64 *)o)[4] = old + no;")
    for n, c in P.items():
        add("i_" + n, f"u32 r; __asm__(\"{n} %0, %1, %2\" : \"=r\"(r) : \"r\"(*(u32 *)a), \"r\"(*(u32 *)b{' | 1' if n == 'sdiv' else ''})); *(u32 *)o = r;")
    for n in ("smlabb", "smlatb", "smlawb", "smlawt", "smlad", "smladx", "smlsd", "smmla", "smmlar", "smmls", "usada8"):
        add("i_" + n, f"u32 r; __asm__(\"{n} %0, %1, %2, %3\" : \"=r\"(r) : \"r\"(*(u32 *)a), \"r\"(*(u32 *)b), \"r\"(((u32 *)b)[1])); *(u32 *)o = r;")
    for n in ("umaal", "smlalbb", "smlaltt", "smlald", "smlsld"):
        add("i_" + n, f"u32 r = *(u32 *)b, s = ((u32 *)b)[1]; __asm__(\"{n} %0, %1, %2, %3\" : \"+r\"(r), \"+r\"(s) : \"r\"(*(u32 *)a), \"r\"(((u32 *)a)[1])); *(u32 *)o = r; ((u32 *)o)[1] = s;")
    for n, t in (("ssat", "#9, %1, lsl #2"), ("usat", "#9, %1, asr #3"), ("ssat16", "#5, %1"), ("usat16", "#5, %1"), ("pkhbt", "%1, %2, lsl #5"), ("pkhtb", "%1, %2, asr #7"), ("uxtb16", "%1, ror #8"), ("sxtb16", "%1"),
                 ("uxtab16", "%1, %2"), ("sxtab16", "%1, %2, ror #16")):
        add("i_" + n, f"u32 r; __asm__(\"{n} %0, {t}\" : \"=r\"(r) : \"r\"(*(u32 *)a), \"r\"(*(u32 *)b)); *(u32 *)o = r;")
    for n in ("uadd8", "usub8", "sadd8", "ssub8", "uadd16", "ssub16", "sadd16"):
        add("i_sel_" + n, f"u32 r, s; __asm__(\"{n} %0, %2, %3; sel %1, %2, %3\" : \"=&r\"(r), \"=&r\"(s) : \"r\"(*(u32 *)a), \"r\"(*(u32 *)b)); *(u32 *)o = r; ((u32 *)o)[1] = s;")

if len(sys.argv) > 2:                                                      # reva-final-08: the last forms, alone
    rows, used = [], set()

    def asm64(name, text, d=True):
        """One instruction on whole vector registers: %0 result (and input), %1 %2 %3 inputs."""
        kept = ' : "v7"' if "v7." in text else ' : "d6", "d7"' if "d7" in text else ""
        add(name, f"uint8x16_t r = vld1q_u8((u8 *)b + 32), x = vld1q_u8((u8 *)a), y = vld1q_u8((u8 *)b), z = vld1q_u8((u8 *)a + 16); __asm__(\"{text}\" : \"+w\"(r) : \"w\"(x), \"w\"(y), \"w\"(z){kept}); vst1q_u8((u8 *)o, r);")
    if ARM64:
        for n in ("sqrdmlah", "sqrdmlsh"):
            for g in ("4h", "8h", "2s", "4s"):
                asm64(f"{n}_{g}", f"{n} %0.{g}, %1.{g}, %2.{g}")
            asm64(f"{n}_lane", f"{n} %0.4s, %1.4s, %2.s[2]")
            asm64(f"{n}_h", f"{n} %h0, %h1, %h2")
            asm64(f"{n}_s", f"{n} %s0, %s1, %s2")
        for n in ("smmla", "ummla", "usmmla", "usdot"):
            asm64(n, f"{n} %0.4s, %1.16b, %2.16b")
        asm64("usdot_half", "usdot %0.2s, %1.8b, %2.8b")
        for n in ("usdot", "sudot"):
            asm64(f"{n}_lane", f"{n} %0.4s, %1.16b, %2.4b[3]")
        for n in ("eor3", "bcax"):
            asm64(n, f"{n} %0.16b, %1.16b, %2.16b, %3.16b")
        asm64("rax1", "rax1 %0.2d, %1.2d, %2.2d")
        asm64("xar", "xar %0.2d, %1.2d, %2.2d, #41")
        asm64("xar0", "xar %0.2d, %1.2d, %2.2d, #0")
        for n in ("sha512h", "sha512h2"):
            asm64(n, f"{n} %q0, %q1, %2.2d")
        asm64("sha512su0", "sha512su0 %0.2d, %1.2d")
        asm64("sha512su1", "sha512su1 %0.2d, %1.2d, %2.2d")
        asm64("sm4e", "sm4e %0.4s, %1.4s")
        asm64("sm4ekey", "sm4ekey %0.4s, %1.4s, %2.4s")
        asm64("sm3ss1", "sm3ss1 %0.4s, %1.4s, %2.4s, %3.4s")
        for n in ("sm3tt1a", "sm3tt1b", "sm3tt2a", "sm3tt2b"):
            asm64(n, f"{n} %0.4s, %1.4s, %2.s[2]")
        for n in ("sm3partw1", "sm3partw2"):
            asm64(n, f"{n} %0.4s, %1.4s, %2.4s")
        for g in ("2s", "4s", "2d"):
            for q in (90, 270):
                asm64(f"fcadd_f{g}_{q}", f"fcadd %0.{g}, %1.{g}, %2.{g}, #{q}")
            for q in (0, 90, 180, 270):
                asm64(f"fcmla_f{g}_{q}", f"fcmla %0.{g}, %1.{g}, %2.{g}, #{q}")
        asm64("fcmla_flane", "fcmla %0.4s, %1.4s, %2.s[1], #90")
        for n in ("fadd", "fsub", "fmul", "fdiv", "fmax", "fmin", "fmaxnm", "fminnm", "fabd", "fcmeq", "fcmge", "fcmgt", "fmla", "fmls"):
            for g in ("8h", "4h"):
                asm64(f"{n}_half{g}", f"{n} %0.{g}, %1.{g}, %2.{g}")
        for n in ("fadd", "fsub", "fmul", "fdiv", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul"):
            asm64(f"{n}_half", f"{n} %h0, %h1, %h2")
        for n in ("fmadd", "fmsub", "fnmadd", "fnmsub"):
            asm64(f"{n}_half", f"{n} %h0, %h1, %h2, %h3")
        for n in ("fabs", "fneg", "fsqrt", "frintn", "frintm", "frintp", "frintz", "frinta", "fcvtzs", "fcvtzu", "scvtf", "ucvtf"):
            asm64(f"{n}_half8h", f"{n} %0.8h, %1.8h")
        for n in ("fabs", "fneg", "fsqrt", "frintn", "frintm", "frintp", "frintz", "frinta"):
            asm64(f"{n}_half", f"{n} %h0, %h1")
        for w, t in (("w", "u32"), ("x", "u64")):
            for n in ("fcvtzs", "fcvtzu"):
                add(f"{n}_half{w}", f"u64 r = 0; __asm__(\"{n} %{w}0, %h1\" : \"=r\"(r) : \"w\"(vld1q_u8((u8 *)a))); *({t} *)o = r;")
            for n in ("scvtf", "ucvtf"):
                add(f"{n}_half{w}", f"uint8x16_t r; __asm__(\"{n} %h0, %{w}1\" : \"=w\"(r) : \"r\"(*(u64 *)a >> (*(u64 *)b & 63))); vst1q_u8((u8 *)o, r);")
        for c in ("gt", "ge", "eq", "mi", "vs"):
            add(f"compare_half_{c}", f"u32 r; __asm__(\"fcmp %h1, %h2; cset %w0, {c}\" : \"=r\"(r) : \"w\"(vld1q_u8((u8 *)a)), \"w\"(vld1q_u8((u8 *)b)) : \"cc\"); *(u32 *)o = r;")
        add("casp", "register u64 x0 __asm__(\"x0\") = *(u64 *)b, x1 __asm__(\"x1\") = 5, x2 __asm__(\"x2\") = ((u64 *)a)[2], x3 __asm__(\"x3\") = 9; ((u64 *)o)[0] = *(u64 *)a & 1 ? x0 : 7; ((u64 *)o)[1] = 5; "
            "__asm__(\"caspal x0, x1, x2, x3, [%4]\" : \"+r\"(x0), \"+r\"(x1) : \"r\"(x2), \"r\"(x3), \"r\"((u64 *)o) : \"memory\"); ((u64 *)o)[4] = x0; ((u64 *)o)[5] = x1;")
        add("caspw", "register u32 x0 __asm__(\"w0\") = *(u32 *)b, x1 __asm__(\"w1\") = 5, x2 __asm__(\"w2\") = ((u32 *)a)[2], x3 __asm__(\"w3\") = 9; ((u32 *)o)[0] = *(u32 *)a & 1 ? x0 : 7; ((u32 *)o)[1] = 5; "
            "__asm__(\"casp w0, w1, w2, w3, [%4]\" : \"+r\"(x0), \"+r\"(x1) : \"r\"(x2), \"r\"(x3), \"r\"((u64 *)o) : \"memory\"); ((u32 *)o)[4] = x0; ((u32 *)o)[5] = x1;")
    else:
        for p in ("s", "u", "q", "uq", "sh", "uh"):
            for n in ("asx", "sax"):
                sel = "; sel %1, %2, %3" if p in "su" else "; mov %1, #0"
                add(f"i_{p}{n}", f"u32 r, s; __asm__(\"{p}{n} %0, %2, %3{sel}\" : \"=&r\"(r), \"=&r\"(s) : \"r\"(*(u32 *)a), \"r\"(*(u32 *)b)); *(u32 *)o = r; ((u32 *)o)[1] = s;")
        for n in ("vqrdmlah", "vqrdmlsh"):
            for w in (16, 32):
                asm64(f"{n}_{w}", f"{n}.s{w} %q0, %q1, %q2")
        asm64("vusdot", "vusdot.s8 %q0, %q1, %q2")
        for n in ("vsmmla.s8", "vummla.u8", "vusmmla.s8"):
            asm64(n[:-3], f"{n} %q0, %q1, %q2")
        for q in (90, 270):
            asm64(f"vcadd_f{q}", f"vcadd.f32 %q0, %q1, %q2, #{q}")
        for q in (0, 90, 180, 270):
            asm64(f"vcmla_f{q}", f"vcmla.f32 %q0, %q1, %q2, #{q}")

if sys.argv[2:3] == ["new"]:                                               # reva-more-04: bfloat16, long half-size products, tags, new whole-number words, SVE counters, half size on 32-bit ARM
    rows, used = [], set()
    A = "u64 x = *(u64 *)a, y = *(u64 *)b, r = 0; "
    if ARM64:
        for g, h in (("2s", "4h"), ("4s", "8h")):
            asm64(f"bfdot_{g}_f", f"bfdot %0.{g}, %1.{h}, %2.{h}")
            asm64(f"bfdot_{g}_lane_f", f"bfdot %0.{g}, %1.{h}, %2.2h[3]")
            for n in ("fmlal", "fmlal2", "fmlsl", "fmlsl2"):
                i = {"2s": "2h", "4s": "4h"}[g]
                asm64(f"{n}_{g}_f", f"{n} %0.{g}, %1.{i}, %2.{i}")
                asm64(f"{n}_{g}_lane_f", f"mov v7.16b, %2.16b\\n {n} %0.{g}, %1.{i}, v7.h[5]")
        for n in ("bfmmla", "bfmlalb", "bfmlalt"):
            asm64(f"{n}_f", f"{n} %0.4s, %1.8h, %2.8h")
        for n in ("bfmlalb", "bfmlalt"):
            asm64(f"{n}_lane_f", f"mov v7.16b, %2.16b\\n {n} %0.4s, %1.8h, v7.h[6]")
        asm64("bfcvt_half", "bfcvt %h0, %s1")
        asm64("bfcvtn_half", "bfcvtn %0.4h, %1.4s")
        asm64("bfcvtn2_half", "bfcvtn2 %0.8h, %1.4s")
        for n in ("frint32z", "frint32x", "frint64z", "frint64x"):
            asm64(f"{n}_s_f", f"{n} %s0, %s1")
            asm64(f"{n}_d_f", f"{n} %d0, %d1")
            for g in ("2s", "4s", "2d"):
                asm64(f"{n}_{g}_f", f"{n} %0.{g}, %1.{g}")
        for g in ("4h", "8h"):
            for q in (90, 270):
                asm64(f"fcadd_{g}_{q}_half", f"fcadd %0.{g}, %1.{g}, %2.{g}, #{q}")
            for q in (0, 90, 180, 270):
                asm64(f"fcmla_{g}_{q}_half", f"fcmla %0.{g}, %1.{g}, %2.{g}, #{q}")
        asm64("fcmla_lane_half", "fcmla %0.8h, %1.8h, %2.h[3], #90")
        for w in "wx":
            for n in ("smax", "smin", "umax", "umin"):
                add(f"{n}_{w}", A + f"__asm__(\"{n} %{w}0, %{w}1, %{w}2\" : \"=r\"(r) : \"r\"(x), \"r\"(y)); *(u64 *)o = r;")
                add(f"{n}_{w}_n", A + f"__asm__(\"{n} %{w}0, %{w}1, #{'-77' if n[0] == 's' else '177'}\" : \"=r\"(r) : \"r\"(x)); *(u64 *)o = r;")
            for n in ("ctz", "cnt", "abs"):
                add(f"{n}_{w}", A + f"__asm__(\"{n} %{w}0, %{w}1\" : \"=r\"(r) : \"r\"(x)); *(u64 *)o = r;")
        for i, t in enumerate(("cntb %0", "cnth %0", "cntw %0, vl3", "cntd %0, pow2, mul #3", "cntb %0, mul3, mul #16", "cnth %0, mul4", "cntb %0, vl256", "cntb %0, vl32", "incb %0", "decd %0, vl2, mul #5", "inch %0, all, mul #2", "decw %0", "rdvl %0, #-3",
                               "addvl %0, %1, #5", "addpl %0, %1, #-9")):
            add(f"sve_count{i}", A + f"r = x; __asm__(\"{t}\" : \"+r\"(r) : \"r\"(y)); *(u64 *)o = r;")
        P = "u64 p = (u64)tagged + (*(u8 *)a & 0xf0), r = p, y = *(u64 *)b; "
        add("tag_irg", P + "__asm__(\"irg %0, %1, %2\" : \"=r\"(r) : \"r\"(p), \"r\"((u64)(u16)~(1 << (y & 15)))); *(u64 *)o = r;")
        for i, t in enumerate(("addg %0, %1, #0, #0", "addg %0, %1, #64, #7", "subg %0, %1, #1008, #15", "addg %0, %1, #16, #15")):
            add(f"tag_step{i}", P + f"p |= (y & 15) << 56; __asm__(\"{t}\" : \"=r\"(r) : \"r\"(p)); *(u64 *)o = r;")
        add("tag_gmi", A + "__asm__(\"gmi %0, %1, %2\" : \"=r\"(r) : \"r\"(x), \"r\"(y)); *(u64 *)o = r;")
        add("tag_subp", A + "__asm__(\"subp %0, %1, %2\" : \"=r\"(r) : \"r\"(x), \"r\"(y)); *(u64 *)o = r;")
        for n in ("stg", "st2g", "stzg", "stz2g"):
            add(f"tag_{n}", P + f"u64 q = p & ~31ull; u64 t = q | (y & 15) << 56, s = q, u = 0, v = 0; __asm__(\"stg %1, [%1]\\n str %3, [%1]\\n {n} %2, [%0], #32\\n ldg %4, [%1]\\n ldr %5, [%2]\" : \"+r\"(s) : \"r\"(q), \"r\"(t), \"r\"(y), \"r\"(u), \"r\"(v) : \"memory\"); "
                f"__asm__(\"ldg %0, [%2]\\n ldg %1, [%2, #16]\" : \"+r\"(u), \"+r\"(v) : \"r\"(q)); ((u64 *)o)[0] = s; ((u64 *)o)[1] = u; ((u64 *)o)[2] = v; ((u64 *)o)[3] = *(u64 *)t; __asm__(\"st2g %0, [%0]\" : : \"r\"(q) : \"memory\");")
        add("tag_stgp", P + "u64 q = p & ~31ull; __asm__(\"stgp %1, %2, [%0, #16]!\" : \"+r\"(q) : \"r\"(y), \"r\"(p) : \"memory\"); ((u64 *)o)[0] = q; ((u64 *)o)[1] = ((u64 *)q)[0]; ((u64 *)o)[2] = ((u64 *)q)[1];")
    else:
        def one32(name, text, more=""):
            add(name, f"register f32 r __asm__(\"s8\") = *(f32 *)((u8 *)b + 32), x __asm__(\"s9\") = *(f32 *)a, y __asm__(\"s10\") = *(f32 *)b; __asm__(\"{text}\" : \"+t\"(r) : \"t\"(x), \"t\"(y){more}); *(f32 *)o = r;")
        for n in ("vadd", "vsub", "vmul", "vfma", "vfms", "vmla", "vmls", "vabd", "vmax", "vmin", "vmaxnm", "vminnm", "vceq", "vcge", "vcgt", "vacge", "vacgt", "vrecps"):
            asm64(f"{n}_half", f"{n}.f16 %q0, %q1, %q2")
            asm64(f"{n}_d_half", f"{n}.f16 %e0, %e1, %e2")
        for n in ("vpadd", "vpmax", "vpmin"):
            asm64(f"{n}_half", f"{n}.f16 %e0, %e1, %e2")
        for n in ("vmul", "vmla", "vmls"):
            asm64(f"{n}_lane_half", f"vmov d7, %f2\\n {n}.f16 %q0, %q1, d7[1]")
        for n in ("vceq", "vcge", "vcgt", "vcle", "vclt"):
            asm64(f"{n}_zero_half", f"{n}.f16 %q0, %q1, #0")
        for n in ("vabs", "vneg", "vrintn", "vrintx", "vrinta", "vrintz", "vrintm", "vrintp"):
            asm64(f"{n}_half", f"{n}.f16 %q0, %q1")
        for t in ("f16.s16", "f16.u16", "s16.f16", "u16.f16"):
            asm64(f"vcvt_{t.replace('.', '')}_half", f"vcvt.{t} %q0, %q1")
            asm64(f"vcvt_{t.replace('.', '')}_n_half", f"vcvt.{t} %q0, %q1, #5")
        for m in "anpm":
            asm64(f"vcvt{m}_s_half", f"vcvt{m}.s16.f16 %q0, %q1")
            asm64(f"vcvt{m}_u_half", f"vcvt{m}.u16.f16 %q0, %q1")
        for q in (90, 270):
            asm64(f"vcadd_{q}_half", f"vcadd.f16 %q0, %q1, %q2, #{q}")
        for q in (0, 90, 180, 270):
            asm64(f"vcmla_{q}_half", f"vcmla.f16 %q0, %q1, %q2, #{q}")
        asm64("vcmla_lane_half", "vmov d7, %f2\\n vcmla.f16 %q0, %q1, d7[1], #270")
        for n in ("vadd", "vsub", "vmul", "vdiv", "vnmul", "vmla", "vmls", "vnmla", "vnmls", "vfma", "vfms", "vfnma", "vfnms", "vmaxnm", "vminnm"):
            one32(f"{n}_one_half", f"{n}.f16 %0, %1, %2")
        for n in ("vabs", "vneg", "vsqrt", "vrintz", "vrintx", "vrintr", "vrinta", "vrintn", "vrintp", "vrintm", "vmovx", "vins"):
            one32(f"{n}_one_half", f"{n}.f16 %0, %1")
        for t in ("s32.f16", "u32.f16", "f16.s32", "f16.u32"):
            one32(f"vcvt_{t.replace('.', '')}_one_half", f"vcvt.{t} %0, %1")
        for m in "anpmr":
            one32(f"vcvt{m}_one_half", f"vcvt{m}.s32.f16 %0, %1")
        for c in ("gt", "ge", "eq", "mi", "vs"):
            add(f"compare32_half_{c}", f"u32 r; __asm__(\"vcmp.f16 %1, %2; vmrs APSR_nzcv, fpscr; mov %0, #0; it {c}; mov{c} %0, #1\" : \"=r\"(r) : \"t\"(*(f32 *)a), \"t\"(*(f32 *)b) : \"cc\"); *(u32 *)o = r;")
        for c in ("eq", "ge", "gt", "vs"):
            add(f"vsel_{c}_half", f"register f32 r __asm__(\"s8\"), x __asm__(\"s9\") = *(f32 *)a, y __asm__(\"s10\") = *(f32 *)b; __asm__(\"cmp %3, %4\\n vsel{c}.f16 %0, %1, %2\" : \"=t\"(r) : \"t\"(x), \"t\"(y), \"r\"(((u32 *)a)[1]), \"r\"(((u32 *)b)[1]) : \"cc\"); *(f32 *)o = r;")
        add("moves_half", "register f32 r __asm__(\"s8\"), s __asm__(\"s9\"), t __asm__(\"s10\"); u32 u; __asm__(\"vldr.16 %0, [%4, #6]\\n vmov.f16 %1, #-1.75\\n vmov.f16 %2, %5\\n vmov.f16 %3, %2\\n vstr.16 %0, [%6, #14]\" : \"=&t\"(r), \"=&t\"(s), \"=&t\"(t), \"=&r\"(u) : \"r\"(a), \"r\"(*(u32 *)b), \"r\"(o) : \"memory\"); ((f32 *)o)[0] = r; ((f32 *)o)[1] = s; ((f32 *)o)[2] = t; ((u32 *)o)[4] = u;")
        asm64("vdot_bf_f", "vdot.bf16 %q0, %q1, %q2")
        asm64("vdot_bf_d_f", "vdot.bf16 %e0, %e1, %e2")
        asm64("vdot_bf_lane_f", "vmov d7, %f2\\n vdot.bf16 %q0, %q1, d7[1]")
        asm64("vmmla_bf_f", "vmmla.bf16 %q0, %q1, %q2")
        for n in ("vfmab", "vfmat"):
            asm64(f"{n}_bf_f", f"{n}.bf16 %q0, %q1, %q2")
            asm64(f"{n}_bf_lane_f", f"vmov d7, %f2\\n {n}.bf16 %q0, %q1, d7[2]")
        for n in ("vcvtb", "vcvtt"):
            one32(f"{n}_bf_half", f"{n}.bf16.f32 %0, %1")
        asm64("vcvt_bf_half", "vcvt.bf16.f32 %e0, %q1")
        for n in ("vfmal", "vfmsl"):
            asm64(f"{n}_f", f"vmov d6, %e1\\n vmov d7, %f2\\n {n}.f16 %q0, d6, d7")
            asm64(f"{n}_d_f", f"vmov d6, %e1\\n vmov d7, %f2\\n {n}.f16 %e0, s13, s14")
            asm64(f"{n}_lane_f", f"vmov d6, %e1\\n vmov d7, %f2\\n {n}.f16 %q0, d6, d7[2]")

print("""/* LAB ONLY (rx-09): made by lab/pseudo_neon.py. */
#define _GNU_SOURCE
#include <arm_neon.h>
#include <arm_acle.h>
#include <dlfcn.h>
#include <fenv.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned u32; typedef unsigned long long u64; typedef signed char i8; typedef short i16; typedef int i32; typedef long long i64;
typedef float f32; typedef double f64;
#define vreinterpret_u8_u8(x) (x)
#define vreinterpretq_u8_u8(x) (x)
""")
if sys.argv[2:3] == ["new"] and ARM64:                                      # memory with tags
    print("""#include <sys/mman.h>
#include <sys/prctl.h>
char *tagged;
__attribute__((constructor)) static void with_tags(void) { prctl(55, 1 | 1 << 1 | 0xfffe << 3, 0, 0, 0); tagged = mmap(0, 4096, PROT_READ | PROT_WRITE | 0x20, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); }""")
for name, body in rows:
    print(f"__attribute__((noinline, aligned(8))) int {name}(void *a, void *b, void *o) {{ {body} return 0; }}")
print("static struct { const char *name; int (*f)(void *, void *, void *); } list[] = {" + ", ".join(f'{{"p_{n}", {n}}}' for n, _ in rows) + "};")
print(r"""
static unsigned long long seed = 88172645463325252ULL;
static unsigned long long next(void) { seed ^= seed << 13; seed ^= seed >> 7; return seed ^= seed << 17; }
static void fill(unsigned char *p) {
  static const double odd[] = {0, -0.0, 1, -1, 0.5, 2.5, -2.5, 1e9, -3e10, 1e-9, 1.0 / 0.0, -1.0 / 0.0, 4, 1e300, 70000, 65520};
  int kind = next() % 4;
  for (int i = 0; i < 8; i++) { unsigned long long r = next(); double d = r % 5 == 0 ? odd[(r >> 8) % 16] : (double)(long long)(r >> 32) / 4294967.0 - 500; float f[2] = {d, odd[(r >> 20) % 16] + (int)(r >> 50)};
    if (kind == 0) memcpy(p + 8 * i, &r, 8); else if (kind == 1) memcpy(p + 8 * i, &d, 8); else if (kind == 2) memcpy(p + 8 * i, f, 8);
    else for (int j = 0; j < 8; j++) p[8 * i + j] = (r >> 60 & 1) ? 0x80 * (j % 2) : (r >> 61 & 1) ? (j % 2 ? 0x7f : 0xff) : (r >> j & 1) ? 0xff : 0; } }
int main(int argc, char **argv) {
  void *book = dlopen(argv[1], RTLD_NOW);
  if (!book) { puts(dlerror()); return 2; }
  int total = 0, right = 0, only = argc > 2 ? atoi(argv[2]) : 0;
  setvbuf(stdout, 0, _IONBF, 0);
  for (unsigned n = 0; n < sizeof list / sizeof *list; n++) {
    int (*g)(void *, void *, void *) = dlsym(book, list[n].name), bad = 0;
    if (!g) { printf("NOT THERE %s\n", list[n].name); continue; }
    fprintf(stderr, "%s\n", list[n].name);
    for (int i = 0; i < 1500; i++) {
      _Alignas(16) unsigned long long a[8], b[8], x[8] = {0}, y[8] = {0};
      fill((void *)a); fill((void *)b);
      int r = list[n].f(a, b, x), s = g(a, b, y), same = r == s && !memcmp(x, y, 64);
      if (!same && (strstr(list[n].name, "_f") || strstr(list[n].name, "fcadd") || strstr(list[n].name, "half") || strstr(list[n].name, "_one")) && r == s) { same = 1;            /* two results that are no numbers count as equal: which one it is differs */
        for (int j = 0; j < 16; j++) { unsigned p = ((unsigned *)x)[j], q = ((unsigned *)y)[j]; unsigned long long P = x[j / 2] << 1, Q = y[j / 2] << 1;
          if (p != q && !((p << 1) > 0xff000000 && (q << 1) > 0xff000000) && !(P > 0xffe0000000000000 && Q > 0xffe0000000000000)) same = 0; } }
      if (!same && r == s && strstr(list[n].name, "_half")) { same = 1;                                                   /* the same for numbers of 16 bits */
        for (int j = 0; j < 32; j++) { unsigned p = ((unsigned short *)x)[j], q = ((unsigned short *)y)[j]; if (p != q && !((p & 0x7fff) > 0x7c00 && (q & 0x7fff) > 0x7c00)) same = 0; } }
      if (!same && !bad++) printf("DIFFERENT %s: in %016llx %016llx %016llx %016llx out %016llx %016llx | %016llx %016llx\n", list[n].name, a[0], a[1], b[0], b[1], x[0], x[1], y[0], y[1]);
    }
    total++; right += !bad;
  }
  printf("functions %d, all 1500 results equal in %d\n", total, right);
  return 0;
}""")
