"""LAB ONLY (reva-more-04): writes the C test program for MIPS DSP or MSA, one function per instruction, for lab/oracle_pseudo_mips.py.
    python3 lab/pseudo_mips.py dsp|msa > test.c
Every function gets two places with 64 random bytes and one place for the result: f(in, in2, out)."""
import sys

DSP = sys.argv[1] == "dsp"
rows, used = [], set()


def add(name, body):
    name = "n_" + name.replace(".", "_")
    assert name not in used, name
    used.add(name)
    rows.append((name, body))


if DSP:
    START = "u32 r = ((u32 *)b)[4], p = *(u32 *)a, q = *(u32 *)b, c = ((u32 *)a)[4] & 0x0fff3fbf, n; "
    END = " __asm__ volatile(\"rddsp %0, 63\" : \"=r\"(n)); ((u32 *)o)[0] = r; ((u32 *)o)[1] = n;"

    def one(name, text, more="", mask="", kept="r"):
        """%0 result (and input), %1 %2 inputs; the notes are written before and read after."""
        add(name, START + mask + f"__asm__ volatile(\"wrdsp %3, 63\\n {text}\" : \"+r\"(r) : \"r\"(p), \"r\"(q), \"r\"(c)); " + END)

    def acc(name, text, mask=""):
        """%0 %1: the pair hi and lo (here $ac2)."""
        add(name, START + mask + "u32 lo = ((u32 *)a)[5], hi = (i32)((u32 *)a)[6] >> (q & 31); " + f"__asm__ volatile(\"wrdsp %5, 63\\n mtlo %1, $ac2\\n mthi %2, $ac2\\n {text}\\n mflo %1, $ac2\\n mfhi %2, $ac2\" : \"+r\"(r), \"+r\"(lo), \"+r\"(hi) : \"r\"(p), \"r\"(q), \"r\"(c)); " + END
            + " ((u32 *)o)[2] = lo; ((u32 *)o)[3] = hi;")
    THREE = ("addq.ph addq_s.ph addq_s.w addu.qb addu_s.qb addu.ph addu_s.ph subq.ph subq_s.ph subq_s.w subu.qb subu_s.qb subu.ph subu_s.ph addqh.ph addqh_r.ph addqh.w addqh_r.w subqh.ph subqh_r.ph subqh.w subqh_r.w adduh.qb adduh_r.qb "
             "subuh.qb subuh_r.qb mul.ph mul_s.ph mulq_rs.ph mulq_s.ph mulq_rs.w mulq_s.w muleq_s.w.phl muleq_s.w.phr muleu_s.ph.qbl muleu_s.ph.qbr precr.qb.ph precrq.qb.ph precrq.ph.w precrq_rs.ph.w precrqu_s.qb.ph packrl.ph pick.qb pick.ph "
             "cmpgu.eq.qb cmpgu.lt.qb cmpgu.le.qb cmpgdu.eq.qb cmpgdu.lt.qb cmpgdu.le.qb addsc addwc modsub")
    for n in THREE.split():
        one(n, f"{n} %0, %1, %2")
    for n in "shllv.qb shllv.ph shllv_s.ph shllv_s.w shrav.qb shrav_r.qb shrav.ph shrav_r.ph shrav_r.w shrlv.qb shrlv.ph".split():
        one(n, f"{n} %0, %1, %2")
    for n in "shll.qb:3 shll.ph:5 shll_s.ph:9 shll_s.w:13 shra.qb:2 shra_r.qb:3 shra.ph:7 shra_r.ph:4 shra_r.w:17 shrl.qb:5 shrl.ph:11 shra_r.w:0 shll_s.ph:0".split():
        n, by = n.split(":")
        one(f"{n}_by{by}", f"{n} %0, %1, {by}")
    for n in "cmp.eq.ph cmp.lt.ph cmp.le.ph cmpu.eq.qb cmpu.lt.qb cmpu.le.qb".split():
        one(n, f"{n} %1, %2")
    for n in "absq_s.qb absq_s.ph absq_s.w preceq.w.phl preceq.w.phr precequ.ph.qbl precequ.ph.qbr precequ.ph.qbla precequ.ph.qbra preceu.ph.qbl preceu.ph.qbr preceu.ph.qbla preceu.ph.qbra raddu.w.qb bitrev replv.qb replv.ph".split():
        one(n, f"{n} %0, %1")
    one("insv", "insv %0, %1", mask="{ u32 at = q & 31, size = (q >> 5 & 31) % (33 - at); c = (c & ~0x1fbf) | at | size << 7; if (!size) c |= 1 << 7; } ")
    for n, by in (("append", 0), ("append", 9), ("prepend", 0), ("prepend", 23), ("balign", 1), ("balign", 3), ("precr_sra.ph.w", 0), ("precr_sra.ph.w", 6), ("precr_sra_r.ph.w", 0), ("precr_sra_r.ph.w", 31)):
        one(f"{n}_by{by}", f"{n} %0, %1, {by}")
    one("repl_qb", "repl.qb %0, 201")
    one("repl_ph", "repl.ph %0, -77")
    for m in (1, 2, 4, 8, 16, 32, 21):
        one(f"wrdsp_{m}", f"wrdsp %1, {m}\\n rddsp %0, {m ^ 7}")
    one("bposge", "li %0, 7\\n bposge32 1f\\n nop\\n li %0, 9\\n 1:")
    for n in "lwx lhx lbux".split():
        one(n, f"andi %2, %2, 60\\n {n} %0, %2(%4)")
    rows[-3:] = [(n, t.replace('"r"(c))', '"r"(c), "r"(a))').replace("andi %2, %2, 60\\n ", "").replace('"r"(q)', '"r"(q & 60)')) for n, t in rows[-3:]]
    for n in ("dpa.w.ph dps.w.ph dpax.w.ph dpsx.w.ph mulsa.w.ph dpau.h.qbl dpau.h.qbr dpsu.h.qbl dpsu.h.qbr dpaq_s.w.ph dpsq_s.w.ph dpaqx_s.w.ph dpsqx_s.w.ph dpaqx_sa.w.ph dpsqx_sa.w.ph mulsaq_s.w.ph "
              "dpaq_sa.l.w dpsq_sa.l.w maq_s.w.phl maq_s.w.phr maq_sa.w.phl maq_sa.w.phr mult multu madd maddu msub msubu").split():
        acc(n, f"{n} $ac2, %3, %4")
    for n in "extr.w extr_r.w extr_rs.w extr_s.h".split():
        for by in (0, 1, 14, 31):
            acc(f"{n}_by{by}", f"{n} %0, $ac2, {by}")
        acc(n.replace(".", "v.", 1) if "_" not in n else n.replace("_", "v_", 1), (n.replace(".", "v.", 1) if "_" not in n else n.replace("_", "v_", 1)) + " %0, $ac2, %4")
    KNOWN = "c = (c & ~0x3fu) | (31 + (q >> 8 & 31)); "                    # the position is high enough: else the result is not defined
    for n in ("extp", "extpdp"):
        for by in (0, 7, 31):
            acc(f"{n}_by{by}", f"{n} %0, $ac2, {by}", KNOWN)
        acc(f"{n}v", f"{n}v %0, $ac2, %4", KNOWN)
    for by in (0, 5, 31, -1, -32):
        acc(f"shilo_{by}".replace("-", "m"), f"shilo $ac2, {by}")
    acc("shilov", "shilov $ac2, %4")
    acc("mthlip", "mthlip %3, $ac2", "c = (c & ~0x3fu) | (q >> 9 & 31); ")
else:
    def msa(name, text, df="d", three=True):
        """$w0 result (and input), $w1 $w2 inputs."""
        add(name, f"__asm__ volatile(\"ld.{df} $w0, 16(%1)\\n ld.{df} $w1, 0(%0)\\n ld.{df} $w2, 0(%1)\\n {text}\\n st.{df} $w0, 0(%2)\" : : \"r\"(a), \"r\"(b), \"r\"(o), \"r\"(*(u32 *)b) : \"$f0\", \"$f1\", \"$f2\", \"memory\");")
    ALL = ("sll sra srl bclr bset bneg binsl binsr addv subv max_s max_u min_s min_u max_a min_a ceq clt_s clt_u cle_s cle_u add_a adds_a adds_s adds_u ave_s ave_u aver_s aver_u subs_s subs_u subsus_u subsuu_s asub_s asub_u "
           "mulv maddv msubv div_s div_u mod_s mod_u pckev pckod ilvl ilvr ilvev ilvod vshf srar srlr").split()
    for df in "bhwd":
        w = {"b": 8, "h": 16, "w": 32, "d": 64}[df]
        for n in ALL:
            msa(f"{n}_{df}", f"{n}.{df} $w0, $w1, $w2", df)
        if df != "b":
            for n in "dotp_s dotp_u dpadd_s dpadd_u dpsub_s dpsub_u hadd_s hadd_u hsub_s hsub_u".split():
                msa(f"{n}_{df}", f"{n}.{df} $w0, $w1, $w2", df)
        for n in "addvi subvi maxi_u mini_u clti_u clei_u".split():
            msa(f"{n}_{df}", f"{n}.{df} $w0, $w1, 21", df)
        for n in "maxi_s mini_s ceqi clti_s clei_s".split():
            msa(f"{n}_{df}", f"{n}.{df} $w0, $w1, -3", df)
        for n in "slli srai srli bclri bseti bnegi binsli binsri sat_s sat_u srari srlri".split():
            for by in (0, w // 2 - 1, w - 1):
                msa(f"{n}_{df}_{by}", f"{n}.{df} $w0, $w1, {by}", df)
        msa(f"ldi_{df}", f"ldi.{df} $w0, -77", df)
        msa(f"sld_{df}", f"sld.{df} $w0, $w1[%3]", df)
        msa(f"sldi_{df}", f"sldi.{df} $w0, $w1[{ {'b': 5, 'h': 3, 'w': 2, 'd': 1}[df]}]", df)
        msa(f"splat_{df}", f"splat.{df} $w0, $w1[%3]", df)
        for i in (0, 128 // w - 1):
            msa(f"splati_{df}_{i}", f"splati.{df} $w0, $w1[{i}]", df)
            msa(f"insve_{df}_{i}", f"insve.{df} $w0[{i}], $w1[0]", df)
            if df != "d":
                msa(f"insert_{df}_{i}", f"insert.{df} $w0[{i}], %3", df)
                add(f"copy_{df}_{i}", f"u32 r, s = 0; __asm__ volatile(\"ld.{df} $w1, 0(%2)\\n copy_s.{df} %0, $w1[{i}]\\n {'copy_u' if df != 'w' else 'copy_s'}.{df} %1, $w1[{i}]\" : \"=&r\"(r), \"=&r\"(s) : \"r\"(a) : \"$f1\"); ((u32 *)o)[0] = r; ((u32 *)o)[1] = s;")
        if df != "d":
            msa(f"fill_{df}", f"fill.{df} $w0, %3", df)
            msa(f"shf_{df}", f"shf.{df} $w0, $w1, 0x{ {'b': '1b', 'h': '9c', 'w': '72'}[df]}", df)
        for n in "pcnt nloc nlzc".split():
            msa(f"{n}_{df}", f"{n}.{df} $w0, $w1", df)
        for z in ("bz", "bnz"):
            add(f"{z}_{df}", f"u32 r = 1; __asm__ volatile(\"ld.{df} $w1, 0(%1)\\n .set noreorder\\n {z}.{df} $w1, 1f\\n nop\\n li %0, 2\\n 1: .set reorder\" : \"+r\"(r) : \"r\"(a) : \"$f1\"); *(u32 *)o = r;")
    for n in "and.v or.v nor.v xor.v bmnz.v bmz.v bsel.v".split():
        msa(n, f"{n} $w0, $w1, $w2")
    for n in "andi.b ori.b nori.b xori.b bmnzi.b bmzi.b bseli.b".split():
        msa(n, f"{n} $w0, $w1, 0x5a", "b")
    msa("move.v", "move.v $w0, $w1")
    add("bz_v", "u32 r = 1; __asm__ volatile(\"ld.b $w1, 0(%1)\\n .set noreorder\\n bz.v $w1, 1f\\n nop\\n li %0, 2\\n 1: .set reorder\" : \"+r\"(r) : \"r\"(a) : \"$f1\"); *(u32 *)o = r;")
    for df in "wd":
        for n in ("fcaf fcun fceq fcueq fclt fcult fcle fcule fcor fcune fcne fslt fsule fadd fsub fmul fdiv fmadd fmsub fexp2 fmin fmin_a fmax fmax_a").split():
            msa(f"{n}_{df}_real", f"{n}.{df} $w0, $w1, $w2", df)
        for n in "fclass ftrunc_s ftrunc_u fsqrt frsqrt frcp frint flog2 fexupl fexupr ffql ffqr ftint_s ftint_u ffint_s ffint_u".split():
            msa(f"{n}_{df}_real", f"{n}.{df} $w0, $w1", df)
    for df in "hw":
        for n in "fexdo ftq mul_q madd_q msub_q mulr_q maddr_q msubr_q".split():
            msa(f"{n}_{df}" + ("_real" if n[0] == "f" else ""), f"{n}.{df} $w0, $w1, $w2", df)
    add("float_shares", "f64 r; __asm__ volatile(\"ld.d $w1, 0(%1)\\n add.d %0, $f1, $f1\" : \"=f\"(r) : \"r\"(a) : \"$f1\"); *(f64 *)o = r; f32 s; __asm__ volatile(\"ld.w $w3, 0(%1)\\n add.s %0, $f3, $f3\" : \"=f\"(s) : \"r\"(b) : \"$f3\"); ((f32 *)o)[2] = s;")
    add("float_real", "f64 x = *(f64 *)a, y = *(f64 *)b; ((f64 *)o)[0] = x * y + 1.5; ((f32 *)o)[2] = (f32)x; ((f64 *)o)[2] = *(f32 *)a; ((i32 *)o)[7] = x > y;")

print("""/* LAB ONLY: made by lab/pseudo_mips.py. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned u32; typedef unsigned long long u64; typedef signed char i8; typedef short i16; typedef int i32; typedef long long i64;
typedef float f32; typedef double f64;
""")
for name, body in rows:
    print(f"__attribute__((noinline)) int {name}(void *a, void *b, void *o) {{ {body} return 0; }}")
print("static struct { const char *name; int (*f)(void *, void *, void *); } list[] = {" + ", ".join(f'{{"p_{n}", {n}}}' for n, _ in rows) + "};")
print(r"""
static unsigned long long seed = 88172645463325252ULL;
static unsigned long long next(void) { seed ^= seed << 13; seed ^= seed >> 7; return seed ^= seed << 17; }
static void fill(unsigned char *p) {
  static const double odd[] = {0, -0.0, 1, -1, 0.5, 2.5, -2.5, 1e9, -3e10, 1e-9, 1.0 / 0.0, -1.0 / 0.0, 4, 1e300, 70000, 65520};
  int kind = next() % 5;
  for (int i = 0; i < 8; i++) { unsigned long long r = next(); double d = r % 5 == 0 ? odd[(r >> 8) % 16] : (double)(long long)(r >> 32) / 4294967.0 - 500; float f[2] = {d, odd[(r >> 20) % 16] + (int)(r >> 50)};
    if (kind == 0) memcpy(p + 8 * i, &r, 8); else if (kind == 1) memcpy(p + 8 * i, &d, 8); else if (kind == 2) memcpy(p + 8 * i, f, 8);
    else if (kind == 3) for (int j = 0; j < 4; j++) { static const short edge[] = {0, 1, -1, -32768, 32767, -32767, 255, 256}; short x = edge[(r >> 3 * j) & 7]; memcpy(p + 8 * i + 2 * j, &x, 2); }
    else for (int j = 0; j < 8; j++) p[8 * i + j] = (r >> 60 & 1) ? 0x80 * (j % 2) : (r >> 61 & 1) ? (j % 2 ? 0x7f : 0xff) : (r >> j & 1) ? 0xff : 0; } }
static int no_number32(u32 a) { return a << 1 > 0xff000000u; }
static int no_number64(u64 a) { return a << 1 > 0xffe0000000000000ull; }
static int no_number16(u16 a) { return (a & 0x7fff) > 0x7c00; }
int main(int argc, char **argv) {
  void *book = dlopen(argv[1], RTLD_NOW);
  if (!book) { puts(dlerror()); return 2; }
  int total = 0, right = 0;
  setvbuf(stdout, 0, _IONBF, 0);
  for (unsigned n = 0; n < sizeof list / sizeof *list; n++) {
    int (*g)(void *, void *, void *) = dlsym(book, list[n].name), bad = 0;
    if (!g) { printf("NOT THERE %s\n", list[n].name); continue; }
    fprintf(stderr, "%s\n", list[n].name);
    for (int i = 0; i < 1500; i++) {
      _Alignas(16) unsigned long long a[8], b[8], x[8] = {0}, y[8] = {0};
      fill((void *)a); fill((void *)b);
      int r = list[n].f(a, b, x), s = g(a, b, y), same = r == s && !memcmp(x, y, 64);
      if (!same && r == s && strstr(list[n].name, "_real")) {            /* two results that are no numbers count as equal */
        int d = 1, w = 1, h = 1;
        for (int j = 0; j < 8; j++) d &= x[j] == y[j] || no_number64(x[j]) && no_number64(y[j]);
        for (int j = 0; j < 16; j++) { u32 p = ((u32 *)x)[j], q = ((u32 *)y)[j]; w &= p == q || no_number32(p) && no_number32(q); }
        for (int j = 0; j < 32; j++) { u16 p = ((u16 *)x)[j], q = ((u16 *)y)[j]; h &= p == q || no_number16(p) && no_number16(q); }
        same = strstr(list[n].name, "_d_") ? d : strstr(list[n].name, "_h_") ? h : strstr(list[n].name, "_w_") ? w : d; }
      if (!same && !bad++) printf("DIFFERENT %s: a %016llx %016llx b %016llx %016llx old %016llx %016llx out %016llx %016llx | %016llx %016llx\n", list[n].name, a[0], a[1], b[0], b[1], b[2], b[3], x[0], x[1], y[0], y[1]);
    }
    total++; right += !bad;
  }
  printf("functions %d, all 1500 results equal in %d\n", total, right);
  return 0;
}""")
