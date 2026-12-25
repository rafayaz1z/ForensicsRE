/* LAB ONLY (reva-final-08): the last vector instructions of x86 code in the pseudo-C: vfixupimm, vp2intersect, vdbpsadbw, the rest of AMD's XOP, 3DNow!.
   Built once with the instructions (the program we read) and once without: then the judge is plain C written from the makers' manuals, because no computer
   of the lab has AVX-512 or XOP. 3DNow! is judged by the real instructions as qemu carries them out (qemu-x86_64 -cpu max,+3dnow,+3dnowext). */
#include <dlfcn.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <x86intrin.h>

typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64;
typedef signed char i8; typedef short i16; typedef int i32; typedef long long i64;
#define ARGS const u8 *a, const u8 *b, u8 *o
#define FUNCTION __attribute__((noinline)) u64
#define L(p) _mm_loadu_si128((const void *)(p))
#define Z(p) _mm512_loadu_si512((const void *)(p))
static i64 clamp(__int128 v, int w) { i64 hi = w == 64 ? 0x7fffffffffffffffll : (1ll << (w - 1)) - 1, lo = -hi - 1; return v > hi ? hi : v < lo ? lo : (i64)v; }
#ifdef REAL
#define X(N, E, ...) FUNCTION i_##N(ARGS) { __m128i x = L(a), y = L(b), z = L(b + 16); (void)y; (void)z; _mm_storeu_si128((void *)o, E); return 0; }
#define W5(N, E, ...) FUNCTION i_##N(ARGS) { __m512i x = Z(a), y = Z(b), z = Z(b + 64); u64 r = 0; (void)y; (void)z; E; return r; }
#else
#define X(N, E, ...) FUNCTION i_##N(ARGS) { __VA_ARGS__; return 0; }
#define W5(N, E, ...) FUNCTION i_##N(ARGS) { u64 r = 0; __VA_ARGS__; return r; }
#endif
#define IN(T, n) const T *n = (const void *)

#ifndef OLD
/* ---- XOP */
static u8 turned(u8 v) { u8 r = 0; for (int i = 0; i < 8; i++) if (v & 1 << i) r |= 128 >> i; return r; }
X(pperm, _mm_perm_epi8(x, y, z), for (int i = 0; i < 16; i++) { u8 s = b[16 + i], v = (s & 31) < 16 ? a[s & 31] : b[(s & 31) - 16];
  switch (s >> 5) { case 1: v = ~v; break; case 2: v = turned(v); break; case 3: v = ~turned(v); break; case 4: v = 0; break; case 5: v = 255; break; case 6: v = v & 128 ? 255 : 0; break; case 7: v = v & 128 ? 0 : 255; } o[i] = v; })
X(frczps, _mm_castps_si128(_mm_frcz_ps(_mm_castsi128_ps(x))), IN(float, p) a; for (int i = 0; i < 4; i++) ((float *)o)[i] = p[i] - truncf(p[i]))
X(frczpd, _mm_castpd_si128(_mm_frcz_pd(_mm_castsi128_pd(x))), IN(double, p) a; for (int i = 0; i < 2; i++) ((double *)o)[i] = p[i] - trunc(p[i]))
X(macswd, _mm_maccd_epi16(x, y, z), IN(i16, p) a; IN(i16, q) b; IN(i32, s) (b + 16); for (int i = 0; i < 4; i++) ((i32 *)o)[i] = (u32)(p[2 * i + 1] * q[2 * i + 1]) + (u32)s[i])
X(macsswd, _mm_maccsd_epi16(x, y, z), IN(i16, p) a; IN(i16, q) b; IN(i32, s) (b + 16); for (int i = 0; i < 4; i++) ((i32 *)o)[i] = clamp((i64)p[2 * i + 1] * q[2 * i + 1] + s[i], 32))
X(macsdql, _mm_macclo_epi32(x, y, z), IN(i32, p) a; IN(i32, q) b; IN(i64, s) (b + 16); for (int i = 0; i < 2; i++) ((i64 *)o)[i] = (u64)((i64)p[2 * i] * q[2 * i]) + (u64)s[i])
X(macsdqh, _mm_macchi_epi32(x, y, z), IN(i32, p) a; IN(i32, q) b; IN(i64, s) (b + 16); for (int i = 0; i < 2; i++) ((i64 *)o)[i] = (u64)((i64)p[2 * i + 1] * q[2 * i + 1]) + (u64)s[i])
X(macssdql, _mm_maccslo_epi32(x, y, z), IN(i32, p) a; IN(i32, q) b; IN(i64, s) (b + 16); for (int i = 0; i < 2; i++) ((i64 *)o)[i] = clamp((__int128)p[2 * i] * q[2 * i] + s[i], 64))
X(macssdqh, _mm_maccshi_epi32(x, y, z), IN(i32, p) a; IN(i32, q) b; IN(i64, s) (b + 16); for (int i = 0; i < 2; i++) ((i64 *)o)[i] = clamp((__int128)p[2 * i + 1] * q[2 * i + 1] + s[i], 64))
X(madcswd, _mm_maddd_epi16(x, y, z), IN(i16, p) a; IN(i16, q) b; IN(i32, s) (b + 16); for (int i = 0; i < 4; i++) ((i32 *)o)[i] = (u32)(p[2 * i] * q[2 * i]) + (u32)(p[2 * i + 1] * q[2 * i + 1]) + (u32)s[i])
X(madcsswd, _mm_maddsd_epi16(x, y, z), IN(i16, p) a; IN(i16, q) b; IN(i32, s) (b + 16); for (int i = 0; i < 4; i++) ((i32 *)o)[i] = clamp((i64)p[2 * i] * q[2 * i] + (i64)p[2 * i + 1] * q[2 * i + 1] + s[i], 32))
#ifdef REAL
FUNCTION i_frczss(ARGS) { __m128 x = _mm_loadu_ps((const void *)a); __asm__("vfrczss %1, %0" : "=x"(x) : "x"(x)); _mm_storeu_ps((void *)o, x); return 0; }
FUNCTION i_frczsd(ARGS) { __m128d x = _mm_loadu_pd((const void *)a); __asm__("vfrczsd %1, %0" : "=x"(x) : "x"(x)); _mm_storeu_pd((void *)o, x); return 0; }
#else
FUNCTION i_frczss(ARGS) { IN(float, p) a; memset(o, 0, 16); ((float *)o)[0] = p[0] - truncf(p[0]); return 0; }
FUNCTION i_frczsd(ARGS) { IN(double, p) a; memset(o, 0, 16); ((double *)o)[0] = p[0] - trunc(p[0]); return 0; }
#endif

/* ---- AVX-512 */
#define FIX(T, U, NAME, QUIET, TOP, NANBITS, MOST, HALFPI) static void NAME(void *to, U old, U src, u32 table) { T x; memcpy(&x, &src, sizeof x); int j; U r; T f = 0; int number = 1; \
  if (isnan(x)) j = src & QUIET ? 0 : 1; else if (x == 0) j = 2; else if (x == 1) j = 3; else if (isinf(x)) j = x < 0 ? 4 : 5; else j = x < 0 ? 6 : 7; \
  switch (table >> (4 * j) & 15) { case 0: r = old; number = 0; break; case 1: r = src; number = 0; break; case 2: r = src | NANBITS; number = 0; break; case 3: r = TOP | NANBITS; number = 0; break; \
  case 4: f = -INFINITY; break; case 5: f = INFINITY; break; case 6: f = signbit(x) ? -INFINITY : INFINITY; break; case 7: f = -0.0; break; case 8: f = 0; break; case 9: f = -1; break; case 10: f = 1; break; \
  case 11: f = 0.5; break; case 12: f = 90; break; case 13: f = HALFPI; break; case 14: f = MOST; break; default: f = -MOST; } if (number) memcpy(&r, &f, sizeof r); memcpy(to, &r, sizeof r); }
FIX(double, u64, fix64, 0x8000000000000ull, 1ull << 63, 0x7ff8000000000000ull, 0x1.fffffffffffffp1023, M_PI_2)
FIX(float, u32, fix32, 0x400000u, 1u << 31, 0x7fc00000u, 0x1.fffffep127f, (float)M_PI_2)
W5(fixpd, _mm512_storeu_pd(o, _mm512_fixupimm_pd(_mm512_castsi512_pd(x), _mm512_castsi512_pd(y), z, 0)), IN(u64, p) a; IN(u64, q) b; IN(u64, t) (b + 64); for (int i = 0; i < 8; i++) fix64(o + 8 * i, p[i], q[i], t[i]))
W5(fixps, _mm512_storeu_ps(o, _mm512_fixupimm_ps(_mm512_castsi512_ps(x), _mm512_castsi512_ps(y), z, 5)), IN(u32, p) a; IN(u32, q) b; IN(u32, t) (b + 64); for (int i = 0; i < 16; i++) fix32(o + 4 * i, p[i], q[i], t[i]))
W5(fixpdm, _mm512_storeu_pd(o, _mm512_maskz_fixupimm_pd(a[64], _mm512_castsi512_pd(x), _mm512_castsi512_pd(y), z, 0)), IN(u64, p) a; IN(u64, q) b; IN(u64, t) (b + 64); for (int i = 0; i < 8; i++) if (a[64] >> i & 1) fix64(o + 8 * i, p[i], q[i], t[i]); else memset(o + 8 * i, 0, 8))
W5(fixpsm, _mm512_storeu_ps(o, _mm512_mask_fixupimm_ps(_mm512_castsi512_ps(x), a[64], _mm512_castsi512_ps(y), z, 0)), IN(u32, p) a; IN(u32, q) b; IN(u32, t) (b + 64); for (int i = 0; i < 16; i++) if (i < 8 && a[64] >> i & 1) fix32(o + 4 * i, p[i], q[i], t[i]); else memcpy(o + 4 * i, a + 4 * i, 4))
W5(fixsd, _mm_storeu_pd((void *)o, _mm_fixupimm_sd(_mm512_castpd512_pd128(_mm512_castsi512_pd(x)), _mm512_castpd512_pd128(_mm512_castsi512_pd(y)), _mm512_castsi512_si128(z), 0)), IN(u64, p) a; IN(u64, q) b; IN(u64, t) (b + 64); fix64(o, p[0], q[0], t[0]); memcpy(o + 8, b + 8, 8))
W5(fixss, _mm_storeu_ps((void *)o, _mm_fixupimm_ss(_mm512_castps512_ps128(_mm512_castsi512_ps(x)), _mm512_castps512_ps128(_mm512_castsi512_ps(y)), _mm512_castsi512_si128(z), 0)), IN(u32, p) a; IN(u32, q) b; IN(u32, t) (b + 64); fix32(o, p[0], q[0], t[0]); memcpy(o + 4, b + 4, 12))
#define SADJUDGE(IMM, LANES) for (int l = 0; l < LANES; l++) { u8 t[16]; for (int i = 0; i < 4; i++) memcpy(t + 4 * i, b + 16 * l + 4 * (IMM >> 2 * i & 3), 4); \
  static const u8 one[8] = {0, 0, 4, 4, 8, 8, 12, 12}, two[8] = {0, 1, 2, 3, 8, 9, 10, 11}; for (int i = 0; i < 8; i++) { int s = 0; for (int j = 0; j < 4; j++) { int d = a[16 * l + one[i] + j] - t[two[i] + j]; s += d < 0 ? -d : d; } ((u16 *)o)[8 * l + i] = s; } }
W5(dbsad0, _mm512_storeu_si512(o, _mm512_dbsad_epu8(x, y, 0)), SADJUDGE(0, 4))
W5(dbsad1b, _mm512_storeu_si512(o, _mm512_dbsad_epu8(x, y, 0x1b)), SADJUDGE(0x1b, 4))
W5(dbsade4, _mm_storeu_si128((void *)o, _mm_dbsad_epu8(_mm512_castsi512_si128(x), _mm512_castsi512_si128(y), 0xe4)), SADJUDGE(0xe4, 1))
W5(dbsadm, _mm256_storeu_si256((void *)o, _mm256_maskz_dbsad_epu8(*(u16 *)(a + 64), _mm512_castsi512_si256(x), _mm512_castsi512_si256(y), 0x72)), SADJUDGE(0x72, 2) for (int i = 0; i < 16; i++) if (!(*(u16 *)(a + 64) >> i & 1)) ((u16 *)o)[i] = 0)
#define MEET(T, N) IN(T, p) a; IN(T, q) b; u32 k1 = 0, k2 = 0; for (int i = 0; i < N; i++) for (int j = 0; j < N; j++) if (p[i] == q[j]) { k1 |= 1u << i; k2 |= 1u << j; } r = k1 * 65536ull + k2
W5(meet32, __mmask16 k1; __mmask16 k2; _mm512_2intersect_epi32(x, y, &k1, &k2); r = k1 * 65536ull + k2, MEET(u32, 16))
W5(meet64, __mmask8 k1; __mmask8 k2; _mm512_2intersect_epi64(x, y, &k1, &k2); r = k1 * 65536ull + k2, MEET(u64, 8))
W5(meet32x, __mmask8 k1; __mmask8 k2; _mm_2intersect_epi32(_mm512_castsi512_si128(x), _mm512_castsi512_si128(y), &k1, &k2); r = k1 * 65536ull + k2, MEET(u32, 4))
W5(meet64y, __mmask8 k1; __mmask8 k2; _mm256_2intersect_epi64(_mm512_castsi512_si256(x), _mm512_castsi512_si256(y), &k1, &k2); r = k1 * 65536ull + k2, MEET(u64, 4))

#else
/* ---- 3DNow!: always the real instruction */
#define N3(N) FUNCTION i_##N(ARGS) { __asm__("movq (%0), %%mm0\n\tmovq (%1), %%mm1\n\t" #N " %%mm1, %%mm0\n\tmovq %%mm0, (%2)\n\t" #N " 8(%1), %%mm1\n\tmovq %%mm1, 8(%2)\n\tfemms" : : "r"(a), "r"(b), "r"(o) : "memory", "mm0", "mm1"); return 0; }
#define NOWS(M) M(pfadd) M(pfsub) M(pfsubr) M(pfmul) M(pfacc) M(pfnacc) M(pfpnacc) M(pfmin) M(pfmax) M(pfcmpgt) M(pfcmpge) M(pfcmpeq) M(pi2fd) M(pi2fw) M(pf2id) M(pf2iw) M(pfrcp) M(pfrsqrt) M(pmulhrw) M(pswapd) M(pavgusb)
NOWS(N3)
FUNCTION i_reciprocal(ARGS) { /* the usual three steps to 1 / x */
  __asm__("movd (%0), %%mm0\n\tpfrcp %%mm0, %%mm1\n\tpunpckldq %%mm0, %%mm0\n\tpfrcpit1 %%mm1, %%mm0\n\tpfrcpit2 %%mm1, %%mm0\n\tmovq %%mm0, (%1)\n\tfemms" : : "r"(a), "r"(o) : "memory", "mm0", "mm1"); return 0; }
FUNCTION i_oneoverroot(ARGS) {
  __asm__("movd (%0), %%mm0\n\tpfrsqrt %%mm0, %%mm1\n\tmovq %%mm1, %%mm2\n\tpfmul %%mm1, %%mm1\n\tpunpckldq %%mm0, %%mm0\n\tpfrsqit1 %%mm0, %%mm1\n\tpfrcpit2 %%mm2, %%mm1\n\tmovq %%mm1, (%1)\n\tfemms" : : "r"(a), "r"(o) : "memory", "mm0", "mm1", "mm2"); return 0; }

#endif
#define ROW(N) {#N, i_##N, 0},
#define ROW3(N) {#N, i_##N, 1},
static struct { const char *name; u64 (*f)(ARGS); int kind; } list[] = {
#ifdef OLD
  NOWS(ROW3) {"reciprocal", i_reciprocal, 2}, {"oneoverroot", i_oneoverroot, 2}
#else
  ROW(pperm) ROW(frczps) ROW(frczpd) ROW(frczss) ROW(frczsd) ROW(macswd) ROW(macsswd) ROW(macsdql) ROW(macsdqh) ROW(macssdql) ROW(macssdqh) ROW(madcswd) ROW(madcsswd)
  ROW(fixpd) ROW(fixps) ROW(fixpdm) ROW(fixpsm) ROW(fixsd) ROW(fixss) ROW(dbsad0) ROW(dbsad1b) ROW(dbsade4) ROW(dbsadm) ROW(meet32) ROW(meet64) ROW(meet32x) ROW(meet64y)
#endif
};
static u64 seed = 88172645463325252ULL;
static u64 next(void) { seed ^= seed << 13; seed ^= seed >> 7; return seed ^= seed << 17; }
static u32 small(u32 r) { return (r & 0x807fffff) | (100 + (r >> 23) % 54) << 23; }          /* an ordinary float */
int main(int argc, char **argv) {
  void *book = dlopen(argv[1], RTLD_NOW);
  if (!book) { puts(dlerror()); return 2; }
  int total = 0, right = 0;
  setvbuf(stdout, 0, _IONBF, 0);
  for (unsigned n = 0; n < sizeof list / sizeof *list; n++) {
    char name[80];
    snprintf(name, sizeof name, "p_i_%s", list[n].name);
    u64 (*g)(ARGS) = dlsym(book, name);
    if (!g) { printf("NOT THERE %s\n", name); continue; }
    int bad = 0, floats = list[n].kind && strncmp(list[n].name, "pi2", 3) && strcmp(list[n].name, "pmulhrw") && strcmp(list[n].name, "pavgusb");
    for (int i = 0; i < 4000; i++) {
      _Alignas(64) u8 a[256], b[256], o[2][256];
      static const u64 special[] = {0, 1ull << 63, 0x3ff0000000000000, 0xbff0000000000000, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000001, 0x7ff0000000000001, 0x3f80000000000000, 0x800000003f800000, 0x7f800000ff800000, 0x7fc000007f800001, 1};
      for (int j = 0; j < 32; j++) {
        u64 r = next(), s = next();
        if (floats) { r = small(r) | (u64)small(r >> 32) << 32; s = s % 5 ? small(s) | (u64)small(s >> 32) << 32 : r; }
        else if (!strcmp(list[n].name, "pi2fd")) { s = s & 0xffffff00ffffff; }
        else if (!list[n].kind && i % 4 == 0) { r = special[r % 13]; if (s & 1) s = special[s / 2 % 13]; }
        else if (i % 5 == 0) { r &= 0x0000000300000003ull; s &= 0x0000000700000007ull; }
        else if (i % 7 == 0) { r = r & 1 ? 0x8000800080008000ull : 0x7fff7fff7fff7fffull; s = s & 1 ? 0x8000800080008000ull : 0x8000000080000000ull; }
        ((u64 *)a)[j] = r; ((u64 *)b)[j] = s;
      }
      if (!list[n].kind && i % 4 == 0) for (int j = 8; j < 16; j++) ((u64 *)b)[j] = next();          /* the tables of vfixupimm */
      memset(o, 0x55, sizeof o);
      u64 x = list[n].f(a, b, o[0]), y = g(a, b, o[1]);
      _mm_empty();
      int same = x == y && !memcmp(o[0], o[1], sizeof o[0]);
      if (list[n].kind == 2) { float *p = (float *)o[0], *q = (float *)o[1]; same = fabsf(p[0] - q[0]) <= 1e-6f * fabsf(p[0]) && fabsf(p[1] - q[1]) <= 1e-6f * fabsf(p[1]); }
      if (!same && !bad++) {
        printf("DIFFERENT %s: result %llx %llx out", name, x, y);
        for (int h = 0; h < 2; h++, printf(" |")) for (int j = 0; j < 4; j++) printf(" %016llx", ((u64 *)o[h])[j]);
        printf(" in %016llx %016llx, %016llx %016llx, %016llx\n", ((u64 *)a)[0], ((u64 *)a)[1], ((u64 *)b)[0], ((u64 *)b)[1], ((u64 *)b)[2]);
      }
    }
    total++;
    right += !bad;
  }
  printf("functions %d, all 4000 results equal in %d\n", total, right);
  return 0;
}
