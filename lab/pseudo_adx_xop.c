/* LAB ONLY (rx-18): adcx, adox and AMD's XOP in the pseudo-C.
   Built once with -madx -mbmi2 -mxop: our tool turns that machine code into pseudo-C, which is compiled again as a library.
   The judge is the same file built WITHOUT -mxop: the adcx/adox functions are the real instructions (inline assembly; the lab
   processor has ADX), the XOP functions are plain C written from AMD's description (AMD64 APM volume 6), because no computer of
   the lab has XOP. Both get the same 4,000 inputs; every output byte and the returned value must be the same. */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <x86intrin.h>

typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64;
typedef signed char i8; typedef short i16; typedef int i32; typedef long long i64;
#define ARGS const u8 *a, const u8 *b, u8 *o
#define FUNCTION __attribute__((noinline)) u64

/* ---------------------------------------------------------------- adcx and adox (always the real instruction) */
FUNCTION i_adcx4(ARGS) {
  u64 x0 = ((u64 *)a)[0], x1 = ((u64 *)a)[1], x2 = ((u64 *)a)[2], x3 = ((u64 *)a)[3], c;
  u64 y0 = ((u64 *)b)[0], y1 = ((u64 *)b)[1], y2 = ((u64 *)b)[2], y3 = ((u64 *)b)[3];
  __asm__("xor %%eax, %%eax\n\tadcx %5, %0\n\tadcx %6, %1\n\tadcx %7, %2\n\tadcx %8, %3\n\tsetc %%al\n\tmov %%rax, %4"
          : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "=r"(c) : "r"(y0), "r"(y1), "r"(y2), "r"(y3) : "rax", "cc");
  ((u64 *)o)[0] = x0; ((u64 *)o)[1] = x1; ((u64 *)o)[2] = x2; ((u64 *)o)[3] = x3;
  return c;
}
FUNCTION i_adox4(ARGS) {
  u64 x0 = ((u64 *)a)[0], x1 = ((u64 *)a)[1], x2 = ((u64 *)a)[2], x3 = ((u64 *)a)[3], c;
  u64 y0 = ((u64 *)b)[0], y1 = ((u64 *)b)[1], y2 = ((u64 *)b)[2], y3 = ((u64 *)b)[3];
  __asm__("xor %%eax, %%eax\n\tadox %5, %0\n\tadox %6, %1\n\tadox %7, %2\n\tadox %8, %3\n\tseto %%al\n\tmov %%rax, %4"
          : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "=r"(c) : "r"(y0), "r"(y1), "r"(y2), "r"(y3) : "rax", "cc");
  ((u64 *)o)[0] = x0; ((u64 *)o)[1] = x1; ((u64 *)o)[2] = x2; ((u64 *)o)[3] = x3;
  return c;
}
FUNCTION i_both(ARGS) {                      /* two sums at the same time: one on the carry, one on the overflow */
  u64 x0 = ((u64 *)a)[0], x1 = ((u64 *)a)[1], z0 = ((u64 *)a)[2], z1 = ((u64 *)a)[3], c;
  u64 y0 = ((u64 *)b)[0], y1 = ((u64 *)b)[1], w0 = ((u64 *)b)[2], w1 = ((u64 *)b)[3];
  __asm__("xor %%eax, %%eax\n\tadcx %5, %0\n\tadox %7, %2\n\tadcx %6, %1\n\tadox %8, %3\n\tsetc %%al\n\tseto %%ah\n\tmovzwl %%ax, %%eax\n\tmov %%rax, %4"
          : "+r"(x0), "+r"(x1), "+r"(z0), "+r"(z1), "=r"(c) : "r"(y0), "r"(y1), "r"(w0), "r"(w1) : "rax", "cc");
  ((u64 *)o)[0] = x0; ((u64 *)o)[1] = x1; ((u64 *)o)[2] = z0; ((u64 *)o)[3] = z1;
  return c;
}
FUNCTION i_carry_from_cmp(ARGS) {            /* the carry going in comes from a comparison */
  u64 x = ((u64 *)a)[0], p = ((u64 *)a)[1], q = ((u64 *)b)[1], y = ((u64 *)b)[0], c;
  __asm__("cmp %3, %2\n\tadcx %4, %0\n\tsetc %%al\n\tmovzbl %%al, %%eax\n\tmov %%rax, %1"
          : "+r"(x), "=r"(c) : "r"(p), "r"(q), "r"(y) : "rax", "cc");
  ((u64 *)o)[0] = x;
  return c;
}
FUNCTION i_from_add(ARGS) {                  /* add sets both flags; adcx takes the carry, adox the overflow */
  u64 x = ((u64 *)a)[0], z = ((u64 *)a)[1], p = ((u64 *)a)[2], q = ((u64 *)b)[2], y = ((u64 *)b)[0], w = ((u64 *)b)[1], c;
  __asm__("add %4, %3\n\tadcx %5, %0\n\tadox %6, %1\n\tsetc %%al\n\tseto %%ah\n\tmovzwl %%ax, %%eax\n\tmov %%rax, %2"
          : "+r"(x), "+r"(z), "=r"(c), "+r"(p) : "r"(q), "r"(y), "r"(w) : "rax", "cc");
  ((u64 *)o)[0] = x; ((u64 *)o)[1] = z; ((u64 *)o)[2] = p;
  return c;
}
FUNCTION i_adcx32(ARGS) {
  u32 x0 = ((u32 *)a)[0], x1 = ((u32 *)a)[1], x2 = ((u32 *)a)[2], y0 = ((u32 *)b)[0], y1 = ((u32 *)b)[1], y2 = ((u32 *)b)[2];
  u64 c;
  __asm__("xor %%eax, %%eax\n\tadox %4, %0\n\tadox %5, %1\n\tadox %6, %2\n\tseto %%al\n\tmov %%rax, %3"
          : "+r"(x0), "+r"(x1), "+r"(x2), "=r"(c) : "r"(y0), "r"(y1), "r"(y2) : "rax", "cc");
  ((u32 *)o)[0] = x0; ((u32 *)o)[1] = x1; ((u32 *)o)[2] = x2;
  return c;
}
FUNCTION i_memory(ARGS) {                    /* adcx with a value in memory */
  u64 x0 = ((u64 *)a)[0], x1 = ((u64 *)a)[1], c;
  __asm__("xor %%eax, %%eax\n\tadcx (%3), %0\n\tadcx 8(%3), %1\n\tsetc %%al\n\tmov %%rax, %2"
          : "+r"(x0), "+r"(x1), "=r"(c) : "r"(b) : "rax", "cc", "memory");
  ((u64 *)o)[0] = x0; ((u64 *)o)[1] = x1;
  return c;
}
FUNCTION i_mulx_row(ARGS) {                  /* one row of a big multiplication, as cipher libraries write it */
  u64 m = ((u64 *)b)[4], t0 = ((u64 *)b)[0], t1 = ((u64 *)b)[1], t2 = ((u64 *)b)[2], h0, h1, h2, l0, l1, l2, c;
  const u64 *x = (const u64 *)a;
  __asm__("mov %[m], %%rdx\n\tmulx (%[x]), %[l0], %[h0]\n\tmulx 8(%[x]), %[l1], %[h1]\n\tmulx 16(%[x]), %[l2], %[h2]\n\t"
          "xor %%eax, %%eax\n\tadcx %[l0], %[t0]\n\tadox %[h0], %[t1]\n\tadcx %[l1], %[t1]\n\tadox %[h1], %[t2]\n\tadcx %[l2], %[t2]\n\t"
          "mov $0, %%eax\n\tadox %%rax, %[h2]\n\tadcx %%rax, %[h2]\n\tmov %[h2], %[c]"
          : [t0] "+r"(t0), [t1] "+r"(t1), [t2] "+r"(t2), [h0] "=&r"(h0), [h1] "=&r"(h1), [h2] "=&r"(h2), [l0] "=&r"(l0), [l1] "=&r"(l1), [l2] "=&r"(l2), [c] "=r"(c)
          : [m] "r"(m), [x] "r"(x) : "rax", "rdx", "cc", "memory");
  ((u64 *)o)[0] = t0; ((u64 *)o)[1] = t1; ((u64 *)o)[2] = t2;
  return c;
}

/* ---------------------------------------------------------------- XOP: the instruction, or plain C from AMD's description */
#define L(p) _mm_loadu_si128((const void *)(p))
#ifdef __XOP__
#define X(N, E, C) FUNCTION i_##N(ARGS) { __m128i x = L(a), y = L(b), z = L(b + 16); (void)y; (void)z; _mm_storeu_si128((void *)o, E); return 0; }
#define Y(N, E, C) FUNCTION i_##N(ARGS) { __m256i x = _mm256_loadu_si256((const void *)a), y = _mm256_loadu_si256((const void *)b), z = _mm256_loadu_si256((const void *)(b + 32)); \
                                          _mm256_storeu_si256((void *)o, E); return 0; }
#else
#define X(N, E, C) FUNCTION i_##N(ARGS) { C; return 0; }
#define Y(N, E, C) FUNCTION i_##N(ARGS) { C; return 0; }
#endif
#define EACH(T, n, WHAT) { const T *x = (const void *)a, *y = (const void *)b, *z = (const void *)(b + 16); T *r = (void *)o; (void)y; (void)z; for (int i = 0; i < n; i++) r[i] = WHAT; }
#define EACH2(T, n, WHAT) { const T *x = (const void *)a, *y = (const void *)b, *z = (const void *)(b + 32); T *r = (void *)o; for (int i = 0; i < n; i++) r[i] = WHAT; }
#define CNT(v) ((i8)(v))
static u64 rotl(u64 v, int c, int w) { u64 m = w == 64 ? ~0ull : (1ull << w) - 1; c &= w - 1; v &= m; return c ? ((v << c) | (v >> (w - c))) & m : v; }
static u64 shl(u64 v, int c, int w) { u64 m = w == 64 ? ~0ull : (1ull << w) - 1; v &= m; return c >= 0 ? (c >= w ? 0 : (v << c) & m) : (-c >= w ? 0 : v >> -c); }
static i64 sha(i64 v, int c, int w) { return c >= 0 ? (c >= w ? 0 : (i64)((u64)v << c)) : v >> (-c >= w ? w - 1 : -c); }
static i64 clamp(i64 v, int w) { i64 hi = (1ll << (w - 1)) - 1, lo = -hi - 1; return v > hi ? hi : v < lo ? lo : v; }

#define ROT(W, T)                                                                                                         \
  X(prot##W, _mm_rot_epi##W(x, y), EACH(T, 128 / W, rotl(x[i], CNT(y[i]), W)))                                             \
  X(proti##W, _mm_roti_epi##W(x, 3), EACH(T, 128 / W, rotl(x[i], 3, W)))                                                   \
  X(protn##W, _mm_roti_epi##W(x, -5), EACH(T, 128 / W, rotl(x[i], -5, W)))                                                 \
  X(pshl##W, _mm_shl_epi##W(x, y), EACH(T, 128 / W, shl(x[i], CNT(y[i]), W)))
#define SHA(W, S)                                                                                                         \
  X(psha##W, _mm_sha_epi##W(x, y), EACH(S, 128 / W, sha(x[i], CNT(y[i]), W)))                                              \
  X(comlt##W, _mm_comlt_epi##W(x, y), EACH(S, 128 / W, -(x[i] < y[i])))                                                   \
  X(comge##W, _mm_comge_epi##W(x, y), EACH(S, 128 / W, -(x[i] >= y[i])))                                                  \
  X(comneq##W, _mm_comneq_epi##W(x, y), EACH(S, 128 / W, -(x[i] != y[i])))
#define COMU(W, T)                                                                                                        \
  X(comltu##W, _mm_comlt_epu##W(x, y), EACH(T, 128 / W, -(x[i] < y[i])))                                                  \
  X(comgtu##W, _mm_comgt_epu##W(x, y), EACH(T, 128 / W, -(x[i] > y[i])))                                                  \
  X(comleu##W, _mm_comle_epu##W(x, y), EACH(T, 128 / W, -(x[i] <= y[i])))                                                 \
  X(comequ##W, _mm_comeq_epu##W(x, y), EACH(T, 128 / W, -(x[i] == y[i])))
ROT(8, u8) ROT(16, u16) ROT(32, u32) ROT(64, u64)
SHA(8, i8) SHA(16, i16) SHA(32, i32) SHA(64, i64)
COMU(8, u8) COMU(16, u16) COMU(32, u32) COMU(64, u64)
X(cmov, _mm_cmov_si128(x, y, z), EACH(u64, 2, (x[i] & z[i]) | (y[i] & ~z[i])))
Y(cmov256, _mm256_cmov_si256(x, y, z), EACH2(u64, 4, (x[i] & z[i]) | (y[i] & ~z[i])))
/* horizontal sums: groups of neighbours added into wider parts */
#define HS(N, E, TI, TO, G) X(N, E, { const TI *x = (const void *)a; TO *r = (void *)o; for (int i = 0; i < 16 / sizeof(TO); i++) { i64 s = 0; for (int j = 0; j < G; j++) s += x[i * G + j]; r[i] = s; } })
#define HD(N, E, TI, TO) X(N, E, { const TI *x = (const void *)a; TO *r = (void *)o; for (int i = 0; i < 16 / sizeof(TO); i++) r[i] = (i64)x[2 * i] - x[2 * i + 1]; })
HS(haddbw, _mm_haddw_epi8(x), i8, i16, 2) HS(haddbd, _mm_haddd_epi8(x), i8, i32, 4) HS(haddbq, _mm_haddq_epi8(x), i8, i64, 8)
HS(haddwd, _mm_haddd_epi16(x), i16, i32, 2) HS(haddwq, _mm_haddq_epi16(x), i16, i64, 4) HS(hadddq, _mm_haddq_epi32(x), i32, i64, 2)
HS(haddubw, _mm_haddw_epu8(x), u8, u16, 2) HS(haddubd, _mm_haddd_epu8(x), u8, u32, 4) HS(haddubq, _mm_haddq_epu8(x), u8, u64, 8)
HS(hadduwd, _mm_haddd_epu16(x), u16, u32, 2) HS(hadduwq, _mm_haddq_epu16(x), u16, u64, 4) HS(haddudq, _mm_haddq_epu32(x), u32, u64, 2)
HD(hsubbw, _mm_hsubw_epi8(x), i8, i16) HD(hsubwd, _mm_hsubd_epi16(x), i16, i32) HD(hsubdq, _mm_hsubq_epi32(x), i32, i64)
/* multiply and add: x * y + z, cut, or stopped at the limits (s) */
X(macsww, _mm_macc_epi16(x, y, z), EACH(i16, 8, (i16)(u16)((u32)x[i] * (u32)y[i] + (u32)z[i])))
X(macssww, _mm_maccs_epi16(x, y, z), EACH(i16, 8, clamp((i64)x[i] * y[i] + z[i], 16)))
X(macsdd, _mm_macc_epi32(x, y, z), EACH(i32, 4, (i32)(u32)((u64)x[i] * (u64)y[i] + (u64)z[i])))
X(macssdd, _mm_maccs_epi32(x, y, z), EACH(i32, 4, clamp((i64)x[i] * y[i] + z[i], 32)))

#define ROW(N) {#N, i_##N},
#define ROWS4(W) ROW(prot##W) ROW(proti##W) ROW(protn##W) ROW(pshl##W) ROW(psha##W) ROW(comlt##W) ROW(comge##W) ROW(comneq##W) ROW(comltu##W) ROW(comgtu##W) ROW(comleu##W) ROW(comequ##W)
static struct { const char *name; u64 (*f)(ARGS); } list[] = {
  ROW(adcx4) ROW(adox4) ROW(both) ROW(carry_from_cmp) ROW(from_add) ROW(adcx32) ROW(memory) ROW(mulx_row)
  ROWS4(8) ROWS4(16) ROWS4(32) ROWS4(64) ROW(cmov) ROW(cmov256)
  ROW(haddbw) ROW(haddbd) ROW(haddbq) ROW(haddwd) ROW(haddwq) ROW(hadddq) ROW(haddubw) ROW(haddubd) ROW(haddubq) ROW(hadduwd) ROW(hadduwq) ROW(haddudq)
  ROW(hsubbw) ROW(hsubwd) ROW(hsubdq) ROW(macsww) ROW(macssww) ROW(macsdd) ROW(macssdd)};

static u64 seed = 88172645463325252ULL;
static u64 next(void) { seed ^= seed << 13; seed ^= seed >> 7; return seed ^= seed << 17; }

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
    int bad = 0;
    fprintf(stderr, "%s\n", name);
    for (int i = 0; i < 4000; i++) {
      _Alignas(64) u8 a[128], b[128], o[2][128];
      for (int j = 0; j < 16; j++) {                 /* random, all ones, the opposite of a (long carry chains), small shift counts */
        u64 r = next(), s = next();
        ((u64 *)a)[j] = i % 7 == 0 ? ~0ull : i % 11 == 0 ? r & 0x8000000080000001ull : r;
        ((u64 *)b)[j] = i % 3 == 0 ? ~((u64 *)a)[j] ^ (s & (i % 2)) : i % 5 == 0 ? s & 0x8787878787878787ull : s;
      }
      memset(o, 0x55, sizeof o);
      u64 x = list[n].f(a, b, o[0]), y = g(a, b, o[1]);
      if ((x != y || memcmp(o[0], o[1], sizeof o[0])) && !bad++) {
        printf("DIFFERENT %s: result %llx %llx out", name, x, y);
        for (int h = 0; h < 2; h++, printf(" |")) for (int j = 0; j < 4; j++) printf(" %016llx", ((u64 *)o[h])[j]);
        puts("");
      }
    }
    total++;
    right += !bad;
  }
  printf("functions %d, all 4000 results equal in %d\n", total, right);
  return 0;
}
