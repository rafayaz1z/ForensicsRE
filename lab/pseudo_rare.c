/* LAB ONLY (rx-09): one small function for each rarer instruction. lab/oracle_pseudo_rare.py compiles this, makes pseudo-C from the machine code, compiles
   that again as a library and gives both versions the same random data. Kinds: i whole numbers, f floats, d doubles (both with 0, infinity, large and small ones).
   Every function gets two blocks of 64 bytes, writes up to 64 bytes and gives a number. */
#include <dlfcn.h>
#include <immintrin.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64; typedef long long i64;
#define ARGS const u8 *a, const u8 *b, u8 *o
#define FUNCTION __attribute__((noinline)) u64
#define L(p) _mm_loadu_si128((void *)(p))
#define LF(p) _mm_loadu_ps((void *)(p))
#define LD(p) _mm_loadu_pd((void *)(p))
#define LM(p) (*(__m64 *)(p))
/* I: 128 bits of whole numbers, x and y and z = the second part of b */
#define I(N, E) FUNCTION i_##N(ARGS) { __m128i x = L(a), y = L(b), z = L(b + 16); (void)y; (void)z; _mm_storeu_si128((void *)o, E); return 0; }
#define N(N, E) FUNCTION i_##N(ARGS) { __m128i x = L(a), y = L(b); (void)y; return (u64)(E); }
#define F(N, E) FUNCTION f_##N(ARGS) { __m128 x = LF(a), y = LF(b), z = LF(b + 16); (void)y; (void)z; _mm_storeu_ps((void *)o, E); return 0; }
#define D(N, E) FUNCTION d_##N(ARGS) { __m128d x = LD(a), y = LD(b), z = LD(b + 16); (void)y; (void)z; _mm_storeu_pd((void *)o, E); return 0; }
#define M(N, E) FUNCTION i_##N(ARGS) { __m64 x = LM(a), y = LM(b); (void)y; LM(o) = E; _mm_empty(); return 0; }
#define W(N, E) FUNCTION i_##N(ARGS) { u64 x = *(u64 *)a, y = *(u64 *)b; u32 p = x, q = y; (void)p; (void)q; return (u64)(E); }

#ifdef WIDE_ONLY
#include "pseudo_rare_wide.h"
#else
#define SSE(X) \
  X(I, madd16, _mm_madd_epi16(x, y)) X(I, mulhi_u, _mm_mulhi_epu16(x, y)) X(I, mulhi_s, _mm_mulhi_epi16(x, y)) X(I, adds8, _mm_adds_epi8(x, y)) X(I, adds16, _mm_adds_epi16(x, y)) \
  X(I, subs8, _mm_subs_epi8(x, y)) X(I, subs16, _mm_subs_epi16(x, y)) X(I, addsu8, _mm_adds_epu8(x, y)) X(I, addsu16, _mm_adds_epu16(x, y)) X(I, avg8, _mm_avg_epu8(x, y)) X(I, avg16, _mm_avg_epu16(x, y)) \
  X(I, sad, _mm_sad_epu8(x, y)) X(I, shufflelo, _mm_shufflelo_epi16(x, 0x1b)) X(I, shufflehi, _mm_shufflehi_epi16(x, 0x72)) X(I, sll16, _mm_sll_epi16(x, _mm_and_si128(y, _mm_set_epi64x(0, 31)))) \
  X(I, srl32, _mm_srl_epi32(x, _mm_and_si128(y, _mm_set_epi64x(0, 63)))) X(I, sra16, _mm_sra_epi16(x, _mm_and_si128(y, _mm_set_epi64x(0, 31)))) X(I, sra32, _mm_sra_epi32(x, _mm_and_si128(y, _mm_set_epi64x(0, 63)))) \
  X(I, sll64, _mm_sll_epi64(x, _mm_and_si128(y, _mm_set_epi64x(0, 127)))) X(I, insert16, _mm_insert_epi16(x, *(int *)b, 5)) X(N, extract16, _mm_extract_epi16(x, 6)) X(N, movemask8, _mm_movemask_epi8(x)) \
  X(F, movemask, _mm_set1_ps(_mm_movemask_ps(x))) X(D, movemask, _mm_set1_pd(_mm_movemask_pd(x))) X(F, cmplt, _mm_cmplt_ps(x, y)) X(F, cmpunord, _mm_cmpunord_ps(_mm_div_ps(x, y), y)) X(D, cmpnle, _mm_cmpnle_pd(x, y)) \
  X(D, cmpneq, _mm_cmpneq_pd(x, y)) X(F, sqrt, _mm_sqrt_ps(x)) X(F, rcp, _mm_rcp_ps(x)) X(F, rsqrt, _mm_rsqrt_ps(x)) X(F, rcp1, _mm_rcp_ss(x)) X(F, toint, _mm_castsi128_ps(_mm_cvtps_epi32(x))) \
  X(D, toint, _mm_castsi128_pd(_mm_cvtpd_epi32(x))) X(D, one, _mm_castsi128_pd(_mm_set1_epi64x(_mm_cvtsd_si64(x)))) X(F, one, _mm_castsi128_ps(_mm_set1_epi32(_mm_cvtss_si32(x)))) \
  X(I, unpack, _mm_unpacklo_epi8(_mm_packs_epi16(x, y), _mm_packus_epi16(y, x))) X(I, setcsr, (_mm_setcsr((_mm_getcsr() & ~0x6000) | 0x2000), _mm_setcsr(_mm_getcsr() & ~0x6000), x))
#define MMX(X) \
  X(M, m_add, _mm_add_pi16(x, y)) X(M, m_adds, _mm_adds_pi8(x, y)) X(M, m_madd, _mm_madd_pi16(x, y)) X(M, m_pack, _mm_packs_pi16(x, y)) X(M, m_packu, _mm_packs_pu16(x, y)) X(M, m_lo, _mm_unpacklo_pi8(x, y)) \
  X(M, m_hi, _mm_unpackhi_pi16(x, y)) X(M, m_hi32, _mm_unpackhi_pi32(x, y)) X(M, m_shift, _mm_slli_pi16(x, 3)) X(M, m_shiftr, _mm_srl_pi32(x, _mm_and_si64(y, _mm_cvtsi32_si64(63)))) X(M, m_sra, _mm_srai_pi16(x, 4)) \
  X(M, m_cmp, _mm_cmpgt_pi8(x, y)) X(M, m_logic, _mm_or_si64(_mm_andnot_si64(x, y), _mm_xor_si64(x, y))) X(M, m_shuf, _mm_shuffle_pi16(x, 0x39)) X(M, m_avg, _mm_avg_pu8(x, y)) X(M, m_sad, _mm_sad_pu8(x, y)) \
  X(M, m_insert, _mm_insert_pi16(x, *(int *)b, 2)) X(M, m_max, _mm_max_pi16(x, y)) X(M, m_mulhi, _mm_mulhi_pu16(x, y)) X(M, m_mul32, _mm_mul_su32(x, y))
#define SSE4(X) \
  X(I, shuffle8, _mm_shuffle_epi8(x, y)) X(I, maddubs, _mm_maddubs_epi16(x, y)) X(I, mulhrs, _mm_mulhrs_epi16(x, y)) X(I, sign8, _mm_sign_epi8(x, y)) X(I, sign32, _mm_sign_epi32(x, y)) X(I, abs8, _mm_abs_epi8(x)) \
  X(I, abs16, _mm_abs_epi16(x)) X(I, abs32, _mm_abs_epi32(x)) X(I, hadd16, _mm_hadd_epi16(x, y)) X(I, hadd32, _mm_hadd_epi32(x, y)) X(I, hadds, _mm_hadds_epi16(x, y)) X(I, hsub, _mm_hsub_epi16(x, y)) \
  X(I, hsub32, _mm_hsub_epi32(x, y)) X(I, hsubs, _mm_hsubs_epi16(x, y)) X(I, mul32, _mm_mul_epi32(x, y)) X(I, mpsad, _mm_mpsadbw_epu8(x, y, 5)) X(I, mpsad2, _mm_mpsadbw_epu8(x, y, 2)) X(I, minpos, _mm_minpos_epu16(x)) \
  X(I, blendv, _mm_blendv_epi8(x, y, z)) X(I, widen1, _mm_cvtepi8_epi32(x)) X(I, widen2, _mm_cvtepu8_epi64(x)) X(I, widen3, _mm_cvtepi16_epi64(x)) X(I, widen4, _mm_cvtepi8_epi64(x)) \
  X(I, widen5, _mm_cvtepu8_epi32(_mm_cvtsi32_si128(*(int *)b))) X(I, insert8, _mm_insert_epi8(x, *(int *)b, 11)) X(I, insert32, _mm_insert_epi32(x, *(int *)b, 2)) X(I, insert64, _mm_insert_epi64(x, *(i64 *)b, 1)) \
  X(N, extract8, _mm_extract_epi8(x, 13)) X(N, extract32, _mm_extract_epi32(x, 3)) X(N, extract64, _mm_extract_epi64(x, 1)) X(N, testz, _mm_testz_si128(x, y)) X(N, testc, _mm_testc_si128(x, _mm_and_si128(x, y))) \
  X(N, testnzc, _mm_testnzc_si128(x, y)) X(F, hadd, _mm_hadd_ps(x, y)) X(D, hsub, _mm_hsub_pd(x, y)) X(F, addsub, _mm_addsub_ps(x, y)) X(D, addsub, _mm_addsub_pd(x, y)) X(F, dp, _mm_dp_ps(x, y, 0x7d)) \
  X(D, dp, _mm_dp_pd(x, y, 0x32)) X(F, movehdup, _mm_movehdup_ps(x)) X(F, moveldup, _mm_moveldup_ps(x)) X(F, insert, _mm_insert_ps(x, y, 0x98)) X(F, extract, _mm_castsi128_ps(_mm_cvtsi32_si128(_mm_extract_ps(x, 2)))) \
  X(F, blendv, _mm_blendv_ps(x, y, z)) X(D, blendv, _mm_blendv_pd(x, y, z)) X(F, round, _mm_round_ps(x, 0)) X(F, floor, _mm_floor_ps(x)) X(D, round, _mm_round_pd(x, 4)) X(D, round1, _mm_round_sd(x, y, 8)) \
  X(D, ceil, _mm_ceil_pd(x)) X(W, crc8, _mm_crc32_u8(p, (u8)q)) X(W, crc32, _mm_crc32_u32(p, q)) X(W, crc64, _mm_crc32_u64(p, y)) X(I, clmul, _mm_clmulepi64_si128(x, y, 0)) X(I, clmul1, _mm_clmulepi64_si128(x, y, 1)) \
  X(I, clmul2, _mm_clmulepi64_si128(x, y, 0x10)) X(I, clmul3, _mm_clmulepi64_si128(x, y, 0x11)) X(I, aesenc, _mm_aesenc_si128(x, y)) X(I, aesenclast, _mm_aesenclast_si128(x, y)) X(I, aesdec, _mm_aesdec_si128(x, y)) \
  X(I, aesdeclast, _mm_aesdeclast_si128(x, y)) X(I, aesimc, _mm_aesimc_si128(x)) X(I, aeskey, _mm_aeskeygenassist_si128(x, 0x1b)) X(I, sha256rnds, _mm_sha256rnds2_epu32(x, y, z)) X(I, sha256msg1, _mm_sha256msg1_epu32(x, y)) \
  X(I, sha256msg2, _mm_sha256msg2_epu32(x, y)) X(I, sha1rnds0, _mm_sha1rnds4_epu32(x, y, 0)) X(I, sha1rnds1, _mm_sha1rnds4_epu32(x, y, 1)) X(I, sha1rnds2, _mm_sha1rnds4_epu32(x, y, 2)) X(I, sha1rnds3, _mm_sha1rnds4_epu32(x, y, 3)) \
  X(I, sha1nexte, _mm_sha1nexte_epu32(x, y)) X(I, sha1msg1, _mm_sha1msg1_epu32(x, y)) X(I, sha1msg2, _mm_sha1msg2_epu32(x, y)) X(I, gfaffine, _mm_gf2p8affine_epi64_epi8(x, y, 0x63)) \
  X(I, gfinverse, _mm_gf2p8affineinv_epi64_epi8(x, y, 5)) X(I, gfmul, _mm_gf2p8mul_epi8(x, y))
#define X(K, N, E) K(N, E)
SSE(X) MMX(X) SSE4(X)
#undef X

/* the same with registers of 256 bits, and what only AVX2, FMA, F16C and BMI have */
#ifdef __AVX2__
#define J(N, E) FUNCTION i_##N(ARGS) { __m256i x = _mm256_loadu_si256((void *)a), y = _mm256_loadu_si256((void *)b), z = _mm256_loadu_si256((void *)(b + 32)); (void)y; (void)z; _mm256_storeu_si256((void *)o, E); return 0; }
#define K(N, E) FUNCTION i_##N(ARGS) { __m256i x = _mm256_loadu_si256((void *)a), y = _mm256_loadu_si256((void *)b); (void)y; return (u64)(E); }
#define G(N, E) FUNCTION f_##N(ARGS) { __m256 x = _mm256_loadu_ps((void *)a), y = _mm256_loadu_ps((void *)b), z = _mm256_loadu_ps((void *)(b + 32)); (void)y; (void)z; _mm256_storeu_ps((void *)o, E); return 0; }
#define H(N, E) FUNCTION d_##N(ARGS) { __m256d x = _mm256_loadu_pd((void *)a), y = _mm256_loadu_pd((void *)b), z = _mm256_loadu_pd((void *)(b + 32)); (void)y; (void)z; _mm256_storeu_pd((void *)o, E); return 0; }
#define AT _mm256_and_si256(y, _mm256_set1_epi32(15))
#define AVX(X) \
  X(J, y_shuffle8, _mm256_shuffle_epi8(x, y)) X(J, y_madd, _mm256_madd_epi16(x, y)) X(J, y_packs, _mm256_packs_epi32(x, y)) X(J, y_perm32, _mm256_permutevar8x32_epi32(x, y)) X(J, y_perm2, _mm256_permute2x128_si256(x, y, 0x21)) \
  X(J, y_perm2z, _mm256_permute2x128_si256(x, y, 0x83)) X(J, y_sllv, _mm256_sllv_epi32(x, _mm256_and_si256(y, _mm256_set1_epi32(63)))) X(J, y_srlv, _mm256_srlv_epi64(x, _mm256_and_si256(y, _mm256_set1_epi64x(127)))) \
  X(J, y_srav, _mm256_srav_epi32(x, _mm256_and_si256(y, _mm256_set1_epi32(63)))) X(J, y_sad, _mm256_sad_epu8(x, y)) X(J, y_mpsad, _mm256_mpsadbw_epu8(x, y, 0x2a)) X(J, y_hadd, _mm256_hadd_epi32(x, y)) \
  X(J, y_widen, _mm256_cvtepi8_epi32(_mm256_castsi256_si128(x))) X(J, y_widen8, _mm256_cvtepu8_epi64(_mm256_castsi256_si128(x))) X(J, y_gather, _mm256_i32gather_epi32((void *)a, AT, 4)) \
  X(J, y_gathermask, _mm256_mask_i32gather_epi32(x, (void *)a, AT, z, 4)) X(J, y_gather64, _mm256_i32gather_epi64((void *)a, _mm_and_si128(_mm256_castsi256_si128(y), _mm_set1_epi32(7)), 8)) \
  X(J, y_gatherq, _mm256_castsi128_si256(_mm256_i64gather_epi32((void *)a, _mm256_and_si256(y, _mm256_set1_epi64x(15)), 4))) X(K, y_movemask, _mm256_movemask_epi8(x)) X(J, y_dpbusd, _mm256_dpbusd_avx_epi32(x, y, z)) \
  X(J, y_dpbusds, _mm256_dpbusds_avx_epi32(x, y, z)) X(J, y_dpwssd, _mm256_dpwssd_avx_epi32(x, y, z)) X(J, y_dpwssds, _mm256_dpwssds_avx_epi32(x, y, z)) X(K, y_testc, _mm256_testc_si256(x, _mm256_and_si256(x, y))) \
  X(J, y_dup128, _mm256_broadcastsi128_si256(*(__m128i *)b)) X(J, y_aes, _mm256_aesenc_epi128(x, y)) X(J, y_clmul, _mm256_clmulepi64_epi128(x, y, 0x10)) \
  X(G, y_permvar, _mm256_permutevar_ps(x, _mm256_castps_si256(y))) X(H, y_permvar, _mm256_permutevar_pd(x, _mm256_castpd_si256(y))) X(G, y_permimm, _mm256_permute_ps(x, 0x93)) X(G, y_cmpge, _mm256_cmp_ps(x, y, _CMP_GE_OQ)) \
  X(G, y_cmpneq, _mm256_cmp_ps(_mm256_mul_ps(x, y), y, _CMP_NEQ_OQ)) X(G, y_cmpeq, _mm256_cmp_ps(_mm256_mul_ps(x, y), y, _CMP_EQ_UQ)) X(H, y_cmpnge, _mm256_cmp_pd(x, y, _CMP_NGE_UQ)) \
  X(G, y_addsub, _mm256_fmaddsub_ps(x, y, z)) X(H, y_subadd, _mm256_fmsubadd_pd(x, y, z)) X(G, y_hadd, _mm256_hadd_ps(x, y)) X(H, y_movedup, _mm256_movedup_pd(x)) X(G, y_round, _mm256_round_ps(x, 4)) X(H, y_dup, _mm256_broadcast_pd((void *)b)) \
  X(G, y_dp, _mm256_dp_ps(x, y, 0xb7)) X(G, y_mask, _mm256_maskload_ps((void *)a, _mm256_castps_si256(y))) X(H, y_mask, _mm256_maskload_pd((void *)a, _mm256_castpd_si256(y))) X(G, y_rcp, _mm256_rcp_ps(x)) \
  X(G, y_toint, _mm256_castsi256_ps(_mm256_cvtps_epi32(x))) X(H, y_movemask, _mm256_set1_pd(_mm256_movemask_pd(x))) X(G, y_half, _mm256_castps128_ps256(_mm_castsi128_ps(_mm256_cvtps_ph(x, 4)))) X(G, y_testz, _mm256_set1_ps(_mm256_testz_ps(x, y))) \
  X(G, y_testc, _mm256_set1_ps(_mm256_testc_ps(x, y))) X(F, half, _mm_cvtph_ps(_mm_castps_si128(_mm_and_ps(x, _mm_castsi128_ps(_mm_set1_epi32(0xfbfffbff))))))  \
  X(W, andn, ~x & y) X(W, blsr, x & (x - 1)) X(W, blsi, (x & -x) ^ p) X(W, blsmsk, x ^ (x - 1)) X(W, bzhi, _bzhi_u64(x, q)) X(W, bzhi32, _bzhi_u32(p, q & 63)) X(W, bextr, _bextr_u64(x, q & 127, q >> 8 & 127)) \
  X(W, pext, _pext_u64(x, y)) X(W, pdep, _pdep_u32(p, q)) X(W, shlx, x << (y & 63)) X(W, sarx, (int)p >> (q & 31)) X(W, mulx, (u64)((unsigned __int128)x * y >> 64) ^ x * y) X(W, rorx, p >> 7 | p << 25)
#define X(K, N, E) K(N, E)
AVX(X)
#undef X
FUNCTION i_y_maskstore(ARGS) { _mm256_maskstore_epi32((void *)o, _mm256_loadu_si256((void *)b), _mm256_loadu_si256((void *)a)); return 1; }
FUNCTION i_y_extract(ARGS) { _mm256_storeu2_m128i((void *)(o + 16), (void *)o, _mm256_loadu_si256((void *)a)); return 1; }
#define AVX_MORE(X) X(J, y_maskstore, ) X(J, y_extract, )
#else
#define AVX(X)
#define AVX_MORE(X)
#endif

/* whole numbers: steps that can not be interrupted, searches, bits in memory, long divisions */
FUNCTION i_add(ARGS) { memcpy(o, a, 16); return __atomic_fetch_add((u32 *)o, *(u32 *)b, 5) + (__atomic_add_fetch((u64 *)(o + 8), 1, 5) == 0); }
FUNCTION i_sub(ARGS) { memcpy(o, a, 8); return __atomic_sub_fetch((u32 *)o, *(u32 *)b, 5) == 0 ? 7 : 9; }
FUNCTION i_dec(ARGS) { *(u32 *)o = *b & 1; __atomic_fetch_or((u16 *)(o + 4), 0x1234, 5); __atomic_fetch_and((o + 6), a[1], 5); return __atomic_sub_fetch((u32 *)o, 1, 5) ? 3 : 4; }
FUNCTION i_swap(ARGS) { memcpy(o, a, 16); return __atomic_exchange_n((u64 *)o, *(u64 *)b, 5) ^ __atomic_exchange_n((o + 9), b[9], 5); }
FUNCTION i_cas(ARGS) { memcpy(o, a, 8); u32 old = b[0] & 1 ? *(u32 *)a : *(u32 *)b; int ok = __atomic_compare_exchange_n((u32 *)o, &old, 77, 0, 5, 5); return old * 2ull + ok; }
FUNCTION i_cas16(ARGS) { memcpy(o, a, 16); __int128 old = b[0] & 1 ? *(__int128 *)a : *(__int128 *)b; int ok = __sync_bool_compare_and_swap((__int128 *)o, old, *(__int128 *)(b + 16)); return ok; }
FUNCTION i_lockbit(ARGS) { memcpy(o, a, 16); int n = b[0] & 31; return (__atomic_fetch_or((u32 *)o, 1u << n, 5) >> n & 1) * 2 + !!(__atomic_fetch_and((u32 *)(o + 4), ~(1u << 5), 5) & 1u << 5); }
FUNCTION i_fence(ARGS) { *(u32 *)o = *(u32 *)a; __atomic_thread_fence(5); return *(volatile u32 *)b; }
FUNCTION i_bits(ARGS) { memcpy(o, a, 64); long n = (b[0] | b[1] << 8) & 511; u64 r; __asm__("btsq %2, %1; setc %b0; btcq %3, 8%1; setc %h0" : "=&Q"(r), "+m"(*(u8(*)[64])o) : "r"(n), "i"(9) : "cc"); return (u16)r; }
FUNCTION i_bitsback(ARGS) { memcpy(o, a, 64); long n = b[0] & 127; u8 r; __asm__("btrl %k2, %1; setc %0" : "=q"(r), "+m"(*(u8(*)[56])(o + 0)) : "r"(n) : "cc"); return r; }
FUNCTION i_scan(ARGS) { const u8 *p = a; u64 n = 60; u8 e; __asm__("repne scasb; sete %2" : "+D"(p), "+c"(n), "=q"(e) : "a"(b[0]) : "cc", "memory"); return n * 2 + e + (p - a) * 256; }
FUNCTION i_same(ARGS) { const u8 *p = a, *q = b; u64 n = *b & 15; u8 e, c; memcpy(o, a, 64); __asm__("cmp %%al, %%al; repe cmpsb; seta %2; setb %3" : "+S"(p), "+D"(q), "=q"(e), "=q"(c), "+c"(n) : : "cc", "memory"); return n * 4 + e * 2 + c; }
FUNCTION i_steps(ARGS) { const u8 *p = a; u8 *q = o; u32 v; __asm__("movsl; movsw; lodsl; stosb" : "+S"(p), "+D"(q), "=a"(v) : : "memory"); return v + (p - a) + (q - o); }
FUNCTION i_divide(ARGS) { u64 d = *(u64 *)b | 1, h = *(u64 *)(b + 8) % d, l = *(u64 *)a, r; __asm__("divq %2" : "+a"(l), "+d"(h) : "r"(d) : "cc"); r = h; return l ^ r; }
FUNCTION i_divides(ARGS) { i64 d = (*(i64 *)b >> 20) | 1, h = *(i64 *)(b + 8) >> 45, l = *(i64 *)a; if (llabs(h) * 4 > llabs(d)) h = -1; if (d == -1) d = 3; __asm__("idivq %2" : "+a"(l), "+d"(h) : "r"(d) : "cc"); return l ^ h; }
FUNCTION i_divide32(ARGS) { u32 d = *(u32 *)b | 1, h = *(u32 *)(b + 8) % d, l = *(u32 *)a; __asm__("divl %2" : "+a"(l), "+d"(h) : "r"(d) : "cc"); return l | (u64)h << 32; }
FUNCTION i_small(ARGS) { u8 d = b[0] | 1; u8 q = a[0] / d, r = a[0] % d; signed char s = (signed char)a[1] / (signed char)(b[1] | 1); u16 t = *(u16 *)a / (u16)(*(u16 *)(b + 2) | 1); return q | r << 8 | (u8)s << 16 | (u64)t << 32; }
FUNCTION i_turn(ARGS) { u8 n = b[0]; u8 x = a[0]; u16 y = *(u16 *)(a + 2); __asm__("rolb %%cl, %0; rorw %%cl, %1" : "+q"(x), "+r"(y) : "c"(n) : "cc"); return (u8)(a[1] << (n & 7)) | x << 8 | (u64)y << 16 | (u64)(u16)((short)*(u16 *)(a + 4) >> (n & 15)) << 32; }
FUNCTION i_carry(ARGS) { u64 x = *(u64 *)a, y = *(u64 *)(a + 8); __asm__("shrq %1; rcrq %0; rclq %1; adcq $0, %0" : "+r"(x), "+r"(y) : : "cc"); return x ^ y * 3; }
FUNCTION i_long(ARGS) { u64 r[3], c = 0; const u64 *x = (void *)a, *y = (void *)b; __asm__("addq %4, %0; adcq %5, %1; adcq %6, %2; sbbq %3, %3" : "=&r"(r[0]), "=&r"(r[1]), "=&r"(r[2]), "+r"(c) : "m"(y[0]), "m"(y[1]), "m"(y[2]), "0"(x[0]), "1"(x[1]), "2"(x[2]) : "cc"); memcpy(o, r, 24); return c; }
FUNCTION i_over(ARGS) { i64 r; int s; u64 m; return __builtin_mul_overflow(*(i64 *)a >> 30, *(i64 *)b >> 35, &r) + 2 * __builtin_add_overflow(*(int *)a, *(int *)b, &s) + 4 * __builtin_mul_overflow(*(u64 *)a >> 30, *(u64 *)b >> 36, &m) + 8 * __builtin_sub_overflow(*(int *)(a + 4), *(int *)(b + 4), &s); }
FUNCTION i_shift2(ARGS) { u64 x = *(u64 *)a, y = *(u64 *)b; u32 p = *(u32 *)(a + 8), q = *(u32 *)(a + 12); __asm__("shldq %%cl, %1, %0; shrdl %%cl, %3, %2" : "+r"(x) , "+r"(y), "+r"(p), "+r"(q) : "c"((int)b[9]) : "cc"); return x ^ p; }
FUNCTION i_movnti(ARGS) { _mm_stream_si32((int *)o, *(int *)a); _mm_sfence(); return 2; }
FUNCTION i_maskmove(ARGS) { memcpy(o, b, 16); _mm_maskmoveu_si128(L(a), L(b + 16), (char *)o); return 2; }
#define WHOLE(X) X(W, add, ) X(W, sub, ) X(W, dec, ) X(W, swap, ) X(W, cas, ) X(W, cas16, ) X(W, lockbit, ) X(W, fence, ) X(W, bits, ) X(W, bitsback, ) X(W, scan, ) X(W, same, ) X(W, steps, ) X(W, divide, ) X(W, divides, ) \
  X(W, divide32, ) X(W, small, ) X(W, turn, ) X(W, carry, ) X(W, long, ) X(W, over, ) X(W, shift2, ) X(W, movnti, ) X(W, maskmove, )

#define C_I 'i'
#define C_N 'i'
#define C_M 'i'
#define C_W 'i'
#define C_J 'i'
#define C_K 'i'
#define C_F 'f'
#define C_G 'f'
#define C_D 'd'
#define C_H 'd'
#define P_I(N) i_##N
#define P_N(N) i_##N
#define P_M(N) i_##N
#define P_W(N) i_##N
#define P_J(N) i_##N
#define P_K(N) i_##N
#define P_F(N) f_##N
#define P_G(N) f_##N
#define P_D(N) d_##N
#define P_H(N) d_##N
#define ROW(K, N, E) {#N, C_##K, P_##K(N)},
static struct { const char *name; char kind; u64 (*f)(ARGS); } list[] = {SSE(ROW) MMX(ROW) SSE4(ROW) AVX(ROW) AVX_MORE(ROW) WHOLE(ROW)};
#endif

#ifdef WIDE_ONLY
static struct { const char *name; char kind; u64 (*f)(ARGS); } list[] = {WIDE(ROW4)};
#endif

static u64 seed = 88172645463325252ULL;
static u64 next(void) { seed ^= seed << 13; seed ^= seed >> 7; return seed ^= seed << 17; }
static double some(void) {
  static const double odd[] = {0, -0.0, 1, -1, 0.5, 2.5, 3.5, -2.5, 10, 3e9, -3e10, 1e-9, 1.0 / 0.0, -1.0 / 0.0, 65519.9, 65520, 4e-6, 1e18};
  u64 r = next();
  return r % 4 == 0 ? odd[(r >> 8) % 18] : (double)(i64)(r >> 32) / 4294967.0 - 500;
}
static int same(const u8 *a, const u8 *b, char kind) {
  for (int i = 0; i < 64; i += kind == 'd' ? 8 : 4) {
    if (!memcmp(a + i, b + i, kind == 'd' ? 8 : 4)) continue;
    if (kind == 'f' && *(float *)(a + i) != *(float *)(a + i) && *(float *)(b + i) != *(float *)(b + i)) continue;
    if (kind == 'd' && *(double *)(a + i) != *(double *)(a + i) && *(double *)(b + i) != *(double *)(b + i)) continue;
    return 0;
  }
  return 1;
}

int main(int argc, char **argv) {
  void *book = dlopen(argv[1], RTLD_NOW);
  if (!book) { puts(dlerror()); return 2; }
  int total = 0, right = 0;
  setvbuf(stdout, 0, _IONBF, 0);
  for (unsigned n = 0; n < sizeof list / sizeof *list; n++) {
    char name[80];
    snprintf(name, sizeof name, "p_%c_%s", list[n].kind, list[n].name);
    u64 (*g)(ARGS) = dlsym(book, name);
    if (!g) { printf("NOT THERE %s\n", name); continue; }
    int bad = 0;
    fprintf(stderr, "%s\n", name);
    for (int i = 0; i < 2000; i++) {
      _Alignas(64) u8 a[128], b[128], o[2][128];
      for (int j = 0; j < 16; j++) {
        if (list[n].kind == 'i') { ((u64 *)a)[j] = next(); ((u64 *)b)[j] = i & 1 ? next() : ((u64 *)a)[j] ^ (next() & 0x0101000001000100ull); }
        else if (list[n].kind == 'd') { ((double *)a)[j] = some(); ((double *)b)[j] = some(); }
        else { ((float *)a)[2 * j] = some(); ((float *)a)[2 * j + 1] = some(); ((float *)b)[2 * j] = some(); ((float *)b)[2 * j + 1] = some(); }
      }
      memset(o, 0x55, sizeof o);
      u64 x = list[n].f(a, b, o[0]), y = g(a, b, o[1]);
      int ok = x == y && same(o[0], o[1], list[n].kind) && same(o[0] + 64, o[1] + 64, 'i');
      if (!ok && !bad++) { printf("DIFFERENT %s: result %llx %llx out", name, x, y); for (int h = 0; h < 2; h++, printf(" |")) for (int j = 0; j < 4; j++) printf(" %016llx", ((u64 *)o[h])[j]); puts(""); }
    }
    total++;
    right += !bad;
  }
  printf("functions %d, all 2000 results equal in %d\n", total, right);
  return 0;
}
