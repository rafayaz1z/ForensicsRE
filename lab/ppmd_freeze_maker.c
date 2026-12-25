/* LAB ONLY (reva-final-03, G63), never part of the product: packs a file with PPMd variant I and any way to go on when the memory is full, "freeze" included.
   Built with the public-domain files Ppmd8.c and Ppmd8Enc.c of the 7-Zip source package and -DPPMD8_FREEZE_SUPPORT:
   gcc -O2 -DPPMD8_FREEZE_SUPPORT -I SRC/C -o maker lab/ppmd_freeze_maker.c SRC/C/Ppmd8.c SRC/C/Ppmd8Enc.c SRC/C/Ppmd8Dec.c
   ./maker e IN OUT ORDER MEGABYTES WAY      ./maker d IN OUT SIZE */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "Ppmd8.h"
static void *A(ISzAllocPtr p, size_t n) { (void)p; return malloc(n); }
static void F(ISzAllocPtr p, void *a) { (void)p; free(a); }
static const ISzAlloc al = { A, F };
static FILE *in, *out;
static void put(IByteOutPtr p, Byte b) { (void)p; fputc(b, out); }
static Byte get(IByteInPtr p) { int c = fgetc(in); (void)p; return c == EOF ? 0 : (Byte)c; }
int main(int n, char **v) {
  static CPpmd8 m; IByteOut o; IByteIn i; int c;
  if (n < 5) return 2;
  in = fopen(v[2], "rb"); out = fopen(v[3], "wb");
  if (!in || !out) return 3;
  Ppmd8_Construct(&m);
  if (v[1][0] == 'e') {
    unsigned order = atoi(v[4]), mb = atoi(v[5]), way = atoi(v[6]), w = (order - 1) | (mb - 1) << 4 | way << 12;
    o.Write = put; m.Stream.Out = &o;
    fputc(w & 255, out); fputc(w >> 8, out);
    if (!Ppmd8_Alloc(&m, mb << 20, &al)) return 4;
    Ppmd8_Init_RangeEnc(&m)
    Ppmd8_Init(&m, order, way);
    while ((c = fgetc(in)) != EOF) Ppmd8_EncodeSymbol(&m, c);
    Ppmd8_Flush_RangeEnc(&m);
    fprintf(stderr, "way at the end: %u\n", m.RestoreMethod);
  } else {
    long size = atol(v[4]); unsigned w = fgetc(in); w |= (unsigned)fgetc(in) << 8;
    i.Read = get; m.Stream.In = &i;
    if (!Ppmd8_Alloc(&m, ((w >> 4 & 255) + 1) << 20, &al)) return 4;
    if (!Ppmd8_Init_RangeDec(&m)) return 5;
    Ppmd8_Init(&m, (w & 15) + 1, w >> 12);
    while (size-- > 0) { c = Ppmd8_DecodeSymbol(&m); if (c < 0) return 6; fputc(c, out); }
  }
  return fclose(out);
}
