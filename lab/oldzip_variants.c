/* LAB ONLY (re-34): the variants that hwzip itself does not choose: Reduce 1 to 4 and the four kinds of Implode. Uses hwzip 2.4 (public domain).
   gcc -O2 -I. -o variants oldzip_variants.c reduce.c implode.c huffman.c lz77.c tables.c && ./variants FILE OUT_FOLDER */
#include <stdio.h>
#include <stdlib.h>
#include "implode.h"
#include "reduce.h"
int main(int argc, char **argv) {
    static uint8_t in[1 << 20], out[1 << 22];
    char name[512];
    FILE *f = fopen(argv[1], "rb");
    size_t n = fread(in, 1, sizeof in, f), used;
    fclose(f);
    for (int k = 0; k < 8; k++) {
        bool ok = k < 4 ? hwreduce(in, n, k + 1, out, sizeof out, &used) : hwimplode(in, n, k & 1, (k >> 1) & 1, out, sizeof out, &used);
        if (!ok) { printf("kind %d failed\n", k); continue; }
        snprintf(name, sizeof name, "%s/%d.raw", argv[2], k);
        f = fopen(name, "wb"); fwrite(out, 1, used, f); fclose(f);
        printf("kind %d: %zu to %zu\n", k, n, used);
    }
    return argc - 3;
}
