/* LAB ONLY (rx-14 tour): a tiny harmless MIPS program with MSA vector words, for the capabilities tour and tests/data/risc/msa.
   Built in the Ubuntu VM (no C library, nothing is run):
   clang --target=mips-linux-gnu -march=mips32r5 -mmsa -mfp64 -O2 -ffreestanding -nostdlib -static -fuse-ld=lld -Wl,-e,start -o msa lab/msa_demo.c
   The vectors are passed by address, so each function is: two vector loads, one MSA operation, one vector store. */
#include <msa.h>

void add_four(v4i32 *out, const v4i32 *a, const v4i32 *b) { *out = __builtin_msa_addv_w(*a, *b); }
void mix_bytes(v16u8 *out, const v16u8 *a, const v16u8 *b) { *out = (v16u8)__builtin_msa_xor_v(*a, *b); }
void keep_max(v4i32 *out, const v4i32 *a, const v4i32 *b) { *out = __builtin_msa_max_s_w(*a, *b); }

void start(void) {
    for (;;) {
    }
}
