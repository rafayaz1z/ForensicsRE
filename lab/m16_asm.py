"""LAB ONLY (rx-16): the MIPS16e test words as an assembler file, so objdump reads them from an ELF object whose flags say plain
MIPS16e (raw bytes with -m mips:16 also read the MIPS16e2 words, which our reader leaves out).
    python3 m16_asm.py BIN OUT.s       then  mips-linux-gnu-as -mips32r2 -mips16 OUT.s -o OUT.o; mips-linux-gnu-objdump -d OUT.o
                                       (64 bits: mips64-linux-gnuabi64-as -mips64r2 -mips16 ...)
"""
import struct, sys
data = open(sys.argv[1], "rb").read()
words = struct.unpack(f">{len(data) // 2}H", data)
with open(sys.argv[2], "w") as f:
    f.write("\t.text\n\t.set mips16\n\t.set noreorder\n\t.globl f\n\t.ent f\nf:\n\t.insn\n")
    for i in range(0, len(words), 8):
        f.write("\t.hword " + ",".join(f"0x{w:04x}" for w in words[i:i + 8]) + "\n")
    f.write("\t.end f\n")
