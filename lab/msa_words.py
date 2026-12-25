"""LAB ONLY (rx-14): random MSA words (major opcode 30) for lab/oracle_msa.py; writes msa.bin as little-endian words.
    python3 lab/msa_words.py N SEED
"""
import random, struct, sys
rnd = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 14)
words = [(30 << 26) | rnd.getrandbits(26) for _ in range(int(sys.argv[1]))]
open("msa.bin", "wb").write(b"".join(struct.pack("<I", w) for w in words))
