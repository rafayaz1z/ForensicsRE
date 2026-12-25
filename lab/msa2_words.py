"""LAB ONLY (rx-16): random MSA words (major opcode 30) and MSA branch words (COP1, rs 0x0B, 0x0F, 0x18 to 0x1F) as little-endian
words in msa2.bin.   python3 msa2_words.py N SEED"""
import random, struct, sys
rnd = random.Random(int(sys.argv[2]))
n = int(sys.argv[1])
words = [(30 << 26) | rnd.getrandbits(26) for _ in range(n)]
words += [(17 << 26) | (rnd.choice([0x0B, 0x0F] + list(range(0x18, 0x20))) << 21) | rnd.getrandbits(21) for _ in range(n // 10)]
rnd.shuffle(words)
open("msa2.bin", "wb").write(b"".join(struct.pack("<I", w) for w in words))
