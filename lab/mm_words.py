"""LAB ONLY (rx-16): words for lab/oracle_compressed.py, in big-endian 16-bit units.
    python3 mm_words.py micromips N SEED   -> mm-short.bin (every 16-bit microMIPS word), mm-long.bin (N random 32-bit words), mm-pools.bin, mm-pool32i.bin
    python3 mm_words.py mips16 N SEED      -> m16-short.bin (every 16-bit MIPS16e word but EXTEND and JAL), m16-ext.bin (N random
                                              EXTEND + word pairs), m16-jal.bin (N random JAL/JALX words)
"""
import random, struct, sys
kind, n, rnd = sys.argv[1], int(sys.argv[2]), random.Random(int(sys.argv[3]))
pack = lambda ws: b"".join(struct.pack(">H", w) for w in ws)
if kind == "micromips":
    open("mm-short.bin", "wb").write(pack(h for h in range(65536) if h >> 10 & 7 in (1, 2, 3)))
    longs = []
    for _ in range(n):
        h = rnd.getrandbits(16)
        while h >> 10 & 7 not in (0, 4, 5, 6, 7):
            h = rnd.getrandbits(16)
        longs += [h, rnd.getrandbits(16)]
    open("mm-long.bin", "wb").write(pack(longs))
    # rx-16: the families with a sub-code in the second half: every second half, registers 5 and 6 in the first half
    open("mm-pools.bin", "wb").write(pack(w for hi in (0x00A6, 0x20A6, 0x60A6) for lo in range(65536) for w in (hi, lo)))
    open("mm-pool32a0.bin", "wb").write(pack(w for hi in (0x0006, 0x00A0, 0x0000) for lo in range(65536) for w in (hi, lo)))
    open("mm-pool32i.bin", "wb").write(pack(w for m in range(32) for rs in (0, 6) for lo in (0, 0x1234, 0x8002, 0xFFFE) for w in (0x4000 | m << 5 | rs, lo)))
else:
    open("m16-short.bin", "wb").write(pack(h for h in range(65536) if h >> 11 not in (0x1E, 0x03)))
    ext = []
    for _ in range(n):
        second = rnd.getrandbits(16)
        while second >> 11 in (0x1E, 0x03):
            second = rnd.getrandbits(16)
        ext += [0xF000 | rnd.getrandbits(11), second]
    open("m16-ext.bin", "wb").write(pack(ext))
    open("m16-svrs.bin", "wb").write(pack(w for e in range(2048) for i in (0x6400, 0x6480, 0x64F1, 0x6471, 0x6455) for w in (0xF000 | e, i)))
    open("m16-jal.bin", "wb").write(pack(w for _ in range(n) for w in (0x1800 | rnd.getrandbits(11), rnd.getrandbits(16))))
