"""LAB ONLY (reva-more-09, G9): four exact ways to count bytes in one process, timed. py -3.14 lab/count_ways.py"""
import time, random
from collections import Counter
from array import array
r = random.Random(9)
blocks = {"random": r.randbytes(1 << 20), "code-like": bytes(r.choice(b"\x00\x00\x00\x48\x89\xe5\x8b\x45\xfc\xc3\xe8\xff") for _ in range(1 << 20)),
          "text": (b"The quick brown fox jumps over the lazy dog. 0123456789\n" * 20000)[:1 << 20]}

def a_counter(b): return Counter(b)
def b_count(b): return {v: c for v in range(256) if (c := b.count(v))}
ALL = bytes(range(256))
def c_radix(b):
    out = {}
    def split(piece, lo, hi):
        if not piece: return
        if hi - lo <= 16:
            for v in range(lo, hi):
                c = piece.count(v)
                if c: out[v] = c
            return
        mid = (lo + hi) // 2
        split(piece.translate(None, ALL[mid:hi]), lo, mid)
        split(piece.translate(None, ALL[lo:mid]), mid, hi)
    split(b.translate(None, b""), 0, 256)
    return out
def d_pairs(b):
    a = array("H"); a.frombytes(b[:len(b) & ~1])
    c = Counter(a); out = Counter()
    for v, n in c.items():
        out[v & 255] += n; out[v >> 8] += n
    if len(b) & 1: out[b[-1]] += 1
    return out
for name, b in blocks.items():
    want = dict(Counter(b))
    for f in (a_counter, b_count, c_radix, d_pairs):
        t = time.perf_counter()
        for _ in range(8): got = f(b)
        dt = (time.perf_counter() - t) / 8
        ok = {k: v for k, v in dict(got).items() if v} == want
        print(f"{name:10} {f.__name__:10} {dt * 1024:7.1f} s per GiB  same: {ok}")
