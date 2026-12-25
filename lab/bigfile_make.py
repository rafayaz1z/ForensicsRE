"""LAB ONLY (G9, re-20): a harmless large file: an ordinary program with a long tail; one known text stands near the end.
    py -3.14 lab/bigfile_make.py PROGRAM OUT MIB"""
import random
import sys

program, out, mib = open(sys.argv[1], "rb").read(), sys.argv[2], int(sys.argv[3])
block = random.Random(20).randbytes(8 << 20)
with open(out, "xb") as f:
    f.write(program)
    while f.tell() < (mib << 20) - len(block):
        f.write(block)
    f.write(b"\0" * 100 + b"http://late.example.com/after-512-MiB https://api.telegram.org/bot" + b"\0" * 100)
