"""LAB ONLY (re-37): MurmurHash and xxHash of our own against mmh3, xxhash and _Hash_bytes of libstdc++ (MurmurHash64A; in its 32-bit build MurmurHash2).
    python3 lab/oracle_wordhashes.py HELPER      (HELPER: small C program that prints the 32-bit _Hash_bytes of every line)"""
import ctypes
import random
import subprocess
import sys
from pathlib import Path

import mmh3
import xxhash

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import lookups, wordhashes as w  # noqa: E402

rng = random.Random(37)
names = [n.encode() for n in lookups.known_names()]
texts = [rng.randbytes(n) for n in range(300) for _ in range(10)] + names
mix = getattr(ctypes.CDLL("libstdc++.so.6"), "_ZSt11_Hash_bytesPKvmm")
mix.restype, mix.argtypes = ctypes.c_uint64, [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t]
print(len(texts), "texts; equal: MurmurHash3", sum(w.murmur3(t) == mmh3.hash(t, 0, signed=False) for t in texts), "xxHash 32", sum(w.xx32(t) == xxhash.xxh32_intdigest(t) for t in texts),
      "xxHash 64", sum(w.xx64(t) == xxhash.xxh64_intdigest(t) for t in texts), "MurmurHash64A", sum(w.murmur64a(t) == mix(t, len(t), 0) for t in texts))
out = subprocess.run([sys.argv[1]], input=b"\n".join(names) + b"\n", capture_output=True, check=True).stdout.split()
print("MurmurHash2", sum(w.murmur2(t) == int(o, 16) for t, o in zip(names, out)), "of", len(names))
