"""LAB ONLY (re-33): do the deep steps give the same result through a read-only memory map as from the bytes?   py -3.14 lab/bigfile_steps.py same COUNT FOLDER...
Time and own memory of each deep step on one big file through the map.                                        py -3.14 lab/bigfile_steps.py time FILE"""
import ctypes
import mmap
import os
import random
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import capabilities, elf, functions, hidden, hidden_more, lookups, nested, obfuscation, packages, pe, resources, strings, upx, upx_unpack  # noqa: E402

RULES = []


def rules():
    if not RULES:
        RULES.append(capabilities.load_rule_packs(capabilities.project_root()))
    return RULES[0]


STEPS = {
    "packages": lambda d, p, f: packages.read(d, p),
    "functions": lambda d, p, f: functions.scan(d, p) if p["format"] == "elf" else None,
    "hidden": lambda d, p, f: hidden.decode(d, f),
    "hidden more": lambda d, p, f: hidden_more.decode(d, p, f),
    "obfuscation": lambda d, p, f: obfuscation.scan(d, p),
    "lookups": lambda d, p, f: lookups.scan(d, p, f),
    "upx": lambda d, p, f: upx_unpack.unpack(d, upx.find(d)) if upx.find(d) else None,
    "resources": lambda d, p, f: resources.examine(d, p) if p["format"] == "pe" else None,
    "nested": lambda d, p, f: nested.examine(d, p, resources.examine(d, p), rules()) if p["format"] == "pe" else None,
}


def plain(x):
    return repr([(k, v) for k, v in x.items() if "second" not in k]) if isinstance(x, dict) else repr(x)


def one(path):
    out = {}
    with open(path, "rb") as h:
        if os.path.getsize(path) < 100:
            return path, out
        m, d = mmap.mmap(h.fileno(), 0, access=mmap.ACCESS_READ), h.read()
    p = pe.parse(d) if d[:2] == b"MZ" else elf.parse(d)
    f = strings.extract(d)
    for name, step in STEPS.items():
        a = plain(step(d, p, f))
        try:
            out[name] = "same" if plain(step(m, p, f)) == a else "DIFFERENT"
        except Exception as exc:
            out[name] = f"{type(exc).__name__}: {exc}"[:90]
    return path, out


def own():
    c, kernel, psapi = (ctypes.c_size_t * 10)(), ctypes.WinDLL("kernel32"), ctypes.WinDLL("psapi")
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    psapi.GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(c), ctypes.sizeof(c))
    return c[8] >> 20


if __name__ == "__main__":
    if sys.argv[1] == "same":
        files = [os.path.join(f, n) for x in sys.argv[3:] for f, _, names in os.walk(x) for n in names if n.lower().endswith((".exe", ".dll", ".sys", ".bin"))]
        files = [f for f in files if 4096 < os.path.getsize(f) < 2 << 20]
        files = random.Random(33).sample(files, min(int(sys.argv[2]), len(files)))
        c = Counter()
        with ProcessPoolExecutor(8) as pool:
            for path, out in pool.map(one, files):
                c.update(out.items())
        print(len(files), "files")
        for (name, what), n in sorted(c.items()):
            print(f"  {name:12} {n:4}  {what}")
    else:
        with open(sys.argv[2], "rb") as h:
            m = mmap.mmap(h.fileno(), 0, access=mmap.ACCESS_READ)
        p = pe.parse(m[:256 << 20]) if m[:2] == b"MZ" else elf.parse(m)
        f = strings.extract(m[:64 << 20])
        for name, step in STEPS.items():
            t = time.monotonic()
            r = step(m, p, f)
            print(f"  {name:12} {time.monotonic() - t:6.1f} s, most own memory so far {own()} MiB", r.get("notes") if isinstance(r, dict) else "", flush=True)
