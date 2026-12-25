"""LAB ONLY (G9, re-10): time and memory of each step of the program analysis on one large file.   py -3.14 lab/bigfile_time.py FILE"""
import ctypes
import mmap
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import (authenticode, capabilities, certchain, elf, hidden, hidden_more, lookups, nested,  # noqa: E402
                                        obfuscation, pe, resources, strings, summary, upx)


def peak():
    """Largest memory use so far in MiB."""
    if os.name != "nt":
        import resource
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss >> 10
    c = (ctypes.c_size_t * 10)()
    kernel, psapi = ctypes.WinDLL("kernel32"), ctypes.WinDLL("psapi")
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    psapi.GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(c), ctypes.sizeof(c))
    return f"{c[1] >> 20} MiB with the mapped file, own memory {c[8] >> 20}"


out, start = {}, time.monotonic()


def step(name, f):
    t = time.monotonic()
    out[name] = f()
    print(f"  {name:13} {time.monotonic() - t:6.1f} s   peak {peak()} MiB", flush=True)
    return out[name]


def opened(path):
    with open(path, "rb") as f:
        return f.read() if os.path.getsize(path) <= 512 << 20 else mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)


path = sys.argv[1]
data = step("read", lambda: opened(path))
print(os.path.basename(path), len(data) >> 20, "MiB")
p = step("parse", lambda: pe.parse(data) if data[:2] == b"MZ" else elf.parse(data))
step("signature", lambda: authenticode.check(data, p))
step("chain", lambda: certchain.read(data, p) if p["format"] == "pe" else None)
f = step("strings", lambda: strings.extract(data, max_scan=len(data)))
rules = capabilities.load_rule_packs(capabilities.project_root())
c = step("rules", lambda: capabilities.analyze(data, p, f, ruleset=rules))
step("summary", lambda: summary.summarize(p, f, c))
if type(data) is not bytes:
    print(f"total {time.monotonic() - start:.0f} s, strings {len(f['strings'])}, cut: {f['truncated']}, rules {[x['id'] for x in c['capabilities']]}, rule notes {c.get('warnings')}")
    sys.exit()
step("hidden", lambda: hidden.decode(data, f))
step("hidden more", lambda: hidden_more.decode(data, p, f))
step("obfuscation", lambda: obfuscation.scan(data, p))
step("lookups", lambda: lookups.scan(data, p, f))
step("upx", lambda: upx.find(data))
h = step("resources", lambda: resources.examine(data, p))
step("nested", lambda: nested.examine(data, p, h, rules))
print(f"total {time.monotonic() - start:.0f} s, strings {len(f['strings'])} of the first {f['scanned_bytes'] >> 20} MiB, cut: {f['truncated']}, "
      f"rules {len(c['capabilities'])}: {[x['id'] for x in c['capabilities']]}")
