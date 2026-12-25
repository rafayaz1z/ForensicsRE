"""LAB ONLY (Ubuntu VM, reva-final-05, G23): Bootlin toolchains for PowerPC, RISC-V and MIPS64 (n32): C libraries as the source of fingerprints, and compilers for test programs
with unstripped twins. Streamed: no archive is kept. The SHA-256 of each archive is compared with the one Bootlin publishes; a folder whose archive does not fit is named and must not be used.
    python3 -I lab/get_toolchains_more.py NEWFOLDER [PATTERN]      (PATTERN: only these archives, a regular expression)"""
import hashlib
import re
import sys
import tarfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BASE = "https://toolchains.bootlin.com/downloads/releases/toolchains/%s/tarballs/%s--%s--stable-%s.tar.xz"
CPUS = {"powerpc-440fp": "gmu", "powerpc-e500mc": "gmu", "powerpc64-power8": "gm", "powerpc64le-power8": "gm", "riscv64-lp64d": "gmu", "riscv32-ilp32d": "gmu", "mips64-n32": "gmu", "mips64el-n32": "gmu"}
FULL = {("powerpc-440fp", "u"), ("powerpc-440fp", "g"), ("powerpc64-power8", "m"), ("powerpc64-power8", "g"), ("powerpc64le-power8", "g"), ("powerpc64le-power8", "m"), ("riscv64-lp64d", "u"), ("riscv64-lp64d", "g"), ("riscv64-lp64d", "m"),
        ("riscv32-ilp32d", "u"), ("mips64-n32", "u"), ("mips64-n32", "m"), ("mips64el-n32", "u"), ("mips64el-n32", "g")}
NAMES = {"g": "glibc", "m": "musl", "u": "uclibc"}
WASTE = re.compile(r"/(share|locale|i18n|gconv|python3[^/]*|plugin|finclude|c\+\+)/|cc1plus|lto1|lto-dump|f951|/gdb|qemu|libstdc\+\+|libasan|libtsan|liblsan|libubsan|\.debug|cmake|/bin/(tune|e2|mk|m4|bison|flex|auto|gawk|openssl|pkg|fakeroot)")
out = Path(sys.argv[1])
out.mkdir(exist_ok=True)


class Counted:
    def __init__(self, stream):
        self.stream, self.hash, self.size = stream, hashlib.sha256(), 0

    def read(self, n=-1):
        data = self.stream.read(n)
        self.hash.update(data)
        self.size += len(data)
        return data


def one(job):
    cpu, libc, version, full = job
    url = BASE % (cpu, cpu, NAMES[libc], version)
    expect = urllib.request.urlopen(url.replace(".tar.xz", ".sha256"), timeout=120).read().decode().split()[0]
    with urllib.request.urlopen(url, timeout=600) as r:
        source = Counted(r)
        with tarfile.open(fileobj=source, mode="r|xz") as t:
            for m in t:
                if (not WASTE.search(m.name) if full else m.name.endswith(("/libc.a", "/libm.a", "/libpthread.a"))):
                    t.extract(m, out, filter="data")
        while source.read(1 << 20):
            pass
    ok = source.hash.hexdigest() == expect
    return f"{url.rsplit('/', 1)[1]} {source.size} {source.hash.hexdigest()} {'SHA-256 OK' if ok else 'SHA-256 DIFFERENT: do not use'}{' (compiler too)' if full else ''}"


jobs = [(cpu, libc, version, version == "2025.08-1" and (cpu, libc) in FULL) for version in ("2025.08-1", "2024.05-1") for cpu, libcs in CPUS.items() for libc in libcs]
if len(sys.argv) > 2:
    jobs = [j for j in jobs if re.search(sys.argv[2], f"{j[0]}--{NAMES[j[1]]}--{j[2]}")]
print(len(jobs), "archives", flush=True)
with ThreadPoolExecutor(3) as pool:
    for line in pool.map(one, jobs):
        print(line, flush=True)
