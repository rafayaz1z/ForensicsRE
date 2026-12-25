"""LAB ONLY (Ubuntu VM, rx-19): prebuilt Bootlin toolchains (uClibc-ng, and glibc and musl for MIPS32) as the source of C library
fingerprints and of test programs with unstripped twins. Each tarball is checked against the SHA-256 that Bootlin publishes next to it.
    python3 -I lab/get_toolchains.py NEWFOLDER
Full toolchains (to build programs) for stable-2025.08-1; only the C library archives for stable-2024.05-1. Nothing downloaded is run here."""
import hashlib
import sys
import tarfile
import urllib.request
from pathlib import Path

BASE = "https://toolchains.bootlin.com/downloads/releases/toolchains/%s/tarballs/%s--%s--stable-%s.tar.xz"
WANT = [(a, "uclibc") for a in ("x86-64", "x86-i686", "armv7-eabihf", "aarch64", "mips32", "mips32el")] + \
       [(a, l) for a in ("mips32", "mips32el") for l in ("glibc", "musl")]
out = Path(sys.argv[1])
out.mkdir()
for version, full in (("2025.08-1", True), ("2024.05-1", False)):
    for arch, libc in WANT:
        url = BASE % (arch, arch, libc, version)
        expect = urllib.request.urlopen(url.replace(".tar.xz", ".sha256"), timeout=120).read().decode().split()[0]
        file = out / url.rsplit("/", 1)[1]
        with urllib.request.urlopen(url, timeout=600) as r, open(file, "wb") as f:
            h = hashlib.sha256()
            while chunk := r.read(1 << 20):
                h.update(chunk)
                f.write(chunk)
        ok = h.hexdigest() == expect
        print(file.name, file.stat().st_size, h.hexdigest(), "SHA-256 OK" if ok else "SHA-256 DIFFERENT, not unpacked", flush=True)
        if not ok:
            continue
        with tarfile.open(file) as t:
            keep = [m for m in t.getmembers() if full or m.name.endswith(("/libc.a", "/libm.a", "/libpthread.a"))]
            t.extractall(out, members=keep, filter="data")
