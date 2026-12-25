"""LAB ONLY (Ubuntu VM, reva-more-06): the files needed to link static test programs for S390 and big-endian MIPS64 with
clang: glibc (libc6-dev-*-cross) and libgcc (libgcc-NN-dev-*-cross) from Debian's pools, unpacked, never installed.
    python3 -I lab/get_cross_runtime.py NEWFOLDER ARCH ...        (ARCH as Debian names it: s390x, mips64, ...)
prints: folder, files kept, package SHA-256, source. Licences: glibc LGPL-2.1, libgcc GPL with the runtime exception."""
import hashlib
import io
import re
import sys
import tarfile
import urllib.request
from pathlib import Path

POOLS = ("https://deb.debian.org/debian/pool/main/c/cross-toolchain-base%s/", "https://deb.debian.org/debian/pool/main/g/gcc-%s-cross%s/")
out = Path(sys.argv[1])
out.mkdir()


def get(url):
    return urllib.request.urlopen(url, timeout=120).read()


def unpack(data, keep):
    at, found = 8, {}
    while at < len(data):                                                 # an .ar file: the member data.tar.*
        size = int(data[at + 48:at + 58])
        if data[at:at + 8] == b"data.tar":
            box = tarfile.open(fileobj=io.BytesIO(data[at + 60:at + 60 + size]), mode="r:*")
            for m in box:
                name = m.name.rsplit("/", 1)[-1]
                if m.isfile() and re.fullmatch(keep, name) and not re.search(r"/(lib32|libn32|lib64|n32|32|64)/", "/" + m.name):
                    found[name] = box.extractfile(m).read()
        at += 60 + size + (size & 1)
    return found


for arch in sys.argv[2:]:
    folder = out / arch
    folder.mkdir()
    part = "-mipsen" if arch.startswith("mips") else "-ports" if arch in ("sparc64", "alpha") else ""
    jobs = []
    page = get(POOLS[0] % part).decode()
    names = sorted(re.findall(rf'href="(libc6-dev-{arch}-cross_[^"]*\.deb)"', page))
    if names:
        jobs.append((POOLS[0] % part + names[-1], r"lib(c|pthread|c_nonshared)\.a|crt[1in]\.o"))
    for version in ("15", "14", "13", "12"):
        try:
            page = get(POOLS[1] % (version, part)).decode()
        except OSError:
            continue
        names = sorted(re.findall(rf'href="(libgcc-{version}-dev-{arch}-cross_[^"]*\.deb)"', page))
        if names:
            jobs.append((POOLS[1] % (version, part) + names[-1], r"libgcc(_eh)?\.a|crt(begin|end)T?\.o"))
            break
    for url, keep in jobs:
        data = get(url)
        files = unpack(data, keep)
        for name, content in files.items():
            (folder / name).write_bytes(content)
        print(arch, sorted(files), "package", hashlib.sha256(data).hexdigest(), url, flush=True)
    if not jobs:
        print(arch, "NOTHING FOUND")
