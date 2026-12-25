"""LAB ONLY (Ubuntu VM, reva-more-05): more C library versions for MIPS, MIPS64 n64, PowerPC and RISC-V: glibc from Debian's cross packages, musl from Alpine Linux.
    python3 -I lab/get_libcs_cross.py NEWFOLDER [GLIBC VERSIONS]       prints: file, size, SHA-256, source
Licences: glibc LGPL-2.1, musl MIT, libgcc GPL with the runtime exception. Nothing is installed or run; only the needed members are kept."""
import hashlib
import io
import re
import sys
import tarfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

POOL = "https://%s/debian/pool/main/c/cross-toolchain-base%s/"
ALPINE = "https://dl-cdn.alpinelinux.org/alpine/%s/main/%s/"
WANTED = tuple(sys.argv[2:]) or ("2.24", "2.28", "2.31", "2.36", "2.41", "2.42", "2.43")          # others: versions our patterns do not have, for the test
out = Path(sys.argv[1])
out.mkdir()


def get(url):
    for attempt in (1, 2, 3):
        try:
            return urllib.request.urlopen(url, timeout=90).read()
        except OSError as problem:
            if attempt == 3:
                raise
            print("AGAIN", url, repr(problem), flush=True)


def keep(folder, box, source, data):
    folder.mkdir()
    for m in box:
        name = m.name.rsplit("/", 1)[-1]
        if m.isfile() and re.fullmatch(r"lib(c|m|m-[\d.]+|pthread|c_nonshared)\.a|crt[1in]\.o", name) and not re.search(r"/lib(32|n32|o32|64)/", "/" + m.name):
            (folder / name).write_bytes(box.extractfile(m).read())
    return f"{folder.name} {sorted(p.name for p in folder.iterdir())} package {hashlib.sha256(data).hexdigest()} {source}"


def debian(job):
    base, name, arch, version = job
    data = get(base + name)
    at = 8
    while at < len(data):                                                 # an .ar file: the member data.tar.*
        size = int(data[at + 48:at + 58])
        if data[at:at + 8] == b"data.tar":
            box = tarfile.open(fileobj=io.BytesIO(data[at + 60:at + 60 + size]), mode="r:*")
            return keep(out / f"glibc-{version}-{arch}", box, base + name, data)
        at += 60 + size + (size & 1)


def alpine(job):
    base, arch, version = job
    name = re.search(r'href="(musl-dev-[0-9][^"]*\.apk)"', get(base).decode())[1]
    data = get(base + name)
    return keep(out / f"musl-{name[9:-4]}-{version}-{arch}", tarfile.open(fileobj=io.BytesIO(data), mode="r:gz"), base + name, data)


jobs, seen = [], set()
for host in ("deb.debian.org", "archive.debian.org"):
    for part in ("", "-ports", "-mipsen"):
        base = POOL % (host, part)
        for name, arch, version in re.findall(r'href="(libc6-dev-(mips64|mips64el|mips|mipsel|powerpc|ppc64|ppc64el|riscv64)-cross_([\d.]+)-[^"]*\.deb)"', get(base).decode()):
            if version in WANTED and (arch, version) not in seen:
                seen.add((arch, version))
                jobs.append((debian, (base, name, arch, version)))
for version, archs in () if sys.argv[2:] else (("v3.8", "ppc64le"), ("v3.10", "ppc64le"), ("v3.12", "ppc64le mips64"), ("v3.14", "ppc64le mips64"), ("v3.16", "ppc64le"), ("v3.18", "ppc64le"), ("v3.20", "ppc64le riscv64"), ("v3.22", "ppc64le riscv64")):
    jobs += [(alpine, (ALPINE % (version, arch), arch, version)) for arch in archs.split()]


def do(job):
    try:
        return job[0](job[1])
    except Exception as problem:                                          # lab script: say it and go on
        return f"FAILED {job[1]} {problem!r}"


with ThreadPoolExecutor(4) as pool:
    for line in pool.map(do, jobs):
        print(line, flush=True)
