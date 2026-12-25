"""LAB ONLY (Ubuntu VM, rx-06): C libraries of Android (official NDK files, only the needed members are asked for) and musl (Alpine Linux packages).
    python3 -I lab/get_libcs_more.py NEWFOLDER        prints: file, size, SHA-256 of the member (the CRC of the zip is checked by reading it)
Licences: bionic is under BSD and Apache-2.0, musl under MIT. Nothing is installed or run."""
import hashlib
import io
import re
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

NDK = "https://dl.google.com/android/repository/android-ndk-%s.zip"
ALPINE = "https://dl-cdn.alpinelinux.org/alpine/%s/main/%s/"
KINDS = {"arm-linux-androideabi": "arm", "aarch64-linux-android": "arm64", "i686-linux-android": "32", "x86_64-linux-android": "64"}


class Far(io.RawIOBase):
    """A file on a server, read in pieces."""
    def __init__(self, url):
        self.url, self.at = url, 0
        self.size = int(urllib.request.urlopen(urllib.request.Request(url, method="HEAD")).headers["Content-Length"])

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.at

    def seek(self, offset, whence=0):
        self.at = offset + (0, self.at, self.size)[whence]
        return self.at

    def readinto(self, room):
        n = min(len(room), self.size - self.at)
        if n <= 0:
            return 0
        data = urllib.request.urlopen(urllib.request.Request(self.url, headers={"Range": f"bytes={self.at}-{self.at + n - 1}"})).read()
        room[:len(data)] = data
        self.at += len(data)
        return len(data)


def keep(path, data, source):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    print(f"{path.relative_to(out)} {len(data)} {hashlib.sha256(data).hexdigest()} {source}", flush=True)


out = Path(sys.argv[1])
out.mkdir()
for release in ("r21e-linux-x86_64", "r23c-linux", "r25c-linux", "r27c-linux", "r29-linux"):
    try:
        box = zipfile.ZipFile(io.BufferedReader(Far(NDK % release), 1 << 20))
        for name in box.namelist():
            m = re.search(r"prebuilt/linux-x86_64/sysroot/usr/lib/([^/]+)/(?:(21|24|35)/)?(libc\.a|libm\.a|crtbegin_static\.o|crtend_android\.o)$", name)
            if m and m[1] in KINDS and (m[3][:3] == "lib" or m[2] == ("21" if release != "r29-linux" else "35")):
                keep(out / f"android-{release.split('-')[0]}-{KINDS[m[1]]}" / m[3], box.read(name), NDK % release)
    except Exception as problem:                                          # lab script: say it and go on
        print("FAILED", release, repr(problem))
for version in ("v3.10", "v3.12", "v3.14", "v3.16", "v3.18", "v3.20", "v3.22"):
    for arch, kind in (("x86", "32"), ("x86_64", "64"), ("armv7", "arm"), ("armhf", "arm6"), ("aarch64", "arm64")):
        base = ALPINE % (version, arch)
        try:
            page = urllib.request.urlopen(base).read().decode()
            name = re.search(r'href="(musl-dev-[0-9][^"]*\.apk)"', page)[1]
            data = urllib.request.urlopen(base + name).read()
            box = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
            folder = out / f"musl-{name[9:-4]}-{version}-{kind}"
            for member in ("usr/lib/libc.a", "usr/lib/crt1.o", "usr/lib/crti.o", "usr/lib/crtn.o"):
                keep(folder / member.split("/")[-1], box.extractfile(member).read(), f"{base}{name} (package {hashlib.sha256(data).hexdigest()})")
        except Exception as problem:
            print("FAILED", base, repr(problem))
