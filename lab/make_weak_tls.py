"""The list is under the GPL like its source, so it does not come with the tool; make it yourself (docs/USER_GUIDE.md). (vx-19) Build forensicsre/data/debian_weak_tls.bin from Debian's openssl-blacklist and openssl-blacklist-extra 0.5-3
(usr/share/openssl-blacklist/blacklist.RSA-BITS; GPL-3, (C) 2008 Canonical Ltd.) and openvpn-blacklist 0.5
(usr/share/openvpn-blacklist/blacklist.RSA-2048; GPL-2). Each line there: the last 20 hex digits (80 bits) of a fingerprint (OpenSSL:
SHA-1 of "Modulus=HEX\\n"; OpenVPN: MD5 of the key lines). We keep the last 64 bits, sorted, per group; the same file layout as
debian_weak_keys.bin (lab/make_weak_keys.py).
    py -3.14 lab/make_weak_tls.py FOLDER [OUT]     (FOLDER: where dpkg -x put usr/share/...)"""
import re
import struct
import sys
from pathlib import Path

top = Path(sys.argv[1])
groups = []
for bits in (512, 1024, 2048, 4096):
    path = top / f"usr/share/openssl-blacklist/blacklist.RSA-{bits}"
    groups.append((f"OPENSSL-RSA-{bits}", sorted({bytes.fromhex(x[-16:]) for x in path.read_text().split() if re.fullmatch(r"[0-9a-f]{20}", x)})))
path = top / "usr/share/openvpn-blacklist/blacklist.RSA-2048"
groups.append(("OPENVPN-STATIC", sorted({bytes.fromhex(x[-16:]) for x in path.read_text().split() if re.fullmatch(r"[0-9a-f]{20}", x)})))
for name, values in groups:
    print(name, len(values))
out = bytearray(b"FREWEAK1" + struct.pack("<I", len(groups)))
for name, values in groups:
    out += name.encode().ljust(16, b"\0") + struct.pack("<I", len(values))
for _, values in groups:
    out += b"".join(values)
target = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).resolve().parent.parent / "forensicsre/data/debian_weak_tls.bin"
target.write_bytes(bytes(out))
print(target, len(out))
