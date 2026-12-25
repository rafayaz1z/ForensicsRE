"""The list is under the GPL like its source, so it does not come with the tool; make it yourself (docs/USER_GUIDE.md). (vx-15) Build forensicsre/data/debian_weak_keys.bin from the blacklist files of Debian's openssh-blacklist and
openssh-blacklist-extra 0.4.1+nmu1 (usr/share/ssh/blacklist.TYPE-BITS; GPL-3, (C) 2008 Canonical Ltd., Kees Cook).
Each line there: the last 20 hex digits (80 bits) of the MD5 fingerprint of a public key made while Debian's OpenSSL had a
broken random number generator (CVE-2008-0166, 2006-09-17 to 2008-05-13). We keep the last 64 bits, sorted, per type and size.
    py -3.14 lab/make_weak_keys.py FOLDER-WITH-blacklist.* [OUT]   ->  forensicsre/data/debian_weak_keys.bin
File: b"FREWEAK1", then a count of groups (4 bytes, little end), then per group: name (16 bytes, zero filled), count (4 bytes),
then all groups' 8-byte values in the same order (big end, sorted)."""
import re
import struct
import sys
from pathlib import Path

groups = []
for path in sorted(Path(sys.argv[1]).glob("blacklist.*")):
    name = path.name.split(".", 1)[1]
    if not re.fullmatch(r"(RSA|DSA)-\d+", name):
        continue
    values = sorted({bytes.fromhex(line[-16:]) for line in path.read_text().split() if re.fullmatch(r"[0-9a-f]{20}", line)})
    groups.append((name, values))
    print(name, len(values))
out = bytearray(b"FREWEAK1" + struct.pack("<I", len(groups)))
for name, values in groups:
    out += name.encode().ljust(16, b"\0") + struct.pack("<I", len(values))
for _, values in groups:
    out += b"".join(values)
target = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).resolve().parent.parent / "forensicsre/data/debian_weak_keys.bin"
target.write_bytes(bytes(out))
print(target, len(out))
