"""The weak keys of Debian from 2008 (vx-15, CVE-2008-0166). From 2006-09-17 to 2008-05-13 Debian's OpenSSL made its random numbers only
from the process number, so only about 32,768 keys of each type, size and processor family could come out, and anyone can make them all
again. Debian published their fingerprints (openssh-blacklist, GPL-3). That list does not come with this tool: whoever wants the check makes
forensicsre/data/debian_weak_keys.bin from Debian's package (lab/make_weak_keys.py, docs/USER_GUIDE.md); it holds 64 of the 80 bits kept of each
MD5 fingerprint. Without the file every key is "not checked", never "not in the list".

Analogy: a lock factory that for two years made only 32,768 different keys; the list of those keys is public, so a lock from that
time must be checked against it. We only compare fingerprints; no key is tried against anything.
"""
from __future__ import annotations

import base64
import bisect
import hashlib
import re
import struct
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent.parent / "data" / "debian_weak_keys.bin"
SOURCE = "Debian openssh-blacklist 0.4.1+nmu1 (DSA-1024, RSA-1024, RSA-2048, RSA-4096; CVE-2008-0166, DSA-1571)"
MAX_FILE = 1 << 20
MISSING = "it is made from Debian's own packages, which are under the GPL, and does not come with this tool; docs/USER_GUIDE.md shows how to make it"
_lists: tuple | None = None


def lists() -> dict:
    """{"RSA-2048": [8-byte values, sorted], ...}; None when the list is not installed."""
    global _lists
    if _lists is None or _lists[0] != DATA:
        try:
            data = DATA.read_bytes()
        except FileNotFoundError:
            return None
        if data[:8] != b"FREWEAK1":
            raise ValueError("the list of weak Debian keys is damaged")
        count, at, heads = struct.unpack_from("<I", data, 8)[0], 12, []
        for _ in range(count):
            heads.append((data[at:at + 16].rstrip(b"\0").decode("ascii"), struct.unpack_from("<I", data, at + 16)[0]))
            at += 20
        found = {}
        for name, n in heads:
            found[name] = [data[at + 8 * i:at + 8 * i + 8] for i in range(n)]
            at += 8 * n
        _lists = (DATA, found)
    return _lists[1]


def _wire_string(blob: bytes, at: int) -> tuple:
    n = struct.unpack_from(">I", blob, at)[0]
    if at + 4 + n > len(blob):
        raise ValueError("cut short")
    return blob[at + 4:at + 4 + n], at + 4 + n


def group(blob: bytes) -> str | None:
    """"RSA-2048" or "DSA-1024" for a public key as it goes over the wire; None for other kinds (they were not in the list)."""
    try:
        kind, at = _wire_string(blob, 0)
        if kind == b"ssh-rsa":
            _, at = _wire_string(blob, at)
            number, _ = _wire_string(blob, at)
            return f"RSA-{int.from_bytes(number, 'big').bit_length()}"
        if kind == b"ssh-dss":
            number, _ = _wire_string(blob, at)
            return f"DSA-{int.from_bytes(number, 'big').bit_length()}"
    except (ValueError, struct.error):
        return None
    return None


def judge(blob: bytes) -> dict:
    """{"group", "md5", "state"}: state "weak" (in the list), "not in the list" (the list knows this type and size),
    "not covered" (another type or size), "not checked" (RSA or DSA, but the list is not installed)."""
    md5 = hashlib.md5(blob).hexdigest()
    name = group(blob)
    every = lists()
    if every is None:
        return {"group": name, "md5": md5, "state": "not checked" if name else "not covered"}
    known = every.get(name) if name else None
    if known is None:
        return {"group": name, "md5": md5, "state": "not covered"}
    value = bytes.fromhex(md5[-16:])
    at = bisect.bisect_left(known, value)
    return {"group": name, "md5": md5, "state": "weak" if at < len(known) and known[at] == value else "not in the list"}


def md5_text(md5: str) -> str:
    return "MD5:" + ":".join(md5[i:i + 2] for i in range(0, 32, 2))


def keys_in_text(text: str) -> list:
    """(blob, comment) of each OpenSSH public key line: "ssh-rsa AAAA... comment", also with options in front (authorized_keys)."""
    out = []
    for line in text.splitlines():
        m = re.search(r"(?:^|\s)(ssh-rsa|ssh-dss)\s+([A-Za-z0-9+/]{40,}={0,2})(?:\s+(.*))?$", line.strip())
        if not m or line.lstrip().startswith("#"):
            continue
        try:
            blob = base64.b64decode(m[2], validate=True)
        except ValueError:
            continue
        if blob[4:4 + len(m[1])] == m[1].encode():
            out.append((blob, (m[3] or "")[:80]))
    return out


PLACES = ["etc/ssh/ssh_host_rsa_key.pub", "etc/ssh/ssh_host_dsa_key.pub", "etc/ssh/ssh_host_key.pub", "etc/ssh/ssh_known_hosts"]
PERSONAL = [".ssh/authorized_keys", ".ssh/authorized_keys2", ".ssh/id_rsa.pub", ".ssh/id_dsa.pub", ".ssh/known_hosts"]


def scan(system) -> tuple:
    """([{"file", "comment", "group", "md5", "state"}], notes) for host keys and the keys of every person under a system folder."""
    system, rows, notes = Path(system), [], []
    files = [system / p for p in PLACES]
    homes = [system / "root"]
    try:
        homes += sorted(p for p in (system / "home").iterdir() if p.is_dir())
    except OSError:
        pass
    files += [h / p for h in homes for p in PERSONAL]
    for path in files:
        try:
            if not path.is_file() or path.is_symlink():
                continue
            if path.stat().st_size > MAX_FILE:
                notes.append(f"{path.relative_to(system).as_posix()} is larger than 1 MiB: not read")
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            notes.append(f"{path.relative_to(system).as_posix()} could not be read ({exc.strerror or exc})")
            continue
        for blob, comment in keys_in_text(text):
            rows.append({"file": path.relative_to(system).as_posix(), "comment": comment, **judge(blob)})
    return rows, notes
