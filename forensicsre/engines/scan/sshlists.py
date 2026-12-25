"""What an SSH server offers (va-10, gap G58): ciphers, MACs, key exchanges and host keys. The server names them itself before any login.

Analogy: reading the menu at the door of a restaurant without going in. One line and nothing else is sent; no key is exchanged, no name, no password.
Standard library only. "Weak" means: a named source advises against it. It does not mean that somebody can get in.
"""
from __future__ import annotations

import re
import socket
import struct
import time

from .settings import GUIDE

HELLO = b"SSH-2.0-ForensicsRE\r\n"
LISTS = ("kexalgorithms", "hostkeyalgorithms", "ciphers", "ciphers to the client", "macs", "macs to the client", "compression", "compression to the client", "languages", "languages to the client")
MAX_PACKET = 1 << 18
# (list, pattern, why, source); every source can be looked up
WEAK = [
    ("ciphers", r"arcfour.*", "RC4 has known biases", "RFC 8758 (must not be used); CIS 5.1.6"),
    ("ciphers", r"(?:3des|des|blowfish|cast128|idea)-.*", "old cipher with blocks of 64 bits", "CVE-2016-2183 (Sweet32); CIS 5.1.6"),
    ("ciphers", r"(?:aes\d+|rijndael|twofish\d*|serpent\d*)-cbc.*", "CBC mode leaks parts of the text under special conditions", "CVE-2008-5161; CIS 5.1.6"),
    ("ciphers", r"none", "no encryption at all", "RFC 4253 section 6.3 (not recommended)"),
    ("macs", r"hmac-md5.*", "MD5", "CIS 5.1.15"), ("macs", r"hmac-ripemd160.*", "old, no longer looked after", "CIS 5.1.15"),
    ("macs", r"hmac-sha1-96.*", "SHA-1, and shortened", "CIS 5.1.15"), ("macs", r"hmac-sha1(?:-etm@openssh\.com)?", "SHA-1 is being retired", "CIS 5.1.15"),
    ("macs", r"umac-64.*", "a check value of only 64 bits", "CIS 5.1.15"), ("macs", r"none", "no protection against changes", "RFC 4253 section 6.4 (not recommended)"),
    ("kexalgorithms", r"diffie-hellman-group1-sha1", "a group of 1,024 bits and SHA-1", "RFC 9142 (should not be used); CIS 5.1.12"),
    ("kexalgorithms", r"diffie-hellman-group-exchange-sha1", "SHA-1", "RFC 9142 (should not be used); CIS 5.1.12"),
    ("kexalgorithms", r"diffie-hellman-group14-sha1", "SHA-1", "CIS 5.1.12"),
    ("kexalgorithms", r"rsa1024-sha1", "a key of 1,024 bits and SHA-1", "RFC 9142 (must not be used)"),
    ("hostkeyalgorithms", r"ssh-dss.*", "DSA keys of 1,024 bits", "OpenSSH 7.0 release notes (switched off by default)"),
    ("hostkeyalgorithms", r"ssh-rsa(?:-cert-v0[01]@openssh\.com)?", "signature with SHA-1", "OpenSSH 8.8 release notes (switched off by default)"),
]


def judge(kind: str, names: list) -> list:
    """[(name, why, source)] of the names a source advises against."""
    base = kind.split(" ")[0]
    return [(n, why, source) for n in names for k, rule, why, source in WEAK if k == base and re.fullmatch(rule, n)]


def terrapin(lists: dict) -> bool:
    """CVE-2023-48795: an open way to drop packets when one of these ciphers or MACs is offered without the "strict" mark."""
    ciphers = set(lists["ciphers"] + lists["ciphers to the client"])
    macs = set(lists["macs"] + lists["macs to the client"])
    open_way = "chacha20-poly1305@openssh.com" in ciphers or any("-cbc" in c for c in ciphers) and any("-etm@" in m for m in macs)
    return open_way and "kex-strict-s-v00@openssh.com" not in lists["kexalgorithms"]


def parse(packet: bytes) -> dict:
    """The ten lists of a KEXINIT message (RFC 4253 section 7.1)."""
    if len(packet) < 62 or packet[0] != 20:
        raise ValueError("the server sent something else than its lists")
    at, out = 17, {}
    for name in LISTS:
        if at + 4 > len(packet):
            raise ValueError("the lists are cut short")
        size = struct.unpack_from(">I", packet, at)[0]
        raw = packet[at + 4:at + 4 + size]
        if len(raw) != size:
            raise ValueError("the lists are cut short")
        out[name] = [x for x in raw.decode("ascii", "backslashreplace").split(",") if x]
        at += 4 + size
    return out


def read(address: str, port: int = 22, seconds: float = 3.0) -> dict:
    """{"banner", "lists"}; ValueError when it is no SSH 2 server. `address` was checked by services.allowed()."""
    end, data, banner = time.monotonic() + 3 * seconds, b"", None
    with socket.create_connection((address, port), seconds) as link:
        link.settimeout(seconds)
        link.sendall(HELLO)
        while time.monotonic() < end and len(data) < MAX_PACKET:
            more = link.recv(1 << 15)
            data += more
            while banner is None and b"\n" in data:
                line, _, data = data.partition(b"\n")
                if line.startswith(b"SSH-"):
                    banner = line.rstrip(b"\r").decode("latin-1")[:255]
            while banner is not None and len(data) >= 5:
                size, padding = struct.unpack_from(">IB", data)
                if not 2 <= size <= MAX_PACKET or padding >= size:
                    raise ValueError("the first packet has an impossible size")
                if len(data) >= 4 + size and data[5] in (2, 4):                # "ignore" and "debug" may come before the lists
                    data = data[4 + size:]
                    continue
                if len(data) >= 4 + size:
                    return {"banner": banner, "lists": parse(data[5:4 + size - padding])}
                break
            if not more:
                break
    raise ValueError("no SSH server of version 2 answered" if banner is None else "the server named no lists")


def from_sshd_t(text: str) -> dict:
    """The lists in the output of `sshd -T` that was saved on the computer."""
    out = {}
    for line in text.splitlines():
        key, _, value = line.strip().partition(" ")
        if key.lower() in ("ciphers", "macs", "kexalgorithms", "hostkeyalgorithms") and value:
            out[key.lower()] = [x.strip() for x in value.split(",") if x.strip()]
    if not {"ciphers", "macs", "kexalgorithms"} <= out.keys():
        raise ValueError("this is not the output of sshd -T: it names no ciphers, macs and kexalgorithms")
    return out


def rows(lists: dict) -> list:
    """The three points of the CIS list, as rows of the settings check."""
    out = []
    for number, kind in (("5.1.6", "ciphers"), ("5.1.12", "kexalgorithms"), ("5.1.15", "macs")):
        weak = [n for n, _w, source in judge(kind, lists[kind]) if "CIS" in source]
        out.append({"source": f"{GUIDE} {number}", "wanted": f"no weak {kind}", "state": "differs" if weak else "as recommended",
                    "seen": (f"weak: {', '.join(weak)}" if weak else "none of the known weak ones") + " (output of sshd -T)"})
    return out
