"""Linux: one ping without root (datagram socket), TCP_INFO for a connection, and with root one hand-made SYN packet (vuln os --raw)."""
from __future__ import annotations

import os
import random
import select
import socket
import stat
import struct
import time


def _sum(data: bytes) -> int:
    total = sum(struct.unpack(f"!{(len(data) + 1) // 2}H", data + b"\0" * (len(data) & 1)))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def disk_facts(path: str, sys_root: str = "/sys", mounts: str = "/proc/mounts") -> dict | None:
    """What the system says about a block device, from /sys and /proc only; the device itself is not opened. Used by the
    evidence copier; "family" is the disk with all its partitions."""
    number = os.stat(path)
    if not stat.S_ISBLK(number.st_mode):
        return None
    return disk_facts_of(f"{os.major(number.st_rdev)}:{os.minor(number.st_rdev)}", sys_root, mounts)


def disk_facts_of(number: str, sys_root: str, mounts: str) -> dict:
    here = os.path.realpath(f"{sys_root}/dev/block/{number}")

    def text(folder, name):
        with open(f"{folder}/{name}", encoding="ascii") as handle:
            return handle.read().strip()
    top = os.path.dirname(here) if os.path.exists(f"{here}/partition") else here
    parts = [top] + [e.path for e in os.scandir(top) if os.path.exists(f"{e.path}/partition")]
    names = {os.path.basename(p) for p in parts}
    holders = sorted({h for p in parts if os.path.isdir(f"{p}/holders") for h in os.listdir(f"{p}/holders")})
    mounted = []
    with open(mounts, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            device, folder = line.split(" ")[:2]
            if device.startswith("/dev/") and os.path.basename(os.path.realpath(device)) in names:
                mounted.append(f"{device} on {folder}")
    return {"read_only": text(here, "ro") == "1", "size": int(text(here, "size")) * 512, "mounted": mounted,
            "holders": holders, "family": {text(p, "dev") for p in parts}}


def echo(address: str, seconds: float) -> dict | None:
    if ":" in address:
        return None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as link:
            link.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_RECVTTL", 12), 1)
            link.settimeout(seconds)
            start = time.monotonic()
            body = struct.pack("!BBHHH", 8, 0, 0, 0, 1) + b"ForensicsRE"
            link.sendto(body[:2] + struct.pack("!H", _sum(body)) + body[4:], (address, 0))
            data, extra, _, sender = link.recvmsg(1000, 200)
    except OSError:                                                       # switched off by the setting net.ipv4.ping_group_range, or no answer
        return None
    ttl = next((struct.unpack("=i", value)[0] for level, kind, value in extra if level == socket.IPPROTO_IP and kind == socket.IP_TTL), None)
    return {"ttl": ttl, "ms": round((time.monotonic() - start) * 1000)} if ttl and sender[0] == address and data[:1] == b"\0" else None


def connection(address: str, port: int, seconds: float) -> dict | None:
    try:
        with socket.create_connection((address, port), seconds) as link:
            info = link.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
    except OSError:
        return None
    if len(info) < 232:
        return None                                                       # kernels before 5.4 do not tell the window
    return {"window": struct.unpack_from("=I", info, 228)[0], "timestamps": bool(info[5] & 1), "mss": struct.unpack_from("=I", info, 16)[0],
            **({"scale": info[6] & 15} if info[5] & 4 else {})}


def syn(address: str, port: int, seconds: float) -> bytes | None:
    """One SYN packet made by hand, and the first packet that answers it, with its IP header. Root only. The connection is never completed:
    the kernel does not know it and takes it back with a reset."""
    if os.geteuid():
        raise PermissionError("packets made by hand need root rights (sudo)")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as way:
        way.connect((address, 9))                                         # sends nothing; only asks for our own address on this way
        own = way.getsockname()[0]
    source, number = random.randrange(40000, 60000), random.randrange(1 << 32)
    options = bytes.fromhex("020405b4 0402 080a") + struct.pack("!II", 1, 0) + bytes.fromhex("01 030307")
    head = struct.pack("!HHIIBBHHH", source, port, number, 0, (20 + len(options)) // 4 << 4, 2, 64240, 0, 0) + options
    fake = socket.inet_aton(own) + socket.inet_aton(address) + struct.pack("!BBH", 0, 6, len(head))
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP) as link:
        link.sendto(head[:16] + struct.pack("!H", _sum(fake + head)) + head[18:], (address, 0))
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            if not select.select([link], [], [], left)[0]:
                break
            packet, sender = link.recvfrom(2000)
            size = (packet[0] & 15) * 4
            if sender[0] == address and struct.unpack_from("!HH", packet, size) == (port, source) and struct.unpack_from("!I", packet, size + 8)[0] == (number + 1) & 0xFFFFFFFF:
                return packet
    return None
