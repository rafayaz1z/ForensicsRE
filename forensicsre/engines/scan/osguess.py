"""Guess of the operating system (vx-03, gap G58) from small signs, each with points: the name in a greeting, the hop counter of a ping, the size of the
first TCP window, which ports are open, and with root on Linux the order of the TCP options in one answer.

Analogy: guessing where a visitor comes from by accent, shoes and the stamp on the luggage. Each sign can mislead, so every sign is shown, the runner-up
stays in the list, and the points are points, not a probability.
"""
from __future__ import annotations

import re
import struct

LINUX, WINDOWS, BSD, MAC, DEVICE = "Linux", "Windows", "BSD", "Apple macOS", "network device or other system"
# version of OpenSSH in each release, from the package lists of Ubuntu (Launchpad) and Debian (tracker)
UBUNTU = {"4.7p1": "8.04", "5.3p1": "10.04", "5.9p1": "12.04", "6.6.1p1": "14.04", "7.2p2": "16.04", "7.6p1": "18.04", "8.2p1": "20.04", "8.9p1": "22.04", "9.6p1": "24.04", "10.2p1": "26.04"}
DEBIAN = {"6.0p1": "7", "6.7p1": "8", "7.4p1": "9", "7.9p1": "10", "8.4p1": "11", "9.2p1": "12", "10.0p1": "13"}
BUILDS = {"6.1.7600": "Windows 7 or Server 2008 R2", "6.1.7601": "Windows 7 or Server 2008 R2, SP1", "6.2.9200": "Windows 8 or Server 2012", "6.3.9600": "Windows 8.1 or Server 2012 R2",
          "10.0.14393": "Windows 10 1607 or Server 2016", "10.0.17763": "Windows 10 1809 or Server 2019", "10.0.19041": "Windows 10 2004 to 22H2", "10.0.20348": "Server 2022", "10.0.22000": "Windows 11 21H2",
          "10.0.22621": "Windows 11 22H2 or 23H2", "10.0.26100": "Windows 11 24H2 or 25H2, or Server 2025"}
WORDS = [(r"ubuntu", LINUX, 40, "Ubuntu"), (r"debian", LINUX, 40, "Debian"), (r"(?:centos|red ?hat|fedora|rocky|almalinux)", LINUX, 40, "Red Hat family"), (r"linux", LINUX, 30, ""),
         (r"freebsd", BSD, 40, "FreeBSD"), (r"(?:openbsd|netbsd)", BSD, 40, ""), (r"(?:microsoft|win32|win64|for_windows|windows)", WINDOWS, 40, ""), (r"(?:cisco|mikrotik|routeros|junos)", DEVICE, 40, "")]
# first window: (range seen, because Windows only tells it after rounding; family, points, text)
WINDOWS_OF = [(range(5650, 5900), LINUX, 25, "Linux 2.6 (4 segments)"), (range(14400, 14700), LINUX, 25, "Linux 3 (10 segments)"), (range(28900, 29300), LINUX, 25, "Linux 3.6 to 4.19 (20 segments)"),
              (range(64000, 65200), LINUX, 15, "Linux 4.20 and later; also seen from other systems"), ({65483, 65495}, LINUX, 15, "Linux, answering itself on the same computer"),
              ({8192}, WINDOWS, 20, "Windows Vista to 8.1 and their servers"), ({65535}, WINDOWS, 8, "Windows 10 and later, BSD and macOS all use it"), ({4128}, DEVICE, 30, "Cisco IOS")]
LAYOUT = {"MSTNW": (LINUX, 25, "order of options: Linux"), "MNNSNW": (LINUX, 20, "order of options: Linux without time stamps"), "MNWST": (WINDOWS, 12, "order of options: Windows or FreeBSD"),
          "MNWNNS": (WINDOWS, 20, "order of options: Windows"), "MNWNNTSEE": (MAC, 30, "order of options: Apple"), "M": (DEVICE, 10, "only one option")}


def packet(data: bytes) -> dict:
    """The parts of one answer packet (IPv4 and TCP) that differ between systems."""
    size = (data[0] & 15) * 4
    if data[0] >> 4 != 4 or size < 20 or data[9] != 6 or len(data) < size + 20:
        raise ValueError("not a TCP packet")
    flags, window, length = data[size + 13], struct.unpack_from("!H", data, size + 14)[0], (data[size + 12] >> 4) * 4
    options, at, order, out = data[size + 20:size + length], 0, "", {}
    while at < len(options):
        kind = options[at]
        order += {0: "E", 1: "N", 2: "M", 3: "W", 4: "S", 8: "T"}.get(kind, "?")
        if kind in (0, 1):
            at += 1
            continue
        step = options[at + 1] if at + 1 < len(options) else 0
        if step < 2:
            break
        if kind == 3 and step == 3 and at + 2 < len(options):
            out["scale"] = options[at + 2]
        at += step
    return {"ttl": data[8], "keep_whole": bool(data[6] & 0x40), "window": window, "order": order, "kind": "open" if flags & 0x12 == 0x12 else "closed" if flags & 4 else "other", **out}


def hops(ttl: int) -> tuple:
    """(start value, number of computers in between) for a hop counter."""
    start = next(s for s in (64, 128, 255) if ttl <= s)
    return start, start - ttl


def signs(rows: list, ping: dict | None, link: dict | None, raw: dict | None = None) -> list:
    """[(family, points, name of a product or "", sentence)]; rows are the open services of one computer."""
    out, seen = [], set()
    for row in rows:
        text = " ".join(str(row.get(k) or "") for k in ("version", "extra", "greeting"))[:2000]
        for rule, family, points, name in WORDS:
            hit = re.search(rule, text, re.I)
            say = f"the answer of port {row['port']} contains \"{hit[0]}\"" if hit else f"port {row['port']} answers like {row.get('product')}"
            hit = hit or re.search(rule, str(row.get("product") or ""), re.I)
            if hit:
                again = (family, name) in seen
                seen.add((family, name))
                out.append((family, 5 if again else points, name, say))
                break
        build = (row.get("smb") or {}).get("build", "")
        if build in BUILDS:
            out.append((WINDOWS, 20, BUILDS[build], f"port {row['port']} names the Windows build {build}"))
        if row.get("product") == "OpenSSH":
            version, extra = row.get("version", ""), str(row.get("extra") or "")
            table, system = (UBUNTU, "Ubuntu") if "ubuntu" in extra.lower() else (DEBIAN, "Debian") if "debian" in extra.lower() or "deb" in extra.lower() else ({}, "")
            if version in table:
                out.append((LINUX, 10, f"{system} {table[version]}", f"OpenSSH {version} is the version that came with {system} {table[version]}"))
    tcp = {r["port"] for r in rows if r.get("protocol", "tcp") == "tcp"}
    if {135, 445} <= tcp:
        out.append((WINDOWS, 25, "", "the ports 135 and 445 are open together"))
    if 5985 in tcp or 3389 in tcp:
        out.append((WINDOWS, 10, "", "a port of Windows remote control is open"))
    if 111 in tcp:
        out.append((LINUX, 8, "", "the port mapper (111) is open: Linux or another Unix"))
        out.append((BSD, 4, "", "the port mapper (111) is open: Linux or another Unix"))
    if ping or raw:
        ttl = (raw or ping)["ttl"]
        start, between = hops(ttl)
        text = f"hop counter {ttl}: started at {start}" + (f", {between} computers in between" if between else "")
        for family, points in {64: ((LINUX, 15), (MAC, 8), (BSD, 8)), 128: ((WINDOWS, 25),), 255: ((DEVICE, 15), (BSD, 3))}[start]:
            out.append((family, points, "", text))
    window = (raw or link or {}).get("window") if not raw or raw["kind"] == "open" else None
    for values, family, points, name in WINDOWS_OF:
        if window in values:
            out.append((family, points, name if family == LINUX and points > 20 else "", f"first TCP window {window}: {name}"))
            if window == 65535:
                out += [(BSD, 8, "", f"first TCP window {window}: {name}"), (MAC, 8, "", f"first TCP window {window}: {name}")]
    if raw and raw["kind"] == "open" and raw["order"] in LAYOUT:
        family, points, name = LAYOUT[raw["order"]]
        out.append((family, points, "", f"{name} ({raw['order']})"))
        if raw["order"] == "MNWST":
            out.append((BSD, 12, "", f"{name} ({raw['order']})"))
    return out


def guess(found: list) -> dict:
    """{"order": [(family, points, names)], "confidence", "lines"}; no signs: an empty order."""
    points: dict = {}
    for family, number, _, _ in found:
        points[family] = points.get(family, 0) + number
    order = sorted(points, key=lambda f: (-points[f], f))
    names = {f: list(dict.fromkeys(n for g, _, n, _ in found if g == f and n)) for f in order}
    for family in names:                                                  # "Ubuntu 8.04" makes "Ubuntu" and the word "Debian" in the same greeting needless
        exact = [n for n in names[family] if re.fullmatch(r"(?:Ubuntu|Debian) [\d.]+", n)]
        if exact or "Ubuntu" in names[family]:
            names[family] = [n for n in names[family] if n not in ({"Ubuntu", "Debian"} if exact else {"Debian"})]
    total = sum(points.values())
    best = points[order[0]] if order else 0
    confidence = "medium" if best >= 60 and best * 4 >= total * 3 else "low"
    say = ", ".join(f"{f}{' (' + '; '.join(names[f][:3]) + ')' if names[f] else ''}: {points[f]} points" for f in order)
    return {"order": [(f, points[f], names[f]) for f in order], "confidence": confidence,
            "lines": [f"Operating system, a guess with {confidence} confidence: {say}" if order else "Operating system: no signs, no guess"] + [f"  {p} {f}: {t}" for f, p, _, t in found]}


NOT_CHECKED = ["whether it is true: all signs can be changed by the owner of the computer, or come from a firewall, a router or a container in between",
               "versions that share the same signs; the points are a ranking, not a probability"]
