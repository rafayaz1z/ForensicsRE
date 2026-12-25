"""XMP packet extraction (Stage 2a): XMP is XML text inside a picture. We only cut the packet out as text and read a
few simple values with regular expressions; no XML parser is run on it (no entity expansion, no network).
"""
from __future__ import annotations

import re

from .common import MAX_TEXT, text

MAX_PACKETS = 16
START = re.compile(rb"<x:xmpmeta|<\?xpacket begin|<rdf:RDF")
ENDS = (b"</x:xmpmeta>", b"<?xpacket end", b"</rdf:RDF>")


def packets(data: bytes, limit: int = MAX_PACKETS) -> list:
    """Every XMP packet found in the bytes, as text (at most MAX_TEXT characters each)."""
    out, pos = [], 0
    while len(out) < limit:
        m = START.search(data, pos)
        if not m:
            break
        ends = [(data.find(e, m.start()), e) for e in ENDS]
        ends = [(i + len(e), e) for i, e in ends if i >= 0]
        stop = min(ends)[0] if ends else min(len(data), m.start() + MAX_TEXT)
        if b"<?xpacket end" in data[m.start():stop + 1]:
            close = data.find(b"?>", stop)
            stop = close + 2 if close >= 0 else stop
        out.append(text(data[m.start():stop]))
        pos = max(stop, m.end())
    return out


def value(packet: str, name: str):
    """The first value of a simple property (attribute name="x" or element <name>x</name>), or None."""
    m = re.search(rf'{re.escape(name)}\s*=\s*"([^"]{{0,2000}})"', packet)
    if m:
        return m.group(1)
    m = re.search(rf"<{re.escape(name)}>([^<]{{0,2000}})</{re.escape(name)}>", packet)
    if m:
        return m.group(1).strip()
    m = re.search(rf"<{re.escape(name)}>\s*<rdf:(?:Alt|Seq|Bag)>\s*<rdf:li[^>]*>([^<]{{0,2000}})</rdf:li>",
                  packet)
    return m.group(1).strip() if m else None


def history_agents(packet: str) -> list:
    """softwareAgent values of the XMP history (editing steps), at most 50."""
    found = re.findall(r'stEvt:softwareAgent\s*=\s*"([^"]{0,500})"', packet)
    found += re.findall(r"<stEvt:softwareAgent>([^<]{0,500})</stEvt:softwareAgent>", packet)
    return found[:50]
