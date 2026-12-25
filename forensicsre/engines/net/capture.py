"""Packet recordings: pcap and pcapng files, read only (branch net-01).

Analogy: a box of dated envelopes. This module opens the box, reads the date on each envelope and hands it on. When an
envelope says it is longer than the box, the counting is lost: reading stops there and says so.

Rules: the file is opened "rb"; no length from the file is trusted (caps before every read); a damaged record ends the
reading with a problem text, because the start of the next one cannot be known. In pcapng a damaged block body is
skipped when both copies of the block length agree. Decryption secrets stored in a pcapng are counted, never shown.
"""
from __future__ import annotations

import struct

PCAP = {b"\xa1\xb2\xc3\xd4": (">", 10 ** 6), b"\xd4\xc3\xb2\xa1": ("<", 10 ** 6),
        b"\xa1\xb2\x3c\x4d": (">", 10 ** 9), b"\x4d\x3c\xb2\xa1": ("<", 10 ** 9)}
MODIFIED = (b"\xa1\xb2\xcd\x34", b"\x34\xcd\xb2\xa1")
NG = b"\x0a\x0d\x0d\x0a"
MAX_FRAME = 4 * 1024 * 1024
MAX_BLOCK = 16 * 1024 * 1024
MAX_PROBLEMS = 20
MAX_INTERFACES = 1000


class NotReadable(ValueError):
    """Not a recording this module can read; the text says why."""


def kind(head: bytes) -> str | None:
    """"pcap" or "pcapng" by content, or None. A variant that is not read is still named here."""
    if head[:4] in PCAP or head[:4] in MODIFIED:
        return "pcap"
    return "pcapng" if head[:4] == NG and head[8:12] in (b"\x1a\x2b\x3c\x4d", b"\x4d\x3c\x2b\x1a") else None


class Capture:
    """Iterate over (time in ns or None, link type, bytes, original length). Afterwards `problems` and `info` are filled."""

    def __init__(self, path):
        self.problems: list = []
        self.info = {"kind": None, "interfaces": [], "secrets_blocks": 0, "dropped": 0, "drop_counts": 0,
                     "skipped_blocks": 0, "snaplen_cut": 0, "complete": True}
        self._handle = open(path, "rb")
        head = self._handle.read(24)
        self.info["kind"] = kind(head)
        try:
            if self.info["kind"] is None:
                raise NotReadable("the file does not start with a pcap or pcapng signature")
            if head[:4] in MODIFIED:
                raise NotReadable("this is the modified pcap variant of old Linux tools; only the usual one is read")
            if self.info["kind"] == "pcap":
                if len(head) < 24:
                    raise NotReadable("the pcap file ends inside its header")
                self._order, self._ticks = PCAP[head[:4]]
                major, _, _, _, snap, link = struct.unpack(self._order + "HHiIII", head[4:])
                if major != 2:
                    raise NotReadable(f"pcap version {major} is not read (only version 2)")
                self._link = link & 0xFFFF
                self.info["interfaces"].append({"link": self._link, "snaplen": snap, "name": None})
        except BaseException:
            self.close()
            raise

    def close(self):
        self._handle.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def problem(self, text, stop=False):
        if len(self.problems) < MAX_PROBLEMS:
            self.problems.append(text)
        if stop:
            self.info["complete"] = False

    def __iter__(self):
        return self._pcap() if self.info["kind"] == "pcap" else self._pcapng()

    def _pcap(self):
        read, at, n = self._handle.read, 24, 0
        rec = struct.Struct(self._order + "IIII")
        scale = 10 ** 9 // self._ticks
        while True:
            h = read(16)
            if not h:
                return
            if len(h) < 16:
                return self.problem(f"the file ends inside the header of packet {n + 1} (byte {at:,})", True)
            sec, frac, size, orig = rec.unpack(h)
            if size > MAX_FRAME:
                return self.problem(f"packet {n + 1} at byte {at:,} claims {size:,} bytes; the record is damaged and the "
                                    "place of the next one cannot be known, so reading stopped there", True)
            data = read(size)
            if len(data) < size:
                return self.problem(f"the file ends inside packet {n + 1} (byte {at:,}); that packet was not used", True)
            if frac >= self._ticks:
                self.problem(f"packet {n + 1}: impossible time (part of a second is {frac:,})")
            n, at = n + 1, at + 16 + size
            yield sec * 10 ** 9 + frac * scale, self._link, data, max(orig, size)

    def _pcapng(self):
        f, at, order = self._handle, 0, "<"
        f.seek(0)
        ifs: list = []                                   # of the current section
        while True:
            h = f.read(8)
            if not h:
                return
            if len(h) < 8:
                return self.problem(f"the file ends inside a block header (byte {at:,})", True)
            if h[:4] == NG:
                magic = f.read(4)
                if magic not in (b"\x1a\x2b\x3c\x4d", b"\x4d\x3c\x2b\x1a"):
                    return self.problem(f"the section header at byte {at:,} is damaged; reading stopped there", True)
                order, ifs = (">" if magic[0] == 0x1A else "<"), []
                f.seek(at + 8)
            typ, total = struct.unpack(order + "II", h)
            if total < 12 or total % 4 or total > MAX_BLOCK:
                return self.problem(f"the block at byte {at:,} has an impossible length ({total:,}); reading stopped "
                                    "there", True)
            body = f.read(total - 8)
            if len(body) < total - 8:
                return self.problem(f"the file ends inside the block at byte {at:,}; that block was not used", True)
            if struct.unpack(order + "I", body[-4:])[0] != total:
                return self.problem(f"the two lengths of the block at byte {at:,} differ; reading stopped there", True)
            body = body[:-4]
            try:
                got = self._block(typ, body, order, ifs)
            except (struct.error, IndexError):
                got = None
                self.info["skipped_blocks"] += 1
                self.problem(f"the block at byte {at:,} is damaged inside and was skipped")
            if got:
                yield got
            at += total

    def _block(self, typ, b, order, ifs):
        if typ == 1:                                     # interface description
            link, _, snap = struct.unpack_from(order + "HHI", b)
            ticks, offset, name = 10 ** 6, 0, None
            for code, value in _options(b, 8, order):
                if code == 9 and value:
                    ticks = 2 ** (value[0] & 0x7F) if value[0] & 0x80 else 10 ** min(value[0], 30)
                elif code == 14 and len(value) == 8:
                    offset = struct.unpack(order + "q", value)[0]
                elif code == 2:
                    name = value.split(b"\x00")[0].decode("utf-8", "replace")[:60]
            if len(ifs) >= MAX_INTERFACES:
                raise struct.error("too many interfaces")
            ifs.append((link, snap, ticks, offset))
            if len(self.info["interfaces"]) < MAX_INTERFACES:
                self.info["interfaces"].append({"link": link, "snaplen": snap, "name": name})
        elif typ in (6, 2):                              # enhanced packet, and its old form
            if typ == 6:
                no, hi, lo, size, orig = struct.unpack_from(order + "IIIII", b)
            else:
                no, _, hi, lo, size, orig = struct.unpack_from(order + "HHIIII", b)
            link, _, ticks, offset = ifs[no]
            if size > len(b) - 20:
                raise struct.error("packet longer than its block")
            t = ((hi << 32) | lo) * 10 ** 9 // ticks + offset * 10 ** 9
            return t, link, b[20:20 + size], max(orig, size)
        elif typ == 3:                                   # simple packet: no time is stored
            orig = struct.unpack_from(order + "I", b)[0]
            link, snap = ifs[0][:2]
            size = min(orig, snap or orig)
            if size > len(b) - 4:
                raise struct.error("packet longer than its block")
            return None, link, b[4:4 + size], orig
        elif typ == 5:                                   # statistics: packets the recording program lost
            for code, value in _options(b, 12, order):
                if code == 5 and len(value) == 8:
                    self.info["dropped"] += struct.unpack(order + "Q", value)[0]
                    self.info["drop_counts"] += 1
        elif typ == 10:
            self.info["secrets_blocks"] += 1
        elif typ not in (NG_TYPE, 4, 9, 11, 0xBAD, 0x40000BAD):
            self.info["skipped_blocks"] += 1
        return None


NG_TYPE = 0x0A0D0D0A


def _options(b, at, order):
    while at + 4 <= len(b):
        code, size = struct.unpack_from(order + "HH", b, at)
        if code == 0:
            return
        if at + 4 + size > len(b):
            raise struct.error("option longer than its block")
        yield code, b[at + 4:at + 4 + size]
        at += 4 + (size + 3) // 4 * 4
