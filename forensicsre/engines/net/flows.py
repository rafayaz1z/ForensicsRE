"""Packets to flows and names (branch net-01).

Analogy: sorting a pile of numbered letters into conversations. Letters that came twice are read once, letters in the
wrong order are put back in order, and where one is lost the reader says "lost" and goes on with the next.
A flow is one pair of addresses and ports with one protocol, both directions together.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from . import apps, capture
from .decode import decode

MAX_PACKETS = 5_000_000
MAX_FLOWS = 200_000
MAX_NAMES = 100_000                       # DNS messages, HTTP requests and TLS hellos kept (each)
MAX_WAIT = 256 * 1024                     # bytes waiting for a missing piece, per direction
MAX_WAIT_ALL = 64 * 1024 * 1024
DNS_PORTS = {53: "DNS", 5353: "mDNS", 5355: "LLMNR"}


def when(ns) -> str | None:
    """UTC time text with microseconds, or None for a time outside the calendar."""
    if ns is None:
        return None
    try:
        t = datetime.fromtimestamp(ns // 10 ** 9, timezone.utc)
    except (ValueError, OSError, OverflowError):
        return None
    return t.strftime("%Y-%m-%dT%H:%M:%S") + f".{ns % 10 ** 9 // 1000:06d}+00:00"


class _Side:
    """One direction of a TCP flow: puts the pieces in order for apps.Names."""
    __slots__ = ("next", "wait", "waiting", "names", "owner")

    def __init__(self, names, owner):
        self.next, self.wait, self.waiting, self.names, self.owner = None, {}, 0, names, owner

    def add(self, seq, data, missing, syn):
        if syn:
            start = (seq + 1) & 0xFFFFFFFF
            if self.next is not None and self.next != start:            # the port pair is used again
                self.flush()
                self.names.finish()
                self.names = apps.Names(self.names.emit, self.names.dns_port)
            self.next, seq = start, start
        if not data and not missing:
            return
        if self.next is None:                                           # the start is not in the recording
            self.next = seq
            self.names.gap()
        ahead = (seq - self.next) & 0xFFFFFFFF
        if ahead >= 1 << 31:                                            # (partly) seen before
            old = (1 << 32) - ahead
            if old >= len(data):
                return
            data, ahead = data[old:], 0
        if ahead:
            if self.names.state == "dead" and not self.names.http:
                return
            if len(self.wait.get(seq, (b"",))[0]) < len(data):
                self._hold(seq, data, missing)
            if self.waiting > MAX_WAIT or self.owner.waiting > MAX_WAIT_ALL:
                self._jump()
            return
        self._take(data, missing)
        self._drain()

    def _hold(self, seq, data, missing):
        old = self.wait.get(seq)
        change = len(data) - (len(old[0]) if old else 0)
        self.wait[seq] = (data, missing)
        self.waiting += change
        self.owner.waiting += change

    def _take(self, data, missing):
        self.next = (self.next + len(data) + missing) & 0xFFFFFFFF
        self.names.feed(data)
        if missing:
            self.owner.gaps += 1
            self.names.gap(missing)

    def _first(self):
        return min(self.wait, key=lambda s: ((s - self.next + (1 << 31)) & 0xFFFFFFFF))

    def _drain(self):
        while self.wait:
            seq = self._first()
            ahead = (seq - self.next) & 0xFFFFFFFF
            if 0 < ahead < 1 << 31:
                return
            data, missing = self.wait.pop(seq)
            self.waiting -= len(data)
            self.owner.waiting -= len(data)
            old = (1 << 32) - ahead if ahead else 0
            if old < len(data):
                self._take(data[old:], missing)

    def _jump(self):
        """The missing piece did not come: say so and go on with the next one that is there."""
        first = self._first()
        size = (first - self.next) & 0xFFFFFFFF
        self.next = first
        self.owner.gaps += 1
        self.names.gap(size if size < 1 << 31 else 0)
        self._drain()

    def flush(self):
        while self.wait:
            self._jump()


class Traffic:
    """Everything read from one recording."""

    def __init__(self, path, max_packets=None):
        self.flows: dict = {}
        self.http, self.tls, self.dns = [], [], []
        self.lost_names = Counter()                    # names over MAX_NAMES
        self.other, self.bad, self.protocols = Counter(), Counter(), Counter()
        self.packets = self.bytes = self.captured = self.cut = self.fragments = self.no_time = 0
        self.first = self.last = None
        self.back_in_time = self.gaps = self.waiting = self.over_limit = self.tls_incomplete = self.dns_bad = 0
        self._sides: dict = {}
        self._pieces: dict = {}
        self.stopped = None
        limit = MAX_PACKETS if max_packets is None else max_packets
        with capture.Capture(path) as cap:
            previous = None
            for t, link, data, size in cap:
                if self.packets >= limit:
                    self.stopped = f"only the first {limit:,} packets were read (limit)"
                    break
                self.packets += 1
                self.bytes += size
                self.captured += len(data)
                self.cut += size > len(data)
                if t is None:
                    self.no_time += 1
                else:
                    self.back_in_time += previous is not None and t < previous
                    previous = t
                    self.first = t if self.first is None or t < self.first else self.first
                    self.last = t if self.last is None or t > self.last else self.last
                self._packet(t, decode(link, data), size)
            self.problems, self.info = cap.problems, cap.info
        for pair in self._sides.values():
            for side in pair:
                side.flush()
                side.names.finish()
        self._sides = {}

    def _packet(self, t, p, size):
        if p.bad:
            self.bad[p.bad] += 1
        if p.src is None:
            if not p.bad:
                self.other[p.other] += 1
            return
        self.protocols[p.proto] += 1
        if p.fragment:
            self.fragments += 1
            key = (p.src, p.dst, p.proto, p.fragment[0])
            if p.sport is not None:
                if len(self._pieces) < 100_000:
                    self._pieces[key] = (p.sport, p.dport)
            elif key in self._pieces:
                p.sport, p.dport = self._pieces[key]
        a, b = (p.src, p.sport), (p.dst, p.dport)
        turned = (b[0], b[1] or 0) < (a[0], a[1] or 0)
        key = (p.proto, b, a) if turned else (p.proto, a, b)
        f = self.flows.get(key)
        syn = p.proto == "TCP" and p.flags & 0x02
        if f is None:
            if len(self.flows) >= MAX_FLOWS:
                self.over_limit += 1
                return
            # who started: the first packet's sender, or its receiver when that packet is the answer to a SYN
            answer = syn and p.flags & 0x10
            f = self.flows[key] = {"proto": p.proto, "client": b if answer else a, "server": a if answer else b,
                                   "packets_out": 0, "packets_in": 0, "bytes_out": 0, "bytes_in": 0, "data_out": 0,
                                   "data_in": 0, "first": t, "last": t, "start_seen": bool(syn), "reset": False,
                                   "ended": False, "names": []}
        way = "out" if a == f["client"] else "in"
        f["packets_" + way] += 1
        f["bytes_" + way] += size
        f["data_" + way] += len(p.payload) + (p.missing if p.proto in ("TCP", "UDP") else 0)
        if t is not None:
            f["first"] = t if f["first"] is None or t < f["first"] else f["first"]
            f["last"] = t if f["last"] is None or t > f["last"] else f["last"]
        if p.bad or p.sport is None:
            return
        if p.proto == "TCP":
            f["reset"] |= bool(p.flags & 0x04)
            f["ended"] |= bool(p.flags & 0x01)
            if p.payload or p.missing or syn:
                self._tcp(key, f, t, p, way, syn)
        elif p.proto == "UDP" and not p.fragment and (p.sport in DNS_PORTS or p.dport in DNS_PORTS) and p.payload:
            self._message(t, f, p.src, p.dst, p.payload, DNS_PORTS.get(p.dport) or DNS_PORTS[p.sport])

    def _tcp(self, key, f, t, p, way, syn):
        pair = self._sides.get(key)
        if pair is None:
            port = 53 in (p.sport, p.dport)
            pair = self._sides[key] = tuple(
                _Side(apps.Names(lambda kind, facts, _f=f, _w=w: self._found(kind, facts, _f, _w), port), self)
                for w in ("out", "in"))
        self._now = t
        pair[way == "in"].add(p.seq, p.payload, p.missing, syn)

    def _keep(self, where, name, row):
        if len(where) < MAX_NAMES:
            where.append(row)
            return True
        self.lost_names[name] += 1
        return False

    def _found(self, kind, facts, f, way):
        src, dst = (f["client"], f["server"]) if way == "out" else (f["server"], f["client"])
        if kind == "tls_incomplete":
            self.tls_incomplete += 1
            return
        if kind == "dns":
            self._message(self._now, f, src[0], dst[0], facts["message"], "DNS")
            return
        row = {"time": self._now, "src": src[0], "sport": src[1], "dst": dst[0], "dport": dst[1], **facts}
        name = facts["host"] if kind == "http" else facts["name"]
        if self._keep(self.http if kind == "http" else self.tls, kind, row) and name and len(f["names"]) < 5 \
                and name not in f["names"]:
            f["names"].append(name)

    def _message(self, t, f, src, dst, data, proto):
        m = apps.dns(data)
        if m is None:
            self.dns_bad += 1
            return
        self.dns_bad += not m["complete"]
        self._keep(self.dns, "dns", {"time": t, "src": src, "dst": dst, "kind": proto, **m})
