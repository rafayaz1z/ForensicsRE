"""Test helper: a small NRV2B/2D/2E packer (own code, simple and slow), so the tests of the decompressor know the right
answer. Greedy matches, the same bit layout for every variant. Not part of the product."""
import struct


class Bits:
    """Control bits and plain bytes in one stream: a word of `width` bits is placed where its first bit is needed."""
    def __init__(self, width=32, big=False):
        self.out, self.width, self.left, self.value, self.at, self.big = bytearray(), width, 0, 0, 0, big

    def bit(self, b):
        if not self.left:
            self.flush()
            self.at, self.left, self.value = len(self.out), self.width, 0
            self.out += bytes(self.width // 8)
        self.left -= 1
        self.value |= b << self.left

    def flush(self):
        n = self.width // 8
        if self.out:
            self.out[self.at:self.at + n] = self.value.to_bytes(n, "big" if self.big else "little")


def _prefix(w, v):                       # v >= 2: the bits after the leading 1, each followed by a stop bit
    bits = bin(v)[3:]
    for i, c in enumerate(bits):
        w.bit(int(c))
        w.bit(1 if i == len(bits) - 1 else 0)


def _prefix_de(w, v):                    # inverse of: m=1; loop m=2m+b; stop?; m=(m-1)*2+b
    steps = []
    while True:
        for b in (0, 1):                 # last step was m = 2*m0 + b
            if (v - b) % 2 == 0 and (v - b) // 2 >= 1:
                m0 = (v - b) // 2
                break
        steps.append(b)
        if m0 == 1:
            break
        b2 = m0 % 2                      # m0 = (p - 1) * 2 + b2
        p = (m0 - b2) // 2 + 1
        steps.append(b2)
        v = p
    steps.reverse()                      # b, b2, b, b2, ..., b
    for i, b in enumerate(steps):
        w.bit(b)
        if i % 2 == 0:
            w.bit(1 if i == len(steps) - 1 else 0)


def pack(data, kind="2B", width=32, big=False):
    w, i, last, seen = Bits(width, big), 0, 1, {}
    far = 0xd00 if kind == "2B" else 0x500
    while i < len(data):
        key, best, off = data[i:i + 3], 0, 0
        for j in reversed(seen.get(key, [])[-8:]):
            n = 0
            while i + n < len(data) and data[j + n] == data[i + n] and n < 5000:
                n += 1
            if n > best:
                best, off = n, i - j
        if best >= 4:
            w.bit(0)
            length = best - 1 - (1 if off > far else 0)
            _offset(w, kind, off, last, length)
            last = off
            step = best
        else:
            w.bit(1)
            w.out.append(data[i])
            step = 1
        for k in range(i, i + step):
            seen.setdefault(data[k:k + 3], []).append(k)
        i += step
    w.bit(0)                             # end marker: offset 0xffffffff
    if kind == "2B":
        _prefix(w, 0x1000002)
        w.out.append(0xFF)
    else:
        _prefix_de(w, 0x1000002)
        w.out.append(0xFF)
    w.flush()
    return bytes(w.out)


def _offset(w, kind, off, last, length):
    if kind == "2B":
        if off == last:
            _prefix(w, 2)
        else:
            _prefix(w, (off - 1 >> 8) + 3)
            w.out.append(off - 1 & 255)
        if length in (1, 2, 3):
            w.bit(length >> 1)
            w.bit(length & 1)
        else:
            w.bit(0)
            w.bit(0)
            _prefix(w, length - 2)
        return
    if kind == "2D":
        hi, lo = (length >> 1, length & 1) if length in (1, 2, 3) else (0, 0)
    else:
        hi, lo = (1, length - 1) if length in (1, 2) else (0, 1) if length in (3, 4) else (0, 0)
    if off == last:
        _prefix_de(w, 2)
        w.bit(hi)
    else:
        raw = (off - 1) << 1 | (hi ^ 1)
        _prefix_de(w, (raw >> 8) + 3)
        w.out.append(raw & 255)
    w.bit(lo)
    if kind == "2D":
        if length > 3:
            _prefix(w, length - 2)
    elif length in (3, 4):
        w.bit(length - 3)
    elif length > 4:
        _prefix(w, length - 3)
