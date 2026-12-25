"""Packs with Quantum and builds a cabinet around it, for tests only. cabextract unpacks what it makes (docs/oracle/documents-archives-2026-12-20.txt)."""
import struct

from forensicsre.engines.binary import cabinet
from forensicsre.engines.binary.quantum import LENGTHS, PLACES, _Counts


class Packer:
    def __init__(self, window):
        self.window = window
        self.plain = [_Counts(64 * i, 64) for i in range(4)]
        self.near = [_Counts(0, min(window * 2, 24)), _Counts(0, min(window * 2, 36)), _Counts(0, window * 2)]
        self.length, self.choice = _Counts(0, 27), _Counts(0, 7)
        self.text, self.seen = b"", {}

    def block(self, data):
        """One block of at most 32 KiB."""
        low, high, bits, waiting = 0, 0xFFFF, [], 0

        def put(b):
            nonlocal waiting
            bits.append(b)
            bits.extend([1 - b] * waiting)
            waiting = 0

        def letter(model, value):
            nonlocal low, high, waiting
            i, s, span = model.letters.index(value) + 1, model.sums, high - low + 1
            total = s[0]
            high, low = low + s[i - 1] * span // total - 1, low + s[i] * span // total
            for j in range(i):
                s[j] += 8
            if s[0] > 3800:
                model.halve()
            while True:
                if not (low ^ high) & 0x8000:
                    put(low >> 15)
                elif low & 0x4000 and not high & 0x4000:
                    waiting += 1
                    low &= 0x3FFF
                    high |= 0x4000
                else:
                    break
                low, high = low << 1 & 0xFFFF, (high << 1 | 1) & 0xFFFF

        raw = []                                                        # extra bits stand between the coded ones: at 16 bits ahead

        def more(value, n):
            raw.append((len(bits) + waiting, value, n))

        start = len(self.text)
        self.text += data
        p, text = start, self.text
        while p < len(text):
            at = self.seen.get(text[p:p + 3], -1)
            size = 0
            if at >= 0 and p - at <= 1 << self.window:
                while size < 259 and p + size < len(text) and text[at + size] == text[p + size]:
                    size += 1
            if size >= 3:
                which = min(size - 3, 2)
                back = p - at - 1
                row = max(i for i, (b, _) in enumerate(PLACES) if b <= back)
                if row < len(self.near[which].letters):
                    letter(self.choice, 4 + which)
                    if which == 2:
                        k = max(i for i, (b, _) in enumerate(LENGTHS) if b <= size - 5)
                        letter(self.length, k)
                        more(size - 5 - LENGTHS[k][0], LENGTHS[k][1])
                    letter(self.near[which], row)
                    more(back - PLACES[row][0], PLACES[row][1])
                else:
                    size = 0
            else:
                size = 0
            if not size:
                letter(self.choice, text[p] >> 6)
                letter(self.plain[text[p] >> 6], text[p])
                size = 1
            for q in range(p, p + size):
                self.seen[text[q:q + 3]] = q
            p += size
        waiting += 1
        put(low >> 14 & 1)
        out, done = [], 0
        bits += [0] * 32
        for at, value, n in raw:                                        # the reader has 16 coded bits in hand when it asks for extra ones
            out += bits[done:at + 16]
            done = at + 16
            out += [value >> i & 1 for i in range(n - 1, -1, -1)]
        out += bits[done:]
        out += [0] * (-len(out) % 8)
        return int("".join(map(str, out)), 2).to_bytes(len(out) // 8, "big")


def cab(files, window=18):
    """{name: bytes} in one Quantum folder."""
    whole, packer, blocks = b"".join(files.values()), Packer(window), b""
    parts = [whole[i:i + 32768] for i in range(0, len(whole), 32768)]
    for part in parts:
        body = packer.block(part)
        head = struct.pack("<HH", len(body), len(part))
        blocks += struct.pack("<I", cabinet._sum(head, cabinet._sum(body, 0))) + head + body
    rows, at = b"", 0
    for name, blob in files.items():
        rows += struct.pack("<IIHHHH", len(blob), at, 0, 0x5D94, 0x6000, 0x20) + name.encode() + b"\0"
        at += len(blob)
    start = 44 + len(rows)
    head = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0, start + len(blocks), 0, 44, 0, 3, 1, 1, len(files), 0, 1, 0)
    return head + struct.pack("<IHH", start, len(parts), 2 | 7 << 4 | window << 8) + rows + blocks
