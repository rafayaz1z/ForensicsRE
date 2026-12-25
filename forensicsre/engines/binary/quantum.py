"""Quantum, an old packing method of cabinet files (rx-07, gap G8). Own code after the public descriptions of the format.

Analogy: guessing the next letter from how often each letter came before. A common letter costs less than one bit, a rare one several.
Every block of a cabinet (up to 32 KiB) starts its number anew, but the counts and the text behind it go on.
"""
from __future__ import annotations

DAMAGED = "the packed data are damaged"
PLACES = [(0, 0), (1, 0), (2, 0), (3, 0)] + [((2 + (i & 1)) << (i // 2 - 1), i // 2 - 1) for i in range(4, 42)]
LENGTHS = [(i, 0) for i in range(6)] + [((4 + (i & 3)) * 2 ** n - 2, n) for n in range(1, 6) for i in range(4)] + [(254, 0)]


class _Counts:
    """How often each of some letters came, as a falling sum: .sums[i] is the count of letter i and all behind it."""

    def __init__(self, first: int, number: int):
        self.letters = list(range(first, first + number))
        self.sums = list(range(number, -1, -1))
        self.left = 4

    def halve(self):
        s, n = self.sums, len(self.letters)
        self.left -= 1
        if self.left:
            for i in range(n - 1, -1, -1):
                s[i] >>= 1
                if s[i] <= s[i + 1]:
                    s[i] = s[i + 1] + 1
            return
        self.left = 50
        counts, letters = [(s[i] - s[i + 1] + 1) >> 1 for i in range(n)], self.letters
        for i in range(n - 1):                                          # this very order of exchanges matters for letters that are equally common
            for j in range(i + 1, n):
                if counts[i] < counts[j]:
                    counts[i], counts[j] = counts[j], counts[i]
                    letters[i], letters[j] = letters[j], letters[i]
        for i in range(n - 1, -1, -1):
            s[i] = s[i + 1] + counts[i]


class Unpacker:
    def __init__(self, window: int):
        if not 10 <= window <= 21:
            raise ValueError("a window size that Quantum does not have")
        self.window, self.out = 1 << window, bytearray()
        self.plain = [_Counts(64 * i, 64) for i in range(4)]
        self.near = [_Counts(0, min(window * 2, 24)), _Counts(0, min(window * 2, 36)), _Counts(0, window * 2)]
        self.length, self.choice = _Counts(0, 27), _Counts(0, 7)

    def block(self, data: bytes, size: int) -> None:
        """One block of a cabinet; adds size bytes to .out."""
        high, low, at, end = 0xFFFF, 0, 16, len(data) * 8 + 64
        bits = int.from_bytes(data + bytes(8), "big")
        code = bits >> end - 16 & 0xFFFF

        def letter(model: _Counts) -> int:
            nonlocal high, low, code, at
            sums, span = model.sums, high - low + 1
            want = ((code - low + 1) * sums[0] - 1) // span
            i = 1
            while sums[i] > want:
                i += 1
                if i >= len(sums):
                    raise ValueError(DAMAGED)
            found, total = model.letters[i - 1], sums[0]
            high = low + sums[i - 1] * span // total - 1
            low += sums[i] * span // total
            for j in range(i):
                sums[j] += 8
            if sums[0] > 3800:
                model.halve()
            while True:
                if (low ^ high) & 0x8000:
                    if not low & 0x4000 or high & 0x4000:
                        break
                    code ^= 0x4000
                    low &= 0x3FFF
                    high |= 0x4000
                low = low << 1 & 0xFFFF
                high = (high << 1 | 1) & 0xFFFF
                at += 1
                if at > end:
                    raise ValueError("the packed data are cut short")
                code = (code << 1 | bits >> end - at & 1) & 0xFFFF
            if not low <= code <= high:
                raise ValueError(DAMAGED)
            return found

        def more(n: int) -> int:
            nonlocal at
            at += n
            if at > end:
                raise ValueError("the packed data are cut short")
            return bits >> end - at & (1 << n) - 1

        out, stop = self.out, len(self.out) + size
        while len(out) < stop:
            kind = letter(self.choice)
            if kind < 4:
                out.append(letter(self.plain[kind]))
                continue
            length = kind - 1
            if kind == 6:
                base, n = LENGTHS[letter(self.length)]
                length = base + more(n) + 5
            base, n = PLACES[letter(self.near[kind - 4])]
            back = base + more(n) + 1
            if back > len(out) or back > self.window or len(out) + length > stop:
                raise ValueError(DAMAGED)
            if back >= length:
                out += out[len(out) - back:len(out) - back + length]
            else:
                out += (out[-back:] * (length // back + 1))[:length]
