"""Split archives (re-26, gap G8): which files belong together, and their bytes one behind the other.

Analogy: a long letter cut into numbered envelopes. One envelope alone shows little; all of them in the right order are the letter.
Joined reads parts that are too large to be copied together (rx-11).
Only parts that are registered as evidence in the same case are used; nothing is looked for on the disk.
"""
from __future__ import annotations

import bisect
import re
import struct

# (kind of naming, pattern) ; group 1: common name, group 2: number
FORMS = (("rar", re.compile(r"(.+)\.part(\d{1,5})\.rar$", re.I)), ("cut", re.compile(r"(.+)\.(\d{3,5})$")),
         ("old rar", re.compile(r"(.+)\.([r-y])(\d\d)$", re.I)), ("zip", re.compile(r"(.+)\.z(\d\d\d?)$", re.I)))


def slices(name: str, names: list) -> dict:
    """The .bin files of an Inno Setup installer, by their names: {number from 0: name}. setup.exe has setup-1.bin, setup-2.bin or setup-1a.bin, setup-1b.bin ..."""
    stem, found = name.lower().rsplit(".", 1)[0], {}
    for other in names:
        m = re.fullmatch(re.escape(stem) + r"-(\d{1,4})([a-z]?)\.bin", other.lower())
        if m and int(m[1]):
            found.setdefault((int(m[1]) - 1, ord(m[2]) - 97 if m[2] else 0), other)
    each = max((letter for _, letter in found), default=0) + 1
    return {number * each + letter: other for (number, letter), other in found.items()}


def place(name: str) -> list:
    """Every possible [(way, common name, number)] of a file name; .rar and .zip without a number can be the first or last part."""
    out = []
    for way, pattern in FORMS:
        m = pattern.fullmatch(name)
        if m and way == "old rar":
            out.append((way, m[1].lower(), (ord(m[2].lower()) - ord("r")) * 100 + int(m[3]) + 2))
        elif m:
            out.append((way, m[1].lower(), int(m[2])))
    low = name.lower()
    if low.endswith(".rar") and not out:
        out.append(("old rar", low[:-4], 1))
    if low.endswith(".zip"):
        out.append(("zip", low[:-4], 1 << 20))                      # the last part of a split ZIP has the ordinary name
    return out


def group(name: str, names: list) -> dict | None:
    """{"way", "parts": names in order, "missing": numbers, "main": the part to analyze} when more parts of this file are among `names`, or its own
    name says that it is a later part. None for a file that stands alone."""
    best = None
    for way, common, number in place(name):
        found = {}
        for other in [name, *names]:
            for w, c, n in place(other):
                if (w, c) == (way, common):
                    found.setdefault(n, other)
        top = max((n for n in found if n < 1 << 20), default=0)
        missing = [n for n in range(1, top + 1) if n not in found][:100]
        if way == "zip" and 1 << 20 not in found:
            missing.append(top + 1)
        if len(found) > 1 or way in ("rar", "cut") or number != 1 << 20 and (way == "zip" or number != 1):
            one = {"way": way, "parts": [found[n] for n in sorted(found)], "missing": missing,
                   "main": found.get(1 << 20) if way == "zip" else found.get(1)}
            if best is None or len(one["parts"]) > len(best["parts"]):
                best = one
    return best


MAX_PIECE = 1 << 30                                                      # one slice of joined parts is never larger: damaged sizes cannot fill the memory


class Joined:
    """Parts one behind the other, read where they lie (rx-11, gap G9): slices and searches like bytes, but nothing is copied together.

    Analogy: the numbered envelopes stay closed on the table; a finger goes from one to the next when a sentence runs over the edge."""

    def __init__(self, parts: list):
        self.parts, self.starts, at = list(parts), [], 0
        for p in self.parts:
            self.starts.append(at)
            at += len(p)
        self.size = at

    def __len__(self) -> int:
        return self.size

    def _pieces(self, start: int, stop: int):
        """(part, from, to) for a range."""
        i = bisect.bisect_right(self.starts, start) - 1
        while start < stop and i < len(self.parts):
            at, part = start - self.starts[i], self.parts[i]
            n = min(len(part) - at, stop - start)
            if n > 0:
                yield part, at, at + n
                start += n
            i += 1

    def __getitem__(self, key):
        if type(key) is not slice:
            key = key + self.size if key < 0 else key
            if not 0 <= key < self.size:
                raise IndexError("outside the file")
            return next(part[a] for part, a, _ in self._pieces(key, key + 1))
        start, stop, step = key.indices(self.size)
        if step != 1:
            raise ValueError("joined parts are only read in one piece")
        if stop - start > MAX_PIECE:
            raise ValueError(f"a piece larger than {MAX_PIECE >> 30} GiB is not read")
        return b"".join(part[a:b] for part, a, b in self._pieces(start, stop))

    def part(self, number: int):
        return self.parts[number]

    def find(self, word: bytes, start: int = 0, stop: int | None = None) -> int:
        """Like bytes.find, also over the edges between parts."""
        start, stop, _ = slice(start, stop).indices(self.size)
        for i, at in enumerate(self.starts):
            part = self.parts[i]
            if at + len(part) <= start or at >= stop:
                continue
            here = part.find(word, max(0, start - at), min(len(part), stop - at))
            if here >= 0:
                return at + here
            edge = at + len(part)                                        # a word that begins in this part and ends in the next
            low = max(start, edge - len(word) + 1)
            over = self[low:min(stop, edge + len(word) - 1)].find(word) if edge < stop else -1
            if over >= 0:
                return low + over
        return -1

    def index(self, word: bytes, start: int = 0, stop: int | None = None) -> int:
        if (at := self.find(word, start, stop)) < 0:
            raise ValueError("not found")
        return at

    def rfind(self, word: bytes, start: int = 0, stop: int | None = None) -> int:
        start, stop, _ = slice(start, stop).indices(self.size)
        for i in range(len(self.parts) - 1, -1, -1):
            part, at = self.parts[i], self.starts[i]
            if at + len(part) <= start or at >= stop:
                continue
            edge = at + len(part)
            low = max(start, edge - len(word) + 1)
            over = self[low:min(stop, edge + len(word) - 1)].rfind(word) if edge < stop else -1
            if over >= 0:
                return low + over
            here = part.rfind(word, max(0, start - at), min(len(part), stop - at))
            if here >= 0:
                return at + here
        return -1


def number(form: str, data, at: int) -> tuple:
    """struct.unpack_from for bytes, memory maps and joined parts."""
    if at < 0:
        raise struct.error("outside the file")
    return struct.unpack(form, data[at:at + struct.calcsize(form)])
