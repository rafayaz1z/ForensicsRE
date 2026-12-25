"""Deflate64, unpacking only (re-19, gap G8): like Deflate, but it looks back 64 KiB and one copy can be 65,538 bytes long. Own code."""
from __future__ import annotations

from .ppmd import NotRead


def _steps(pairs: list, at: int) -> list:
    out = []
    for count, n in pairs:
        for _ in range(count):
            out.append((at, n))
            at += 1 << n
    return out


LENGTHS = _steps([(8, 0), (4, 1), (4, 2), (4, 3), (4, 4), (4, 5)], 3) + [(3, 16)]
DISTANCES = _steps([(4, 0), *((2, n) for n in range(1, 15))], 1)
ORDER = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15)


def _codes(lengths) -> dict:
    """{(length, code): symbol}, the code with its first bit highest."""
    out, code = {}, 0
    for n in range(1, 16):
        for s, size in enumerate(lengths):
            if size == n:
                if code >> n:
                    raise NotRead("the packed data are damaged (code table)")
                out[n, code] = s
                code += 1
        code <<= 1
    return out


FIXED = _codes([8] * 144 + [9] * 112 + [7] * 24 + [8] * 8), _codes([5] * 32)


def _short(codes: dict) -> list:
    """Table over the next 15 bits as they come (first bit lowest): (length, symbol) or None."""
    table = [None] * 32768
    for (n, code), s in codes.items():
        back = int(f"{code:0{n}b}"[::-1], 2)
        table[back::1 << n] = [(n, s)] * (1 << 15 - n)
    return table


def unpack(data: bytes, limit: int) -> bytes:
    """All unpacked bytes, at most limit (more is a reason to stop)."""
    out, hold, have, at = bytearray(), 0, 0, 0
    fixed = None

    def need(n: int) -> int:
        nonlocal hold, have, at
        while have < n:
            part = data[at:at + 8]
            if not part:
                raise NotRead("the packed data are cut short")
            hold |= int.from_bytes(part, "little") << have
            have += 8 * len(part)
            at += len(part)
        value = hold & ((1 << n) - 1)
        hold >>= n
        have -= n
        return value

    def symbol(table: list) -> int:
        nonlocal hold, have, at
        if have < 15:
            part = data[at:at + 8]
            hold |= int.from_bytes(part, "little") << have
            have += 8 * len(part)
            at += len(part)
        hit = table[hold & 32767]
        if hit is None or hit[0] > have:
            raise NotRead("the packed data are damaged or cut short")
        hold >>= hit[0]
        have -= hit[0]
        return hit[1]

    while True:
        last, kind = need(1), need(2)
        if kind == 0:
            need(have & 7)
            size, other = need(16), need(16)
            if size != other ^ 0xFFFF:
                raise NotRead("the packed data are damaged (a stored block)")
            while size and have:
                out.append(need(8))
                size -= 1
            if at + size > len(data):
                raise NotRead("the packed data are cut short")
            out += data[at:at + size]
            at += size
        elif kind == 3:
            raise NotRead("the packed data are damaged (an unknown block)")
        else:
            if kind == 1:
                fixed = fixed or [_short(c) for c in FIXED]
                main, dist = fixed
            else:
                n_main, n_dist, n_small = need(5) + 257, need(5) + 1, need(4) + 4
                small = [0] * 19
                for i in range(n_small):
                    small[ORDER[i]] = need(3)
                table, lengths = _short(_codes(small)), []
                while len(lengths) < n_main + n_dist:
                    s = symbol(table)
                    if s < 16:
                        lengths.append(s)
                    elif s == 16:
                        if not lengths:
                            raise NotRead("the packed data are damaged (code table)")
                        lengths += [lengths[-1]] * (need(2) + 3)
                    else:
                        lengths += [0] * (need(3) + 3 if s == 17 else need(7) + 11)
                main, dist = _short(_codes(lengths[:n_main])), _short(_codes(lengths[n_main:n_main + n_dist]))
            while True:
                s = symbol(main)
                if s < 256:
                    out.append(s)
                    continue
                if s == 256:
                    break
                if s > 285:
                    raise NotRead("the packed data are damaged")
                base, n = LENGTHS[s - 257]
                length = base + need(n)
                base, n = DISTANCES[symbol(dist)]
                distance = base + need(n)
                start = len(out) - distance
                if start < 0:
                    raise NotRead("the packed data are damaged (a copy from before the beginning)")
                if distance >= length:
                    out += out[start:start + length]
                else:
                    out += (bytes(out[start:]) * (length // distance + 1))[:length]
                if len(out) > limit:
                    raise NotRead(f"larger than the limit of {limit} bytes")
        if len(out) > limit:
            raise NotRead(f"larger than the limit of {limit} bytes")
        if last:
            return bytes(out)
