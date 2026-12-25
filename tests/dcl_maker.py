"""Packs bytes with PKWARE's DCL implode (ZIP method 10) for the tests: a small own packer after the public description in zlib's contrib/blast."""
from forensicsre.engines.binary import oldzip


def pack(data: bytes, letters: bool = False, near: int = 6) -> bytes:
    codes = [{v: k for k, v in t.items()} for t in (oldzip.DCL_LETTERS, oldzip.DCL_LENGTHS, oldzip.DCL_PLACES)]
    bits, seen, at = [], {}, 0

    def code(table, symbol):
        size, value = codes[table][symbol]
        bits.extend(value >> i & 1 for i in range(size - 1, -1, -1))

    def number(value, size):
        bits.extend(value >> i & 1 for i in range(size))

    def length(count):
        n = max((i for i in range(16) if i != 1 and oldzip.DCL_BASE[i] <= count), key=lambda i: oldzip.DCL_BASE[i]) if count > 2 else 1
        bits.append(1)
        code(1, n)
        number(count - oldzip.DCL_BASE[n], max(0, n - 7))

    while at < len(data):
        old, count = seen.get(data[at:at + 2]), 0
        if old is not None and at - old <= 64 << near:
            while count < 518 and at + count < len(data) and data[old + count] == data[at + count]:
                count += 1
        if count > 2 or count == 2 and at - old <= 256:
            low = 2 if count == 2 else near
            length(count)
            code(2, at - old - 1 >> low)
            number(at - old - 1 & (1 << low) - 1, low)
        else:
            count = 1
            bits.append(0)
            code(0, data[at]) if letters else number(data[at], 8)
        for i in range(at, at + count):
            seen[data[i:i + 2]] = i
        at += count
    length(519)
    bits += [0] * (-len(bits) % 8)
    return bytes([letters, near]) + bytes(sum(b << i for i, b in enumerate(bits[k:k + 8])) for k in range(0, len(bits), 8))
