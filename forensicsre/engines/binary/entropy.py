"""Shannon entropy: how random a block of bytes looks.

Analogy: a page of the letter "a" repeated is boring and predictable
(entropy 0). A page of dice rolls is unpredictable (entropy near 8).
Packed or encrypted data looks like dice rolls, so very high entropy is
a clue (not proof) that something is compressed, packed or encrypted.

Scale: 0.0 (every byte the same) to 8.0 (all 256 byte values equally often).
"""
from __future__ import annotations

import math
import os
from collections import Counter

# Thresholds used by other modules. They are indicators, not proof.
HIGH = 7.2       # typical of packed, compressed or encrypted data
VERY_HIGH = 7.8  # almost random
BLOCK = 1 << 20  # bytes counted together by ByteCounts


def shannon(data: bytes) -> float:
    """Return Shannon entropy in bits per byte (0.0 to 8.0). Empty data gives 0.0."""
    n = len(data)
    if n == 0:
        return 0.0
    total = 0.0
    for count in Counter(data).values():
        p = count / n
        total -= p * math.log2(p)
    # Clamp tiny floating point noise (e.g. -0.0 or 8.000000000001).
    return round(min(max(total, 0.0), 8.0), 4)


def counts_entropy(counts: Counter) -> float | None:
    """Shannon entropy from byte counts (a Counter of byte values); None when there are no bytes."""
    n = sum(counts.values())
    if n == 0:
        return None
    total = 0.0
    for count in counts.values():
        if count:
            p = count / n
            total -= p * math.log2(p)
    return round(min(max(total, 0.0), 8.0), 4)


def range_entropy(data: bytes, offset: int, size: int):
    """Entropy of data[offset:offset+size].

    Returns None (not 0.0) when the range is empty or starts outside the
    data, so callers can say "could not measure" instead of guessing.
    A range that runs past the end is measured on the bytes that exist.
    """
    if offset < 0 or size <= 0 or offset >= len(data):
        return None
    return shannon(data[offset:offset + size])


SAMPLE_OVER = 16 << 30                                                   # of larger ranges only some blocks are counted, spread evenly
SAMPLES = 1024
PARALLEL_OVER = 128 << 20                                                # reva-more-09: from this size the blocks are counted by several processes
WINDOW = 256 << 20                                                       # bytes handed to the processes at a time (the extra memory used)


def workers() -> int:
    """How many processes count bytes: FORENSICSRE_COUNT_WORKERS (1 to 16), else half the processor threads, at most 4."""
    value = os.environ.get("FORENSICSRE_COUNT_WORKERS", "")
    if value.isdigit():
        return min(16, max(1, int(value)))
    return min(4, max(1, (os.cpu_count() or 2) // 2))


def _attach(name: str):
    from multiprocessing import shared_memory
    try:
        return shared_memory.SharedMemory(name=name, track=False)        # Python 3.13 and newer: this process does not own it
    except TypeError:
        return shared_memory.SharedMemory(name=name)


def _count_part(name: str, first: int, blocks: list) -> list:
    """In another process: the counts of some blocks of a window in shared memory."""
    shm = _attach(name)
    try:
        return [(n, block_counts(bytes(shm.buf[(n - first) * BLOCK:(n - first + 1) * BLOCK]))) for n in blocks]
    finally:
        shm.close()


def _pool(count: int):
    from concurrent.futures import ProcessPoolExecutor
    return ProcessPoolExecutor(count)


def block_counts(block: bytes) -> Counter:
    """Counter(block), with a quick way for a block that is one byte value repeated (padding, empty space): checking that
    costs about a fiftieth of counting (rx-30)."""
    if block and block.count(block[:1]) == len(block):
        return Counter({block[0]: len(block)})
    return Counter(block)


class ByteCounts:
    """Byte counts of one file. Whole blocks are counted once and used again, so the sections and the whole file
    together cost about one walk through the file, however many ranges overlap (G9)."""

    def __init__(self, data: bytes):
        self.data, self.blocks, self.how = data, {}, "1 process"

    def counts(self, start: int, stop: int) -> Counter:
        start, stop = max(0, start), min(stop, len(self.data))
        if stop - start < 2 * BLOCK:
            return Counter(self.data[start:stop]) if start < stop else Counter()
        first, last = -(-start // BLOCK), stop // BLOCK
        total = Counter(self.data[start:first * BLOCK])
        wanted = range(first, last) if stop - start <= SAMPLE_OVER else sorted({first + (last - first) * i // SAMPLES for i in range(SAMPLES)})
        missing = [n for n in wanted if n not in self.blocks]
        if len(missing) * BLOCK >= PARALLEL_OVER and workers() > 1:
            self._many(missing)
        for n in wanted:
            if n not in self.blocks:
                self.blocks[n] = block_counts(self.data[n * BLOCK:(n + 1) * BLOCK])
            total.update(self.blocks[n])
        total.update(self.data[last * BLOCK:stop])
        return total

    def _many(self, missing: list) -> None:
        """Count blocks in several processes (reva-more-09, G9), a window of shared memory at a time. The counts are exact; when the
        processes cannot be used, nothing is lost: the blocks are then counted here, one after the other."""
        from multiprocessing import shared_memory
        count, per = workers(), max(1, WINDOW // BLOCK)
        try:
            with _pool(count) as pool:
                groups = []
                for n in missing:                                        # blocks that lie within one window of addresses go together
                    if groups and n - groups[-1][0] < per:
                        groups[-1].append(n)
                    else:
                        groups.append([n])
                for group in groups:
                    first, end = group[0], group[-1] + 1
                    size = min(end * BLOCK, len(self.data)) - first * BLOCK
                    shm = shared_memory.SharedMemory(create=True, size=size)
                    try:
                        shm.buf[:size] = self.data[first * BLOCK:first * BLOCK + size]
                        shares = [group[i::count] for i in range(count) if group[i::count]]
                        for done in pool.map(_count_part, [shm.name] * len(shares), [first] * len(shares), shares):
                            self.blocks.update(done)
                    finally:
                        shm.close()
                        shm.unlink()
            self.how = f"{count} processes"
        except Exception as exc:                                         # noqa: BLE001 - any failure: count here instead, the same answer
            self.how = f"1 process (other processes could not be used: {exc})"

    def entropy(self, offset: int, size: int):
        """The same answer as range_entropy()."""
        if offset < 0 or size <= 0 or offset >= len(self.data):
            return None
        return counts_entropy(self.counts(offset, offset + size))


def label(value) -> str:
    """Plain-language label for an entropy value."""
    if value is None:
        return "not measured"
    if value >= VERY_HIGH:
        return "very high (looks random: packed, compressed or encrypted?)"
    if value >= HIGH:
        return "high (possibly packed or compressed)"
    if value >= 5.0:
        return "normal for code or mixed data"
    if value >= 1.0:
        return "low (text or structured data)"
    return "very low (mostly one repeated byte, e.g. padding)"
