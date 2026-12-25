"""MurmurHash and xxHash of short names (re-37, gap G66), seed 0 (xxHash also with a start value, for seedhash.py). Written from the public descriptions of their authors; checked with mmh3 and xxhash in the lab.

Analogy: a blender for words. The same word always gives the same number, and a program that keeps only the number hides which word it was.
"""
from __future__ import annotations

M = 0xFFFFFFFF
W = (1 << 64) - 1
P32 = 0x9E3779B1, 0x85EBCA77, 0xC2B2AE3D, 0x27D4EB2F, 0x165667B1
P64 = 0x9E3779B185EBCA87, 0xC2B2AE3D27D4EB4F, 0x165667B19E3779F9, 0x85EBCA77C2B2AE63, 0x27D4EB2F165667C5


def _words(text: bytes, size: int) -> tuple:
    whole = len(text) // size * size
    return [int.from_bytes(text[i:i + size], "little") for i in range(0, whole, size)], text[whole:]


def murmur2(text: bytes) -> int:
    m, h = 0x5BD1E995, len(text) & M
    words, rest = _words(text, 4)
    for k in words:
        k = k * m & M
        h = h * m & M ^ (k ^ k >> 24) * m & M
    if rest:
        h = (h ^ int.from_bytes(rest, "little")) * m & M
    h = (h ^ h >> 13) * m & M
    return h ^ h >> 15


def murmur64a(text: bytes) -> int:
    m, h = 0xC6A4A7935BD1E995, len(text) * 0xC6A4A7935BD1E995 & W
    words, rest = _words(text, 8)
    for k in words:
        k = k * m & W
        h = (h ^ (k ^ k >> 47) * m & W) * m & W
    if rest:
        h = (h ^ int.from_bytes(rest, "little")) * m & W
    h = (h ^ h >> 47) * m & W
    return h ^ h >> 47


def murmur3(text: bytes) -> int:
    def mix(k: int) -> int:
        k = k * 0xCC9E2D51 & M
        return (k << 15 | k >> 17) * 0x1B873593 & M
    h = 0
    words, rest = _words(text, 4)
    for k in words:
        h ^= mix(k)
        h = ((h << 13 | h >> 19) & M) * 5 + 0xE6546B64 & M
    if rest:
        h ^= mix(int.from_bytes(rest, "little"))
    h ^= len(text)
    h = (h ^ h >> 16) * 0x85EBCA6B & M
    h = (h ^ h >> 13) * 0xC2B2AE35 & M
    return h ^ h >> 16


def _xx(text: bytes, p: tuple, size: int, turns: tuple, ends: tuple, seed: int = 0) -> int:
    """Both widths of xxHash share this shape. size: bytes of one lane."""
    full, bits = (1 << 8 * size) - 1, 8 * size

    def turn(v: int, n: int) -> int:
        return (v << n | v >> bits - n) & full

    def round_(v: int, k: int) -> int:
        return turn(v + k * p[1] & full, turns[0]) * p[0] & full
    at, block = 0, 4 * size
    if len(text) >= block:
        lanes = [seed + p[0] + p[1] & full, seed + p[1] & full, seed, seed - p[0] & full]
        while at + block <= len(text):
            lanes = [round_(v, int.from_bytes(text[at + i * size:at + i * size + size], "little")) for i, v in enumerate(lanes)]
            at += block
        h = sum(turn(v, n) for v, n in zip(lanes, (1, 7, 12, 18))) & full
        if size == 8:
            for v in lanes:
                h = (h ^ round_(0, v)) * p[0] + p[3] & full
    else:
        h = seed + p[4] & full
    h = h + len(text) & full
    if size == 8:
        while at + 8 <= len(text):
            h = turn(h ^ round_(0, int.from_bytes(text[at:at + 8], "little")), 27) * p[0] + p[3] & full
            at += 8
        if at + 4 <= len(text):
            h = turn(h ^ int.from_bytes(text[at:at + 4], "little") * p[0] & full, 23) * p[1] + p[2] & full
            at += 4
        for c in text[at:]:
            h = turn(h ^ c * p[4] & full, 11) * p[0] & full
    else:
        while at + 4 <= len(text):
            h = turn(h + int.from_bytes(text[at:at + 4], "little") * p[2] & full, 17) * p[3] & full
            at += 4
        for c in text[at:]:
            h = turn(h + c * p[4] & full, 11) * p[0] & full
    h = (h ^ h >> ends[0]) * p[1] & full
    h = (h ^ h >> ends[1]) * p[2] & full
    return h ^ h >> ends[2]


def xx32(text: bytes) -> int:
    return _xx(text, P32, 4, (13,), (15, 13, 16))


def xx64(text: bytes) -> int:
    return _xx(text, P64, 8, (31,), (33, 29, 32))
