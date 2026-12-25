"""Does this look like written text? (rx-02) Standard library only.

Analogy: somebody who does not know a language still sees which lines look like it. In English an "h" often follows a "t", and never a "q". The table in
data/letter_pairs.json holds how often each letter follows each other one in our own documents; score() is the average over a text. It is in bits for
each letter, compared with letters thrown by chance: ordinary text has 0.6 to 2, codes and random letters are under 0.

Limits: made from English text, paths and commands. Other languages with Latin letters score lower, others not at all. Short texts can score well by chance.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

KINDS = [*"abcdefghijklmnopqrstuvwxyz", " ", "0", ".", ",", "/", "\\", ":", "-", "_", "'\"", "()[]", "=", "%", "other"]
PRINT = frozenset(range(0x20, 0x7F)) | {9, 10, 13}


def _kinds() -> bytes:
    out = bytearray([len(KINDS) - 1]) * 256
    for i, k in enumerate(KINDS[:-1]):
        for ch in "0123456789" if k == "0" else k:
            out[ord(ch)] = out[ord(ch.upper())] = i
    for b in (9, 10, 13):
        out[b] = KINDS.index(" ")
    return bytes(out)


KIND = _kinds()
_WILD, _LETTERS = re.compile(rb"[a-z](?=[A-Z])|[A-Z](?=[0-9!-/])"), re.compile(rb"[A-Za-z ]")
ENOUGH = 0.8                        # a text of 16 letters and more
ENOUGH_SHORT = 1.3                  # a shorter one


@lru_cache(None)
def _pairs() -> list:
    return json.loads((Path(__file__).resolve().parents[2] / "data" / "letter_pairs.json").read_text(encoding="utf-8"))["pairs"]


def score(text: bytes) -> float:
    if len(text) < 2 or not PRINT.issuperset(text):
        return -9.0
    table, row = _pairs(), text.translate(KIND)
    got = sum(table[a][b] for a, b in zip(row, row[1:])) / (len(row) - 1)
    wild = len(_WILD.findall(text))                          # a capital letter in the middle of a word is rare, except at the start of a new one
    few = len(_LETTERS.sub(b"", text)) / len(text)           # rows of digits or signs are no language
    return got - 3.0 * wild / len(text) - (3 * few if few > 0.45 else 0) - (1.5 if len(set(text)) < min(8, len(text) // 2) else 0)


def readable(text: bytes) -> bool:
    return len(text) >= 6 and score(text) >= (ENOUGH if len(text) >= 16 else ENOUGH_SHORT)
