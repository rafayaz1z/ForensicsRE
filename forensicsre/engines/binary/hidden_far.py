"""Hidden texts far into a big file (reva-final-10, gap G9): behind the first 8 (XOR with a marker word) and 16 MiB (XOR judged by language), where the first search stops.

The two quick ways are used on the whole rest of the file, in windows that overlap, until the time is over; the slow ones (long keys, ciphers) are not, and the notes say so.
Analogy: the first shelves of a store were searched box by box; through the rest we walk with a torch and look for what stands out.
"""
from __future__ import annotations

import time

from . import hidden, hidden_deep, strings
from .entropy import range_entropy
from .hidden_more import MAX_SCAN

SECONDS = 30.0
WINDOW, OVERLAP = 8 << 20, 1 << 14
PIECE = 1 << 20
MAX_TEXTS = 100
FULL = 7.95                          # so random is packed or encrypted content: no text under a simple XOR stands there


def _worth(part: bytes, first: int, code: list) -> list:
    """The parts of a window that are neither packed or encrypted nor machine code."""
    out = []
    for a in range(0, len(part), PIECE):
        piece = part[a:a + PIECE]
        if any(x <= first + a and first + a + len(piece) <= y for x, y in code):
            continue
        ends = (range_entropy(part, a, 1 << 16), range_entropy(part, max(a, a + len(piece) - (1 << 16)), 1 << 16))
        if min(e if e is not None else 0 for e in ends) < FULL:
            if out and out[-1][1] == a:
                out[-1] = out[-1][0], a + len(piece)
            else:
                out.append((a, a + len(piece)))
    return out


def search(data, parsed: dict | None = None, seconds: float = SECONDS) -> dict | None:
    """{"xor": [...], "texts": [...], "marked_to", "language_to", "notes"}; None when the first search saw the whole file."""
    size = len(data)
    if size <= hidden.MAX_XOR_SCAN:
        return None
    start, notes = time.monotonic(), []
    out = {"xor": [], "texts": [], "marked_to": hidden.MAX_XOR_SCAN, "language_to": min(size, MAX_SCAN), "notes": notes}
    known = set()
    code = [((s.get("raw_offset", s.get("offset")) or 0), (s.get("raw_offset", s.get("offset")) or 0) + (s.get("raw_size", s.get("size")) or 0))
            for s in (parsed or {}).get("sections", []) if s.get("executable")]
    for at in range(hidden.MAX_XOR_SCAN, size, WINDOW):
        if time.monotonic() - start > seconds / 2 or len(out["xor"]) >= MAX_TEXTS:
            break
        part, first = bytes(data[at - OVERLAP:at + WINDOW]), at - OVERLAP
        for x in hidden._xor(part, start + seconds / 2)[0]:
            spot = x["offset"] + first
            if spot >= hidden.MAX_XOR_SCAN:
                out["xor"] = [o for o in out["xor"] if o["offset"] != spot] + [{**x, "offset": spot}]      # a text over the edge of two windows: the second one sees all of it
        out["marked_to"], out["xor"] = min(size, at + WINDOW), sorted(out["xor"], key=lambda x: x["offset"])[:MAX_TEXTS]
    for at in range(MAX_SCAN, size, WINDOW):
        if time.monotonic() - start > seconds or len(out["texts"]) >= MAX_TEXTS:
            break
        part, first = bytes(data[at - OVERLAP:at + WINDOW]), at - OVERLAP
        rows, whole = hidden_deep._unmarked(part, _worth(part, first, code), start + seconds)
        for r in rows:
            spot = r["offset"] + first
            if spot >= MAX_SCAN and (spot, r["text"]) not in known and not hidden_deep._repeats(r["text"]) and not any(abs(spot - x["offset"]) < 4096 for x in out["xor"]):
                known.add((spot, r["text"]))
                text = r["text"]
                out["texts"].append({"offset": spot, "method": r["method"], "key": r["key"], "key_from": "", "iv": "", "iv_from": "", "confidence": "low", "length": len(text),
                                     "kinds": strings.classify(text[:strings.MAX_TEXT]), "decoded": text[:hidden_deep.MAX_SHOWN]})
        if not whole:
            break
        out["language_to"] = min(size, at + WINDOW)
    for word, end in (("XOR with a marker word", out["marked_to"]), ("XOR judged by language", out["language_to"])):
        if end < size:
            notes.append(f"{word}: searched up to MiB {end >> 20} of {size >> 20}, then the time or the number of texts reached its limit")
    if size > MAX_SCAN:
        notes.append(f"after the first {MAX_SCAN >> 20} MiB: no keys longer than 16 bytes, no ciphers with raw keys, no rolling keys")
    return out


def add(found: dict | None, decoded: dict, more: dict, deep: dict) -> None:
    """Put the texts where the report looks for them, and correct the notes of the first search."""
    if not found:
        return
    decoded["xor"] = decoded["xor"] + found["xor"]
    decoded["xor_scanned"] = found["marked_to"]
    decoded["notes"] = [n for n in decoded["notes"] if not n.startswith("XOR: only the first")]
    deep["texts"] = deep["texts"] + found["texts"]
    deep["notes"] = [n.replace("raw keys and XOR without marker words", "raw keys") for n in deep["notes"]] + found["notes"]
