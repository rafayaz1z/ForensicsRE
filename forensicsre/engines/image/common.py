"""Shared helpers for the picture parsers (Stage 2a): time budget, bounded reads, honest step results.

Analogy: a stopwatch and a ruler. Every parser reads only inside the file (a read past the end raises Damaged instead
of guessing) and stops when the stopwatch runs out. A step that does not finish is listed in incomplete_steps with
its reason ("time limit" or "damaged data"); later checks that need it say "not evaluated" (like G17 for programs).
Standard library only.
"""
from __future__ import annotations

import struct
import time

MAX_FILE = 256 * 1024 * 1024     # bytes a parser accepts (bigger files are refused, nothing guessed)
TIME_LIMIT = 10.0                # seconds per file
MAX_TEXT = 1024 * 1024           # characters kept from one text item (comment, XMP, PNG text)
# Names of picture generators (session 2026-12-13: shared by checks.py and the provenance-block readers).
GENERATORS = ("stable diffusion", "stablediffusion", "midjourney", "dall-e", "dall\u00b7e", "dalle", "firefly",
              "comfyui", "automatic1111", "novelai", "invokeai", "leonardo.ai", "ideogram", "flux.1", "imagen",
              "sdxl", "fooocus", "nightcafe", "dreamstudio", "bing image creator", "gpt-image")
PROVENANCE_SCAN = 65536           # bytes of a C2PA / JUMBF block searched for generator names


def provenance_hits(payload: bytes) -> dict:
    """Generator names and the IPTC term trainedAlgorithmicMedia found as plain text in the first PROVENANCE_SCAN
    bytes of a C2PA / JUMBF block. A plain text search only: the block is not parsed or verified."""
    low = payload[:PROVENANCE_SCAN].decode("latin-1").lower()
    names = sorted({g for g in GENERATORS if g in low})
    trained = "/trainedalgorithmicmedia" in low or '"trainedalgorithmicmedia' in low
    return {"generator_names": names, "trained_algorithmic_media": trained}


MAX_ITEMS = 10_000               # segments, chunks or blocks listed per file


class TimeUp(Exception):
    """The time budget ran out."""


class Damaged(ValueError):
    """A read or a value is outside the file or impossible."""


class Budget:
    def __init__(self, seconds: float = TIME_LIMIT):
        self.deadline = time.monotonic() + seconds

    def expired(self) -> bool:
        return time.monotonic() > self.deadline

    def check(self) -> None:
        if time.monotonic() > self.deadline:
            raise TimeUp()


def need(data: bytes, off: int, n: int) -> bytes:
    """Exactly n bytes at off, or Damaged."""
    if off < 0 or n < 0 or off + n > len(data):
        raise Damaged(f"read of {n} bytes at offset {off} is outside the data ({len(data)} bytes)")
    return data[off:off + n]


def u8(data, off):
    return need(data, off, 1)[0]


def u16(data, off, e=">"):
    return struct.unpack(e + "H", need(data, off, 2))[0]


def u32(data, off, e=">"):
    return struct.unpack(e + "I", need(data, off, 4))[0]


def i32(data, off, e="<"):
    return struct.unpack(e + "i", need(data, off, 4))[0]


def new_result(fmt: str) -> dict:
    return {"format": fmt, "ok": False, "error": None, "width": None, "height": None, "warnings": [],
            "incomplete_steps": [], "exif": [], "xmp": [], "comments": [], "texts": [], "appended": None,
            "items": [], "items_truncated": False}


def text(raw: bytes, limit: int = MAX_TEXT) -> str:
    """Bytes as text (UTF-8, unknown bytes replaced), at most `limit` characters."""
    s = raw[: limit * 4].decode("utf-8", errors="replace")
    return s[:limit]


def run_step(res: dict, name: str, budget: Budget, fn, *args):
    """Run one parsing step. A time-out or damaged data is recorded honestly and returns None; never raises."""
    if budget.expired():
        res["incomplete_steps"].append({"step": name, "reason": "time limit"})
        return None
    try:
        return fn(*args)
    except TimeUp:
        res["incomplete_steps"].append({"step": name, "reason": "time limit"})
    except (Damaged, struct.error, IndexError, ValueError, KeyError, OverflowError, MemoryError,
            RecursionError, UnicodeError, TypeError) as exc:
        res["incomplete_steps"].append({"step": name, "reason": f"damaged data ({type(exc).__name__})"})
        res["warnings"].append(f"could not parse {name}: {str(exc)[:200]}")
    return None


def add_item(res: dict, item: dict) -> None:
    if len(res["items"]) < MAX_ITEMS:
        res["items"].append(item)
    else:
        res["items_truncated"] = True
