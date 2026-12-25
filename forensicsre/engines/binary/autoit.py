"""The script inside a compiled AutoIt file (re-38, gap G4). Only for the test files of our own in data/autoit_own.json (the owner's decision, because of AutoIt's licence): everybody else's
files are recognised (packages.py) but not opened. Nothing is run, and AutoIt itself was not taken apart: the layout is the public description in AutoIt-Ripper
(https://github.com/nazywam/AutoIt-Ripper, MIT licence, Copyright 2020 Michal Praszmo).

Analogy: a letter in a simple cipher whose key is known, with the common words written as numbers.
"""
from __future__ import annotations

import hashlib
import json
import struct
import zlib
from pathlib import Path

MARK = bytes.fromhex("a3484bbe986c4aa9994c530a86d6487d") + b"AU3!EA06"
OWN = Path(__file__).resolve().parents[2] / "data" / "autoit_own.json"
WHY_NOT = "the script was not taken out: this tool does that only for test files of our own, because of AutoIt's licence"
MAX_SCRIPT = 10 << 20
WORDS = ("And Or Not If Then Else ElseIf EndIf While WEnd Do Until For Next To Step In ExitLoop ContinueLoop Select Case EndSelect Switch EndSwitch ContinueCase Dim ReDim Local Global Const "
         "Static Func EndFunc Return Exit ByRef With EndWith True False Default Null Volatile Enum").split()
SIGNS = dict(zip(range(0x40, 0x59), ", = > < <> >= <= ( ) + - / * & [ ] == ^ += -= /= *= &= ? :".split()))
MORE = {"While": 1, "Do": 1, "For": 1, "Func": 1, "If": 1, "With": 1, "Select": 2, "Switch": 2}                  # how far the next line is moved in
LESS = {"WEnd": 1, "Until": 1, "Next": 1, "EndFunc": 1, "EndIf": 1, "EndWith": 1, "EndSelect": 2, "EndSwitch": 2}


def own(data: bytes) -> bool:
    return hashlib.sha256(data).hexdigest() in json.loads(OWN.read_text(encoding="utf-8"))["files"]


def _cipher(data: bytes, key: int) -> bytes:
    rows, seed = [], key
    for _ in range(17):
        seed = 1 - seed * 0x53A9B4FB & 0xFFFFFFFF
        rows.append(seed)
    a, b, out = 0, 10, bytearray(data)

    def step() -> int:
        nonlocal a, b
        x, y = rows[a], rows[b]
        rows[a] = value = (x << 9 | x >> 23) + (y << 13 | y >> 19) & 0xFFFFFFFF
        a, b = a - 1 if a else 16, b - 1 if b else 16
        return value
    for _ in range(9):
        step()
    for i in range(len(out)):
        step()
        out[i] ^= step() >> 24
    return bytes(out)


def _unpack(data: bytes) -> bytes:
    if data[:4] != b"EA06":
        raise ValueError("a packing method that is not known")
    size, = struct.unpack_from(">I", data, 4)
    if size > MAX_SCRIPT:
        raise ValueError("it is larger than the limit")
    out, hold, have, at = bytearray(), 0, 0, 8

    def get(n: int) -> int:
        nonlocal hold, have, at
        while have < n:
            if at >= len(data):
                raise ValueError("the packed data are cut short")
            hold = (hold & (1 << have) - 1) << 8 | data[at]
            have, at = have + 8, at + 1
        have -= n
        return hold >> have & (1 << n) - 1
    while len(out) < size:
        if get(1):
            out.append(get(8))
            continue
        far, count = get(15), 0
        for base, bits in ((3, 2), (6, 3), (13, 5), (44, 8), (299, 8)):
            more = get(bits)
            if more != (1 << bits) - 1:
                count = base + more
                break
        else:
            count = 299 + 255
            while (more := get(8)) == 255:
                count += 255
            count += more
        if not 0 < far <= len(out):
            raise ValueError("the packed data are damaged")
        for _ in range(min(count, size - len(out))):
            out.append(out[-far])
    return bytes(out)


def _text(data: bytes) -> str:
    """The numbered words back to a script."""
    at, rows, line, depth, after = 4, [], [], 0, 0
    lines, = struct.unpack_from("<I", data, 0)

    def name() -> str:
        nonlocal at
        n, = struct.unpack_from("<I", data, at)
        if n > (len(data) - at) // 2:
            raise ValueError("a word is too long")
        letters = struct.unpack_from(f"<{n}H", data, at + 4)
        at += 4 + 2 * n
        return struct.pack(f"<{n}H", *(c ^ n & 0xFFFF for c in letters)).decode("utf-16-le", "replace")
    known = {w.upper(): w for w in WORDS}
    while len(rows) < lines:
        code = data[at]
        at += 1
        if code == 0x7F:
            rows.append("\t" * max(0, depth) + " ".join(line))
            line, depth = [], after
            continue
        if code in SIGNS:
            line.append(SIGNS[code])
        elif code in (0x05, 0x10, 0x20):
            form = {0x05: "<i", 0x10: "<q", 0x20: "<d"}[code]
            line.append(repr(struct.unpack_from(form, data, at)[0]))
            at += struct.calcsize(form)
        elif code in (0x00, 0x30):
            if code:
                word = name()
                word = known.get(word.upper(), word)
            else:
                n, = struct.unpack_from("<i", data, at)
                at += 4
                if not 1 <= n <= len(WORDS):
                    raise ValueError(f"a word with the unknown number {n}")
                word = WORDS[n - 1]
            line.append(word)
            if word in MORE:
                after += MORE[word]
            elif word in LESS:
                after, depth = after - LESS[word], depth - LESS[word]
            elif word in ("Case", "Else", "ElseIf") and len(line) == 1:
                depth -= 1
            elif word == "Then" and data[at] != 0x7F:                  # "If ... Then" with the command on the same line
                after -= 1
        elif 0x31 <= code <= 0x37:
            word = name()
            line.append({0x32: "@", 0x33: "$", 0x35: "."}.get(code, "") + word if code != 0x36 else '"' + word.replace('"', '""') + '"')
        elif code == 0x01:
            line.append(f"<function number {struct.unpack_from('<i', data, at)[0]}>")
            at += 4
        else:
            raise ValueError(f"an unknown mark 0x{code:02X}")
    return "\r\n".join(rows) + "\r\n"


def read(data: bytes) -> dict:
    """{"members": [(name, bytes)], "notes": []}. The check value of every part has to fit."""
    res, at = {"members": [], "notes": []}, bytes(data).find(MARK)
    try:
        if at < 0:
            raise ValueError("no script of the kind EA06 was found")
        at += len(MARK) + 16

        def word(size_key: int, key: int) -> str:
            nonlocal at
            n = struct.unpack_from("<I", data, at)[0] ^ size_key
            if n > 4096:
                raise ValueError("a name is too long")
            at += 4 + 2 * n
            return _cipher(data[at - 2 * n:at], n + key).decode("utf-16-le", "replace")
        while _cipher(data[at:at + 4], 0x18EE) == b"FILE":
            at += 4
            kind, name = word(0xADBC, 0xB33F), word(0xF820, 0xF479)
            packed, size, full, check = struct.unpack_from("<BIII", data, at)
            size, full, check = size ^ 0x87BC, full ^ 0x87BC, check ^ 0xA685
            at += 13 + 16
            raw = bytes(data[at:at + size])
            at += size
            if kind.startswith(">>>AUTOIT NO CMDEXECUTE"):
                continue
            raw = _cipher(raw, 0x2477)
            if len(raw) != size or zlib.adler32(raw) != check:
                raise ValueError("a check value does not fit")
            raw = _unpack(raw) if packed else raw
            if kind.startswith(">>>AUTOIT SCRIPT"):
                res["members"].append(("script.au3", _text(raw).encode("utf-8")))
            elif kind.startswith(">AUTOIT"):
                res["members"].append(("script.au3", raw.decode("utf-16", "replace").encode("utf-8") if "UNICODE" in kind else raw))
            else:
                res["members"].append((name.replace("\\", "/").rsplit("/", 1)[-1], raw))
        if data[at:at + 8] != b"AU3!EA06":
            raise ValueError("the end mark is missing, so more parts may follow that could not be read")
    except (ValueError, struct.error, IndexError) as exc:
        res["notes"].append(("not opened completely: " if res["members"] else "not opened: ") + f"{exc if type(exc) is ValueError else 'its header is damaged'}")
    return res
