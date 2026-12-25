"""Hidden text: base64 and one-byte XOR (gap G5). Standard library only.

Analogy: a note written in a simple secret code. Base64 is a well-known alphabet swap; one-byte XOR flips the same bits
of every letter. Both are cheap to undo, so programs use them to keep text from plain view.

  * base64: every base64-looking string found by strings.py is decoded; the result is kept only when it is readable
    text or starts like a known file (a program, an archive).
  * XOR: for every key from 1 to 255 (except 0x20, which only swaps upper and lower case) the file is searched for a
    few marker words (http://, cmd.exe, kernel32, GetProcAddress ...). Around each hit the readable run is decoded. A
    zero byte in the file ends it, unless a readable byte follows (then it is a letter equal to the key).
    So XOR text without such a word is not found. A hit is a pattern match: it can be chance (rates measured on real
    Windows programs are in docs/ORACLE_CHECKS.md).
"""
from __future__ import annotations

import base64
import binascii
import html
import re
import time
import urllib.parse
import zlib

from . import resources, strings

MAX_XOR_SCAN = 8 * 1024 * 1024
MAX_B64 = 4 * 1024 * 1024
MAX_SHOWN = 300
MIN_RUN = 10
MAX_RUN = 4096
MAX_HITS = 200
TIME_LIMIT = 20.0
KEYS = [k for k in range(1, 256) if k != 0x20]
MARKERS = (b"http://", b"https://", b"This program cannot", b"cmd.exe", b"powershell", b"kernel32", b"LoadLibrary",
           b"GetProcAddress", b"VirtualAlloc", b"CreateProcess", b"WinExec", b"URLDownloadToFile", b"\\Software\\",
           b"HKEY_", b"Mozilla/")
_MARKER_RX = re.compile(b"|".join(re.escape(m) for m in MARKERS))
_TABLES = {k: bytes(b ^ k for b in range(256)) for k in KEYS}
_PRINTABLE = frozenset(range(0x20, 0x7F)) | {9}
_TEXT_RX = re.compile(r"[\t\r\n\x20-\x7e\u00a0-\uffff]*")
INTERESTING = ("url", "ip", "command", "registry", "email", "domain")


def _shown(text: str) -> str:
    return text if len(text) <= MAX_SHOWN else f"{text[:MAX_SHOWN]} ... [{len(text) - MAX_SHOWN} characters left out]"


def _as_text(blob: bytes) -> str | None:
    """Readable text, or None. Control characters other than tab and line breaks make it not text."""
    for codec in ("utf-8", "utf-16-le"):
        if codec == "utf-16-le" and (len(blob) % 2 or blob[1:2] != b"\0"):
            continue
        try:
            text = blob.decode(codec)
        except UnicodeDecodeError:
            continue
        if len(text) >= 6 and _TEXT_RX.fullmatch(text) and sum(c.isprintable() or c in "\r\n\t" for c in text) == len(text):
            return text
    return None


def _unpacked(blob: bytes) -> tuple:
    """(way, content) when the decoded bytes are a gzip or zlib stream, as scripts and loaders like it; else ("", the same)."""
    for way, bits, ok in (("gzip", 31, blob[:3] == b"\x1f\x8b\x08"), ("zlib", 15, len(blob) > 8 and blob[0] == 0x78 and int.from_bytes(blob[:2], "big") % 31 == 0)):
        if ok:
            try:
                out = zlib.decompressobj(bits).decompress(blob, MAX_B64)
            except zlib.error:
                continue
            if out:
                return way, out
    return "", blob


def _base64(data: bytes, found: list) -> tuple:
    out, not_text = [], 0
    for s in found:
        if "base64" not in s.get("kinds", {}):
            continue
        size = s["length"] * (1 if s["encoding"] == "ascii" else 2)
        raw = data[s["offset"]:s["offset"] + min(size, MAX_B64)]
        try:
            encoded = raw.decode("ascii") if s["encoding"] == "ascii" else raw.decode("utf-16-le")
            blob = base64.b64decode(encoded.strip(), validate=True)
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        packed, blob = _unpacked(blob)
        kind = resources.content_kind(blob)
        text = _as_text(blob)
        if text is None and resources.detect.category(kind) not in resources.NAMES:
            not_text += 1
            continue
        out.append({"offset": s["offset"], "encoding": s["encoding"], "encoded_length": s["length"],
                    **({"packed": packed} if packed else {}), "content": "text" if text is not None else kind, "decoded": _shown(text) if text is not None else "",
                    "kinds": strings.classify(text[:strings.MAX_TEXT]) if text is not None else {}})
    return out, not_text


def _goes_on(view: bytes, plain: bytes, at: int, step: int) -> bool:
    """Is the byte at `at` part of the decoded run? A zero byte in the file is the key's own letter in the text only when
    a readable, non-zero byte follows it; otherwise it is padding between texts and ends the run."""
    if plain[at] not in _PRINTABLE:
        return False
    if view[at]:
        return True
    near = range(at + step, at + 2 * step, step)
    return all(0 <= i < len(view) and view[i] and plain[i] in _PRINTABLE for i in near)


_STEPS = [bytes(a ^ b for a, b in zip(m, m[1:])) for m in MARKERS]          # rx-24: a marker as the XOR of its neighbouring bytes


def _marker_hits(view: bytes) -> dict:
    """rx-24: {key: [(start, end)]}, the same places as _MARKER_RX.finditer on the view decoded with each key, without decoding it 255 times.
    The XOR of two neighbouring bytes does not depend on the key, so each marker is looked for once in the neighbour XOR of the view;
    the first byte then gives the key. Per key, the leftmost place wins, at the same place the earlier marker, and matches do not overlap."""
    if len(view) < 2:
        return {}
    number = int.from_bytes(view, "big")
    steps = (number ^ (number >> 8)).to_bytes(len(view), "big")            # steps[i] = view[i - 1] ^ view[i] for i >= 1
    every = {}
    for n, (marker, step) in enumerate(zip(MARKERS, _STEPS)):
        at = steps.find(step, 1)
        while at >= 0:
            start = at - 1
            key = view[start] ^ marker[0]
            if key in _TABLES:
                every.setdefault(key, []).append((start, n))
            at = steps.find(step, at + 1)
    out = {}
    for key, places in every.items():
        rows, end = [], -1
        for start, n in sorted(places):
            if start >= end:
                end = start + len(MARKERS[n])
                rows.append((start, end))
        out[key] = rows
    return out


def _xor(view: bytes, deadline: float) -> tuple:
    out, stopped = [], False
    hits = _marker_hits(view)
    for key in KEYS:
        if time.monotonic() > deadline:
            stopped = True
            break
        if key not in hits:
            continue
        plain = view.translate(_TABLES[key])
        end = -1
        for m_start, m_end in hits[key]:
            if m_start < end:
                continue
            left = m_start
            while left > 0 and m_start - left < MAX_RUN and _goes_on(view, plain, left - 1, -1):
                left -= 1
            right = m_end
            while right < len(plain) and right - m_end < MAX_RUN and _goes_on(view, plain, right, 1):
                right += 1
            end = right
            if right - left < MIN_RUN or view[left:right] == plain[left:right]:
                continue
            text = plain[left:right].decode("ascii")
            out.append({"offset": left, "key": key, "decoded": _shown(text), "kinds": strings.classify(text[:strings.MAX_TEXT])})
            if len(out) >= MAX_HITS:
                return out, stopped
    return out, stopped


_HEX, _B32, _B64 = re.compile(r"(?:[0-9a-f]{2}){8,}|(?:[0-9A-F]{2}){8,}"), re.compile(r"[A-Z2-7]{16,}={0,6}"), re.compile(r"[A-Za-z0-9_-]{16,}={0,2}|[A-Za-z0-9+/]{16,}")
_BACKWARDS = re.compile(r"(?i)ptth|exe\.|lld\.|llehsrewop|23lenrek|yrarbiLdaoL|sserddAcorPteG|ERAWTFOS")
_BACK_MARKERS = re.compile(r"(?i)https?://|\w(?-i:\.exe|\.EXE)\b(?! [a-z]{1,2}\b)|powershell|kernel32|LoadLibrary|GetProcAddress|\\SOFTWARE\\")
_WORD = re.compile(r"[A-Za-z]{4}")
# re-30
_A85 = re.compile(r"(?:<~)?([!-uz]{15,})(?:~>)?")
_B58 = re.compile(r"[1-9A-HJ-NP-Za-km-z]{16,2000}")
_Z85 = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#"
_B85 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"
_TO_B85 = str.maketrans(_Z85, _B85)
_ROT13 = re.compile(r"(?i)uggcf?://|pzq\.rkr|xreary32|cbjrefuryy|YbnqYvoenel|TrgCebpNqqerff|IveghnyNyybp|\\Fbsgjner\\|Zbmvyyn/")
_TURN = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")
_ESCAPES = (("percent signs", re.compile(r"(?:%[0-9A-Fa-f]{2}){6,}"), lambda t: urllib.parse.unquote_to_bytes(t)),
            ("\\x escapes", re.compile(r"(?:\\x[0-9A-Fa-f]{2}){6,}"), lambda t: bytes.fromhex(t.replace("\\x", ""))),
            ("0x numbers", re.compile(r"(?:0x[0-9A-Fa-f]{2}\s*,\s*){7,}0x[0-9A-Fa-f]{2}"), lambda t: bytes.fromhex(re.sub(r"0x|[\s,]", "", t))),
            ("\\u escapes", re.compile(r"(?:(?:\\|%)u[0-9A-Fa-f]{4}){6,}"), lambda t: "".join(chr(int(x, 16)) for x in re.findall(r"u([0-9A-Fa-f]{4})", t)).encode("utf-8", "replace")),
            ("HTML numbers", re.compile(r"(?:&#x?[0-9A-Fa-f]{2,4};){6,}"), lambda t: html.unescape(t).encode()),
            ("decimal numbers", re.compile(r"(?<![\d,.])(?:\d{2,3}\s*,\s*){9,}\d{2,3}(?![\d,.])"), lambda t: bytes(n for n in map(int, re.findall(r"\d+", t))) if max(map(int, re.findall(r"\d+", t))) < 256 else b""))


def _base58(text: str) -> bytes:
    n = 0
    for c in text:
        n = n * 58 + "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".index(c)
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


_B45 = {c: n for n, c in enumerate("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:")}
_B91 = {c: n for n, c in enumerate('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~"')}


def _base45(text: str) -> bytes:
    """RFC 9285: three letters for two bytes; b"" when it does not fit."""
    if len(text) % 3 == 1 or not set(text) <= _B45.keys():
        return b""
    out = bytearray()
    for i in range(0, len(text), 3):
        part = [_B45[c] for c in text[i:i + 3]]
        value, size = sum(n * 45 ** k for k, n in enumerate(part)), len(part) - 1
        if value >> 8 * size:
            return b""
        out += value.to_bytes(size, "big")
    return bytes(out)


def _base91(text: str) -> bytes:
    if not set(text) <= _B91.keys():
        return b""
    out, hold, bits, first = bytearray(), 0, 0, -1
    for c in text:
        if first < 0:
            first = _B91[c]
            continue
        value = first + _B91[c] * 91
        hold |= value << bits
        bits += 13 if value & 8191 > 88 else 14
        first = -1
        while bits > 7:
            out.append(hold & 255)
            hold >>= 8
            bits -= 8
    if first >= 0:
        out.append((hold | first << bits) & 255)
    return bytes(out)


def _uu(text: str) -> bytes | None:
    """One line of uuencode: the first letter is the number of bytes."""
    count = ord(text[0]) - 32
    full = 1 + (count + 2) // 3 * 4
    if not 9 <= count <= 45 or not full - 3 <= len(text) <= full + 1 or any(not " " <= c <= "`" for c in text):
        return None
    text = text.ljust(full)                                             # spaces at the end stand for zeros and get lost
    try:
        return binascii.a2b_uu(text)
    except binascii.Error:
        return None


def _rarer(text: str) -> list:
    """re-30: [(way, bytes)] of base85, base58, uuencode, ROT13 and letters written as numbers."""
    tries = []
    for way, rx, how in _ESCAPES:
        if m := rx.search(text):
            tries.append((f"letters as {way}" if "escapes" not in way else way, how(m[0])))
    if _ROT13.search(text):
        tries.append(("ROT13", text.translate(_TURN).encode("utf-8")))
    if len(text) <= 1 << 16 and " " not in text:
        if m := _A85.fullmatch(text):
            try:
                tries.append(("ascii85", base64.a85decode(m[1])))
            except ValueError:
                pass
        if len(text) >= 15:
            for way, t in (("base85", text), ("Z85", text.translate(_TO_B85) if set(text) <= set(_Z85) else "")):
                try:
                    tries.append((way, base64.b85decode(t)) if t else ("", b""))
                except ValueError:
                    pass
        if _B58.fullmatch(text):
            tries.append(("base58", _base58(text)))
        if len(text) >= 15:
            tries.append(("base91", _base91(text)))
    if 15 <= len(text) <= 1 << 16:
        tries.append(("base45", _base45(text)))
    if len(text) >= 13 and (blob := _uu(text)):
        tries.append(("uuencode", blob))
    return [(w, b) for w, b in tries if b]


def _readable(plain: str) -> bool:
    """Short texts in these ways can be chance: either a known kind (address, command, path) or at least two ordinary words."""
    return any(k in INTERESTING for k in strings.classify(plain[:strings.MAX_TEXT])) or len(re.findall(r"(?<![A-Za-z])[A-Za-z]?[a-z]{2,}(?![A-Za-z])", plain)) >= 2


def _other(data: bytes, found: list) -> list:
    """re-24: text written as hex digits, in base32, in base64 without its ending or with - and _, or backwards. Only when readable words come out."""
    out = []
    for s in found:
        wide = s["encoding"] != "ascii"
        if s["length"] < 8 or s["length"] > MAX_B64 or len(out) >= MAX_HITS:
            continue
        text = data[s["offset"]:s["offset"] + s["length"] * (2 if wide else 1)].decode("utf-16-le" if wide else "latin-1", "replace").strip()
        tries = []
        if _HEX.fullmatch(text):
            tries.append(("hex digits", bytes.fromhex(text)))
        elif _B32.fullmatch(text) and any(c in text for c in "234567"):
            bare = text.rstrip("=")
            if len(bare) % 8 in (0, 2, 4, 5, 7):
                tries.append(("base32", base64.b32decode(bare + "=" * (-len(bare) % 8))))
        elif _B64.fullmatch(text) and len(text := text.rstrip("=")) % 4 != 1 and (len(text) % 4 or "-" in text or "_" in text):
            tries.append(("base64 without ending or with - and _", base64.urlsafe_b64decode(text.replace("+", "-").replace("/", "_") + "=" * (-len(text) % 4))))
        if _BACKWARDS.search(text) and _BACK_MARKERS.search(text[::-1]) and not _BACK_MARKERS.search(text):
            tries.append(("written backwards", text[::-1].encode("utf-8")))
        rare = _rarer(text)
        for way, blob in tries + rare:
            packed, blob = _unpacked(blob)
            plain = _as_text(blob)
            if (way, blob) in rare and plain and not (way == "ROT13" or len(plain) >= 10 and _readable(plain)):
                continue
            way += f", then {packed}" if packed else ""
            if plain and (way in ("written backwards", "ROT13") or _WORD.search(plain)) and len(set(plain)) > 4 and sum(c.isalnum() or c in " .:/\\_-" for c in plain) >= 0.8 * len(plain):
                out.append({"offset": s["offset"], "way": way, "encoding": s["encoding"], "content": "text", "decoded": _shown(plain),
                            "kinds": strings.classify(plain[:strings.MAX_TEXT])})
    return out


def decode(data: bytes, strings_result: dict) -> dict:
    """{"base64", "other", "base64_not_text", "xor", "xor_scanned", "notes"}."""
    deadline = time.monotonic() + TIME_LIMIT
    b64, not_text = _base64(data, (strings_result or {}).get("strings", []))
    view = data[:MAX_XOR_SCAN]
    xor, stopped = _xor(view, deadline)
    notes = []
    if len(data) > len(view):
        notes.append(f"XOR: only the first {len(view) // (1024 * 1024)} MiB were searched")
    if stopped:
        notes.append(f"XOR: the time limit of {TIME_LIMIT:.0f} s was reached; not every key was tried")
    if len(xor) >= MAX_HITS:
        notes.append(f"XOR: only the first {MAX_HITS} hits are kept")
    return {"other": _other(data, (strings_result or {}).get("strings", [])), "base64": b64, "base64_not_text": not_text, "xor": xor, "xor_scanned": len(view), "notes": notes}


def indicators(result: dict) -> list:
    out = []
    for item in result["base64"] + result["xor"] + result["other"]:
        source = f"decoded {item['way']}" if "way" in item else "decoded base64" if "key" not in item else f"decoded XOR, key 0x{item['key']:02X}"
        for kind in ("url", "ip", "domain", "email"):
            out += [{"type": kind, "value": v, "source": source} for v in item["kinds"].get(kind, [])]
    return out


def finding(result: dict) -> dict | None:
    b64 = [x for x in result["base64"]]
    xor, other = result["xor"], result["other"]
    if not b64 and not xor and not other:
        return None
    notable = any(set(x["kinds"]) & set(INTERESTING) for x in b64 + xor + other) or any(x["content"] != "text" for x in b64)
    lines = [f"base64 at offset {x['offset']} ({x['encoding']}): "
             + (x["decoded"] if x["content"] == "text" else f"the decoded bytes start like a file: {x['content']}")
             for x in b64[:15]]
    lines += [f"XOR key 0x{x['key']:02X} at offset {x['offset']}: {x['decoded']}" for x in xor[:15]]
    lines += [f"{x['way']} at offset {x['offset']}: {x['decoded']}" for x in other[:15]]
    if max(len(b64), len(xor), len(other)) > 15:
        lines.append("More in the work file.")
    lines += [f"Note: {n}" for n in result["notes"]]
    lines.append("Encoding text is common in ordinary programs too (licences, pictures, settings).")
    parts = [f"{len(b64)} in base64" if b64 else "", f"{len(xor)} with a one-byte XOR key" if xor else "", f"{len(other)} in other ways of writing" if other else ""]
    return {"title": "Hidden text decoded: " + ", ".join(p for p in parts if p), "detail": "\n".join(lines),
            "severity": "low" if notable else "info", "confidence": "medium", "tags": ["hidden-text"],
            "not_checked": ["XOR keys several bytes long, rolling keys, several layers, and ciphers (AES, DES, RC4 ...) with a key in the file: searched apart, with their own finding",
                            "XOR text without one of the marker words (http://, cmd.exe, kernel32 ...), and XOR text in UTF-16: searched apart, by its likeness to English",
                            "text decoded while the program runs (text built on the stack has its own finding)",
                            "whether the program uses the decoded text; the decoded text was not given to the rules"]
                           + [n for n in result["notes"]]}
