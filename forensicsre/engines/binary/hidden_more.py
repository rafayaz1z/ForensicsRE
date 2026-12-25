"""Hidden text, second part (gap G5, re-03): XOR keys of 2 to 32 bytes, rolling XOR, ADD/SUB, ROL, RC4 with a key that
stands nearby, and text built on the stack.

Analogy: the same secret message in a code with a moving key. The key changes every letter, but the difference between
two letters often does not depend on it. So we do not try keys: we look for the differences that known words leave.

The known words (marker words) are the limit of the method: text without one of them is found only with RC4. Every hit
is a pattern match and can be chance; docs/oracle/hidden-more-2026-12-19.txt has the rates.
"""
from __future__ import annotations

import re
import time

from . import obfuscation, strings

MAX_SCAN = 16 * 1024 * 1024
TIME_LIMIT = 20.0
MAX_TEXTS = 200
MIN_RUN = 10
MAX_RUN = 4096
MAX_SHOWN = 300
MARKERS = (b"This program cannot be run in DOS mode", b"http://", b"https://", b"cmd.exe", b"powershell", b"kernel32",
           b"LoadLibrary", b"GetProcAddress", b"VirtualAlloc", b"CreateProcess", b"WinExec", b"URLDownloadToFile",
           b"\\Software\\Microsoft", b"HKEY_LOCAL_MACHINE", b"Mozilla/5.0", b"User-Agent:", b"/bin/sh", b"explorer.exe",
           b"CreateRemoteThread", b"WriteProcessMemory", b"InternetOpen", b"ntdll.dll", b"advapi32", b"AppData\\Roaming")
EVIDENT = 4                       # bytes of a marker that must fit beyond the key itself
MIN_BITS = 48                     # 8 for each such byte, 1.4 for each more readable letter
RC4_LETTERS = 20
_PLAIN_WORD = re.compile(rb"[A-Za-z]{4}")
_PRINT = frozenset(range(0x20, 0x7F)) | {9, 10, 13}
_KEY_TEXT = re.compile(rb"(?<![\x21-\x7e])[\x21-\x7e]{5,32}(?![\x21-\x7e])")
RC4_REACH = 1024
RC4_KEYS = 400


def _xor_all(a: bytes, b: bytes) -> bytes:
    n = min(len(a), len(b))
    return (int.from_bytes(a[:n], "little") ^ int.from_bytes(b[:n], "little")).to_bytes(n, "little")


def _sub_all(a: bytes, b: bytes) -> bytes:
    """a[i] - b[i] for all i at once (one large subtraction, the top bit of each byte handled apart)."""
    n = min(len(a), len(b))
    if not n:
        return b""
    high = int.from_bytes(b"\x80" * n, "little")
    x, y = int.from_bytes(a[:n], "little"), int.from_bytes(b[:n], "little")
    return (((x | high) - (y & ~high)) ^ ((x ^ ~y) & high) & high).to_bytes(n, "little")


def _find_all(data: bytes, pattern: bytes, limit: int = 2000):
    at = data.find(pattern)
    while at >= 0 and limit:
        yield at
        limit -= 1
        at = data.find(pattern, at + 1)


def _run(view: bytes, start: int, end: int, plain_at) -> tuple:
    """Grow a hit in both directions while the decoded letters are readable. plain_at(i) -> decoded byte."""
    left, right = start, end
    while left > 0 and start - left < MAX_RUN and view[left - 1] and plain_at(left - 1) in _PRINT:
        left -= 1
    while right < len(view) and right - end < MAX_RUN and plain_at(right) in _PRINT \
            and (view[right] or any(view[right + 1:right + 2])):
        right += 1
    return left, right


class _Hits:
    def __init__(self, view: bytes):
        self.view, self.items, self.taken = view, [], []

    def add(self, method: str, key: str, start: int, end: int, plain_at, evident: int = 6, period: int = 0) -> None:
        left, right = _run(self.view, start, end, plain_at)
        if right - left < MIN_RUN or len(self.items) >= MAX_TEXTS:
            return
        if evident * 8 + (right - left - (end - start)) * 1.4 < MIN_BITS:
            return
        if any(a < right and left < b for a, b in self.taken):
            return
        if period > 4 and _PLAIN_WORD.search(self.view, max(0, left - 8), min(len(self.view), right + 8)):
            return                                                       # plain words stand there: lists of names fit by chance
        text = bytes(plain_at(i) for i in range(left, right))
        if text == self.view[left:right]:
            return
        self.taken.append((left, right))
        shown = text.decode("ascii")
        self.items.append({"offset": left, "method": method, "key": key, "length": right - left,
                           "decoded": shown if len(shown) <= MAX_SHOWN else
                           f"{shown[:MAX_SHOWN]} ... [{len(shown) - MAX_SHOWN} characters left out]",
                           "kinds": strings.classify(shown[:strings.MAX_TEXT])})


def _long_keys(view: bytes, hits: _Hits, deadline: float) -> bool:
    for period in range(2, 33):
        words = [m for m in MARKERS if len(m) - period >= (EVIDENT if period <= 4 else EVIDENT + 2)]
        if not words:
            break
        if time.monotonic() > deadline:
            return False
        diff = _xor_all(view, view[period:])
        for word in words:
            for at in _find_all(diff, _xor_all(word, word[period:])):
                key = _xor_all(view[at:at + period], word)
                if len(set(key)) == 1 or any(period % p == 0 and key == key[:p] * (period // p) for p in range(1, period)):
                    continue                                             # one byte: the old check; or a shorter key
                def plain(i, at=at, key=key, n=period):
                    return view[i] ^ key[(i - at) % n]
                left, _ = _run(view, at, at + len(word), plain)
                turned = bytes(key[(left - at + i) % period] for i in range(period))
                hits.add(f"XOR with a {period}-byte key", turned.hex(), at, at + len(word), plain, len(word) - period, period)
    return True


def _rolling(view: bytes, hits: _Hits) -> None:
    before = _xor_all(view[1:], view)                                    # each byte XOR the byte before
    for word in MARKERS:
        for at in _find_all(before, word[1:]):                           # the first letter hangs on the start value
            hits.add("XOR with the byte before", "", at + 1, at + len(word),
                     lambda i: view[i] ^ view[i - 1] if i else 0)
        # c[i] = p[i] ^ p[i-1]
        for at in _find_all(view, _xor_all(word[1:], word)):
            known = {at + i: c for i, c in enumerate(word[1:])}

            def plain(i, known=known, first=at, last=at + len(word) - 2):
                if i not in known:
                    j = last
                    while i > last and j < i:                            # forwards
                        known[j + 1] = known[j] ^ view[j + 1] if j + 1 < len(view) else 0
                        j += 1
                    j = first
                    while i < first and j > i:                           # backwards
                        known[j - 1] = known[j] ^ view[j]
                        j -= 1
                return known[i]
            hits.add("XOR with the letter before", "", at, at + len(word) - 1, plain)
        # key grows or falls by 1: neighbouring keys differ in 1, 3, 7, ... (every second time exactly in 1)
        steps = _xor_all(word[1:], word)
        for even in (0, 1):
            rx = b"".join(re.escape(bytes([c ^ 1])) if i % 2 == even else
                          b"[" + b"".join(re.escape(bytes([c ^ (1 << n) - 1])) for n in range(2, 9)) + b"]"
                          for i, c in enumerate(steps))
            for m in re.finditer(rx, before, re.S):
                at = m.start()
                keys = [view[at + i] ^ c for i, c in enumerate(word)]
                for step, name in ((1, "grows"), (-1, "falls")):
                    if all(k == keys[0] + step * i & 255 for i, k in enumerate(keys)):
                        left, _ = _run(view, at, at + len(word), lambda i: view[i] ^ (keys[0] + step * (i - at) & 255))
                        hits.add(f"XOR with a key that {name} by 1", f"{keys[0] + step * (left - at) & 255:02x}", at,
                                 at + len(word), lambda i: view[i] ^ (keys[0] + step * (i - at) & 255))


def _add_and_rotate(view: bytes, hits: _Hits) -> None:
    diff = _sub_all(view[1:], view)
    for word in MARKERS:
        for at in _find_all(diff, _sub_all(word[1:], word)):
            key = view[at] - word[0] & 255
            if key and key not in (0x20, 0xE0):                          # only upper and lower case
                hits.add(f"ADD {key}" if key < 128 else f"SUB {256 - key}", f"{key:02x}", at, at + len(word),
                         lambda i: view[i] - key & 255)
    for n in range(1, 8):
        back = bytes((b >> n | b << 8 - n) & 255 for b in range(256))
        plain = view.translate(back)
        diff = _xor_all(plain[1:], plain)
        for word in MARKERS:
            for at in _find_all(diff, _xor_all(word[1:], word)):
                key = plain[at] ^ word[0]
                hits.add(f"ROL {n}" if not key else f"XOR 0x{key:02X}, then ROL {n}", f"{key:02x}" if key else "", at,
                         at + len(word), lambda i: plain[i] ^ key)


def _rc4_stream(key: bytes, n: int) -> bytes:
    s, j, out = list(range(256)), 0, bytearray()
    for i in range(256):
        j = j + s[i] + key[i % len(key)] & 255
        s[i], s[j] = s[j], s[i]
    i = j = 0
    for _ in range(n):
        i = i + 1 & 255
        j = j + s[i] & 255
        s[i], s[j] = s[j], s[i]
        out.append(s[s[i] + s[j] & 255])
    return bytes(out)


def _rc4(view: bytes, regions: list, hits: _Hits, deadline: float) -> str | None:
    """Every readable word is tried as a key on the bytes around it."""
    tried = 0
    for start, end in regions:
        for m in _KEY_TEXT.finditer(view, start, end):
            lo, hi = max(0, m.start() - RC4_REACH), min(len(view), m.end() + RC4_REACH)
            near = view[lo:hi]
            if len(set(near[max(0, m.start() - lo - 256):m.end() - lo + 256])) < 90:
                continue                                                 # only text around: nothing encrypted here
            if tried >= RC4_KEYS or time.monotonic() > deadline:
                return f"RC4: only the first {tried} possible keys were tried"
            tried += 1
            stream = _rc4_stream(m[0], RC4_LETTERS)
            a, b = stream[0], stream[1]
            for i in range(len(near) - RC4_LETTERS):
                if near[i] ^ a in _PRINT and near[i + 1] ^ b in _PRINT and \
                        all(near[i + k] ^ stream[k] in _PRINT for k in range(2, RC4_LETTERS)):
                    at, long = lo + i, _rc4_stream(m[0], min(MAX_RUN, hi + MAX_RUN - lo - i))
                    if m.start() <= at < m.end():
                        continue
                    stop = at
                    while stop < len(view) and stop - at < len(long) and view[stop] ^ long[stop - at] in _PRINT:
                        stop += 1
                    text = bytes(view[k] ^ long[k - at] for k in range(at, stop)).decode("ascii")
                    if any(x < stop and at < y for x, y in hits.taken) or len(hits.items) >= MAX_TEXTS:
                        continue
                    hits.taken.append((at, stop))
                    hits.items.append({"offset": at, "method": "RC4", "key": m[0].hex(), "length": stop - at,
                                       "decoded": text[:MAX_SHOWN], "kinds": strings.classify(text[:strings.MAX_TEXT])})
    return None


# mov [ebp/rbp+d8], mov [esp/rsp+d8], mov [ebp+d32], mov [esp+d32] with a constant; and the 8-byte constant by a register
_STORE = re.compile(
    rb"(?P<b>\xc6(?:\x45(?P<b1>.)|\x44\x24(?P<b2>.)|\x85(?P<b3>....)|\x84\x24(?P<b4>....))(?P<bv>.))"
    rb"|(?P<w>\x66\xc7(?:\x45(?P<w1>.)|\x44\x24(?P<w2>.)|\x85(?P<w3>....)|\x84\x24(?P<w4>....))(?P<wv>..))"
    rb"|(?P<d>\xc7(?:\x45(?P<d1>.)|\x44\x24(?P<d2>.)|\x85(?P<d3>....)|\x84\x24(?P<d4>....))(?P<dv>....))"
    rb"|(?P<q>\x48[\xb8-\xbf](?P<qv>.{8}).{0,12}?\x48\x89(?:[\x45\x4d\x55\x5d\x75\x7d](?P<q1>.)"
    rb"|[\x44\x4c\x54\x5c\x74\x7c]\x24(?P<q2>.)|[\x85\x8d\x95\x9d\xb5\xbd](?P<q3>....)|[\x84\x8c\x94\x9c\xb4\xbc]\x24(?P<q4>....)"
    rb"|[\x04\x0c\x14\x1c\x34\x3c]\x24(?P<q0>)))", re.S)
_WIDE = re.compile(rb"(?:[\x20-\x7e]\0){6,}")
_NARROW = re.compile(rb"[\x20-\x7e]{6,}")


def _stack(code_parts: list, deadline: float) -> tuple:
    out, seen, complete = [], set(), True
    for offset, code in code_parts:
        groups, last_end, group = [], -1000, {}
        for m in _STORE.finditer(code):
            kind = m.lastgroup if m.lastgroup in "bwdq" else next(k for k in "bwdq" if m[k] is not None)
            place = next(((i, m[f"{kind}{i}"]) for i in ("0", "1", "2", "3", "4") if f"{kind}{i}" in m.groupdict()
                          and m[f"{kind}{i}"] is not None), None)
            base = "bp" if place[0] in "13" else "sp"
            spot = int.from_bytes(place[1], "little", signed=True)
            if m.start() - last_end > 48 or len(group) > 4096:
                groups.append(group)
                group = {"start": offset + m.start()}
            for i, c in enumerate(m[kind + "v"]):
                group[base, spot + i] = c
            last_end = m.end()
            if len(groups) % 4096 == 0 and time.monotonic() > deadline:
                complete = False
                break
        groups.append(group)
        for g in groups:
            for base in ("bp", "sp"):
                cells = sorted((k[1], v) for k, v in g.items() if k != "start" and k[0] == base)
                runs, row = [], bytearray()
                for i, (spot, value) in enumerate(cells):
                    if i and spot != cells[i - 1][0] + 1:
                        runs.append(bytes(row))
                        row = bytearray()
                    row.append(value)
                for raw in runs + [bytes(row)]:
                    wide = [w[0].decode("utf-16-le") for w in _WIDE.finditer(raw)]
                    for text in wide or [n[0].decode("ascii") for n in _NARROW.finditer(raw)]:
                        if len(set(text)) >= 4 and (g["start"], text) not in seen and len(out) < MAX_TEXTS:
                            seen.add((g["start"], text))
                            out.append({"offset": g["start"], "text": text, "kinds": strings.classify(text)})
    return out, complete


def _regions(data: bytes, parsed: dict | None) -> list:
    """Where keys and data usually stand: the sections without code; the whole file when there are none."""
    out = []
    for s in (parsed or {}).get("sections", []):
        start, size = s.get("raw_offset", s.get("offset")) or 0, s.get("raw_size", s.get("size")) or 0
        if size and not s.get("executable") and s["name"] not in (".rsrc", ".reloc", ".pdata", ".symtab", ".strtab", ".dynsym", ".dynstr"):
            out.append((start, min(start + size, MAX_SCAN)))
    return out or [(0, min(len(data), MAX_SCAN))]


def decode(data: bytes, parsed: dict | None, strings_result: dict | None = None) -> dict:
    """{"texts": [...], "stack": [...], "scanned": n, "notes": [...]}"""
    deadline = time.monotonic() + TIME_LIMIT
    view, notes = data[:MAX_SCAN], []
    hits = _Hits(view)
    if not _long_keys(view, hits, deadline):
        notes.append("longer XOR keys: the time limit was reached; not every key length was tried")
    for name, step in (("rolling XOR", _rolling), ("ADD and ROL", _add_and_rotate)):
        if time.monotonic() > deadline:
            notes.append(f"{name}: not searched, the time limit was reached")
        else:
            step(view, hits)
    said = _rc4(view, _regions(data, parsed), hits, deadline)
    notes += [said] if said else []
    stack = []
    if parsed and parsed.get("ok") and parsed.get("format") in ("pe", "elf") and obfuscation.is_x86(data) \
            and not (parsed.get("clr") or {}).get("valid"):
        stack, complete = _stack(obfuscation._code(data, parsed), deadline + 10)
        if not complete:
            notes.append("text built on the stack: the time limit was reached")
    if len(data) > len(view):
        notes.append(f"only the first {len(view) // 1048576} MiB were searched for encoded text")
    hits.items.sort(key=lambda x: x["offset"])
    return {"texts": hits.items, "stack": stack, "scanned": len(view), "notes": notes}


def indicators(res: dict) -> list:
    out = []
    for x in res["texts"] + res["stack"]:
        source = f"decoded: {x['method']}" if "method" in x else "text built on the stack"
        out += [{"type": kind, "value": v, "source": source} for kind in ("url", "ip", "domain", "email")
                for v in x["kinds"].get(kind, [])]
    return out


NOT_CHECKED = [
    "encoded text without one of the marker words (http://, cmd.exe, GetProcAddress ...); only RC4 text of 20 letters or "
    "more is found without one; a search by likeness to English is made apart",
    "RC4 keys that are not readable text, or stand more than 1,024 bytes away; AES, DES and ChaCha20 are tried apart",
    "XOR keys longer than 32 bytes (with a short marker word: longer than its length minus 6)",
    "whether the program uses the text; it was not given to the rules",
]


def findings(res: dict) -> list:
    out = []
    if res["texts"]:
        notable = any(set(x["kinds"]) & {"url", "ip", "command", "registry", "email", "domain"} for x in res["texts"])
        lines = [f"{x['method']}{', key ' + x['key'] if x['key'] else ''}, at offset {x['offset']}: {x['decoded']}"
                 for x in res["texts"][:20]]
        lines += ["More in the work file."] if len(res["texts"]) > 20 else []
        out.append({"title": f"Hidden text decoded: {len(res['texts'])} with longer keys or other encodings",
                    "detail": "\n".join(lines + [f"Note: {n}." for n in res["notes"]]
                                        + ["A hit is a pattern match and can be chance. Ordinary programs encode text too."]),
                    "severity": "low" if notable else "info", "confidence": "medium",
                    "tags": ["hidden-text", "hidden-text-key"], "not_checked": NOT_CHECKED + res["notes"]})
    if res["stack"]:
        n = len(res["stack"])
        lines = [f"code at offset {x['offset']:#x}: {x['text'][:MAX_SHOWN]}" for x in res["stack"][:30]]
        lines += ["More in the work file."] if n > 30 else []
        out.append({"title": f"Text built on the stack: {n}",
                    "detail": "\n".join(lines + ["The program writes this text letter by letter (or in small pieces) while it "
                                                 "runs, so it is not in the list of strings. Compilers do this for short "
                                                 "ordinary texts too."]),
                    "severity": "info", "confidence": "medium", "tags": ["stack-text"],
                    "not_checked": ["text that is calculated before it is written", "other processors than x86 and x86-64",
                                    "whether the code is ever used"]})
    return out
