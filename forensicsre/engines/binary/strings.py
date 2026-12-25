"""Find readable text inside any file, and say what kind of text it is.

Analogy: flipping through a book written in a foreign alphabet and
writing down every word you CAN read, with its page number (offset).

Two encodings:
  ascii     - one byte per letter ("abc")
  utf-16le  - two bytes per letter, used a lot by Windows ("a\\0b\\0c\\0")

The classifier is a set of patterns. It is a helpful guess, not proof:
"1.0.0.0" looks like an IP address but may be a version number.
"""
from __future__ import annotations

import base64
import binascii
import itertools
import re

DEFAULT_MIN_LEN = 4
DEFAULT_MAX_STRINGS = 20_000          # cap on how many strings we return
DEFAULT_MAX_SCAN = 512 * 1024 * 1024  # only scan the first 512 MiB (size guard)
MAX_LATE = 2000                       # strings with an address kept from behind the cap (G9)
_LATE = [b"://", b"HKEY_", b"powershell", b"PowerShell", b"cmd.exe"]
MAX_TEXT = 1024                       # longer strings are shortened in the output

_PRINTABLE = rb"[\x20-\x7e\t]"

# Top-level domains we accept for "domain" matches. A short allow-list keeps
# file names such as "kernel32.dll" from being called domains. Endings that are
# also common file extensions (sh, py, pl, rs...) are left out on purpose.
_TLDS = frozenset("""
com net org info biz io co me us uk de fr nl eu ru su cn jp kr in br ir kp
top xyz site online club live app dev cloud tech pw cc ws tk ml ga cf gq
onion gov edu mil int name pro mobi asia shop store link click space
""".split())

_RE_URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>]{3,}", re.IGNORECASE)
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b")
_RE_IP = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
_RE_DOMAIN = re.compile(
    r"(?<![A-Za-z0-9.@-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,24}))(?![A-Za-z0-9-])"
)
_RE_WIN_PATH = re.compile(
    r"(?:\b[A-Za-z]:\\|\\\\[A-Za-z0-9._$-]+\\|%[A-Za-z_]+%\\)[^\s\"<>|*?]*"
)
_RE_UNIX_PATH = re.compile(
    r"(?<![A-Za-z0-9_.])/(?:etc|usr|bin|sbin|tmp|var|home|root|dev|proc|lib|lib64|opt|boot|sys|run)"
    r"(?:/[^\s\"'<>]*)?(?![A-Za-z0-9])"
)
_RE_REGISTRY = re.compile(
    r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)\b(?:\\[^\s\"<>]*)?"
    r"|\b(?:SOFTWARE\\(?:Microsoft|Wow6432Node|Classes|Policies)|SYSTEM\\CurrentControlSet)\\[^\s\"<>]*",
    re.IGNORECASE,
)
_RE_COMMAND = re.compile(
    r"\bcmd(?:\.exe)?\s+/[ck]\b|\bpowershell(?:\.exe)?\b|\bpwsh\b|\bvssadmin\b|\bwbadmin\b"
    r"|\bbcdedit\b|\bwmic\b|\bschtasks\b|\bnet\s+(?:user|localgroup|stop|start|use)\b"
    r"|\breg\s+(?:add|delete|query)\b|\brundll32\b|\bregsvr32\b|\bmshta\b|\bcertutil\b"
    r"|\bbitsadmin\b|\b[cw]script\b|\bsc\s+(?:create|config|stop|delete)\b|\btaskkill\b"
    r"|\bicacls\b|\battrib\s+\+[hs]\b|\b(?:ba)?sh\s+-c\b|/bin/(?:ba)?sh\b|\bcurl\s+-|\bwget\s+"
    r"|\bchmod\s+[+0-7]|\bcrontab\b|\bnohup\b|\biptables\b|\bbase64\s+-d\b",
    re.IGNORECASE,
)
_RE_BASE64 = re.compile(r"^[A-Za-z0-9+/]{20,}={0,2}$")

KINDS = ("url", "email", "ip", "domain", "path", "registry", "command", "base64")


def _ip_ok(groups) -> bool:
    for g in groups:
        if len(g) > 1 and g[0] == "0":   # leading zero: "01.2.3.4" is not normal
            return False
        if int(g) > 255:
            return False
    return True


def _looks_base64(text: str) -> bool:
    t = text.strip()
    if len(t) < 24 or len(t) % 4 or not _RE_BASE64.match(t):
        return False
    # Real base64 blobs mix upper case, lower case and digits.
    if not (any(c.isupper() for c in t) and any(c.islower() for c in t) and any(c.isdigit() for c in t)):
        return False
    try:
        base64.b64decode(t, validate=True)
    except (binascii.Error, ValueError):
        return False
    return True


def classify(text: str) -> dict:
    """Return {kind: [matched values]} for one string. Empty dict = nothing recognised."""
    out: dict[str, list[str]] = {}

    def add(kind, value):
        values = out.setdefault(kind, [])
        if value not in values:
            values.append(value)

    for m in _RE_URL.finditer(text):
        add("url", m.group(0).rstrip(".,;)"))
    for m in _RE_EMAIL.finditer(text):
        add("email", m.group(0))
    for m in _RE_IP.finditer(text):
        # 'version="6.0.0.0"' or 'FileVersion 10.0.0.1' is a version number, not an address.
        if _ip_ok(m.groups()) and "version" not in text[max(0, m.start() - 16):m.start()].lower():
            add("ip", m.group(0))
    for m in _RE_DOMAIN.finditer(text):
        name, tld = m.group(1), m.group(2)
        # Lower-case TLD only: this skips .NET names such as "System.Net" or "System.IO".
        if tld in _TLDS and tld == tld.lower():
            add("domain", name.lower())
    for rx in (_RE_WIN_PATH, _RE_UNIX_PATH):
        for m in rx.finditer(text):
            add("path", m.group(0))
    for m in _RE_REGISTRY.finditer(text):
        add("registry", m.group(0))
    for m in _RE_COMMAND.finditer(text):
        add("command", m.group(0).strip())
    if _looks_base64(text):
        add("base64", text.strip()[:80])
    return out


_CLASS = bytes(1 if 0x20 <= b <= 0x7E or b == 9 else 0 if b == 0 else 2 for b in range(256))  # 1: printable (as _PRINTABLE), 0: zero byte
PIECE = 64 << 20


def _runs(pattern: re.Pattern, data: bytes, encoding: str, cap: int, min_len: int, skip=None):
    """rx-24: the same list as _scan, faster. Each byte is mapped to its class (bytes.translate, piece by piece), the shortest run that
    every match must begin with is looked for with bytes.find, and from the start of its run the same pattern takes the match.
    A match begins with that shortest run at its own start, and the run is followed back as far as it goes (not before the end of
    the last match), so the first match found is the leftmost one, as with finditer."""
    width = 1 if encoding == "ascii" else 2
    anchor = (b"\x01" if width == 1 else b"\x01\x00") * min_len
    found, n = [], len(data)
    for lo, hi in ([(0, n)] if not skip else [(0, min(skip[0], n)), (skip[1], n)]):
        cursor, piece_at = lo, lo
        while piece_at < hi:
            end = min(hi, piece_at + PIECE)
            classes = data[piece_at:min(hi, end + len(anchor) - 1)].translate(_CLASS)
            at = classes.find(anchor, max(0, cursor - piece_at))
            while at >= 0 and piece_at + at < end:
                start = piece_at + at
                while start - width >= cursor and _CLASS[data[start - width]] == 1 and (width == 1 or data[start - 1] == 0):
                    start -= width
                m = pattern.match(data, start, hi)
                if m is None:
                    raise ValueError("the fast string search lost its place")      # cannot happen: the shortest run itself fits
                if len(found) >= cap:
                    return found, True
                raw = m.group(0)
                text = raw.decode("ascii") if encoding == "ascii" else raw.decode("utf-16-le")
                found.append({"offset": m.start(), "encoding": encoding, "length": len(text), "text": text})
                cursor = m.end()
                at = classes.find(anchor, max(at + 1, cursor - piece_at))
            piece_at = end
    return found, False


def _scan(pattern: re.Pattern, data: bytes, encoding: str, cap: int, skip=None):
    """The plain way with the regex engine (kept as the answer key for _runs in the tests)."""
    found, hit_cap = [], False
    for m in pattern.finditer(data) if not skip else itertools.chain(pattern.finditer(data, 0, skip[0]), pattern.finditer(data, skip[1])):
        if len(found) >= cap:
            hit_cap = True
            break
        raw = m.group(0)
        text = raw.decode("ascii") if encoding == "ascii" else raw.decode("utf-16-le")
        found.append({"offset": m.start(), "encoding": encoding, "length": len(text), "text": text})
    return found, hit_cap


def _late(view: bytes, items: list, min_len: int, skip=None) -> list:
    """The list is full, but the file goes on: find strings with addresses, registry keys and commands in the rest."""
    def seek(word: bytes, start: int) -> int:
        if skip and start < skip[0] and (at := view.find(word, start, skip[0])) >= 0:
            return at
        return view.find(word, max(start, skip[1]) if skip else start)
    after = {"ascii": 0, "utf-16le": 0}
    for s in items:
        after[s["encoding"]] = s["offset"] + s["length"] * (1 if s["encoding"] == "ascii" else 2)
    out, seen = [], set()
    for encoding, width in (("ascii", 1), ("utf-16le", 2)):
        rx = re.compile((_PRINTABLE if width == 1 else b"(?:" + _PRINTABLE + b"\x00)") + b"{%d,}" % min_len)
        one = re.compile(_PRINTABLE)
        for word in _LATE:
            word = word if width == 1 else b"".join(bytes([c, 0]) for c in word)
            at = seek(word, after[encoding])
            while at >= 0 and len(out) < MAX_LATE:
                start = at
                while start - width >= after[encoding] and at - start < MAX_TEXT and one.match(view, start - width) and \
                        (width == 1 or view[start - 1] == 0):
                    start -= width
                m = rx.match(view, start, start + 4 * MAX_TEXT * width)
                if m and (encoding, start) not in seen:
                    seen.add((encoding, start))
                    text = m.group(0).decode("ascii" if width == 1 else "utf-16-le")
                    if classify(text[:MAX_TEXT]):
                        out.append({"offset": start, "encoding": encoding, "length": len(text), "text": text})
                at = seek(word, max(at + len(word), m.end() if m else 0))
    return sorted(out, key=lambda s: (s["offset"], s["encoding"]))


def extract(data: bytes, min_len: int = DEFAULT_MIN_LEN, max_strings: int = DEFAULT_MAX_STRINGS,
            max_scan: int = DEFAULT_MAX_SCAN, classify_strings: bool = True, skip: tuple | None = None) -> dict:
    """Extract ASCII and UTF-16LE strings with their byte offsets.

    skip: (from, to): a part in the middle of a very large file that is not searched.

    Returns:
      strings        list of {offset, encoding, length, text, kinds}, sorted by offset.
                     "text" is cut to MAX_TEXT characters; "length" is the real length.
      truncated      True if the size guard or the string cap stopped us early.
      scanned_bytes  how many bytes were actually searched.
      counts         how many strings of each kind were found.
    """
    if min_len < 1 or max_strings < 1 or max_scan < 0:
        raise ValueError("min_len and max_strings must be at least 1, max_scan at least 0")
    view = data[:max_scan] if len(data) > max_scan else data
    truncated = len(data) > len(view)

    ascii_rx = re.compile(_PRINTABLE + b"{%d,}" % min_len)
    utf16_rx = re.compile(b"(?:" + _PRINTABLE + b"\x00){%d,}" % min_len)
    a, cap_a = _runs(ascii_rx, view, "ascii", max_strings, min_len, skip)
    u, cap_u = _runs(utf16_rx, view, "utf-16le", max_strings, min_len, skip)
    items = sorted(a + u, key=lambda s: (s["offset"], s["encoding"]))
    if skip or cap_a or cap_u or len(items) > max_strings:
        truncated = True
    items = items[:max_strings]
    if (cap_a or cap_u) and classify_strings:
        items += _late(view, items, min_len, skip)

    counts = {k: 0 for k in KINDS}
    for s in items:
        # Shorten first, so the classifier never runs on a huge string (time guard).
        if len(s["text"]) > MAX_TEXT:
            s["text"] = s["text"][:MAX_TEXT]
        s["kinds"] = classify(s["text"]) if classify_strings else {}
        for k in s["kinds"]:
            counts[k] += 1
    return {"strings": items, "truncated": truncated, "scanned_bytes": len(view) - (skip[1] - skip[0] if skip else 0), "counts": counts}


def indicators(strings: list) -> dict:
    """Collect unique values per kind from extract()["strings"], for later threat-intel lookups."""
    out = {k: set() for k in KINDS}
    for s in strings:
        for kind, values in s.get("kinds", {}).items():
            out.setdefault(kind, set()).update(values)
    return {k: sorted(v) for k, v in out.items()}
