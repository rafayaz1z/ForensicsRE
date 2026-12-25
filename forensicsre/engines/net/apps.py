"""Names inside the traffic: DNS messages, HTTP request lines and hosts, TLS server names (branch net-01).

Rules: text from packets is untrusted: it is cut, and every byte that is not plain printable ASCII is shown as \\xNN.
Passwords and cookies are never handed out: header values of Authorization and Cookie are not kept at all (only that
they were there), user:password@ in an address and the values of secret-looking parameters become [hidden].
"""
from __future__ import annotations

import re
import struct
from urllib.parse import unquote_to_bytes

HIDDEN = "[hidden]"
MAX_HEAD = 64 * 1024
MAX_PATH = 500
QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR",
          43: "DS", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 251: "IXFR", 252: "AXFR", 255: "ANY"}
RCODES = {0: "ok", 1: "format error", 2: "server failure", 3: "name does not exist", 4: "not implemented", 5: "refused"}
_SECRET = re.compile(r"pass|pwd|secret|token|session|sess\b|sid\b|auth|api_?-?key|\bkey\b|_key|credential|cookie|jwt|"
                     r"signature|\bsig\b|\bcode\b|otp|\bpin\b|private|saml|assertion|ticket", re.I)
_START = re.compile(rb"[A-Z][A-Z-]{1,19} \S|\x16\x03...\x01", re.S)
_REQUEST = re.compile(rb"([A-Z][A-Z-]{1,19}) (\S+) HTTP/1\.[0-9]$")


def text(raw: bytes, limit: int = 300) -> str:
    """Bytes from a packet as printable ASCII; everything else (and the backslash) as \\xNN."""
    out = "".join(chr(c) if 32 <= c < 127 and c != 92 else f"\\x{c:02x}" for c in raw[:limit])
    return out + (" [cut]" if len(raw) > limit else "")


def hide_path(raw: bytes, every: bool = False) -> str:
    """A request target with the values of secret-looking parameters replaced by [hidden]. every=True hides the value of
    every parameter: after missing bytes a parameter name can be damaged and no longer look like "password"."""
    m = re.match(rb"(?i)([a-z][a-z0-9+.-]*://)([^/?#]*@)?", raw)
    prefix, rest = b"", raw
    if m:
        prefix, rest = m[1] + (HIDDEN.encode() + b"@" if m[2] else b""), raw[m.end():]
    path, mark, query = rest.partition(b"?")
    return text(prefix + _hide(path, rb"([;/&])", every) + mark + _hide(query, rb"([&;?#])", every), MAX_PATH)


def _hide(raw: bytes, breaks: bytes, every: bool) -> bytes:
    parts = re.split(breaks, raw)
    for i, part in enumerate(parts):
        name, eq, value = part.partition(b"=")
        plain = unquote_to_bytes(name + b" " + value.rpartition(b"=")[0]).decode("latin-1")      # also a=token=...
        if eq and value and (every or _SECRET.search(plain) or not plain.isascii() or not plain.isprintable()):
            parts[i] = name + b"=" + HIDDEN.encode()
    return b"".join(parts)


def host_text(raw: bytes) -> str:
    """The Host value up to the first blank or control byte: when a line end is damaged, the next header (a cookie, a
    password) would otherwise become part of the name."""
    raw = re.split(rb"[\x00-\x20]", raw.strip())[0]
    return HIDDEN + "@" + text(raw.rsplit(b"@", 1)[1]) if b"@" in raw else text(raw)


# --- DNS -----------------------------------------------------------------------------------------------------------
def _name(b: bytes, at: int):
    labels, end, jumps, size = [], None, 0, 0
    while True:
        n = b[at]
        if n == 0:
            at += 1
            break
        if n & 0xC0 == 0xC0:
            to = struct.unpack_from(">H", b, at)[0] & 0x3FFF
            end = at + 2 if end is None else end
            jumps += 1
            if jumps > 64 or to >= at and jumps == 1 and to >= len(b):
                raise ValueError("name points nowhere")
            at = to
            continue
        if n & 0xC0:
            raise ValueError("unknown label kind")
        label = b[at + 1:at + 1 + n]
        size += n + 1
        if len(label) < n or size > 255:
            raise ValueError("name too long or cut off")
        labels.append(text(label).replace(".", "\\x2e"))
        at += 1 + n
    return ".".join(labels) or "(root)", at if end is None else end


def dns(b: bytes) -> dict | None:
    """One DNS message, or None when the bytes are not one. "complete" is False when a part could not be read."""
    if len(b) < 12:
        return None
    ident, flags, questions, answers = struct.unpack_from(">HHHH", b)
    out = {"id": ident, "response": bool(flags & 0x8000), "rcode": flags & 15, "opcode": flags >> 11 & 15,
           "questions": [], "answers": [], "complete": True}
    if questions > 64 or out["opcode"] > 6:
        return None
    at = 12
    try:
        for _ in range(questions):
            name, at = _name(b, at)
            qtype = struct.unpack_from(">HH", b, at)[0]
            at += 4
            out["questions"].append((name, QTYPES.get(qtype, f"type {qtype}")))
        for _ in range(min(answers, 500)):
            name, at = _name(b, at)
            rtype, _, _, size = struct.unpack_from(">HHIH", b, at)
            at += 10
            data = b[at:at + size]
            if len(data) < size:
                raise ValueError("answer is cut off")
            if rtype == 1 and size == 4:
                value = ".".join(map(str, data))
            elif rtype == 28 and size == 16:
                import ipaddress
                value = str(ipaddress.IPv6Address(data))
            elif rtype in (2, 5, 12):
                value = _name(b, at)[0]
            else:
                value = None
            at += size
            out["answers"].append((name, QTYPES.get(rtype, f"type {rtype}"), value))
    except (ValueError, IndexError, struct.error):
        if not out["questions"] and not out["answers"]:
            return None
        out["complete"] = False
    return out


# --- TLS -----------------------------------------------------------------------------------------------------------
def client_hello(b: bytes) -> dict | None:
    """Server name and offered protocols of a ClientHello handshake body, or None when it does not fit."""
    try:
        version = struct.unpack_from(">H", b)[0]
        at = 34
        at += 1 + b[at]
        at += 2 + struct.unpack_from(">H", b, at)[0]
        at += 1 + b[at]
        out = {"name": None, "alpn": [], "ech": False, "version": version}
        if at > len(b):
            return None
        if at + 2 > len(b):
            return out                                   # no extensions
        end = at + 2 + struct.unpack_from(">H", b, at)[0]
        at += 2
        if end > len(b):
            return None
        while at + 4 <= end:
            kind, size = struct.unpack_from(">HH", b, at)
            body = b[at + 4:at + 4 + size]
            if len(body) < size:
                return None
            if kind == 0 and size >= 5 and body[2] == 0:
                n = struct.unpack_from(">H", body, 3)[0]
                if len(body) >= 5 + n:
                    out["name"] = text(body[5:5 + n], 255)
            elif kind == 16 and size > 2:
                i = 2
                while i < size:
                    out["alpn"].append(text(body[i + 1:i + 1 + body[i]], 40))
                    i += 1 + body[i]
            elif kind == 43 and size > 2:
                offered = [struct.unpack_from(">H", body, i)[0] for i in range(1, size - 1, 2)]
                out["version"] = max([v for v in offered if v >> 8 == 3] or [version])
            elif kind == 0xFE0D:
                out["ech"] = True
            at += 4 + size
        return out
    except (IndexError, struct.error):
        return None


# --- one direction of a TCP connection ----------------------------------------------------------------------------
class Names:
    """Reads the bytes of one direction in order and reports what it finds through `emit(kind, facts)`.
    States: detect, seek (bytes were lost: wait for a piece that starts a request or a TLS hello), head (HTTP headers),
    skip (HTTP body), chunk, chunkskip, trailer, tls, dns, dead."""
    __slots__ = ("emit", "state", "buf", "left", "http", "hello", "dns_port", "lost")

    def __init__(self, emit, dns_port=False):
        self.emit, self.dns_port, self.lost = emit, dns_port, False
        self.state, self.buf, self.left, self.http, self.hello = "dns" if dns_port else "detect", b"", 0, False, b""

    def gap(self, size=0):
        """Bytes are missing (size when known): what was being read is lost; look for the next start. A hole inside a
        body of known length changes nothing: the end of the body is still known."""
        if self.state in ("skip", "chunkskip") and 0 < size <= self.left:
            self.left -= size
            if not self.left:
                self.state = "detect" if self.state == "skip" else "chunk"
            return
        if self.state == "head":
            self._request(False)
        elif self.state == "tls":
            self.emit("tls_incomplete", {})
        self.buf = self.hello = b""
        if self.state not in ("dead", "tls") or self.http:
            self.state, self.lost = "seek", True
        else:
            self.state = "dead"

    def finish(self):
        if self.state == "head":
            self._request(False)
        elif self.state == "tls":
            self.emit("tls_incomplete", {})
        self.state = "dead"

    def feed(self, data: bytes):
        if self.state == "dead":
            return
        if self.state == "skip" and self.left >= len(data) and not self.buf:
            self.left -= len(data)
            return
        if self.state == "seek":
            if self.dns_port:                            # a piece that is exactly one message with its length
                if len(data) < 14 or int.from_bytes(data[:2], "big") != len(data) - 2:
                    return
                self.state = "dns"
            elif not _START.match(data):
                return
            else:
                self.state = "detect"
        self.buf += data
        while self.buf and self.state != "dead" and getattr(self, "_" + self.state)():
            pass
        if self.state == "dead":
            self.buf = self.hello = b""
            self.lost = self.lost or self.http             # HTTP that stopped making sense: wait for the next request
            self.state = "seek" if self.lost else "dead"

    def _detect(self):
        b = self.buf
        if b[0] == 0x16:
            if len(b) < 3:
                return False
            self.state = "tls" if b[1] == 3 else "dead"
            return True
        if self.http and b[:1] in b"\r\n":               # empty line between requests
            self.buf = b.lstrip(b"\r\n")
            return bool(self.buf)
        end = b.find(b"\n")
        first = b if end < 0 else b[:end].rstrip(b"\r")
        word = first.split(b" ", 1)[0]
        if len(word) > 20 or not re.fullmatch(rb"[A-Z][A-Z-]*", word):
            self.state = "dead"
        elif end < 0:
            if len(b) > MAX_HEAD:
                self.state = "dead"
            return False
        else:
            self.state = "head" if _REQUEST.match(first) else "dead"
        return True

    def _head(self):
        m = re.search(rb"\r?\n\r?\n", self.buf)
        if not m:
            if len(self.buf) > MAX_HEAD:
                self._request(False)
                self.state = "dead"
            return False
        rest = self.buf[m.end():]
        self.buf = self.buf[:m.start()]
        self._request(True)
        self.buf = rest
        return True

    def _request(self, complete):
        lines = [ln.rstrip(b"\r") for ln in self.buf.split(b"\n")]
        m = _REQUEST.match(lines[0])
        if not m:
            return
        self.http = True
        if not complete:
            lines = lines[:-1] if len(lines) > 1 else lines        # the last line may be cut off
        head: dict = {}
        for ln in lines[1:]:
            k, colon, v = ln.partition(b":")
            if colon:
                head.setdefault(k.strip().lower(), v.strip())
        auth = head.get(b"authorization") or head.get(b"proxy-authorization")
        scheme = auth.split(b" ", 1)[0] if auth else b""
        known = {b"basic": "Basic", b"bearer": "Bearer", b"digest": "Digest", b"ntlm": "NTLM",
                 b"negotiate": "Negotiate"}
        path = hide_path(m[2], self.lost)
        self.emit("http", {"method": m[1].decode(), "host": host_text(head[b"host"]) if b"host" in head else None,
                           "path": path, "authorization": known.get(scheme.lower(), "other") if auth else None,
                           "cookie": b"cookie" in head, "secret_in_address": HIDDEN in path, "complete": complete, "after_loss": self.lost})
        length = head.get(b"content-length", b"0")
        if m[1] == b"CONNECT" or b"upgrade" in head:
            self.state, self.http = "detect", False                 # a tunnel: TLS or HTTP can start inside
        elif head.get(b"transfer-encoding", b"").lower().endswith(b"chunked"):
            self.state = "chunk"
        elif re.fullmatch(rb"\d{1,15}", length):
            self.left = int(length)
            self.state = "skip" if self.left else "detect"
        else:
            self.state = "dead"

    def _skip(self):
        n = min(self.left, len(self.buf))
        self.buf, self.left = self.buf[n:], self.left - n
        if not self.left:
            self.state = "detect"
        return not self.left

    def _chunk(self):
        end = self.buf.find(b"\n")
        if end < 0:
            if len(self.buf) > 4096:
                self.state = "dead"
            return False
        line = self.buf[:end].split(b";")[0].strip()
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,12}", line):
            self.state = "dead"
            return True
        size = int(line, 16)
        if size == 0:
            self.state = "trailer"
            self.buf = self.buf[end + 1:]
            return True
        need = end + 1 + size + 2
        if len(self.buf) >= need:
            self.buf = self.buf[need:]
            return True
        self.left, self.buf, self.state = need - len(self.buf), b"", "chunkskip"
        return False

    def _chunkskip(self):
        n = min(self.left, len(self.buf))
        self.buf, self.left = self.buf[n:], self.left - n
        if not self.left:
            self.state = "chunk"
        return not self.left

    def _trailer(self):
        end = self.buf.find(b"\n")
        if end < 0:
            if len(self.buf) > MAX_HEAD:
                self.state = "dead"
            return False
        if not self.buf[:end].strip():
            self.state = "detect"
        self.buf = self.buf[end + 1:]
        return True

    def _tls(self):
        if len(self.buf) < 5:
            return False
        kind, major, _, size = struct.unpack_from(">BBBH", self.buf)
        if kind != 0x16 or major != 3 or not 0 < size <= 16640:
            self.state = "dead"
            return True
        if len(self.buf) < 5 + size:
            return False
        self.hello += self.buf[5:5 + size]
        self.buf = self.buf[5 + size:]
        if self.hello[0] != 1:
            self.state = "dead"                          # the server's side, or not the start
            return True
        if len(self.hello) >= 4:
            need = 4 + int.from_bytes(self.hello[1:4], "big")
            if need > MAX_HEAD:
                self.state = "dead"
            elif len(self.hello) >= need:
                facts = client_hello(self.hello[4:need])
                self.emit("tls" if facts else "tls_incomplete", facts or {})
                self.state = "dead"
        return True

    def _dns(self):
        if len(self.buf) < 2:
            return False
        size = struct.unpack_from(">H", self.buf)[0]
        if size < 12:
            self.state = "dead"
            return True
        if len(self.buf) < 2 + size:
            return False
        self.emit("dns", {"message": self.buf[2:2 + size]})
        self.buf = self.buf[2 + size:]
        return True
