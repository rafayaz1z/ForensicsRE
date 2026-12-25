"""The host keys of an SSH server and the groups it gives out (vx-08, gap G58): kind, length, fingerprint. No login, no name, no password.

Analogy: a shop shows its licence when you ask to come in. We ask, read the licence, and go away again. The server shows its key in the first answer of
the key exchange; for that one public number has to be sent, as every client does. The exchange is never finished, so no encrypted connection exists.
One connection per kind of key, one after another: some servers shut out an address that comes too often (OpenSSH 9.8 and later).
That a key is really the right one cannot be seen here: whoever sits between us and the server could show another one.
"""
from __future__ import annotations

from . import weakkeys

import base64
import hashlib
import os
import re
import socket
import struct
import time
from datetime import datetime, timedelta

from .sshlists import HELLO, LISTS, MAX_PACKET, parse

MOST = 10                                                                    # connections for one server
NIST = ("nistp256", "nistp384", "nistp521")
G256 = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
G384 = ("04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")
G521 = ("0400c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66"
        "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650")


def _string(data: bytes, at: int) -> tuple:
    size = struct.unpack_from(">I", data, at)[0]
    if at + 4 + size > len(data):
        raise ValueError("the answer is cut short")
    return data[at + 4:at + 4 + size], at + 4 + size


def _number() -> bytes:
    """A public number for the old (Diffie-Hellman) ways: 512 random bits are inside every group and have the wanted form."""
    raw = bytes([os.urandom(1)[0] & 0x3F | 0x40]) + os.urandom(63)
    return struct.pack(">I", 64) + raw


def _offer(kind: str) -> bytes | None:
    """The message with our public number for this way of exchanging keys; None when we do not know the way."""
    point = {"ecdh-sha2-nistp256": G256, "ecdh-sha2-nistp384": G384, "ecdh-sha2-nistp521": G521}.get(kind)
    if point:
        raw = bytes.fromhex(point)
    elif kind.startswith("curve25519-sha256"):
        raw = b"\x09" + bytes(31)
    elif kind == "mlkem768x25519-sha256":
        raw = bytes(1184) + b"\x09" + bytes(31)                              # an all-zero key is a valid one; nobody will use the result
    elif kind.startswith("sntrup761x25519-sha512"):
        raw = bytes(1158) + b"\x09" + bytes(31)
    elif re.fullmatch(r"diffie-hellman-group\d+-sha\d+", kind):
        return b"\x1e" + _number()
    else:
        return None
    return b"\x1e" + struct.pack(">I", len(raw)) + raw


class Talk:
    """One connection: line, lists, packets without encryption."""

    def __init__(self, address: str, port: int, seconds: float):
        self.end, self.data, self.banner = time.monotonic() + 3 * seconds, b"", ""
        self.link = socket.create_connection((address, port), seconds)
        self.link.settimeout(seconds)
        try:
            self.link.sendall(HELLO)
            while not self.banner:
                line = self._until(lambda d: d.index(b"\n") + 1 if b"\n" in d[:8192] else None)
                self.banner = line.rstrip(b"\r\n").decode("latin-1")[:255] if line.startswith(b"SSH-") else ""
            self.lists = parse(self.packet())
        except BaseException:
            self.link.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.link.close()

    def _until(self, size_of) -> bytes:
        while (size := size_of(self.data)) is None or len(self.data) < size:
            more = self.link.recv(1 << 15) if time.monotonic() < self.end and len(self.data) < 2 * MAX_PACKET else b""
            if not more:
                raise ValueError("the server ended the talk")
            self.data += more
        out, self.data = self.data[:size], self.data[size:]
        return out

    def packet(self) -> bytes:
        for _ in range(20):
            raw = self._until(lambda d: 4 + struct.unpack_from(">I", d)[0] if len(d) >= 4 else None)
            size, padding = struct.unpack_from(">IB", raw)
            if not 2 <= size <= MAX_PACKET or padding >= size:
                raise ValueError("a packet has an impossible size")
            body = raw[5:4 + size - padding]
            if body[:1] == b"\1":
                raise ValueError("the server hung up: " + re.sub(r"[^ -~]", " ", _string(body, 5)[0].decode("latin-1"))[:120])
            if body[0] not in (2, 4, 7):                                      # ignore, debug, extra information
                return body
        raise ValueError("the server only sends filling")

    def send(self, body: bytes) -> None:
        padding = 8 - (len(body) + 5) % 8
        padding += 8 if padding < 4 else 0
        self.link.sendall(struct.pack(">IB", len(body) + padding + 1, padding) + body + bytes(padding))

    def choose(self, exchange: str, key: str) -> None:
        """Our lists: one way of exchanging, one kind of key, for everything else what the server named itself."""
        mine = [exchange, key] + [",".join(self.lists[n]) for n in LISTS[2:8]] + ["", ""]
        self.send(b"\x14" + os.urandom(16) + b"".join(struct.pack(">I", len(x)) + x.encode("ascii", "replace") for x in mine) + bytes(5))


def describe(blob: bytes, certificate: bool = True) -> dict:
    """{"type", "bits", "fingerprint", ...} of a public key as it goes over the wire (RFC 4253 section 6.6, OpenSSH's PROTOCOL.certkeys)."""
    name, at = _string(blob, 0)
    name = name.decode("ascii", "backslashreplace")
    plain = re.sub(r"-cert-v0[01]@openssh\.com$", "", name)
    out = {"type": name, "bits": None, "fingerprint": "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")}
    if plain != name and not certificate:
        raise ValueError("a certificate signed by a certificate")             # not allowed, and a trap for readers
    if plain != name:
        _, at = _string(blob, at)                                           # a random value
    if plain == "ssh-rsa":
        power, at = _string(blob, at)
        number, at = _string(blob, at)
        out.update(bits=int.from_bytes(number, "big").bit_length(), exponent=int.from_bytes(power, "big"))
    elif plain == "ssh-dss":
        for i in range(4):
            number, at = _string(blob, at)
            out["bits"] = int.from_bytes(number, "big").bit_length() if i == 0 else out["bits"]
    elif re.fullmatch(r"(?:sk-)?ecdsa-sha2-nistp\d+(?:@openssh\.com)?", plain):
        curve, at = _string(blob, at)
        _, at = _string(blob, at)
        out.update(curve=curve.decode("ascii", "replace"), bits=int(re.search(r"\d+$", curve.decode("ascii", "replace"))[0]))
        if plain.startswith("sk-"):
            _, at = _string(blob, at)
    elif re.fullmatch(r"(?:sk-)?ssh-ed(?:25519|448)(?:@openssh\.com)?", plain):
        point, at = _string(blob, at)
        out["bits"] = {32: 256, 57: 456}.get(len(point))
        if plain.startswith("sk-"):
            _, at = _string(blob, at)
    else:
        return out
    if plain != name:
        at += 8
        kind = struct.unpack_from(">I", blob, at)[0]
        label, at = _string(blob, at + 4)
        _, at = _string(blob, at)
        begin, end = struct.unpack_from(">2Q", blob, at)
        at += 16
        for _ in range(3):
            _, at = _string(blob, at)
        signer, at = _string(blob, at)
        day = lambda n: "always" if n in (0, 2 ** 64 - 1) else (datetime(1970, 1, 1) + timedelta(seconds=min(n, 253402300799))).strftime("%Y-%m-%d")  # noqa: E731
        out["certificate"] = {"for": {1: "a user", 2: "a host"}.get(kind, f"kind {kind}"), "name": re.sub(r"[^ -~]", " ", label.decode("latin-1"))[:100], "from": day(begin), "to": day(end), "signer": describe(signer, False)}
    return out


def wanted(algorithms: list) -> list:
    """One name for each key: the three names of RSA signatures all show the same key."""
    out, seen = [], set()
    for name in algorithms:
        key = re.sub(r"^(?:rsa-sha2-(?:256|512)|ssh-rsa)", "ssh-rsa", name)
        if key not in seen and re.match(r"(?:sk-)?(?:ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp)", key):
            seen.add(key)
            out.append(name)
    return out


def _way(exchanges: list) -> str | None:
    order = [r"curve25519-.*", r"ecdh-.*", r"diffie-hellman-group(?:14|15|16|17|18)-.*", r"diffie-hellman-group1-.*", r"mlkem.*", r"sntrup.*"]
    return next((n for rule in order for n in exchanges if re.fullmatch(rule, n) and _offer(n)), None) or next((n for n in exchanges if n.startswith("diffie-hellman-group-exchange-")), None)


def key(address: str, port: int, name: str, seconds: float) -> dict:
    with Talk(address, port, seconds) as talk:
        way = _way(talk.lists["kexalgorithms"])
        if way is None:
            raise ValueError("no way of exchanging keys that we know")
        talk.choose(way, name)
        reply = 31
        if way.startswith("diffie-hellman-group-exchange-"):
            talk.send(b"\x22" + struct.pack(">3I", 1024, 2048, 8192))
            if talk.packet()[0] != 31:
                raise ValueError("no group came back")
            talk.send(b"\x20" + _number())
            reply = 33
        else:
            talk.send(_offer(way))
        body = talk.packet()
        if body[0] != reply:
            raise ValueError(f"message {body[0]} came instead of the key")
        blob = _string(body, 1)[0]
        return {"asked": name, **describe(blob), "debian_2008": weakkeys.judge(blob)["state"]}       # vx-15


def smallest_group(address: str, port: int, way: str, sizes: tuple, seconds: float) -> dict:
    """What does the server give for exactly this size? Some give more than asked, some refuse."""
    out = {"way": way, "asked": [], "bits": None}
    for size in sizes:
        out["asked"].append(size)
        try:
            with Talk(address, port, seconds) as talk:
                if way not in talk.lists["kexalgorithms"]:
                    return out
                talk.choose(way, talk.lists["hostkeyalgorithms"][0])
                talk.send(b"\x22" + struct.pack(">3I", size, size, size))
                body = talk.packet()
                if body[0] == 31:
                    return {**out, "bits": int.from_bytes(_string(body, 1)[0], "big").bit_length()}
        except (ValueError, struct.error, ConnectionError):
            continue                                                         # it refuses this size
    return out


def read(address: str, port: int, lists: dict, seconds: float = 3.0, pause: float = 0.2) -> dict:
    """{"keys": [...], "groups": {...} or None, "problems": [...]} for the lists that the server named."""
    out, used = {"keys": [], "groups": None, "problems": []}, 0
    names = wanted(lists["hostkeyalgorithms"])
    for name in names[:MOST - 3]:
        time.sleep(pause)
        used += 1
        try:
            out["keys"].append(key(address, port, name, seconds))
        except (ValueError, OSError, struct.error) as exc:
            out["problems"].append(f"{name}: {exc or type(exc).__name__}")
            if isinstance(exc, (ConnectionRefusedError, TimeoutError)) or "Not allowed" in str(exc):
                out["problems"].append("the server stopped answering us; the rest was not asked")
                return out
    if len(names) > MOST - 3:
        out["problems"].append(f"{len(names) - MOST + 3} more kinds of keys were not asked")
    way = next((n for n in lists["kexalgorithms"] if n.startswith("diffie-hellman-group-exchange-")), None)
    if way:
        time.sleep(pause)
        out["groups"] = smallest_group(address, port, way, (1024, 2048), seconds)
    return out


def short(key_: dict) -> bool | None:
    """Under 112 bits of strength (NIST SP 800-57 part 1): RSA and DSA below 2,048 bits."""
    return None if key_["bits"] is None else key_["bits"] < 2048 if re.match(r"ssh-(?:rsa|dss)", key_["type"]) else False


def text(key_: dict) -> str:
    more = key_.get("certificate")
    return f"{key_['type']}, {key_['bits'] or 'unknown number of'} bits, {key_['fingerprint']}" + (f"; certificate for {more['for']} \"{more['name']}\", {more['from']} to {more['to']}, signed by {more['signer']['type']} {more['signer']['fingerprint']}" if more else "")
