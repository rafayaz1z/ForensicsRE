"""SNMP with a name or a user (va-20, gap G58): version 1 and 2c with a community name, version 3 with a user (noAuth, SHA or MD5). Only reads (GET), never SET.

Analogy: the same door bell as before, but now with a visiting card from a short list of cards that are printed at the factory.
Encrypted version 3 (authPriv, vx-11): DES (RFC 3414) and AES-128, -192, -256 (RFC 3826; longer keys made as net-snmp makes them,
draft-blumenthal-aes-usm); vx-17: 3DES-EDE and the Cisco forms AES-192-C and -256-C (longer keys after draft-reeder-snmpv3-usm-3desede); with our own
ciphers from forensicsre/engines/ciphers.py, used only to talk to a service the examiner may question; they protect no secret of ours.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct

from ..ciphers import AES, DES, cbc_decrypt, cbc_encrypt, cfb_decrypt, cfb_encrypt, xor
from .services import MAX_ANSWER, _ber

SYSTEM = {"description": (1, 3, 6, 1, 2, 1, 1, 1, 0), "object": (1, 3, 6, 1, 2, 1, 1, 2, 0), "uptime": (1, 3, 6, 1, 2, 1, 1, 3, 0), "contact": (1, 3, 6, 1, 2, 1, 1, 4, 0), "name": (1, 3, 6, 1, 2, 1, 1, 5, 0), "place": (1, 3, 6, 1, 2, 1, 1, 6, 0)}
AUTH = {"MD5": ("md5", 12), "SHA": ("sha1", 12), "SHA-256": ("sha256", 24), "SHA-512": ("sha512", 48)}
REPORTS = {1: "security level not accepted", 2: "not in the time window", 3: "unknown user", 4: "unknown engine", 5: "wrong password", 6: "cannot be decrypted"}


def _tlv(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    size = len(body)
    raw = bytes([size]) if size < 128 else bytes([0x80 | (size.bit_length() + 7) // 8]) + size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag]) + raw + body


def _int(value: int) -> bytes:
    return _tlv(2, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def _oid(numbers: tuple) -> bytes:
    out = bytes([numbers[0] * 40 + numbers[1]])
    for n in numbers[2:]:
        part = [n & 127]
        while n := n >> 7:
            part.append(n & 127 | 128)
        out += bytes(reversed(part))
    return _tlv(6, out)


def _oid_text(raw: bytes) -> str:
    out, n = [raw[0] // 40, raw[0] % 40], 0
    for b in raw[1:]:
        n = n << 7 | b & 127
        if not b & 128:
            out.append(n)
            n = 0
    return ".".join(map(str, out))


def _pdu(number: int, oids: list) -> bytes:
    return _tlv(0xA0, _int(number), _int(0), _int(0), _tlv(0x30, *(_tlv(0x30, _oid(o), b"\5\0") for o in oids)))


def _items(data: bytes) -> list:
    out, at = [], 0
    while at < len(data):
        tag = data[at]
        value, at = _ber(data, at)
        out.append((tag, value))
    return out


def _values(pdu: bytes) -> dict:
    """{oid text: value} of a response"""
    rows = {}
    parts = _items(pdu)
    if int.from_bytes(parts[1][1], "big") not in (0, 2):                 # 2: version 1 says "no such name" for the whole question
        raise ValueError(f"the answer names error {int.from_bytes(parts[1][1], 'big')}")
    for _, pair in _items(parts[3][1]):
        (_, name), (tag, value) = _items(pair)[:2]
        if tag == 4:
            rows[_oid_text(name)] = value.decode("utf-8", "replace")
        elif tag == 6:
            rows[_oid_text(name)] = _oid_text(value)
        elif tag in (2, 0x41, 0x42, 0x43):
            rows[_oid_text(name)] = int.from_bytes(value, "big")
    return rows


def _send(address: str, port: int, question: bytes, seconds: float) -> bytes | None:
    with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM) as link:
        link.settimeout(seconds)
        link.connect((address, port))
        link.send(question)
        try:
            return link.recv(MAX_ANSWER)
        except TimeoutError:
            return None


def named(rows: dict) -> dict:
    return {k: rows[t] for k, o in SYSTEM.items() if (t := ".".join(map(str, o))) in rows}


def community(address: str, port: int, name: str, version: int, seconds: float = 1.5) -> dict | None:
    """The system group with this community name; None when nothing answers (a wrong name is answered with silence)."""
    number = int.from_bytes(os.urandom(3), "big")
    raw = _send(address, port, _tlv(0x30, _int({1: 0, 2: 1}[version]), _tlv(4, name.encode("utf-8")), _pdu(number, list(SYSTEM.values()))), seconds)
    if raw is None:
        return None
    parts = _items(_items(raw)[0][1])
    if parts[2][0] != 0xA2 or int.from_bytes(_items(parts[2][1])[0][1], "big") != number:
        raise ValueError("the answer does not belong to the question")
    return named(_values(parts[2][1]))


def key(password, kind: str, engine: bytes) -> bytes:
    """RFC 3414 section 2.6: the password written one after another until a million letters, hashed, then bound to the engine."""
    name, raw = AUTH[kind][0], password if isinstance(password, bytes) else password.encode("utf-8")
    first = hashlib.new(name, (raw * (1048576 // len(raw) + 1))[:1048576]).digest()
    return hashlib.new(name, first + engine + first).digest()


PRIVACY = {"DES": 16, "AES": 16, "AES-192": 24, "AES-256": 32,             # bytes of key the privacy needs (DES: 8 of key and 8 for the start value)
           "3DES": 32, "AES-192-C": 24, "AES-256-C": 32}                  # vx-17: 3DES-EDE (24 of key, 8 for the start value) and Cisco's AES forms
REEDER = {"3DES", "AES-192-C", "AES-256-C"}                              # longer keys made as draft-reeder-snmpv3-usm-3desede says


def privacy_key(password: str, kind: str, engine: bytes, privacy: str) -> bytes:
    """The key for encryption: made like the key for signing (RFC 3414 2.6); longer keys grow by the hash of the key so far (as net-snmp's AES-192 and -256)."""
    secret = key(password, kind, engine)
    while len(secret) < PRIVACY[privacy]:
        if privacy in REEDER:                                            # the key so far is treated as a password again and bound to the engine
            secret += key(secret, kind, engine)
        else:                                                            # draft-blumenthal-aes-usm: the hash of the key so far
            secret += hashlib.new(AUTH[kind][0], secret).digest()
    return secret[:PRIVACY[privacy]]


def seal(privacy: str, secret: bytes, boots: int, clock: int, salt: bytes, plain: bytes) -> bytes:
    """Encrypts a scoped PDU. salt: the 8 bytes sent as privacy parameter."""
    if privacy == "DES":
        return cbc_encrypt(DES(secret[:8]), xor(secret[8:16], salt), plain + bytes(-len(plain) % 8))
    if privacy == "3DES":
        return cbc_encrypt(DES(secret[:24]), xor(secret[24:32], salt), plain + bytes(-len(plain) % 8))
    return cfb_encrypt(AES(secret), boots.to_bytes(4, "big") + clock.to_bytes(4, "big") + salt, plain)


def unseal(privacy: str, secret: bytes, boots: int, clock: int, salt: bytes, data: bytes) -> bytes:
    if len(salt) != 8:
        raise ValueError("the privacy parameter of the answer does not have 8 bytes")
    if privacy == "DES":
        if len(data) % 8:
            raise ValueError("the encrypted part of the answer is no whole number of DES blocks")
        return cbc_decrypt(DES(secret[:8]), xor(secret[8:16], salt), data)
    if privacy == "3DES":
        if len(data) % 8:
            raise ValueError("the encrypted part of the answer is no whole number of 3DES blocks")
        return cbc_decrypt(DES(secret[:24]), xor(secret[24:32], salt), data)
    return cfb_decrypt(AES(secret), boots.to_bytes(4, "big") + clock.to_bytes(4, "big") + salt, data)


def _message(number: int, flags: int, engine: bytes, boots: int, clock: int, user: str, sign: bytes, pdu: bytes, salt: bytes = b"", sealed: bytes | None = None) -> bytes:
    security = _tlv(0x30, _tlv(4, engine), _int(boots), _int(clock), _tlv(4, user.encode("utf-8")), _tlv(4, sign), _tlv(4, salt))
    body = _tlv(4, sealed) if sealed is not None else _tlv(0x30, _tlv(4, engine), _tlv(4), pdu)
    return _tlv(0x30, _int(3), _tlv(0x30, _int(number), _int(65507), _tlv(4, bytes([flags | 4])), _int(3)), _tlv(4, security), body)


def _open(raw: bytes, privacy: str = "", secret: bytes = b"") -> tuple:
    """(engine, boots, clock, kind of answer, its body) of a version 3 message; an encrypted one is opened with the given key."""
    parts = _items(_items(raw)[0][1])
    security = [v for _, v in _items(_items(parts[2][1])[0][1])]
    engine, boots, clock = security[0], int.from_bytes(security[1], "big"), int.from_bytes(security[2], "big")
    scoped = parts[3][1]
    if parts[3][0] == 4:
        if not privacy:
            raise ValueError("the answer is encrypted")
        plain = unseal(privacy, secret, boots, clock, security[5], scoped)
        if plain[:1] != b"\x30":
            raise ValueError("the answer could not be decrypted (wrong privacy password or kind?)")
        value, end = _ber(plain, 0)
        scoped = value
    elif parts[3][0] != 0x30:
        raise ValueError("the answer has an unknown form")
    tag, body = _items(scoped)[2]
    return engine, boots, clock, tag, body


def _report(body: bytes) -> str:
    name = next(iter(_values(body)), "")
    found = name.startswith("1.3.6.1.6.3.15.1.1.") and REPORTS.get(int(name.split(".")[9]))
    return found or f"refused ({name})"


def user(address: str, port: int, name: str, password: str = "", kind: str = "SHA", seconds: float = 1.5, privacy: str = "", privacy_password: str = "") -> dict:
    """{"state": "answers" or the reason, "system"} for a version 3 user, without or with a password, and with privacy (encryption) when given."""
    if privacy and (not password or privacy not in PRIVACY or not privacy_password):
        raise ValueError("encryption needs a password for signing, a kind of encryption and a password for it")
    number = int.from_bytes(os.urandom(3), "big")
    raw = _send(address, port, _message(number, 0, b"", 0, 0, "", b"", _pdu(number, [])), seconds)
    if raw is None:
        return {"state": "no answer"}
    engine, boots, clock, _, _ = _open(raw)
    pdu = _pdu(number, list(SYSTEM.values()))
    hidden = privacy_key(privacy_password, kind, engine, privacy) if privacy else b""
    if password:
        digest, size = AUTH[kind]
        secret = key(password, kind, engine)
        if privacy:
            salt = boots.to_bytes(4, "big") + os.urandom(4) if privacy in ("DES", "3DES") else os.urandom(8)
            scoped = _tlv(0x30, _tlv(4, engine), _tlv(4), pdu)
            whole = _message(number + 1, 3, engine, boots, clock, name, bytes(size), pdu, salt, seal(privacy, hidden, boots, clock, salt, scoped))
        else:
            whole = _message(number + 1, 1, engine, boots, clock, name, bytes(size), pdu)
        blank = b"\4" + bytes([size]) + bytes(size)
        at = whole.index(blank, whole.index(engine)) + 2
        whole = whole[:at] + hmac.digest(secret, whole, digest)[:size] + whole[at + size:]
    else:
        whole = _message(number + 1, 0, engine, boots, clock, name, b"", pdu)
    raw = _send(address, port, whole, seconds)
    if raw is None:
        return {"state": "no answer"}
    parts = _items(_items(raw)[0][1])
    encrypted = parts[3][0] == 4
    *_, tag, body = _open(raw, privacy if encrypted else "", hidden)
    if tag == 0xA8:
        return {"state": _report(body)}
    try:
        return {"state": "answers", "system": named(_values(body))}
    except ValueError as exc:                                            # 16: this user has no rights in this form
        return {"state": f"known, but not allowed ({exc})"}
