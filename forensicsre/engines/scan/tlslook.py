"""What a TLS server accepts (va-17, gap G58): versions, ciphers, key exchange, certificate. Our own first messages; no key is ever agreed on.

Analogy: asking a shop "do you take this coin?" again and again with fewer coins on the table, and never buying anything. The server picks one cipher from our
list, we take it away and ask again, until it says no. SSL 2 and encrypted names (ECH) are not asked. Standard library only.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import ssl
import struct
import time
from datetime import datetime, timezone
from pathlib import Path

from ..binary import certchain, revocation
from . import weaktls
from ..binary.authenticode import _Bad, _children, _node, _value

NAMES = {int(k, 16): v for k, v in json.loads((Path(__file__).resolve().parents[2] / "data" / "tls_ciphers.json").read_text(encoding="utf-8"))["ciphers"].items()}
VERSIONS = {"SSL 3.0": 0x0300, "TLS 1.0": 0x0301, "TLS 1.1": 0x0302, "TLS 1.2": 0x0303, "TLS 1.3": 0x0304}
OLD, NEW = [n for n in NAMES if n >> 8 != 0x13], [n for n in NAMES if n >> 8 == 0x13]
GROUPS = (29, 23, 24, 25, 30, 22, 256, 257, 258, 4588)
SIGNATURES = (0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B, 0x0401, 0x0501, 0x0601, 0x0402, 0x0203, 0x0201, 0x0202, 0x0101)
RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
BATCH, MAX_ASKED, MAX_READ = 100, 160, 1 << 18
START = {"smtp": (b"EHLO scan.invalid\r\nSTARTTLS\r\n", b"220 "), "ftp": (b"AUTH TLS\r\n", b"234"), "imap": (b"a1 STARTTLS\r\n", b"a1 OK"), "pop3": (b"STLS\r\n", b"+OK")}
OID_NAMES, OID_BASIC = bytes.fromhex("551d11"), bytes.fromhex("551d13")
HASHES = {"2a864886f70d010102": "md2", "2a864886f70d010104": "md5", "2a864886f70d010105": "sha1", "2a864886f70d01010b": "sha256", "2a864886f70d01010c": "sha384", "2a864886f70d01010d": "sha512",
          "2a8648ce3d0401": "sha1", "2a8648ce3d040302": "sha256", "2a8648ce3d040303": "sha384", "2a8648ce3d040304": "sha512", "2a8648ce380403": "sha1"}


def _with_size(body: bytes, size: int = 2) -> bytes:
    return len(body).to_bytes(size, "big") + body


def hello(version: int, ciphers: list, name: str = "", compression: bytes = b"\0") -> bytes:
    """One ClientHello record (RFC 5246, RFC 8446)."""
    ext = b""
    if name:
        ext += struct.pack(">H", 0) + _with_size(_with_size(b"\0" + _with_size(name.encode("idna"))))
    if version > 0x0300:
        ext += struct.pack(">H", 10) + _with_size(_with_size(b"".join(struct.pack(">H", g) for g in GROUPS))) + b"\0\x0b\0\2\1\0"
    if version >= 0x0303:
        ext += struct.pack(">H", 13) + _with_size(_with_size(b"".join(struct.pack(">H", s) for s in SIGNATURES)))
    if version == 0x0304:
        ext += b"\0\x2b\0\3\2\3\4" + b"\0\x33\0\2\0\0"                    # TLS 1.3 only, and no key: the server has to name its choice in a retry message
    else:
        ext += b"\xff\1\0\1\0"
    body = struct.pack(">H", min(version, 0x0303)) + os.urandom(32) + (_with_size(os.urandom(32), 1) if version == 0x0304 else b"\0") + _with_size(b"".join(struct.pack(">H", c) for c in ciphers)) + _with_size(compression, 1) + _with_size(ext)
    return b"\x16" + struct.pack(">H", min(version, 0x0301) if version > 0x0300 else 0x0300) + _with_size(b"\1" + _with_size(body, 3))


def _connect(address: str, port: int, seconds: float, service: str):
    link = socket.create_connection((address, port), seconds)
    try:
        link.settimeout(seconds)
        if service in START:
            ask, good = START[service]
            link.recv(2048)
            for line in ask.splitlines(keepends=True):
                link.sendall(line)
                got = link.recv(4096)
            if good not in got[:200]:
                raise ValueError("the service does not switch to TLS")
        return link
    except BaseException:
        link.close()
        raise


def _messages(link, seconds: float, until: int) -> tuple:
    """({kind: body}, alert) of the answer, up to the message 'until', an alert or the end."""
    raw, plain, found, end = b"", b"", {}, time.monotonic() + seconds
    while time.monotonic() < end and len(raw) < MAX_READ:
        try:
            part = link.recv(65536)
        except (TimeoutError, ConnectionResetError, ConnectionAbortedError):
            break
        if not part:
            break
        raw += part
        while len(raw) >= 5 and len(raw) >= 5 + (size := struct.unpack_from(">H", raw, 3)[0]):
            kind, body, raw = raw[0], raw[5:5 + size], raw[5 + size:]
            if kind == 21:
                return found, body[1] if len(body) == 2 else -1
            if kind != 22:
                return found, None
            plain += body
            while len(plain) >= 4 and len(plain) >= 4 + int.from_bytes(plain[1:4], "big"):
                size = int.from_bytes(plain[1:4], "big")
                found[plain[0]], plain = plain[4:4 + size], plain[4 + size:]
        if until in found or 14 in found:
            break
        if raw and raw[0] not in (21, 22):
            raise ValueError("this is not TLS")
    return found, None


def _answer(body: bytes) -> dict:
    """ServerHello: version, cipher, compression, extensions."""
    version, at = struct.unpack_from(">H", body)[0], 35 + body[34]
    cipher, compression = struct.unpack_from(">HB", body, at)
    ext, at = {}, at + 3
    if at + 2 <= len(body):
        at += 2
        while at + 4 <= len(body):
            kind, size = struct.unpack_from(">HH", body, at)
            ext[kind] = body[at + 4:at + 4 + size]
            at += 4 + size
    if 43 in ext:
        version = struct.unpack(">H", ext[43])[0]
    return {"version": version, "cipher": cipher, "compression": compression, "ext": ext, "retry": body[2:34] == RETRY}


def _ask(address, port, seconds, service, version, ciphers, name="", compression=b"\0", until=2) -> tuple:
    with _connect(address, port, seconds, service) as link:
        link.sendall(hello(version, ciphers, name, compression))
        found, _ = _messages(link, seconds, until)
    got = _answer(found[2]) if 2 in found else None
    if got and (got["version"] != version or got["cipher"] not in ciphers):
        got = None                                                       # it answers with another version: not accepted
    return got, found


def speaks(address: str, port: int, seconds: float = 2.0) -> bool:
    """One question: does this port answer with a TLS message (also a refusal)?"""
    with _connect(address, port, seconds, "") as link:
        link.sendall(hello(0x0303, OLD[:BATCH] + NEW))
        try:
            return link.recv(5)[:2] in (b"\x15\3", b"\x16\3")
        except (TimeoutError, ConnectionError):
            return False


def _chain(message: bytes) -> list:
    at, out = 3, []
    while at + 3 <= len(message):
        size = int.from_bytes(message[at:at + 3], "big")
        out.append(message[at + 3:at + 3 + size])
        at += 3 + size
    return out


def describe(ders: list, name: str = "", now: datetime | None = None, roots: list | None = None) -> dict:
    """Plain facts about the certificate of the server and the chain it sends."""
    now = now or datetime.now(timezone.utc)
    certs = [revocation.certificate(d) for d in ders[:10]]
    first = certs[0]
    end = datetime.strptime(first["not_after"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    top = _children(first["der"], _node(first["der"], 0, len(first["der"])))
    out = {"subject": first["subject"], "issuer": first["issuer"], "serial": first["serial"], "not_before": first["not_before"], "not_after": first["not_after"], "days": (end - now).days if end > now else -((now - end).days + 1),
           "started": first["not_before"] <= now.strftime("%Y-%m-%dT%H:%M:%SZ"), "self_signed": first["subject_raw"] == first["issuer_raw"], "key_kind": first["key_kind"], "key_bits": first["key_bits"], "names": [], "chain": [c["subject"] for c in certs],
           "hash": HASHES.get(_value(first["der"], _children(first["der"], top[1])[0]).hex()), "sha256": first["thumbprint_sha256"], "is_ca": None}
    if first["key_kind"] == "RSA" and first.get("key"):                    # vx-19: one of Debian's weak OpenSSL keys of 2008?
        judged = weaktls.judge_modulus(first["key"][0])["state"]
        if judged != "not checked":                                        # no list installed: the fact stays missing, the check says "not checked"
            out["debian_weak"] = judged
    tbs = _children(first["der"], top[0])
    for holder in (n for n in tbs if n[0] == 0xA3):
        for ext in _children(first["der"], _children(first["der"], holder)[0]):
            parts = _children(first["der"], ext)
            kind, body = _value(first["der"], parts[0]), _value(first["der"], parts[-1])
            if kind == OID_NAMES:
                for n in _children(body, _node(body, 0, len(body))):
                    if n[0] == 0x82:
                        out["names"].append(_value(body, n).decode("latin-1").lower())
                    elif n[0] == 0x87:
                        out["names"].append(str(ipaddress.ip_address(_value(body, n))))
            elif kind == OID_BASIC:
                out["is_ca"] = b"\1\1" in body
    if name:
        out["name_fits"] = any(_fits(n, name.lower().rstrip(".")) for n in out["names"])
    here, links, left = first, [], certs[1:]
    while here["subject_raw"] != here["issuer_raw"]:
        above = next((c for c in left if c["subject_raw"] == here["issuer_raw"]), None)
        if above is None:
            break
        links.append(certchain._link(here, above))
        left.remove(above)
        here = above
    out["links_fit"] = all(x == "verified" for x in links)
    if roots is None:
        roots = ssl.create_default_context().get_ca_certs(binary_form=True)
    if roots:
        own = []
        for der in roots:
            if here["issuer_raw"] in der:
                try:
                    own.append(revocation.certificate(der))
                except (_Bad, ValueError, IndexError):
                    continue
        out["trusted"] = out["links_fit"] and any(c["subject_raw"] == here["issuer_raw"] and (c["der"] == here["der"] or certchain._link(here, c) == "verified") for c in own)
        out["trust_list"] = "of the computer that ran the tool"
    return {k: v for k, v in out.items() if v is not None}


def _fits(pattern: str, name: str) -> bool:
    """RFC 6125: a star stands for exactly the first part of a name."""
    return pattern == name or pattern.startswith("*.") and "." in name and name.split(".", 1)[1] == pattern[2:] and name.split(".", 1)[0] != ""


def read(address: str, port: int, seconds: float = 3.0, service: str = "", name: str = "", gap: float = 0.01, roots: list | None = None) -> dict | None:
    """Facts for the check engine, or None when the port speaks no TLS."""
    out = {"versions": [], "ciphers_of": {}, "asked": 0}
    chain, renegotiation = None, None
    for label, version in VERSIONS.items():
        accepted = []
        for start in range(0, len(OLD if version < 0x0304 else NEW), BATCH):
            left = (OLD if version < 0x0304 else NEW)[start:start + BATCH]
            while left and out["asked"] < MAX_ASKED * 2:
                out["asked"] += 1
                time.sleep(gap)
                got, found = _ask(address, port, seconds, service, version, left, name)
                if got is None:
                    break
                accepted.append(NAMES[got["cipher"]])
                left = [c for c in left if c != got["cipher"]]
                if version < 0x0304:
                    renegotiation = 0xFF01 in got["ext"] if renegotiation is None else renegotiation and 0xFF01 in got["ext"]
        if accepted:
            out["versions"].append(label)
            out["ciphers_of"][label] = accepted
    if not out["versions"]:
        return None
    out["ciphers"] = list(dict.fromkeys(c for some in out["ciphers_of"].values() for c in some))
    older = [v for v in out["versions"] if v != "TLS 1.3"]
    if older:
        version, names = VERSIONS[older[-1]], set(out["ciphers_of"][older[-1]])
        mine = [n for n in OLD if NAMES[n] in names]
        out["renegotiation_safe"] = bool(renegotiation)
        got, _ = _ask(address, port, seconds, service, version, mine, name, b"\1\0")
        out["compression"] = bool(got and got["compression"])
        for kind, only in (("certificate", [n for n in mine if "_anon_" not in NAMES[n]]), ("dhe", [n for n in mine if "_DHE_" in NAMES[n]])):
            if only:
                got, found = _ask(address, port, seconds, service, version, only, name, until=12 if kind == "dhe" else 11)
                if kind == "certificate" and 11 in found:
                    chain = _chain(found[11])
                elif kind == "dhe" and 12 in found:
                    size = struct.unpack_from(">H", found[12])[0]
                    out["dh_bits"] = int.from_bytes(found[12][2:2 + size], "big").bit_length()
    if not chain:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        with _connect(address, port, seconds, service) as plain, context.wrap_socket(plain, server_hostname=name or None) as link:
            chain = link.get_unverified_chain() if hasattr(link, "get_unverified_chain") else [link.getpeercert(True)]
    if chain:
        try:
            out["certificate"] = describe(chain, name, roots=roots)
        except (_Bad, ValueError, IndexError, TypeError) as exc:
            out["certificate_problem"] = f"the certificate could not be read ({exc})"
    return out
