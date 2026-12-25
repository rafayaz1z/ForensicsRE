"""MongoDB, asked safely (reva-more-10, gap G58): its greeting, its version and whether it lets anybody in without a login.

Analogy: we ring the bell and ask the house number; only when the examiner asks for it (--default-logins) we also try whether the door
is open, without going in. Read-only questions: isMaster (the greeting every MongoDB client sends first) and buildInfo (the version);
with --default-logins also listDatabases with nameOnly (does it answer without a login? the names are not kept). No login, no data, no change.

The wire protocol and BSON are read by our own code after MongoDB's published specifications (OP_QUERY, OP_REPLY, OP_MSG; bsonspec.org).
Servers from 3.6 on (wire version 6) are asked with OP_MSG, older ones with OP_QUERY, as their own drivers do.
"""
from __future__ import annotations

import os
import socket
import struct
import time

MAX_ANSWER = 1 << 20
WIRE = {6: "3.6", 7: "4.0", 8: "4.2", 9: "4.4", 13: "5.0", 17: "6.0", 21: "7.0", 25: "8.0"}     # the wire version each release brought


class NotMongo(ValueError):
    pass


# ---- BSON (bsonspec.org 1.1): the types a server's answer holds

def bson(doc: dict) -> bytes:
    out = bytearray()
    for key, value in doc.items():
        name = key.encode() + b"\0"
        if isinstance(value, bool):
            out += b"\x08" + name + (b"\1" if value else b"\0")
        elif isinstance(value, int):
            out += (b"\x10" + name + struct.pack("<i", value)) if -2**31 <= value < 2**31 else (b"\x12" + name + struct.pack("<q", value))
        elif isinstance(value, float):
            out += b"\x01" + name + struct.pack("<d", value)
        elif isinstance(value, str):
            raw = value.encode() + b"\0"
            out += b"\x02" + name + struct.pack("<i", len(raw)) + raw
        elif isinstance(value, dict):
            out += b"\x03" + name + bson(value)
        elif isinstance(value, list):
            out += b"\x04" + name + bson({str(i): v for i, v in enumerate(value)})
        else:
            raise TypeError(f"no BSON for {type(value).__name__}")
    return struct.pack("<i", len(out) + 5) + bytes(out) + b"\0"


def unbson(data: bytes, at: int = 0, depth: int = 0) -> tuple:
    """(document, place after it). Raises NotMongo for anything that is not BSON."""
    if depth > 20 or at + 5 > len(data):
        raise NotMongo("not BSON")
    size, = struct.unpack_from("<i", data, at)
    end = at + size
    if size < 5 or end > len(data) or data[end - 1] != 0:
        raise NotMongo("not BSON")
    out, p = {}, at + 4
    while p < end - 1:
        kind = data[p]
        stop = data.index(b"\0", p + 1, end)
        key, p = data[p + 1:stop].decode("utf-8", "replace"), stop + 1
        if kind == 0x01:
            value, p = struct.unpack_from("<d", data, p)[0], p + 8
        elif kind in (0x02, 0x0D, 0x0E):
            n, = struct.unpack_from("<i", data, p)
            if n < 1 or p + 4 + n > end:
                raise NotMongo("a text is cut short")
            value, p = data[p + 4:p + 3 + n].decode("utf-8", "replace"), p + 4 + n
        elif kind in (0x03, 0x04):
            value, p = unbson(data, p, depth + 1)
            if kind == 0x04:
                value = list(value.values())
        elif kind == 0x05:
            n, = struct.unpack_from("<i", data, p)
            value, p = data[p + 5:p + 5 + n], p + 5 + n
        elif kind == 0x07:
            value, p = data[p:p + 12].hex(), p + 12
        elif kind == 0x08:
            value, p = data[p] != 0, p + 1
        elif kind in (0x09, 0x11, 0x12):
            value, p = struct.unpack_from("<q", data, p)[0], p + 8
        elif kind in (0x0A, 0x06, 0x7F, 0xFF):
            value = None
        elif kind == 0x10:
            value, p = struct.unpack_from("<i", data, p)[0], p + 4
        elif kind == 0x13:
            value, p = data[p:p + 16].hex(), p + 16
        else:
            raise NotMongo(f"BSON type {kind:#x} is not read")
        if p > end:
            raise NotMongo("not BSON")
        out[key] = value
    return out, end


# ---- messages (MongoDB wire protocol)

def query(doc: dict, number: int) -> bytes:
    """OP_QUERY (2004) of a command on admin.$cmd."""
    body = struct.pack("<i", 0) + b"admin.$cmd\0" + struct.pack("<ii", 0, -1) + bson(doc)
    return struct.pack("<iiii", 16 + len(body), number, 0, 2004) + body


def message(doc: dict, number: int) -> bytes:
    """OP_MSG (2013) with one body section."""
    body = struct.pack("<I", 0) + b"\0" + bson({**doc, "$db": "admin"})
    return struct.pack("<iiii", 16 + len(body), number, 0, 2013) + body


def reply(data: bytes, number: int | None = None) -> dict:
    """The document of an OP_REPLY (1) or OP_MSG (2013) answer."""
    if len(data) < 16:
        raise NotMongo("too short for a MongoDB answer")
    size, _id, to, code = struct.unpack_from("<iiii", data)
    if size < 16 or size > len(data) or number is not None and to != number:
        raise NotMongo("not a MongoDB answer to our question")
    if code == 1 and size >= 36:
        if struct.unpack_from("<i", data, 32)[0] < 1:
            raise NotMongo("an answer without a document")
        return unbson(data[:size], 36)[0]
    if code == 2013 and size >= 21 and data[20] == 0:
        return unbson(data[:size], 21)[0]
    raise NotMongo(f"not a MongoDB answer (kind {code})")


def read_greeting(data: bytes) -> dict:
    """The answer to isMaster: a row for the port list."""
    doc = reply(data)
    if "maxWireVersion" not in doc or "ok" not in doc:
        raise NotMongo("not the answer of a MongoDB server")
    wire = doc["maxWireVersion"]
    fits = max((v for k, v in WIRE.items() if k <= wire), default="", key=lambda v: tuple(map(int, v.split("."))))
    role = "primary" if doc.get("ismaster") or doc.get("isWritablePrimary") else "secondary or other member" if doc.get("setName") else "not primary"
    return {"service": "mongodb", "product": "MongoDB", "version": "",
            "extra": f"wire version {wire}" + (f" (MongoDB {fits} or newer)" if fits else "") + f"; {role}", "mongodb": {"wire": wire, "fits": fits}}


GREETING = query({"isMaster": 1}, 1)


class _Link:
    """One connection; questions in the form the server's wire version asks for."""

    def __init__(self, address: str, port: int, seconds: float):
        self.link, self.seconds, self.new = socket.create_connection((address, port), seconds), seconds, False

    def __enter__(self):
        hello = self.talk({"isMaster": 1})
        self.wire = hello.get("maxWireVersion")
        self.new = isinstance(self.wire, int) and self.wire >= 6
        return self

    def __exit__(self, *_):
        self.link.close()

    def talk(self, doc: dict) -> dict:
        number = int.from_bytes(os.urandom(3), "big")
        self.link.sendall(message(doc, number) if self.new else query(doc, number))
        got, end = b"", time.monotonic() + self.seconds
        while time.monotonic() < end and (len(got) < 4 or len(got) < struct.unpack_from("<i", got)[0]):
            self.link.settimeout(max(0.05, end - time.monotonic()))
            more = self.link.recv(65536)
            if not more:
                break
            got += more
            if len(got) > MAX_ANSWER:
                raise NotMongo("the answer is over the size limit")
        return reply(got, number)


def version(address: str, port: int = 27017, seconds: float = 3.0) -> dict:
    """{"version", "wire"}: isMaster and buildInfo (read-only, no login). The version is "" when the server keeps it to itself."""
    with _Link(address, port, seconds) as link:
        build = link.talk({"buildInfo": 1})
        return {"version": build["version"][:40] if build.get("ok") and isinstance(build.get("version"), str) else "", "wire": link.wire}


def open_without_login(address: str, port: int = 27017, seconds: float = 3.0) -> bool | None:
    """listDatabases with nameOnly, no login (only with --default-logins): True when it names databases, False when it refuses or names
    none for want of a login, None when the answer says neither. The names are not kept."""
    with _Link(address, port, seconds) as link:
        names = link.talk({"listDatabases": 1, "nameOnly": True})
    if names.get("ok") and isinstance(names.get("databases"), list):
        # with logins switched on but no user made yet, a caller on the same machine (MongoDB's localhost exception) gets "ok" and only the
        # databases it may see: none (seen with 8.0.4). A server without logins always has at least "local", so an empty list means: a
        # login is needed. With a user made, the answer is code 13, Unauthorized (8.0.4, 4.0.28 and 3.4.24 in the lab).
        return bool(names["databases"])
    if names.get("code") in (13, 18) or "auth" in str(names.get("errmsg", "")).lower():
        return False
    return None
