"""Does a service still take the login from its manual? (va-20, gap G58). ONLY for services that the examiner set up or may test in this way: off unless --default-logins is given.

Not a password search: a fixed list of at most three pairs per kind of service, one connection after another with a pause, and a stop after the first that fits. After a login nothing is done.
"""
from __future__ import annotations

import base64
import re
import socket
import time

from . import mongoask, snmpask, weblook

PAUSE = 2.0                                                              # seconds between two tries on the same service
PAIRS = {"ftp": [("anonymous", "scan@example.invalid")], "http": [("admin", "admin"), ("tomcat", "tomcat"), ("admin", "password")], "redis": [("", "")], "mongodb": [("", "")], "snmp": [("public", ""), ("private", "")]}


def _line(link) -> str:
    raw = b""
    while not raw.endswith(b"\n") and len(raw) < 4096:
        part = link.recv(1024)
        if not part:
            break
        raw += part
    return raw.decode("latin-1")


def _ftp(row, name, word, seconds) -> bool:
    with socket.create_connection((row["address"], row["port"]), seconds) as link:
        link.settimeout(seconds)
        _line(link)
        link.sendall(f"USER {name}\r\n".encode())
        answer = _line(link)
        if answer.startswith("331"):
            link.sendall(f"PASS {word}\r\n".encode())
            answer = _line(link)
        link.sendall(b"QUIT\r\n")
        return answer.startswith("230")


def _redis(row, name, word, seconds) -> bool:
    with socket.create_connection((row["address"], row["port"]), seconds) as link:
        link.settimeout(seconds)
        link.sendall(b"PING\r\n")
        return _line(link).startswith("+PONG")


def _mongodb(row, name, word, seconds) -> bool | None:
    """reva-more-10: does MongoDB name its databases without a login? (listDatabases with nameOnly; the names are not kept)"""
    return mongoask.open_without_login(row["address"], row["port"], seconds)


def _http(row, name, word, seconds) -> bool | None:
    first = weblook._ask(row, "GET", "/", row.get("name", ""), seconds)
    if first["status"] != 401 or not any(k == "www-authenticate" and v.lower().startswith("basic") for k, v in first["headers"]):
        return None                                                      # no login window of the simple kind: nothing to try
    token = base64.b64encode(f"{name}:{word}".encode()).decode()
    return weblook._ask({**row, "login": token}, "GET", "/", row.get("name", ""), seconds)["status"] not in (401, 403, 429)


def _snmp(row, name, word, seconds) -> bool:
    return any(snmpask.community(row["address"], row["port"], name, v, seconds) is not None for v in (2, 1))


TRY = {"ftp": _ftp, "redis": _redis, "mongodb": _mongodb, "http": _http, "snmp": _snmp}


def read(row: dict, seconds: float = 3.0, pause: float = PAUSE, sleep=time.sleep) -> dict | None:
    """{"accepted": [login names], "tried"}; None when there is nothing to try."""
    accepted, tried = [], 0
    for i, (name, word) in enumerate(PAIRS.get(row["service"], [])):
        if i:
            sleep(pause)
        answer = TRY[row["service"]](row, name, word, seconds)
        if answer is None:
            return None
        tried += 1
        if answer:
            accepted.append({"ftp": "anonymous", "redis": "no login needed", "mongodb": "no login needed"}.get(row["service"]) or (f"community name {name!r}" if row["service"] == "snmp" else f"{name} with the password from the manual"))
            if row["service"] != "snmp":
                break
    return {"accepted": accepted, "tried": tried}
