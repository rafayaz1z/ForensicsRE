"""More services over TCP that name themselves when they are asked for their version (reva-final-11, gap G58).

Each question is the one the protocol itself has for "who are you?"; none carries a name or a password, none reads or changes content.
Written from the public descriptions: memcached doc/protocol.txt, beanstalkd doc/protocol.txt, Gearman PROTOCOL, MQTT 3.1.1, AMQP 0-9-1, ZooKeeper admin guide.
Left out on purpose: Redis, whose version comes only with a command that already uses the database without a login (the login check says whether that is open).

Analogy: ringing at more doors and reading the name plate; nobody goes in.
"""
from __future__ import annotations

import json
import re


def _row(service: str, product: str = "", version: str = "", extra: str = "") -> dict:
    return {"service": service, "product": product, "version": version, "extra": extra}


def _text(raw: bytes, most: int = 200) -> str:
    return "".join(c if c.isprintable() else "?" for c in raw[:most].decode("utf-8", "replace")).strip()


def _found(rule: bytes, data: bytes):
    hit = re.match(rule, data, re.S)
    if not hit:
        raise ValueError("another answer")
    return [_text(g or b"") for g in hit.groups()]


def memcached(data):
    return _row("memcached", "Memcached", _found(rb"VERSION ([\w.~+-]{1,40})\r\n", data)[0], "answers without a login")


def beanstalkd(data):
    _found(rb"OK \d+\r\n---\n", data)
    hit = re.search(rb'\nversion: "?([\w.+-]{1,40})"?\n', data)
    if not hit:
        raise ValueError("no version in the answer")
    return _row("beanstalkd", "beanstalkd", hit[1].decode("ascii"), "a work queue; answers without a login")


def gearman(data):
    return _row("gearman", "Gearman job server", _found(rb"OK ([\d.]+[\w.+-]{0,30})\r?\n", data)[0], "a work queue; answers without a login")


MQTT = b"\x10\x0c\0\4MQTT\x7f\2\0\x3c\0\0"                              # CONNECT in language version 127, which does not exist: the server refuses before any login


def mqtt(data):
    if data[:2] != b"\x20\x02" and data[:1] != b"\x20" or len(data) < 4 or data[3] not in (1, 0x84, 0x81, 0x82):
        raise ValueError("another answer")
    return _row("mqtt", extra="refuses our unknown language version, as MQTT demands; it does not tell its program or version before a login")


def amqp(data):
    """Connection.Start (10, 10): the server's own description, sent before any login."""
    if data[:1] == b"AMQP"[:1] and data[:4] == b"AMQP" and len(data) == 8:
        return _row("amqp", extra=f"speaks AMQP {data[5]}-{data[6]}-{data[7]}")
    if data[:3] != b"\1\0\0" or data[7:11] != b"\0\x0a\0\x0a":
        raise ValueError("another answer")
    end = 17 + int.from_bytes(data[13:17], "big")
    table, at, out = data[:min(end, len(data))], 17, {}
    while at < len(table):
        n = table[at]
        name, kind, at = table[at + 1:at + 1 + n].decode("latin-1"), table[at + 1 + n:at + 2 + n], at + 2 + n
        if kind in (b"S", b"F", b"A"):
            size = int.from_bytes(table[at:at + 4], "big")
            if kind == b"S":
                out[name] = _text(table[at + 4:at + 4 + size])
            at += 4 + size
        elif kind == b"t":
            at += 1
        else:
            break                                                            # a kind servers do not use here
    ways = ""
    if end < len(data):
        size = int.from_bytes(data[end:end + 4], "big")
        ways = _text(data[end + 4:end + 4 + size])
    extra = "; ".join(x for x in (out.get("platform", ""), f"ways to log in: {ways}" if ways else "") if x)
    return _row("amqp", out.get("product", ""), out.get("version", ""), extra)


def zookeeper(data):
    hit = re.match(rb"Zookeeper version: ([\d.]+)[^\r\n]*\n", data)
    if hit:
        mode = re.search(rb"\nMode: (\w+)", data)
        return _row("zookeeper", "Apache ZooKeeper", hit[1].decode("ascii"), f"mode: {mode[1].decode('ascii')}" if mode else "")
    if b"is not executed because it is not in the whitelist" in data[:200]:
        return _row("zookeeper", "Apache ZooKeeper", "", "its version question is switched off")
    raise ValueError("another answer")


def munin(data):
    return _row("munin", "Munin node", _found(rb"(?:# munin node at [^\n]*\n)?munins node on [^\n]* version: ([\w.+-]{1,40})\n", data)[0], "gives numbers about the computer without a login")


# (name, usual ports, what is sent, reader) as in services.PROBES
PROBES = [
    ("memcached question for its version", {11211}, lambda: b"version\r\n", memcached),
    ("beanstalkd question for its numbers", {11300}, lambda: b"stats\r\n", beanstalkd),
    ("Gearman question for its version", {4730}, lambda: b"version\r\n", gearman),
    ("MQTT greeting in an unknown version (no login)", {1883}, lambda: MQTT, mqtt),
    ("AMQP greeting (no login)", {5672}, lambda: b"AMQP\0\0\x09\1", amqp),
    ("ZooKeeper question for its state", {2181}, lambda: b"srvr", zookeeper),
    ("Munin question for its version", {4949}, lambda: b"version\nquit\n", munin),
]
# greetings that come by themselves: (service, product, pattern for the version and more)
SIGNS = [
    ("rsync", "rsync", rb"^@RSYNCD: ()(\d+\.\d+)"), ("mpd", "Music Player Daemon", rb"^OK MPD ()([\d.]+)\n"),
    ("nntp", "INN", rb"^20[01] \S+ InterNetNews (?:NNRP )?server INN ([\d.]+)"), ("nntp", "", rb"^20[01] [^\r\n]*(?:NNTP|InterNetNews|[Nn]ews server)"),
    ("ftp", "Pure-FTPd", rb"^220[- ][^\r\n]*Pure-FTPd"), ("imap", "Cyrus IMAP", rb"^\* OK [^\r\n]*Cyrus IMAP v?([\d.]+[\w.+~-]*)"), ("pop3", "Cyrus POP3", rb"^\+OK [^\r\n]*Cyrus POP3 v?([\d.]+[\w.+~-]*)"),
    ("asterisk-manager", "Asterisk", rb"^Asterisk Call Manager/()([\d.]+)"), ("svn", "Subversion", rb"^\( success \( (?:\d+ )?\d+ (?:\( [^)]*\) )?\( [^)]*edit-pipeline"),
    ("munin", "Munin node", rb"^# munin node at "),
]
LANGUAGE = {"rsync": "language version", "Music Player Daemon": "language version", "Asterisk": "version of the manager language"}     # the number is not that of the program
SERVERS = [("Squid", r"^squid/([\d.]+)"), ("Icecast", r"^Icecast ([\d.]+)"), ("Tinyproxy", r"^tinyproxy(?:/([\d.]+))?"), ("Subversion", r"^SVN/([\d.]+)"), ("MiniDLNA", r"MiniDLNA/([\d.]+)"),
           ("CherryPy", r"^CherryPy/([\d.]+)"), ("gunicorn", r"^gunicorn(?:/([\d.]+))?"), ("Werkzeug", r"^Werkzeug/([\d.]+)"), ("Caddy", r"^Caddy()"), ("Kestrel", r"^Kestrel()"),
           ("Cowboy (Erlang)", r"^Cowboy()"), ("WEBrick", r"^WEBrick/([\d.]+)")]


def greeting(data: bytes) -> dict | None:
    """What a service says by itself; None when it is none of these."""
    if data[:5] == b"INFO " and b'"server_id"' in data[:4000]:                  # NATS: one line of JSON
        try:
            told = json.loads(data[5:].split(b"\r\n")[0])
            return _row("nats", "NATS server", str(told.get("version", ""))[:40], "a login is needed" if told.get("auth_required") else "says that no login is needed")
        except (ValueError, AttributeError):
            hit = re.search(rb'"version":"([\w.+-]{1,40})"', data)
            return _row("nats", "NATS server", hit[1].decode("ascii") if hit else "")
    if data[:18] == b'{"class":"VERSION"':
        hit = re.search(rb'"release":"([\w.~+-]{1,40})', data)
        return _row("gpsd", "gpsd", hit[1].decode("ascii") if hit else "", "position data of a GPS receiver without a login")
    for service, product, rule in SIGNS:
        hit = re.search(rule, data, re.S)
        if hit:
            parts = [_text(g or b"") for g in hit.groups()]
            return _row(service, product, parts[0] if parts else "", f"{LANGUAGE[product]} {parts[1]}; the program does not say its own" if len(parts) > 1 else "")
    return None
