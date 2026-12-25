"""Facts about one open port for the check engine (va-16 and later, gap G58). Every reader asks harmless questions; what cannot be read stays away from the facts."""
from __future__ import annotations

import ipaddress
import struct

from . import defaults, sshkeys, sshlists, tlslook, weblook

FAULTS = (OSError, ValueError, IndexError, KeyError, struct.error, EOFError)


def _ssh(row: dict, seconds: float) -> dict:
    got = sshlists.read(row["address"], row["port"], max(seconds, 3.0))["lists"]
    both = {k: list(dict.fromkeys(got[k] + got.get(k + " to the client", []))) for k in ("kexalgorithms", "hostkeyalgorithms", "ciphers", "macs", "compression")}
    out, shown = {**both, "terrapin": sshlists.terrapin(got)}, sshkeys.read(row["address"], row["port"], got, max(seconds, 3.0))
    sizes = [k["bits"] for k in shown["keys"] if k["bits"] and k["type"].startswith(("ssh-rsa", "ssh-dss"))]
    out.update(keys=shown["keys"], key_texts=[sshkeys.text(k) for k in shown["keys"]], key_types=[k["type"] for k in shown["keys"]], **({"key_bits": min(sizes)} if sizes else {}),
               **({"group_bits": shown["groups"]["bits"]} if shown["groups"] and shown["groups"]["bits"] else {}))
    return out if not shown["problems"] else {**out, "no_answer": shown["problems"]}


def _tls(row: dict, seconds: float) -> dict | None:
    if not row["tls"] and row["service"] not in tlslook.START and not tlslook.speaks(row["address"], row["port"], seconds):
        return None
    return tlslook.read(row["address"], row["port"], max(seconds, 3.0), row["service"] if not row["tls"] else "", row.get("name", ""))


# (key of the facts, for which rows, reader, what is sent)
READERS = [
    ("ssh", lambda r: r["service"] == "ssh", _ssh, "one line with the SSH version, then one unfinished key exchange per kind of host key (at most ten connections)"),
    ("tlsinfo", lambda r: r["protocol"] == "tcp" and (r["tls"] or r["service"] in (*tlslook.START, "") or " 400 " in r["greeting"][:20]), _tls, "up to some hundred TLS greetings per port, one for each cipher that is accepted; no connection is completed except one to read the certificate"),
    ("web", lambda r: r["service"] == "http", weblook.read, "nine ordinary web requests (GET and OPTIONS) per web server"),
    ("logins", lambda r: r.get("default_logins") and r["service"] in defaults.PAIRS, defaults.read, "only with --default-logins: at most three logins from manuals per service, two seconds apart"),
]


def facts(row: dict, seconds: float = 3.0, readers: list | None = None) -> tuple:
    """(facts, problems) of one open port. row: one entry of discover.names()."""
    out = {k: row[k] for k in ("address", "port", "protocol", "service", "product", "version", "extra", "greeting", "tls")}
    out.update({k: row[k] for k in ("smb", "ipmi", "ldap", "mssql", "llmnr", "dhcp") if row.get(k)})
    out["loopback"], problems = ipaddress.ip_address(row["address"]).is_loopback, []
    for key, fits, read, _ in READERS if readers is None else readers:
        if fits(row):
            try:
                got = read(row, seconds)
                if got is not None:
                    out[key] = got
                    if got.get("no_answer"):
                        problems.append(f"{row['address']} port {row['port']}: no answer in time for {', '.join(got['no_answer'])}")
            except FAULTS as exc:
                problems.append(f"{row['address']} port {row['port']}: {key} could not be read ({getattr(exc, 'strerror', None) or exc or type(exc).__name__})")
    return out, problems
