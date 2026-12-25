"""TLS (OpenSSL) RSA keys and OpenVPN static keys made with Debian's broken OpenSSL of 2006-09-17 to 2008-05-13 (vx-19,
CVE-2008-0166, DSA-1571). vx-15 covers SSH keys (weakkeys.py); this covers the two other lists Debian published:
openssl-blacklist (with -extra) for RSA keys of 512, 1024, 2048 and 4096 bits made by OpenSSL (keys, certificates and requests), and
openvpn-blacklist for OpenVPN static keys. They are under the GPL and do not come with this tool: whoever wants the
check makes forensicsre/data/debian_weak_tls.bin from Debian's packages (lab/make_weak_tls.py, docs/USER_GUIDE.md). Without the file every key is
"not checked", never "not in the list". It holds 64 of the 80 bits they keep of each fingerprint:
  OpenSSL: SHA-1 of the line "Modulus=HEX" that openssl rsa -noout -modulus prints (with its line end);
  OpenVPN: MD5 of the key's lines that start with a hex digit (what openvpn-vulnkey reads).
Only the public number (the modulus) of a private key is used, and only a fingerprint of a static key; nothing is stored or shown of
the secret. No key is tried against anything.
"""
from __future__ import annotations

import base64
import bisect
import hashlib
import re
import struct
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent.parent / "data" / "debian_weak_tls.bin"
SOURCE = "Debian openssl-blacklist and openssl-blacklist-extra 0.5-3 (OpenSSL RSA-512, 1024, 2048, 4096) and openvpn-blacklist 0.5 (OpenVPN static keys); CVE-2008-0166, DSA-1571"
MAX_FILE, MAX_FILES = 1 << 20, 3000
SIZES = (512, 1024, 2048, 4096)
PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)-----END \1-----", re.S)
STATIC = re.compile(r"-----BEGIN OpenVPN Static key V1-----(.*?)-----END OpenVPN Static key V1-----", re.S)
OID_RSA = bytes.fromhex("2a864886f70d010101")
# where keys and certificates of services usually stand (vuln settings reads them under the system folder)
FOLDERS = ["etc/ssl", "etc/pki", "etc/openvpn", "etc/apache2", "etc/httpd", "etc/nginx", "etc/postfix", "etc/dovecot", "etc/exim4", "etc/ldap", "etc/openldap",
           "etc/stunnel", "etc/courier", "etc/lighttpd", "etc/ipsec.d", "etc/strongswan", "etc/mysql", "etc/postgresql", "etc/cups/ssl", "etc/vsftpd", "etc/proftpd",
           "etc/webmin", "var/lib/postgresql"]
SKIP = {"etc/ssl/certs"}                                               # the trust list of the system: certificates of others, not made here
MISSING = "they are made from Debian's own packages, which are under the GPL, and do not come with this tool; docs/USER_GUIDE.md shows how to make them"
_lists: tuple | None = None


def lists() -> dict:
    """{"OPENSSL-RSA-2048": [8-byte values, sorted], ..., "OPENVPN-STATIC": [...]}; None when the list is not installed."""
    global _lists
    if _lists is None or _lists[0] != DATA:
        try:
            data = DATA.read_bytes()
        except FileNotFoundError:
            return None
        if data[:8] != b"FREWEAK1":
            raise ValueError("the list of weak Debian TLS keys is damaged")
        count, at, heads = struct.unpack_from("<I", data, 8)[0], 12, []
        for _ in range(count):
            heads.append((data[at:at + 16].rstrip(b"\0").decode("ascii"), struct.unpack_from("<I", data, at + 16)[0]))
            at += 20
        found = {}
        for name, n in heads:
            found[name] = [data[at + 8 * i:at + 8 * i + 8] for i in range(n)]
            at += 8 * n
        _lists = (DATA, found)
    return _lists[1]


def _state(name: str, hexdigest: str) -> str:
    every = lists()
    if every is None:
        return "not checked"
    known = every[name]
    value = bytes.fromhex(hexdigest[-16:])
    at = bisect.bisect_left(known, value)
    return "weak" if at < len(known) and known[at] == value else "not in the list"


def judge_modulus(n: int) -> dict:
    """{"group", "fingerprint", "state"}: state "weak", "not in the list", "not covered" (a size the list does not hold) or "not checked" (no list)."""
    bits = n.bit_length()
    digest = hashlib.sha1(f"Modulus={n:X}\n".encode(), usedforsecurity=False).hexdigest()
    if bits not in SIZES:
        return {"group": f"RSA-{bits}", "fingerprint": digest, "state": "not covered"}
    return {"group": f"RSA-{bits}", "fingerprint": digest, "state": _state(f"OPENSSL-RSA-{bits}", digest)}


def judge_static(body: str) -> dict:
    lines = "".join(line + "\n" for line in body.replace("\r\n", "\n").split("\n") if re.match(r"[0-9a-f]", line))
    return judge_static_md5(hashlib.md5(lines.encode("ascii", "replace"), usedforsecurity=False).hexdigest())


def judge_static_md5(digest: str) -> dict:
    return {"group": "OpenVPN static key", "fingerprint": digest, "state": _state("OPENVPN-STATIC", digest)}


def _tlv(data: bytes, at: int) -> tuple:
    """(tag, start of the value, end of the value)"""
    tag, first = data[at], data[at + 1]
    at += 2
    if first & 0x80:
        n = first & 0x7F
        if not 0 < n <= 4:
            raise ValueError("length")
        size, at = int.from_bytes(data[at:at + n], "big"), at + n
    else:
        size = first
    if at + size > len(data):
        raise ValueError("cut short")
    return tag, at, at + size


def _items(data: bytes, start: int, end: int) -> list:
    out = []
    while start < end:
        tag, a, b = _tlv(data, start)
        out.append((tag, a, b))
        start = b
    return out


def _integer(data: bytes, item: tuple) -> int:
    if item[0] != 0x02:
        raise ValueError("not a number")
    return int.from_bytes(data[item[1]:item[2]], "big")


def _from_spki(data: bytes, item: tuple) -> int | None:
    alg, bits = _items(data, item[1], item[2])[:2]
    if data[_items(data, alg[1], alg[2])[0][1]:_items(data, alg[1], alg[2])[0][2]] != OID_RSA or bits[0] != 0x03:
        return None
    inner = data[bits[1] + 1:bits[2]]
    return _integer(inner, _items(inner, *_tlv(inner, 0)[1:])[0])


def modulus(kind: str, der: bytes) -> int | None:
    """The RSA modulus of one PEM block, None for other key kinds. ValueError for damaged data."""
    top = _tlv(der, 0)
    parts = _items(der, top[1], top[2])
    if kind == "RSA PRIVATE KEY":                                       # PKCS #1: version, n, e, ...
        return _integer(der, parts[1])
    if kind == "RSA PUBLIC KEY":
        return _integer(der, parts[0])
    if kind == "PRIVATE KEY":                                           # PKCS #8: version, algorithm, the PKCS #1 key in an octet string
        alg = _items(der, parts[1][1], parts[1][2])[0]
        if der[alg[1]:alg[2]] != OID_RSA:
            return None
        inner = der[parts[2][1]:parts[2][2]]
        return _integer(inner, _items(inner, *_tlv(inner, 0)[1:])[1])
    if kind == "PUBLIC KEY":
        return _from_spki(der, top)
    if kind in ("CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"):
        tbs = _items(der, parts[0][1], parts[0][2])
        i = 1 if tbs[0][0] == 0xA0 else 0
        return _from_spki(der, tbs[i + 5])
    if kind in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
        info = _items(der, parts[0][1], parts[0][2])                    # version, subject, the public key
        return _from_spki(der, info[2])
    return None


KINDS = {"RSA PRIVATE KEY", "RSA PUBLIC KEY", "PRIVATE KEY", "PUBLIC KEY", "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE", "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"}


def scan_text(text: str) -> tuple:
    """([{"what", "group", "fingerprint", "state"}], notes) for every RSA key, certificate, request and OpenVPN static key in one text."""
    rows, notes = [], []
    for m in PEM.finditer(text):
        kind, body = m[1], m[2]
        if kind == "ENCRYPTED PRIVATE KEY" or "Proc-Type: 4,ENCRYPTED" in body:
            notes.append("a private key locked with a password: its number was not read (a certificate of the same key is checked if it stands beside it)")
            continue
        if kind not in KINDS:
            continue
        try:
            n = modulus(kind, base64.b64decode(re.sub(r"[^A-Za-z0-9+/=]", "", body)))
        except (ValueError, IndexError):
            notes.append(f"a block '{kind}' could not be read")
            continue
        if n is not None:
            rows.append({"what": kind.lower(), **judge_modulus(n)})
    for m in STATIC.finditer(text):
        rows.append({"what": "OpenVPN static key", **judge_static(m[1])})
    return rows, notes


# vx-19, over a login: the computer itself names the files; only public blocks (certificates, requests, public keys) leave it, the
# public number of a private key as its own openssl prints it (Modulus=...), and the MD5 of the lines of an OpenVPN static key
PUBLIC_BLOCKS = "CERTIFICATE|X509 CERTIFICATE|TRUSTED CERTIFICATE|CERTIFICATE REQUEST|NEW CERTIFICATE REQUEST|PUBLIC KEY|RSA PUBLIC KEY"


def login_script() -> str:
    folders = " ".join("/" + f for f in FOLDERS)
    return (f"for d in {folders}; do [ -d \"$d\" ] && find \"$d\" -xdev -type f -size -1024k ! -path '/etc/ssl/certs/*' -print; done | head -n {MAX_FILES} | "
            "while IFS= read -r f; do [ -r \"$f\" ] || { echo \"UNREADABLE $f\"; continue; }; grep -q -e '-----BEGIN' \"$f\" || continue; echo \"FILE $f\"; "
            f"awk '/-----BEGIN ({PUBLIC_BLOCKS})-----/{{p=1}} p{{print}} /-----END /{{p=0}}' \"$f\"; "
            "if grep -q -e 'PRIVATE KEY-----' \"$f\"; then if command -v openssl | grep -q .; then openssl rsa -noout -modulus -passin pass: -in \"$f\" || echo NOMODULUS; "
            "else echo NOOPENSSL; fi; fi; if grep -q -e '-----BEGIN OpenVPN Static key V1-----' \"$f\"; then echo \"STATICMD5 $(sed '/^[^0-9a-f]/d' \"$f\" | md5sum)\"; fi; done")


def from_login(text: str) -> tuple:
    """([rows], notes) from the answer of login_script()."""
    rows, notes, name, part = [], [], None, []

    def flush():
        if name is None:
            return
        found, more = scan_text("\n".join(part))
        rows.extend({"file": name.lstrip("/"), **r} for r in found)
        notes.extend(f"{name.lstrip('/')}: {n}" for n in more)
        for line in part:
            if line.startswith("Modulus="):
                try:
                    n = int(line[8:].strip(), 16)
                except ValueError:
                    continue
                if not any(r["file"] == name.lstrip("/") and r["fingerprint"] == judge_modulus(n)["fingerprint"] for r in rows):
                    rows.append({"file": name.lstrip("/"), "what": "private key (its public number, read there by openssl)", **judge_modulus(n)})
            elif line.startswith("STATICMD5 ") and re.fullmatch(r"[0-9a-f]{32}", line.split()[1] if len(line.split()) > 1 else ""):
                rows.append({"file": name.lstrip("/"), "what": "OpenVPN static key (its MD5, made there)", **judge_static_md5(line.split()[1])})
            elif line == "NOMODULUS":
                notes.append(f"{name.lstrip('/')}: a private key whose number openssl there could not read (locked with a password, or not RSA)")
            elif line == "NOOPENSSL":
                notes.append(f"{name.lstrip('/')}: a private key; the computer has no openssl to read its public number")

    for line in text.splitlines():
        if line.startswith("UNREADABLE /"):
            notes.append(f"{line[11:].lstrip('/')} may not be read with the rights of this user (--sudo reads it)")
        elif line.startswith("FILE /"):
            flush()
            name, part = line[5:], []
        elif name is not None:
            part.append(line)
    flush()
    return rows, list(dict.fromkeys(notes))


def scan(system) -> tuple:
    """([{"file", "what", "group", "fingerprint", "state"}], notes) for the files in the usual folders of a system folder."""
    system, rows, notes, seen = Path(system), [], [], 0
    for folder in FOLDERS:
        top = system / folder
        if not top.is_dir():
            continue
        for path in sorted(top.rglob("*")):
            rel = path.relative_to(system).as_posix()
            if any(rel == s or rel.startswith(s + "/") for s in SKIP) or not path.is_file() or path.is_symlink():
                continue
            seen += 1
            if seen > MAX_FILES:
                notes.append(f"only the first {MAX_FILES} files of the usual folders were read")
                return rows, list(dict.fromkeys(notes))
            try:
                if path.stat().st_size > MAX_FILE:
                    continue
                text = path.read_bytes().decode("latin-1")
            except OSError as exc:
                notes.append(f"{rel} could not be read ({exc.strerror or exc})")
                continue
            if "-----BEGIN" not in text:
                continue
            found, more = scan_text(text)
            rows += [{"file": rel, **r} for r in found]
            notes += [f"{rel}: {n}" for n in more]
    return rows, list(dict.fromkeys(notes))
