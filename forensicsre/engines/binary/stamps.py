"""The time stamp of a program's signature, and the list of trusted roots (gap G3, re-12). Own code, nothing is looked up.

Analogy: a notary puts a dated stamp over the signature. If the stamp fits, the signature existed at that time, so a
certificate that ended later does not matter. Two kinds exist: the old countersignature and RFC 3161 tokens.

The trust list is Windows' own list of root certificates, read from a registry (the running Windows, or a SOFTWARE hive).
It is the list of the computer it was read from, at the time it was read; it is not a statement about the file.

Not here: revocation (it needs the internet), and whether the notary's clock was right.
"""
from __future__ import annotations

import hashlib
import struct
import sys

from .authenticode import _Bad, _children, _node, _value, _want
from .certchain import DIGEST_OIDS, _blob, _cert, _header_len, _link, _signature_ok, _time

OID_COUNTER = bytes.fromhex("2a864886f70d010906")
OID_RFC3161 = bytes.fromhex("2b060104018237030301")
OID_SIGNING_TIME = bytes.fromhex("2a864886f70d010905")
OID_MESSAGE_DIGEST = bytes.fromhex("2a864886f70d010904")
OID_TST_INFO = bytes.fromhex("2a864886f70d0109100104")
OID_EKU = bytes.fromhex("551d25")
OID_STAMPING = bytes.fromhex("2b06010505070308")
STORES = ("ROOT", "AuthRoot")
BASE = r"Microsoft\SystemCertificates"


def _certs(buf: bytes, signed: list) -> list:
    part = next((n for n in signed[3:] if n[0] == 0xA0), None)
    out = []
    for n in _children(buf, part) if part else []:
        if n[0] == 0x30:
            try:
                out.append({**_cert(buf, n), "may_stamp": _may_stamp(buf, n)})
            except (_Bad, IndexError, ValueError):
                continue
    return out


def _may_stamp(buf: bytes, node) -> bool:
    """Does the certificate say that it is for time stamping (extended key usage)?"""
    for part in _children(buf, _children(buf, node)[0]):
        if part[0] != 0xA3:
            continue
        for extension in _children(buf, _children(buf, part)[0]):
            kids = _children(buf, extension)
            if _value(buf, kids[0]) == OID_EKU:
                blob = _value(buf, kids[-1])
                return any(_value(blob, n) == OID_STAMPING for n in _children(blob, _node(blob, 0, len(blob))))
    return False


def _signer_info(buf: bytes, node) -> dict:
    parts = _children(buf, node)
    issuer, serial = _children(buf, _want(parts, 1, 0x30, "the issuer of the stamp"))[:2]
    out = {"issuer_raw": _value(buf, issuer), "serial": _value(buf, serial).hex().lstrip("0").upper() or "0",
           "hash": DIGEST_OIDS.get(_value(buf, _children(buf, parts[2])[0])), "digest": None, "time": None, "unsigned": None}
    i = 3
    if parts[i][0] != 0xA0:
        raise _Bad("the stamp has no signed attributes")
    out["signed"] = b"\x31" + buf[parts[i][1] - _header_len(buf, parts[i]) + 1:parts[i][2]]
    for attribute in _children(buf, parts[i]):
        kids = _children(buf, attribute)
        kind, value = _value(buf, kids[0]), _children(buf, kids[1])[0]
        if kind == OID_MESSAGE_DIGEST:
            out["digest"] = _value(buf, value)
        elif kind == OID_SIGNING_TIME:
            out["time"] = _time(buf, value)
    out["value"] = _value(buf, _want(parts, i + 2, 4, "the signature of the stamp"))
    out["unsigned"] = next((p for p in parts[i + 3:] if p[0] == 0xA1), None)
    return out


def _fits(hash_name: str | None, data: bytes, digest: bytes | None) -> bool:
    return bool(hash_name and digest) and hashlib.new(hash_name, data, usedforsecurity=False).digest() == digest


def _chain(signer: dict, certs: list) -> tuple:
    """Subjects upward as far as the file goes, whether each step verified, and the last certificate."""
    names, current, good = [signer["subject"]], signer, True
    while current["subject_raw"] != current["issuer_raw"] and len(names) < 10:
        above = [c for c in certs if c["subject_raw"] == current["issuer_raw"] and c["subject"] not in names]
        step = next((c for c in above if _link(current, c) == "verified"), None)
        if step is None:
            good = good and not above
            break
        current = step
        names.append(step["subject"])
    return names, good, current


def _judge(info: dict, certs: list, res: dict):
    signer = next((c for c in certs if c["serial"] == info["serial"] and c["issuer_raw"] == info["issuer_raw"]), None)
    if signer is None:
        res["problem"] = "the certificate of the stamping service is not in the file"
        return
    res["by"], res["for_stamping"] = signer["subject"], signer["may_stamp"]
    if not signer["key"]:
        res["problem"] = f"its signature was not checked (key kind {signer['key_kind']})"
        return
    if not _signature_ok(signer["key"], info["hash"], info["value"], info["signed"]):
        res["problem"], res["wrong"] = "its signature does not verify", True
        return
    res["chain"], good, top = _chain(signer, certs)
    res["top"] = {k: top[k] for k in ("subject", "issuer", "issuer_raw", "subject_raw", "thumbprint_sha1", "sig_hash", "sig_kind", "signature", "tbs", "key", "key_kind")}
    if not good:
        res["problem"], res["wrong"] = "a certificate of the stamping service does not verify", True
    elif not signer["not_before"] <= res["time"] <= signer["not_after"]:
        res["problem"], res["wrong"] = "its time lies outside the life of the stamping certificate", True
    else:
        res["ok"] = True


def _token(buf: bytes, kids: list) -> list:
    """The parts of an RFC 3161 token (it is a signature of its own)."""
    return _children(buf, _children(buf, _children(buf, _children(buf, kids[1])[0])[1])[0])


def token_certificates(buf: bytes) -> list:
    """The certificates that travel inside the RFC 3161 token of a signature, as DER. The old countersignature has none of its own."""
    out = []
    try:
        signed = _children(buf, _children(buf, _children(buf, _node(buf, 0, len(buf)))[1])[0])
        unsigned = _signer_info(buf, _children(buf, signed[-1])[0])["unsigned"]
        for attribute in _children(buf, unsigned) if unsigned else []:
            kids = _children(buf, attribute)
            if _value(buf, kids[0]) == OID_RFC3161:
                holder = next((n for n in _token(buf, kids)[3:] if n[0] == 0xA0), None)
                out += [bytes(buf[n[1] - _header_len(buf, n):n[2]]) for n in (_children(buf, holder) if holder else []) if n[0] == 0x30]
    except (_Bad, struct.error, IndexError, ValueError):
        pass
    return out


def read(data: bytes, parsed: dict) -> dict | None:
    """The first time stamp of the first signature: {"kind", "time", "by", "ok", "problem", ...}. None: no signature to read."""
    try:
        buf = _blob(data, parsed)
    except (struct.error, IndexError):
        return None
    return None if buf is None else read_blob(buf)


def read_blob(buf: bytes) -> dict | None:
    """The first time stamp of one signature (PKCS#7) that was already taken out of its file."""
    try:
        outer = _children(buf, _node(buf, 0, len(buf)))
        signed = _children(buf, _children(buf, outer[1])[0])
        signer = _signer_info(buf, _children(buf, signed[-1])[0])
    except (_Bad, struct.error, IndexError, ValueError):
        return None
    res = {"kind": None, "time": None, "by": None, "ok": False, "wrong": False, "problem": None, "chain": [], "for_stamping": None, "top": None}
    try:
        for attribute in _children(buf, signer["unsigned"]) if signer["unsigned"] else []:
            kids = _children(buf, attribute)
            kind = _value(buf, kids[0])
            if kind == OID_COUNTER:
                res["kind"] = "countersignature"
                info = _signer_info(buf, _children(buf, kids[1])[0])
                res["time"] = info["time"]
                if not info["time"]:
                    res["problem"] = "it holds no time"
                elif not _fits(info["hash"], signer["value"], info["digest"]):
                    res["problem"], res["wrong"] = "it belongs to another signature", True
                else:
                    _judge(info, _certs(buf, signed), res)
                break
            if kind == OID_RFC3161:
                res["kind"] = "RFC 3161"
                token = _token(buf, kids)
                content = _children(buf, token[2])
                if _value(buf, content[0]) != OID_TST_INFO:
                    raise _Bad("the token holds no time")
                raw = _value(buf, _children(buf, content[1])[0])
                fields = _children(raw, _node(raw, 0, len(raw)))
                imprint = _children(raw, fields[2])
                res["time"] = _time(raw, fields[4]) if b"." not in _value(raw, fields[4]) else \
                    _time(_value(raw, fields[4]).split(b".")[0] + b"Z", (0x18, 0, 15))
                info = _signer_info(buf, _children(buf, token[-1])[0])
                if not _fits(DIGEST_OIDS.get(_value(raw, _children(raw, imprint[0])[0])), signer["value"], _value(raw, imprint[1])):
                    res["problem"], res["wrong"] = "it belongs to another signature", True
                elif not _fits(info["hash"], raw, info["digest"]):
                    res["problem"], res["wrong"] = "its content was changed", True
                else:
                    _judge(info, _certs(buf, token) + _certs(buf, signed), res)
                break
    except (_Bad, struct.error, IndexError, ValueError, UnicodeDecodeError) as exc:
        res["problem"] = f"it could not be read ({exc})"
    return res


# ------------------------------------------------------------------------------------------------ trust list
def blob_cert(blob: bytes) -> bytes | None:
    """The certificate inside a registry value "Blob": a row of (kind, 1, size, data); kind 32 is the certificate."""
    p = 0
    while p + 12 <= len(blob):
        kind, _one, size = struct.unpack_from("<III", blob, p)
        if p + 12 + size > len(blob):
            return None
        if kind == 32:
            return blob[p + 12:p + 12 + size]
        p += 12 + size
    return None


def _add(store: dict, name: str, blob, where: str):
    der = blob_cert(bytes(blob)) if blob else None
    if not der:
        return
    try:
        cert = _cert(der, _node(der, 0, len(der)))
    except (_Bad, IndexError, ValueError, UnicodeDecodeError):
        store["unread"] += 1
        return
    if cert["thumbprint_sha1"] == name.lower():
        store[where][cert["thumbprint_sha1"]] = cert


def from_hive(data: bytes) -> dict:
    """The trust list of a SOFTWARE hive (evidence)."""
    from ..windows import regf
    store = {"source": "SOFTWARE hive", "roots": {}, "blocked": {}, "unread": 0}
    hive = regf.Hive(data)
    for name in (*STORES, "Disallowed"):
        key = hive.key(rf"{BASE}\{name}\Certificates")
        for sub in key.subkeys() if key else []:
            value = sub.value("Blob")
            _add(store, sub.name, value.data if value else None, "blocked" if name == "Disallowed" else "roots")
    return store


def from_this_computer() -> dict | None:
    """The trust list of the Windows that runs the tool; read only. None on other systems."""
    if sys.platform != "win32":
        return None
    import winreg
    store = {"source": "the Windows that ran this tool", "roots": {}, "blocked": {}, "unread": 0}
    for name in (*STORES, "Disallowed"):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\{BASE}\{name}\Certificates") as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    thumb = winreg.EnumKey(key, i)
                    with winreg.OpenKey(key, thumb) as sub:
                        _add(store, thumb, winreg.QueryValueEx(sub, "Blob")[0], "blocked" if name == "Disallowed" else "roots")
        except OSError:
            continue
    return store if store["roots"] else None


def attach(data: bytes, parsed: dict, chain: dict | None, store: dict | None) -> dict | None:
    """Adds the time stamp, and the comparison with the trust list when there is one, to the result of certchain.read()."""
    return attach_blob(_blob(data, parsed), chain, store) if chain and chain.get("ok") else chain


def attach_blob(buf: bytes, chain: dict | None, store: dict | None) -> dict | None:
    if not chain or not chain.get("ok"):
        return chain
    stamp = read_blob(buf)
    if stamp is None:
        return chain
    stamp_root = root_of(stamp.pop("top"), store)
    chain["timestamp"] = {**stamp, "root": stamp_root and stamp_root["subject"]}
    if store:
        signed = _children(buf, _children(buf, _children(buf, _node(buf, 0, len(buf)))[1])[0])
        last = next((c for c in _certs(buf, signed) if c["thumbprint_sha1"] == chain["chain"][-1]["thumbprint_sha1"]), None)
        root = root_of(last, store)
        chain.update(root=root and {k: root[k] for k in ("subject", "thumbprint_sha1", "not_before", "not_after")},
                     root_source=store["source"], roots_read=len(store["roots"]),
                     blocked=[c["subject"] for c in chain["chain"] if c["thumbprint_sha1"] in store["blocked"]])
    return chain


def root_of(top: dict | None, store: dict | None) -> dict | None:
    """The root of the list above the last certificate of a chain (or that certificate itself)."""
    if not top or not store:
        return None
    if top["thumbprint_sha1"] in store["roots"]:
        return store["roots"][top["thumbprint_sha1"]]
    return next((r for r in store["roots"].values() if r["subject_raw"] == top["issuer_raw"] and _link(top, r) == "verified"), None)
