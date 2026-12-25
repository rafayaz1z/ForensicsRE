"""Windows security catalogs (.cat): a signed list of file hashes (re-21, gap G3). Own reader, nothing is looked up on the internet.

Analogy: many Windows programs carry no seal of their own; their fingerprints stand on one signed list instead. This module reads such a
list, checks the signature of the list, and says whether a given program is on it. Being on a list says who vouched for exactly these
bytes; not being on this list says nothing.
"""
from __future__ import annotations

import hashlib
import struct
from datetime import datetime, timezone

from . import certchain, stamps
from .authenticode import PAGE_CLASS, _Bad, _children, _node, _page_table, _pages, _value, _want, pages_text
from .certchain import DIGEST_OIDS

OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")
OID_CTL = bytes.fromhex("2b0601040182370a01")
OID_INDIRECT = bytes.fromhex("2b060104018237020104")
OID_MESSAGE_DIGEST = bytes.fromhex("2a864886f70d010904")
MAX_MEMBERS = 200000


def is_catalog(data: bytes) -> bool:
    return data[:1] == b"\x30" and OID_SIGNED_DATA in data[:40] and OID_CTL in data[:90]


def _tag(raw: bytes) -> bytes | None:
    """The name of a member: the hash itself, or (older lists) the hash as hex text in UTF-16."""
    if len(raw) in (20, 32):
        return raw
    try:
        text = raw.decode("utf-16-le").rstrip("\0")
        return bytes.fromhex(text) if len(text) in (40, 64) else None
    except (UnicodeDecodeError, ValueError):
        return None


def _long_list(data: bytes, node):
    """Like _children(), for a list that may have many thousands of entries."""
    at, count = node[1], 0
    while at < node[2]:
        one = _node(data, at, node[2])
        count += 1
        if count > MAX_MEMBERS:
            raise _Bad("the list is too long")
        yield one
        at = one[2]


def read(data: bytes, store: dict | None = None) -> dict:
    """{"ok", "error", "hashes": {sha1 or sha256 bytes}, "members", "list_time", "chain": like certchain.read(), "content_fits"}"""
    res = {"ok": False, "error": None, "hashes": set(), "members": 0, "without_hash": 0, "list_time": None, "chain": None, "content_fits": None, "pages": {}, "page_notes": 0}
    try:
        outer = _children(data, _node(data, 0, len(data)))
        if _value(data, outer[0]) != OID_SIGNED_DATA:
            raise _Bad("it is not signed data")
        signed = _children(data, _children(data, outer[1])[0])
        info = _children(data, signed[2])
        if _value(data, info[0]) != OID_CTL:
            raise _Bad("it is not a list of hashes")
        body = _children(data, info[1])[0]
        fields = _children(data, body)
        members = None
        for i, field in enumerate(fields):
            if field[0] in (0x17, 0x18) and res["list_time"] is None:
                res["list_time"] = certchain._time(data, field)
                members = next((f for f in fields[i + 2:] if f[0] == 0x30), None)
        for member in _long_list(data, members) if members else []:
            res["members"] += 1
            kids, found = _children(data, member), set()
            name = _tag(_value(data, kids[0]))
            if name:
                found.add(name)
            for attribute in _children(data, kids[1]) if len(kids) > 1 else []:
                pair = _children(data, attribute)
                if _value(data, pair[0]) != OID_INDIRECT:
                    continue
                content = _children(data, _children(data, pair[1])[0])
                digest = _children(data, content[1])
                if _value(data, _children(data, digest[0])[0]) in DIGEST_OIDS:
                    found.add(_value(data, digest[1]))
                    if PAGE_CLASS in data[content[0][1]:content[0][2]]:
                        try:
                            res["pages"][_value(data, digest[1])] = _page_table(data, _children(data, pair[1])[0])
                        except (_Bad, IndexError):
                            res["page_notes"] += 1
            res["hashes"] |= found
            res["without_hash"] += not found
        chain = {"ok": False, "error": None, "certificates": 0, "signer": None, "chain": [], "ends_at_self_signed": False, "signer_signature": None,
                 "expired_now": [], "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
        signer = _children(data, _want(_children(data, signed[-1]), 0, 0x30, "the signer"))
        kind = DIGEST_OIDS.get(_value(data, _children(data, signer[2])[0]))
        for attribute in _children(data, _want(signer, 3, 0xA0, "the signed attributes")):
            pair = _children(data, attribute)
            if _value(data, pair[0]) == OID_MESSAGE_DIGEST and kind:
                res["content_fits"] = hashlib.new(kind, _value(data, body), usedforsecurity=False).digest() == _value(data, _children(data, pair[1])[0])
        certchain._read(data, chain)
        res["chain"], res["ok"] = stamps.attach_blob(data, chain, store), True         # reva-final-04: the time stamp and the root of the list
    except (_Bad, ValueError, IndexError, UnicodeDecodeError, struct.error) as exc:
        res["error"] = f"could not parse: {exc}"
    return res


def file_hashes(data: bytes) -> dict:
    """The hashes a catalog would hold for this program: without its checksum, the entry of the signature table and that table."""
    optional = struct.unpack_from("<I", data, 0x3C)[0] + 24
    entry = optional + (112 if struct.unpack_from("<H", data, optional)[0] == 0x20B else 96) + 32
    table, size = struct.unpack_from("<II", data, entry)
    if not size or not entry < table <= table + size <= len(data):
        table, size = len(data), 0
    out, view = {}, memoryview(data)
    for name in ("sha1", "sha256"):
        digest = hashlib.new(name, usedforsecurity=False)
        for start, end in ((0, optional + 64), (optional + 68, entry), (entry + 8, table), (table + size, len(data))):
            digest.update(view[start:end])
        digest.update(bytes(-(len(data) - size) % 8))                           # the length is filled up to a multiple of 8
        out[name] = digest.digest()
    return out


def state(res: dict) -> str:
    """What may be said about the signature of the list."""
    chain = res["chain"]
    if not chain or not chain["ok"]:
        return f"its signature could not be read ({(chain or {}).get('error') or 'damaged'})"
    if res["content_fits"] is False:
        return "the list does NOT match its signed hash"
    links = [c["link"] for c in chain["chain"]] + [chain["signer_signature"]]
    if any(not k.startswith(("verified", "issuer not in", "not checked", "self-signed, not checked")) for k in links):
        return "a step of its signature does NOT verify"
    if (certchain.state(chain) or {}).get("stamp_wrong"):
        return "its time stamp does NOT fit"
    if res["content_fits"] is None or any("not checked" in k for k in links):
        return "its signature was read, but not every step could be checked"
    return "its signature verifies as far as the file goes"


def _not_checked(res: dict) -> list:
    chain = res["chain"] or {}
    stamp = chain.get("timestamp") or {}
    return ["whether a certificate was revoked (nothing was looked up; see run.py revocation)", *([] if "root" in chain else ["whether the root of the signer is trusted by Windows (there was no trust list to compare with)"]),
            *([] if stamp.get("ok") or stamp.get("wrong") else ["the time stamp of the list" + (f" ({stamp['problem']})" if stamp.get("problem") else "")]), "what the listed programs do"]


def _about(res: dict) -> str:
    """The time stamp and the root of the list, in one or two lines."""
    chain = res["chain"] or {}
    stamp, out = chain.get("timestamp"), []
    if stamp:
        out.append(f"Time stamp ({stamp['kind']}): {stamp['time']}, by {stamp['by']!r}: " + ("it fits this signature." if stamp["ok"] else f"it does NOT fit ({stamp['problem']})." if stamp["wrong"] else f"not checked ({stamp['problem']}).")
                   if stamp["kind"] else "The list has no time stamp.")
    if "root" in chain:
        out.append(f"Root of the signer: {'in' if chain['root'] else 'NOT in'} the trust list of {chain['root_source']}" + (f" ({chain['root']['subject']!r})." if chain["root"] else "."))
    return "\n".join(out)


def finding(res: dict) -> dict:
    """The finding for a catalog that is the evidence itself."""
    if not res["ok"]:
        return {"title": "Windows security catalog: could not be read", "severity": "info", "confidence": "high", "detail": f"Reason: {res['error']}.",
                "tags": ["signature", "catalog", "could-not-parse"], "not_checked": ["the whole list"]}
    how, signer = state(res), (res["chain"].get("signer") or {}).get("subject")
    return {"title": f"Windows security catalog: {res['members']} entries, signer {signer}; {how}", "severity": "medium" if "NOT" in how else "info",
            "confidence": "high", "tags": ["signature", "catalog"], "not_checked": _not_checked(res),
            "detail": f"A signed list of file hashes, made on {res['list_time']}. Different hashes: {len(res['hashes'])}; entries without one: {res['without_hash']}; with page hashes: {len(res['pages'])}.\n"
                      f"Signer (text read from the file): {signer}.\n" + "\n".join(f"- {c['subject']!r}: {c['link']}" for c in res["chain"]["chain"]) + "\n" + _about(res)}


def compare(data: bytes, lists: list) -> dict | None:
    """Finding for a program and the catalogs of the case. lists: [(evidence id, read())] of the catalogs in the case."""
    lists = [(name, r) for name, r in lists if r["ok"]]
    if not lists:
        return None
    try:
        hashes = file_hashes(data)
    except struct.error:
        return None
    hit = next(((name, r, kind) for name, r in lists for kind, value in hashes.items() if value in r["hashes"]), None)
    shown = "\n".join(f"{k.upper()} without checksum and signature entry: {v.hex()}" for k, v in hashes.items())
    if hit is None:
        return {"title": f"Not in the {len(lists)} security catalog{'s' if len(lists) > 1 else ''} of this case", "severity": "info", "confidence": "high",
                "detail": f"The hash of this program is not in {', '.join(n for n, _ in lists)}.\n{shown}\n"
                          "This is normal for most programs; Windows has thousands of catalogs.", "tags": ["signature", "catalog"],
                "not_checked": ["all other catalogs"]}
    name, r, kind = hit
    table, pages = r["pages"].get(hashes[kind]), ""
    if table:
        try:
            pages = "\n" + pages_text({"algorithm": table[0], **_pages(data, *table[1:])}).rstrip()
        except (_Bad, struct.error, IndexError):
            pages = "\nPage hashes: present in the catalog, but not compared."
    signer = (r["chain"].get("signer") or {}).get("subject")
    return {"title": f"Listed in the security catalog {name}, signer {signer}; {state(r)}", "severity": "info", "confidence": "high",
            "detail": f"The {kind.upper()} of this program stands in catalog {name}. The list vouches for exactly these bytes.\n{shown}{pages}\n{_about(r)}",
            "tags": ["signature", "catalog"], "not_checked": _not_checked(r)}
