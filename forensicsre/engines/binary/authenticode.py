"""Does a Windows program match the hash stored in its embedded signature? (gap G3, branch signature-check)

Analogy: a sealed parcel with a packing list. This compares the content with the list. It does not check who
sealed the parcel, or whether the seal itself is real.

What is compared:
  1. the Authenticode hash of the file (every byte except the checksum field, the directory entry of the signature
     table and the table itself) with the hash stored in the signature (SpcIndirectDataContent);
  2. the hash of that stored block with the messageDigest value in the signed attributes.

What is never claimed here: signer trust, dates, revocation. The certificate chain and the signature value (RSA) are
checked by certchain.py; when it could read them, the texts below say so (res["chain"]), otherwise "not checked".
Own DER reader, standard library only; damaged data gives "not_read", never a guess.
"""
from __future__ import annotations

import hashlib
import struct

HASHES = {
    bytes.fromhex("2a864886f70d0205"): ("MD5", "md5"),
    bytes.fromhex("2b0e03021a"): ("SHA-1", "sha1"),
    bytes.fromhex("608648016503040201"): ("SHA-256", "sha256"),
    bytes.fromhex("608648016503040202"): ("SHA-384", "sha384"),
    bytes.fromhex("608648016503040203"): ("SHA-512", "sha512"),
}
OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")
OID_SPC_INDIRECT = bytes.fromhex("2b060104018237020104")
OID_MESSAGE_DIGEST = bytes.fromhex("2a864886f70d010904")
OID_NESTED = bytes.fromhex("2b060104018237020401")
OID_PE_IMAGE = bytes.fromhex("2b06010401823702010f")
PAGE_CLASS = bytes.fromhex("a6b586d5b4a12466ae05a217da8e60d6")     # "the page hashes follow", in SpcPeImageData
PAGE_HASHES = {bytes.fromhex("2b060104018237020301"): ("SHA-1", "sha1"), bytes.fromhex("2b060104018237020302"): ("SHA-256", "sha256")}
MAX_PAGES = 1 << 20                                                # 4 GiB of pages of 4 KiB
OID_COMMON_NAME, OID_ORGANIZATION = bytes.fromhex("550403"), bytes.fromhex("55040a")
TEXT = {0x0C: "utf-8", 0x13: "ascii", 0x14: "latin-1", 0x16: "ascii", 0x1E: "utf-16-be"}
MAX_CHILDREN = 4096
MAX_NAME = 200
CHUNK = 1 << 20

NOT_CHECKED = [
    "signer trust: whether the signer is who the signature names, and whether to trust that signer",
    "the certificate chain: issuer, root, expiry dates and revocation, and any time stamp",
    "the signature value itself: someone could replace the stored hash and the signature data together, "
    "so a match alone does not show who signed the file",
]


class _Bad(Exception):
    pass


def _node(buf: bytes, pos: int, end: int):
    """(tag, content start, content end) of the DER value at pos."""
    if pos + 2 > end:
        raise _Bad("a value is cut short")
    tag, n = buf[pos], buf[pos + 1]
    pos += 2
    if tag & 0x1F == 0x1F:
        raise _Bad("a long tag number is not expected here")
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4 or pos + k > end:
            raise _Bad("a length field could not be read")
        n = int.from_bytes(buf[pos:pos + k], "big")
        pos += k
    if pos + n > end:
        raise _Bad("a value is longer than the data around it")
    return tag, pos, pos + n


def _children(buf: bytes, node) -> list:
    out, pos, end = [], node[1], node[2]
    while pos < end:
        if len(out) >= MAX_CHILDREN:
            raise _Bad("too many values in one list")
        child = _node(buf, pos, end)
        out.append(child)
        pos = child[2]
    return out


def _want(nodes: list, index: int, tag: int, what: str):
    if index >= len(nodes) or nodes[index][0] != tag:
        raise _Bad(f"{what} was not found where it should be")
    return nodes[index]


def _value(buf: bytes, node) -> bytes:
    return buf[node[1]:node[2]]


def _name(buf: bytes, subject) -> str | None:
    """Common name, else organization, of an X.501 name."""
    best = {}
    for rdn in _children(buf, subject):
        for pair in _children(buf, rdn):
            kids = _children(buf, pair)
            if len(kids) == 2 and kids[0][0] == 6 and kids[1][0] in TEXT:
                best.setdefault(_value(buf, kids[0]),
                                _value(buf, kids[1]).decode(TEXT[kids[1][0]], "replace")[:MAX_NAME])
    return best.get(OID_COMMON_NAME) or best.get(OID_ORGANIZATION)


def _signer_name(buf: bytes, certificates, issuer_serial) -> str | None:
    """The name in the certificate that has the signer's issuer and serial number. A name read, not checked."""
    try:
        issuer, serial = (_value(buf, n) for n in _children(buf, issuer_serial)[:2])
        for cert in _children(buf, certificates) if certificates else []:
            if cert[0] != 0x30:
                continue
            tbs = _children(buf, _want(_children(buf, cert), 0, 0x30, "a certificate"))
            i = 1 if tbs and tbs[0][0] == 0xA0 else 0
            if len(tbs) > i + 4 and _value(buf, tbs[i]) == serial and _value(buf, tbs[i + 2]) == issuer:
                return _name(buf, tbs[i + 4])
    except (_Bad, ValueError):
        pass
    return None


def _page_table(buf: bytes, content) -> tuple | None:
    """(hash label, hash name, [(file offset, hash), ...]) of the page hashes in the signed block; None without them."""
    kind = _children(buf, _want(_children(buf, content), 0, 0x30, "the signed block"))
    if not kind or _value(buf, kind[0]) != OID_PE_IMAGE or len(kind) < 2 or kind[1][0] != 0x30:
        return None
    link = next((n for n in _children(buf, kind[1]) if n[0] == 0xA0), None)
    moniker = _children(buf, link)[0] if link and link[1] < link[2] else None
    if not moniker or moniker[0] != 0xA1:
        return None                                                  # the usual text "<<<Obsolete>>>": no page hashes
    parts = _children(buf, moniker)
    if _value(buf, _want(parts, 0, 4, "the page hashes")) != PAGE_CLASS:
        return None
    blob = _value(buf, _want(parts, 1, 4, "the page hashes"))
    for attribute in _children(blob, _want([_node(blob, 0, len(blob))], 0, 0x31, "the page hashes")):
        kids = _children(blob, attribute)
        if len(kids) == 2 and _value(blob, kids[0]) in PAGE_HASHES:
            label, name = PAGE_HASHES[_value(blob, kids[0])]
            table, n = _value(blob, _want(_children(blob, kids[1]), 0, 4, "the page hashes")), hashlib.new(name, usedforsecurity=False).digest_size
            if not table or len(table) % (4 + n) or len(table) // (4 + n) > MAX_PAGES:
                raise _Bad("the table of page hashes has a wrong length")
            return label, name, [(int.from_bytes(table[i:i + 4], "little"), table[i + 4:i + 4 + n]) for i in range(0, len(table), 4 + n)]
    raise _Bad("the kind of page hash is not one this tool knows")


def _pages(data: bytes, name: str, stored: list) -> dict:
    """Every page of the file (the headers, then each section in steps of the section alignment, the last step filled with
    zeros) against the table. The table ends with the end of the last section and a hash of zeros."""
    optional = struct.unpack_from("<I", data, 0x3C)[0] + 24
    magic, page, headers = struct.unpack_from("<H", data, optional)[0], *(struct.unpack_from("<I", data, optional + at)[0] for at in (32, 60))
    count, table = struct.unpack_from("<H", data, optional - 18)[0], optional + struct.unpack_from("<H", data, optional - 4)[0]
    checksum, entry = optional + 64, optional + (112 if magic == 0x20B else 96) + 4 * 8
    if not 512 <= page <= 1 << 20 or not entry + 8 <= headers <= len(data):
        raise _Bad("the page size or the header size in the file does not allow pages to be hashed")
    view, zeros = memoryview(data), bytes(page)

    def digest(*parts, pad=0):
        h = hashlib.new(name, usedforsecurity=False)
        for p in (*parts, zeros[:max(0, pad)]):
            h.update(p)
        return h.digest()
    want, end = [(0, digest(view[:checksum], view[checksum + 4:entry], view[entry + 8:headers], pad=page - headers), "headers")], headers
    for i in range(count):
        label, size, start = struct.unpack_from("<8s8xII", data, table + 40 * i)
        if not size or not start:
            continue
        if start + size > len(data) or len(want) + size // page > MAX_PAGES:
            raise _Bad("a section reaches past the end of the file, so its pages cannot be hashed")
        label = label.rstrip(b"\0").decode("latin-1")
        want += [(at, digest(view[at:min(at + page, start + size)], pad=at + page - start - size), label) for at in range(start, start + size, page)]
        end = start + size
    have, last = dict(stored[:-1]), stored[-1]
    changed = [(at, section) for at, value, section in want if at in have and have[at] != value]
    missing = [(at, section) for at, _v, section in want if at not in have]
    extra = sorted(set(have) - {w[0] for w in want})
    return {"pages": len(want), "page_size": page, "equal": len(want) - len(changed) - len(missing),
            "changed": [{"offset": a, "section": s} for a, s in changed], "not_in_table": [{"offset": a, "section": s} for a, s in missing],
            "table_only": extra, "end_fits": last[0] == end and not any(last[1])}


def _read_signature(buf: bytes) -> dict:
    outer = _children(buf, _want([_node(buf, 0, len(buf))], 0, 0x30, "the signature"))
    if _value(buf, _want(outer, 0, 6, "the signature type")) != OID_SIGNED_DATA:
        raise _Bad("it is not PKCS#7 signed data")
    data = _children(buf, _want(_children(buf, _want(outer, 1, 0xA0, "the signed data")), 0, 0x30, "the signed data"))
    info = _children(buf, _want(data, 2, 0x30, "the signed content"))
    if _value(buf, _want(info, 0, 6, "the content type")) != OID_SPC_INDIRECT:
        raise _Bad("it does not hold a program hash (Authenticode)")
    content = _want(_children(buf, _want(info, 1, 0xA0, "the signed content")), 0, 0x30, "the signed content")
    digest_info = _children(buf, _want(_children(buf, content), 1, 0x30, "the stored hash"))
    algorithm = _value(buf, _want(_children(buf, _want(digest_info, 0, 0x30, "the hash kind")), 0, 6, "the hash kind"))
    if algorithm not in HASHES:
        raise _Bad("the kind of hash is not one this tool knows")
    label, hash_name = HASHES[algorithm]
    stored = _value(buf, _want(digest_info, 1, 4, "the stored hash"))
    if len(stored) != hashlib.new(hash_name, usedforsecurity=False).digest_size:
        raise _Bad("the stored hash has the wrong length")

    signers = _children(buf, _want(data, len(data) - 1, 0x31, "the signer"))
    signer = _children(buf, _want(signers, 0, 0x30, "the signer"))
    issuer_serial = _want(signer, 1, 0x30, "the signer")
    attr_hash = _value(buf, _want(_children(buf, _want(signer, 2, 0x30, "the signer")), 0, 6, "the hash kind"))
    if attr_hash not in HASHES:
        raise _Bad("the kind of hash is not one this tool knows")
    attr_digest = None
    for attribute in _children(buf, _want(signer, 3, 0xA0, "the signed attributes")):
        kids = _children(buf, attribute)
        if len(kids) == 2 and _value(buf, kids[0]) == OID_MESSAGE_DIGEST:
            attr_digest = _value(buf, _want(_children(buf, kids[1]), 0, 4, "the signed attributes"))
    if attr_digest is None:
        raise _Bad("the signed attributes hold no hash")
    content_digest = hashlib.new(HASHES[attr_hash][1], _value(buf, content), usedforsecurity=False).digest()

    nested, inside = len(signers) - 1, []
    for part in signer[4:]:
        if part[0] == 0xA1:
            for attribute in _children(buf, part):
                kids = _children(buf, attribute)
                if len(kids) == 2 and _value(buf, kids[0]) == OID_NESTED:
                    for node in _children(buf, kids[1]):
                        size = node[2] - node[1]
                        inside.append(bytes(buf[node[1] - (2 if size < 0x80 else 2 + (size.bit_length() + 7) // 8):node[2]]))
                    nested += len(_children(buf, kids[1]))
    certificates = next((n for n in data[3:] if n[0] == 0xA0), None)
    try:
        pages, pages_note = _page_table(buf, content), None
    except (_Bad, IndexError) as exc:
        pages, pages_note = None, str(exc)
    return {"algorithm": label, "hash_name": hash_name, "stored": stored, "nested": nested, "inside": inside, "pages": pages, "pages_note": pages_note,
            "attributes_agree": content_digest == attr_digest,
            "signer_name": _signer_name(buf, certificates, issuer_serial)}


def _file_hash(data: bytes, hash_name: str, table_off: int, table_size: int) -> bytes:
    """The Authenticode hash: all bytes but the checksum, the directory entry of the table, and the table."""
    optional = struct.unpack_from("<I", data, 0x3C)[0] + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    checksum = optional + 64
    entry = optional + (112 if magic == 0x20B else 96) + 4 * 8
    if not entry + 8 <= table_off <= table_off + table_size <= len(data):
        raise _Bad("the signature table overlaps the program headers")
    digest, view = hashlib.new(hash_name, usedforsecurity=False), memoryview(data)
    for start, end in ((0, checksum), (checksum + 4, entry), (entry + 8, table_off),
                       (table_off + table_size, len(data))):
        for pos in range(start, end, CHUNK):
            digest.update(view[pos:min(pos + CHUNK, end)])
    return digest.digest()


def _more(data: bytes, off: int, size: int, blobs: list, store: dict | None = None) -> list:
    """re-36: every further signature, compared like the first one. Signatures can stand in each other like boxes.
    reva-final-04: its signature value, certificates and time stamp too ("chain", see certchain.state())."""
    from . import certchain, stamps                                       # they need this module first
    out, queue, hashes = [], list(blobs), {}
    while queue and len(out) < 16:
        where, blob = queue.pop(0)
        row = {"where": where, "status": "not_read", "algorithm": None, "signer_name": None, "pages": None, "reason": None, "chain": None}
        out.append(row)
        try:
            sig = _read_signature(blob)
            queue += [("inside the signature before it", b) for b in sig["inside"]]
            if sig["hash_name"] not in hashes:
                hashes[sig["hash_name"]] = _file_hash(data, sig["hash_name"], off, size)
            row.update(algorithm=sig["algorithm"], signer_name=sig["signer_name"], stored_hash=sig["stored"].hex(), computed_hash=hashes[sig["hash_name"]].hex())
            fits = hashes[sig["hash_name"]] == sig["stored"]
            row["status"] = "match" if fits and sig["attributes_agree"] else "mismatch"
            row["chain"] = certchain.state(stamps.attach_blob(blob, certchain.read_blob(blob), store))
            if sig["pages_note"]:
                row["pages"] = {"not_read": sig["pages_note"]}
            elif sig["pages"]:
                row["pages"] = {"algorithm": sig["pages"][0], **_pages(data, *sig["pages"][1:])}
        except (_Bad, struct.error, IndexError) as exc:
            if row["algorithm"] is None:
                row["reason"] = str(exc) if isinstance(exc, _Bad) else "the signature data is damaged"
            else:
                row["pages"] = {"not_read": str(exc) if isinstance(exc, _Bad) else "the headers are damaged"}
    return out


def more_text(rows: list) -> str:
    words = {"match": "the file matches its signed hash", "mismatch": "the file does NOT match its signed hash"}
    return "".join(f"Signature {n} ({r['where']}, {r['algorithm'] or 'hash not known'}, signer {r['signer_name']!r}): {words.get(r['status'], 'could not be read: ' + str(r['reason']))}.\n"
                   + (f"  Its {r['chain']['summary']}.\n" if r.get("chain") else "  Its signature value and certificates could not be read.\n" if r["status"] != "not_read" else "")
                   + pages_text(r["pages"]) for n, r in enumerate(rows, 2))


def check(data: bytes, parsed: dict, store: dict | None = None) -> dict | None:
    """status: "none", "match", "mismatch" or "not_read" (with a reason). None if it is not a parsed PE file."""
    if not (parsed and parsed.get("ok") and parsed.get("format") == "pe"):
        return None
    cert = parsed.get("certificate") or {}
    res = {"status": "none", "reason": None, "algorithm": None, "stored_hash": None, "computed_hash": None,
           "signer_name": None, "signer_checked": False, "other_signatures": 0}
    if not cert.get("present"):
        return res
    res["status"] = "not_read"
    if not cert.get("structure_valid"):
        res["reason"] = cert.get("structure_problem") or "the signature table could not be read"
        return res
    off, size = cert["offset"], cert["size"]
    try:
        first = struct.unpack_from("<I", data, off)[0]
        pos, entries, blobs = off, 0, []
        while pos + 8 <= off + size:
            entries += 1
            if pos > off:
                blobs.append(("its own entry in the table", bytes(data[pos + 8:pos + struct.unpack_from("<I", data, pos)[0]])))
            pos += max((struct.unpack_from("<I", data, pos)[0] + 7) & ~7, 8)
        sig = _read_signature(bytes(data[off + 8:off + first]))
        computed = _file_hash(data, sig["hash_name"], off, size)
    except _Bad as exc:
        res["reason"] = str(exc)
        return res
    except (struct.error, IndexError):
        res["reason"] = "the signature data is damaged"
        return res
    res.update({"algorithm": sig["algorithm"], "stored_hash": sig["stored"].hex(), "computed_hash": computed.hex(),
                "signer_name": sig["signer_name"], "other_signatures": entries - 1 + sig["nested"]})
    if sig["pages"] or sig["pages_note"]:
        try:
            if sig["pages_note"]:
                raise _Bad(sig["pages_note"])
            res["pages"] = {"algorithm": sig["pages"][0], **_pages(data, *sig["pages"][1:])}
        except (_Bad, struct.error, IndexError) as exc:
            res["pages"] = {"not_read": str(exc) if isinstance(exc, _Bad) else "the headers are damaged"}
    res["more"] = _more(data, off, size, blobs + [("inside the signature before it", b) for b in sig["inside"]], store)
    after = len(data) - off - size
    if computed != sig["stored"]:
        res.update(status="mismatch", reason="the hash of the file now is not the hash stored in the signature"
                   + (f"; {after} bytes follow the signature, which is normally the last part of the file"
                      if after else ""))
    elif not sig["attributes_agree"]:
        res.update(status="mismatch", reason="two hashes inside the signature do not agree with each other")
    else:
        res["status"] = "match"
    return res


def pages_text(p: dict | None) -> str:
    """What the page hashes say, in one or a few lines; empty without page hashes."""
    if not p:
        return ""
    if "not_read" in p:
        return f"Page hashes: present, but not compared: {p['not_read']}.\n"
    if p["equal"] == p["pages"] and not p["table_only"] and p["end_fits"]:
        return f"Page hashes ({p['algorithm']}, pages of {p['page_size']} bytes): all {p['pages']} pages fit the table in the signature.\n"
    parts = [f"Page hashes ({p['algorithm']}, pages of {p['page_size']} bytes): {p['equal']} of {p['pages']} pages fit the table in the signature."]
    for key, what in (("changed", "Pages that differ"), ("not_in_table", "Pages without a stored hash")):
        if p[key]:
            shown = ", ".join(f"0x{x['offset']:x} ({x['section']})" for x in p[key][:12])
            parts.append(f"{what}: {len(p[key])}, at file offset {shown}" + (" ..." if len(p[key]) > 12 else "") + ".")
    if p["table_only"]:
        parts.append(f"The table names {len(p['table_only'])} page(s) that the file does not have.")
    if not p["end_fits"]:
        parts.append("The end named in the table is not the end of the last section.")
    return "\n".join(parts) + "\nThis shows where the file differs, not who changed it or why. Data outside the headers and sections has no page hash.\n"


def finding(res: dict | None) -> dict | None:
    """Title, severity, confidence, detail and limits for one finding; None without an embedded signature."""
    if not res or res["status"] == "none":
        return None
    tail = "; signer trust and certificate chain not checked"
    not_checked = list(NOT_CHECKED)
    chain = res.get("chain")       # certchain.state(): the chain was read from the file and has its own finding
    if chain:
        tail = "; signer trust not checked"
        not_checked[1] = ("the root in Windows' trusted list, revocation and any timestamp (the certificate chain in "
                          "the file is a finding of its own)") if not chain.get("stamped") else \
            "revocation; the certificate chain, the time stamp and the trust list are a finding of their own"
        if chain["signature_value_checked"]:
            del not_checked[2]
    if res["other_signatures"]:
        read = sum(r["status"] != "not_read" for r in res.get("more", []))
        unread = sum(not r.get("chain") for r in res.get("more", []) if r["status"] != "not_read")
        not_checked.append("revocation of the certificates of the further signatures" + (f"; the signature value and certificates of {unread} of them" if unread else "") if read >= res["other_signatures"] else
                           f"further signatures in the file: {res['other_signatures'] - read} of {res['other_signatures']} were not compared")
    if res["status"] == "not_read":
        return {"title": "Digital signature: present, but it could not be read" + tail, "severity": "info",
                "confidence": "high", "tag": "signature_not_read",
                "detail": f"Reason: {res['reason']}.\nNothing was compared, so nothing is known about changes to "
                          "the file.",
                "not_checked": ["whether the file matches its signed hash"] + not_checked}
    named = (f"The signature names this signer: \"{res['signer_name']}\" (text read from the file, not checked)."
             if res["signer_name"] else "No signer name could be read.")
    hashes = (f"{res['algorithm']} stored in the signature: {res['stored_hash']}\n"
              f"{res['algorithm']} of the file now: {res['computed_hash']}\n"
              "The checksum field and the signature table are left out of this hash, as the format says."
              + ("\n" + pages_text(res.get("pages")) + more_text(res.get("more", []))).rstrip())
    odd = next((r for r in res.get("more", []) if r["status"] == "mismatch"), None)
    broken = next((r for r in res.get("more", []) if r.get("chain") and (r["chain"]["broken"] or r["chain"]["stamp_wrong"])), None)
    if res["status"] == "match" and broken and not odd:
        return {"title": "Digital signature: the file matches its signed hashes, but a further signature does NOT verify" + tail, "severity": "medium", "confidence": "high", "tag": "signature_mismatch",
                "detail": f"{hashes}\n{named}\nThe signature value, a certificate or the time stamp of a further signature does not fit. This does not say who did it or why.", "not_checked": not_checked}
    if res["status"] == "match" and odd:
        return {"title": "Digital signature: the file matches its first signed hash but NOT that of a further signature" + tail, "severity": "medium", "confidence": "high", "tag": "signature_mismatch",
                "detail": f"{hashes}\n{named}\nOne of the signatures was made for other content. This does not say which one is right, who did it or why.", "not_checked": not_checked}
    if res["status"] == "match":
        return {"title": f"Digital signature: the file matches its signed hash ({res['algorithm']}){tail}",
                "severity": "info", "confidence": "high", "tag": "signature_match",
                "detail": f"The content is the same as when this hash was stored.\n{hashes}\n{named}\n"
                          + ("The certificate chain is a finding of its own. Whether to trust the signer, and what the "
                             "program does, is not answered here." if chain else
                             "This says nothing about who signed the file or what the program does."),
                "not_checked": not_checked}
    return {"title": f"Digital signature: the file does NOT match its signed hash ({res['algorithm']}){tail}",
            "severity": "medium", "confidence": "high", "tag": "signature_mismatch",
            "detail": f"Reason: {res['reason']}.\n{hashes}\n{named}\n"
                      "The file was changed after the hash was stored, or the signature came from another file. "
                      "This does not say who changed it or why; damage while copying looks the same.",
            "not_checked": not_checked}
