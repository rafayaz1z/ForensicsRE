"""Certificates inside a program's embedded signature, and the chain from the signer upward (gap G3, piece 7).

Read from the file only: names, serial numbers, dates, SHA-1 and SHA-256 thumbprints of every certificate, then for
each step of the chain whether the certificate's RSA signature verifies with the next certificate's key, and whether
the signer's own signature over the signed attributes verifies with the signer's key.

Analogy: checking that each stamp in a passport was made with the stamp of the office above it. It does NOT say
whether you should trust the top office: that needs Windows' list of trusted roots (the trust store), which is not
read, and revocation needs the internet. Both stay "not checked".

Standard library only (RSA with Python's own big numbers: pow(signature, e, n)). Formats: RFC 5280 (X.509), RFC 5652
(CMS SignedData), RFC 8017 section 8.2 and 9.2 (RSASSA-PKCS1-v1_5). ECDSA keys are listed but not checked.
"""
from __future__ import annotations

import hashlib
import struct
from datetime import datetime, timezone

from forensicsre.engines.binary import ecdsa
from forensicsre.engines.binary.authenticode import _Bad, _children, _name, _node, _value, _want

MAX_CHAIN = 10
# Signature algorithm OIDs (RSA with a hash) -> hash name.
RSA_SIG = {
    bytes.fromhex("2a864886f70d010105"): "sha1", bytes.fromhex("2a864886f70d01010b"): "sha256",
    bytes.fromhex("2a864886f70d01010c"): "sha384", bytes.fromhex("2a864886f70d01010d"): "sha512",
}
EC_SIG = {
    bytes.fromhex("2a8648ce3d0401"): "sha1", bytes.fromhex("2a8648ce3d040302"): "sha256",
    bytes.fromhex("2a8648ce3d040303"): "sha384", bytes.fromhex("2a8648ce3d040304"): "sha512",
}
OID_RSA = bytes.fromhex("2a864886f70d010101")
OID_DSA = bytes.fromhex("2a8648ce380401")
OID_EC = bytes.fromhex("2a8648ce3d0201")
DIGEST_OIDS = {
    bytes.fromhex("2b0e03021a"): "sha1", bytes.fromhex("608648016503040201"): "sha256",
    bytes.fromhex("608648016503040202"): "sha384", bytes.fromhex("608648016503040203"): "sha512",
}
DIGEST_INFO = {   # RFC 8017 9.2 note 1: DER of DigestInfo before the hash
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


def _time(buf: bytes, node) -> str:
    text = _value(buf, node).decode("ascii")
    if node[0] == 0x17:                      # UTCTime YYMMDDHHMMSSZ
        year = int(text[:2])
        text = f"{2000 + year if year < 50 else 1900 + year}{text[2:]}"
    return f"{text[:4]}-{text[4:6]}-{text[6:8]}T{text[8:10]}:{text[10:12]}:{text[12:14]}Z"


def _cert(buf: bytes, node) -> dict:
    parts = _children(buf, node)
    tbs_node = _want(parts, 0, 0x30, "a certificate")
    tbs = _children(buf, tbs_node)
    i = 1 if tbs and tbs[0][0] == 0xA0 else 0
    serial, issuer, validity, subject, spki = tbs[i], tbs[i + 2], tbs[i + 3], tbs[i + 4], tbs[i + 5]
    sig_alg = _value(buf, _children(buf, _want(parts, 1, 0x30, "the signature kind"))[0])
    sig_bits = _value(buf, _want(parts, 2, 0x03, "the certificate signature"))
    not_before, not_after = (_time(buf, n) for n in _children(buf, validity)[:2])
    key_parts = _children(buf, spki)
    key_alg = _value(buf, _children(buf, key_parts[0])[0])
    key = None
    if key_alg == OID_RSA:
        bits = _value(buf, key_parts[1])[1:]
        n_node, e_node = _children(bits, _node(bits, 0, len(bits)))[:2]
        key = (int.from_bytes(_value(bits, n_node), "big"), int.from_bytes(_value(bits, e_node), "big"))
    elif key_alg == OID_EC:
        kind = _children(buf, key_parts[0])
        key = ecdsa.key(_value(buf, kind[1]) if len(kind) > 1 and kind[1][0] == 6 else b"", _value(buf, key_parts[1])[1:])
    dsa = None
    if key_alg == OID_DSA:                                                # only apksig.py checks signatures with it: p, q, g and the public number
        kind = _children(buf, key_parts[0])
        bits = _value(buf, key_parts[1])[1:]
        if len(kind) > 1 and len(numbers := _children(buf, kind[1])) == 3:
            dsa = (*(int.from_bytes(_value(buf, n), "big") for n in numbers), int.from_bytes(_value(bits, _node(bits, 0, len(bits))), "big"))
    der = buf[node[1] - _header_len(buf, node):node[2]]
    return {
        "subject": _name(buf, subject), "issuer": _name(buf, issuer),
        "subject_raw": _value(buf, subject), "issuer_raw": _value(buf, issuer),
        "serial": _value(buf, serial).hex().lstrip("0").upper() or "0",
        "not_before": not_before, "not_after": not_after,
        "thumbprint_sha1": hashlib.sha1(der, usedforsecurity=False).hexdigest(),
        "thumbprint_sha256": hashlib.sha256(der).hexdigest(),
        "key": key, "key_kind": "EC" if key_alg == OID_EC else "RSA" if key else "DSA" if dsa else "other", "dsa": dsa,
        "key_bits": dsa[0].bit_length() if dsa else None if not key else ecdsa.bits(key) if key[0] == "EC" else key[0].bit_length(),
        "sig_hash": RSA_SIG.get(sig_alg) or EC_SIG.get(sig_alg), "sig_kind": "EC" if sig_alg in EC_SIG else "RSA", "signature": sig_bits[1:],
        "tbs": buf[tbs_node[1] - _header_len(buf, tbs_node):tbs_node[2]],
    }


def _header_len(buf: bytes, node) -> int:
    """Length of the tag and length bytes in front of a value (DER)."""
    size = node[2] - node[1]
    return 2 if size < 0x80 else 2 + (size.bit_length() + 7) // 8


def _signature_ok(key, hash_name: str | None, signature: bytes, message: bytes) -> bool:
    if not key or hash_name not in DIGEST_INFO:
        return False
    if key[0] == "EC":
        return ecdsa.verify(key, hash_name, signature, message)
    n, e = key
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    em = pow(int.from_bytes(signature, "big"), e, n).to_bytes(k, "big")
    digest = hashlib.new(hash_name, message, usedforsecurity=False).digest()
    # Some old signers left out the label in front of the hash; Windows accepts that too (seen on a real time stamp).
    return any(em == b"\x00\x01" + b"\xff" * (k - len(want) - 3) + b"\x00" + want
               for want in (DIGEST_INFO[hash_name] + digest, digest))


def _link(cert: dict, issuer: dict) -> str:
    if cert["sig_hash"] is None or issuer["key"] is None:
        return f"not checked (the kind of signature or key is not known: {issuer['key_kind']})"
    return "verified" if issuer["key_kind"] == cert["sig_kind"] and _signature_ok(issuer["key"], cert["sig_hash"], cert["signature"], cert["tbs"]) else \
        "signature does not verify with the issuer's key"


def _blob(data: bytes, parsed: dict) -> bytes | None:
    cert = parsed.get("certificate") or {}
    if not (cert.get("present") and cert.get("structure_valid")):
        return None
    off = cert["offset"]
    (length,) = struct.unpack_from("<I", data, off)
    return bytes(data[off + 8:off + length])


def read(data: bytes, parsed: dict, now: str | None = None) -> dict | None:
    """None when the file is not a PE program with an embedded signature."""
    if not (parsed and parsed.get("ok") and parsed.get("format") == "pe"):
        return None
    try:
        buf = _blob(data, parsed)
    except struct.error:
        buf = b""
    return None if buf is None else read_blob(buf, now)


def read_blob(buf: bytes, now: str | None = None) -> dict:
    """The same for one signature (PKCS#7) that was already taken out of its file."""
    res = {"ok": False, "error": None, "certificates": 0, "signer": None, "chain": [], "ends_at_self_signed": False,
           "signer_signature": None, "expired_now": [], "checked_at": now or
           datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    try:
        _read(buf, res)
    except (_Bad, ValueError, IndexError, UnicodeDecodeError, struct.error) as exc:
        res.update(ok=False, error=f"could not parse: the certificates could not be read ({exc})")
    return res


def _read(buf: bytes, res: dict):
    outer = _children(buf, _node(buf, 0, len(buf)))
    signed = _children(buf, _want(_children(buf, _want(outer, 1, 0xA0, "the signed data")), 0, 0x30, "signed data"))
    cert_set = next((n for n in signed[3:] if n[0] == 0xA0), None)
    certs = [_cert(buf, n) for n in (_children(buf, cert_set) if cert_set else []) if n[0] == 0x30]
    res["certificates"] = len(certs)
    signer_info = _children(buf, _want(_children(buf, signed[-1]), 0, 0x30, "the signer"))
    issuer_node, serial_node = _children(buf, signer_info[1])[:2]
    serial = _value(buf, serial_node).hex().lstrip("0").upper() or "0"
    signer = next((c for c in certs if c["serial"] == serial and c["issuer_raw"] == _value(buf, issuer_node)), None)
    if signer is None:
        res["error"] = "could not parse: the signer's certificate is not in the file"
        return
    # The signer's signature over the signed attributes (their DER with the SET tag 0x31 instead of [0]).
    digest_name = DIGEST_OIDS.get(_value(buf, _children(buf, signer_info[2])[0]))
    attrs = signer_info[3]
    raw_attrs = b"\x31" + buf[attrs[1] - _header_len(buf, attrs) + 1:attrs[2]]
    signature = _value(buf, signer_info[5])
    res["signer_signature"] = ("verified" if _signature_ok(signer["key"], digest_name, signature, raw_attrs) else
                               "does not verify with the signer's key") if signer["key"] else \
        f"not checked (key kind {signer['key_kind']})"
    chain, current = [], signer
    while current is not None and len(chain) < MAX_CHAIN:
        entry = {k: current[k] for k in ("subject", "issuer", "serial", "not_before", "not_after", "thumbprint_sha1",
                                         "thumbprint_sha256", "key_kind", "key_bits")}
        chain.append(entry)
        if current["subject_raw"] == current["issuer_raw"]:
            ok = _link(current, current)
            entry["link"] = "verified (self-signed)" if ok == "verified" else f"self-signed, {ok}"
            res["ends_at_self_signed"] = ok == "verified"
            break
        above = [c for c in certs if c["subject_raw"] == current["issuer_raw"] and c is not current
                 and c["thumbprint_sha1"] not in {e["thumbprint_sha1"] for e in chain}]
        if not above:
            entry["link"] = "issuer not in the file"
            break
        results = [(_link(current, c), c) for c in above]
        good = next(((r, c) for r, c in results if r == "verified"), results[0])
        entry["link"], current = good
        if good[0] != "verified":
            break
    res["chain"] = chain
    res["signer"] = chain[0]
    res["expired_now"] = [c["subject"] for c in chain if c["not_after"] < res["checked_at"]]
    res["not_yet_valid_now"] = [c["subject"] for c in chain if c["not_before"] > res["checked_at"]]
    res["ok"] = True


EXPIRED_NOTE = ("An expired certificate alone does not mean that something is wrong with the file: certificates "
                "normally expire some time after signing, and Windows normally keeps a signature valid after that when "
                "it carries a trusted timestamp. Timestamp not checked: this tool did not read one, so it cannot say "
                "when the file was signed.")


def state(res: dict | None) -> dict | None:
    """What may be said about the chain in one line; None when it was not read (then nothing is claimed)."""
    if not res or not res.get("ok"):
        return None
    links = [c["link"] for c in res["chain"]] + [res["signer_signature"]]
    count, expired = len(res["chain"]), len(res["expired_now"])
    certificates = f"{count} certificate{'' if count == 1 else 's'}"
    stamp = res.get("timestamp")
    ended = f"{expired} expired by now, timestamp not checked" if expired else ""
    if stamp and stamp["ok"]:
        in_time = res["signer"]["not_before"] <= stamp["time"] <= res["signer"]["not_after"]
        ended = (f"{expired} expired by now, " if expired else "") + f"time stamp {stamp['time'][:10]}"
        if not in_time:
            ended = f"time stamp {stamp['time'][:10]} lies outside the life of the signer's certificate"
    elif stamp and stamp["wrong"]:
        ended = "the time stamp does NOT fit"
    elif stamp and expired:
        ended = f"{expired} expired by now, " + ("time stamp not checked" if stamp["kind"] else "no time stamp")
    trust = "signer trust was not checked" if "root" not in res else \
        f"its root is {'' if res['root'] else 'NOT '}in the trust list of {res['root_source']}"
    broken = any(not k.startswith(("verified", "issuer not in", "not checked", "self-signed, not checked"))
                 for k in links)
    if broken:
        how = "a step does NOT verify"
    elif any("not checked" in k for k in links):
        how = "read, but not every step could be checked"
    elif res["ends_at_self_signed"]:
        how = "checked up to a self-signed root in the file"
    else:
        how = "checked as far as the file goes"
    return {"broken": broken, "how": how, "certificates": certificates, "expired": expired, "ended": ended,
            "signature_value_checked": res["signer_signature"] == "verified",
            "summary": f"certificate chain{':' if broken else ''} {how}: {certificates}"
                       f"{', ' + ended if ended else ''}; {trust}", "trust": trust,
            "stamp_wrong": bool(stamp and (stamp["wrong"] or stamp["ok"] and not in_time)), "stamped": bool(stamp)}


def finding(res: dict | None, file_matches: bool = True) -> dict | None:
    """One finding about the chain. file_matches False: the file differs from the hash in this signature."""
    now = state(res)
    if now is None:
        return None
    lines = [f"Signer: {res['signer']['subject']} (SHA-1 thumbprint {res['signer']['thumbprint_sha1']}).",
             f"Certificates in the file: {res['certificates']}. Signer's signature over the signed data: "
             f"{res['signer_signature']}.", "Chain read from the file:"]
    for c in res["chain"]:
        lines.append(f"- {c['subject']!r}, issued by {c['issuer']!r}, valid {c['not_before']} to {c['not_after']}, "
                     f"serial {c['serial']}: {c['link']}")
    if res["expired_now"]:
        lines.append(f"Past their end date on {res['checked_at'][:10]}: {', '.join(map(repr, res['expired_now']))}. "
                     + (EXPIRED_NOTE if not res.get("timestamp") else EXPIRED_NOTE.split(" Timestamp not checked")[0]))
    stamp = res.get("timestamp")
    if stamp:
        lines.append("Time stamp: none in the signature, so it does not say when the file was signed." if not stamp["kind"] else
                     f"Time stamp ({stamp['kind']}): {stamp['time']}, by {stamp['by']!r}: " + (
                         "it fits this signature, and its own signature verifies" if stamp["ok"] else f"not confirmed: {stamp['problem']}")
                     + ("" if stamp["for_stamping"] is not False else "; its certificate does not say that it is for time stamping")
                     + (f"; its root is {'' if stamp['root'] else 'NOT '}in the trust list of {res['root_source']}" if "root" in res and stamp["ok"] else "") + ".")
    if "root" in res:
        lines.append(f"Trust list of {res['root_source']} ({res['roots_read']} roots, read on {res['checked_at'][:10]}): " + (
            f"the chain ends at its root {res['root']['subject']!r} (SHA-1 {res['root']['thumbprint_sha1']})." if res["root"] else
            "no root of this chain is in it. Windows fetches some roots only when they are needed, so this can also happen with ordinary files.")
            + (" A certificate of the chain is on its list of blocked certificates!" if res.get("blocked") else ""))
    if not res["ends_at_self_signed"]:
        lines.append("The chain does not reach a self-signed root inside the file.")
    if not file_matches:
        lines.insert(0, "The file does NOT match the hash in this signature. The lines below are about the signature "
                        "only, not about the file as it is now.")
    return {
        "title": f"Signature chain: signer {res['signer']['subject']}, {now['certificates']}, {now['how']}"
                 f"{' (' + now['ended'] + ')' if now['ended'] else ''}; " + (
                     "signer trust not checked" if "root" not in res else now["trust"]),
        "detail": "\n".join(lines), "severity": "medium" if res.get("blocked") else "low" if now["broken"] or now["stamp_wrong"] else "info", "confidence": "high", "tags": ["signature", "certificate-chain"],
        "not_checked": [
            "whether the root is in Windows' list of trusted roots (the trust store was not read)" if "root" not in res else
            "the trust list is the one of the computer named above, at the time of this analysis; another computer can have another list",
            "whether a certificate was revoked (needs the internet; nothing was looked up)",
            "the timestamp (counter-signature): not read, so expiry is judged on the check date only" if not res.get("timestamp") else
            "only the first time stamp of the first signature was read; whether the clock of the stamping service was right",
            "key usage and extended key usage (code signing) fields",
            "keys of other kinds than RSA and the curves P-256, P-384 and P-521: listed, signatures not checked",
        ],
    }
