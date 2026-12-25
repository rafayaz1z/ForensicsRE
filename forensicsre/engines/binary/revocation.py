"""Was a certificate taken back by its issuer? (re-36, gap G3): lists (CRL, RFC 5280) and single answers (OCSP, RFC 6960).

Analogy: a lost bank card still looks fine; only the bank's list says that it was cancelled. The lists are read from files, or asked for over the
internet when the examiner names the server. Every list and answer is checked with the key of the issuer before it counts.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import certchain
from .authenticode import _Bad, _children, _node, _value, _want

OID_CRL_PLACES, OID_AIA = bytes.fromhex("551d1f"), bytes.fromhex("2b06010505070101")
OID_OCSP, OID_OCSP_BASIC, OID_OCSP_SIGNING = bytes.fromhex("2b06010505073001"), bytes.fromhex("2b0601050507300101"), bytes.fromhex("2b06010505070309")
OID_REASON, OID_EXT_KEY = bytes.fromhex("551d15"), bytes.fromhex("551d25")
OID_NUMBER, OID_DELTA, OID_PART, OID_FRESH, OID_ENTRY_ISSUER, OID_BASIC = (bytes.fromhex(x) for x in ("551d14", "551d1b", "551d1c", "551d2e", "551d1d", "551d13"))
OID_ISSUER_KEY = bytes.fromhex("551d23")
REASONS = {0: "not given", 1: "the key was stolen", 2: "the key of the issuer was stolen", 3: "the name changed", 4: "replaced", 5: "no longer used", 6: "on hold", 8: "taken off the list", 9: "a right was taken away"}
MAX_LIST = 64 << 20
DAMAGE = (_Bad, ValueError, IndexError, TypeError)


def certificates(blob: bytes) -> list:
    """All certificates of a PKCS#7 signature, with the places where lists and answers are."""
    signed = _children(blob, _want(_children(blob, _want(_children(blob, _node(blob, 0, len(blob))), 1, 0xA0, "the signed data")), 0, 0x30, "signed data"))
    holder = next((n for n in signed[3:] if n[0] == 0xA0), None)
    return [certificate(bytes(blob[n[1] - certchain._header_len(blob, n):n[2]])) for n in (_children(blob, holder) if holder else []) if n[0] == 0x30]


def certificate(der: bytes) -> dict:
    cert = certchain._cert(der, _node(der, 0, len(der)))
    cert.update(der=der, crl=[], ocsp=[], usages=[], fresh=[], places_raw=b"", ca=False)
    tbs = _children(der, _children(der, _node(der, 0, len(der)))[0])
    i = 1 if tbs[0][0] == 0xA0 else 0
    cert["serial_raw"], cert["key_info"] = _value(der, tbs[i]), der[tbs[i + 5][1]:tbs[i + 5][2]]
    cert["key_bits_raw"] = _value(der, _children(der, tbs[i + 5])[1])[1:]
    for holder in [n for n in tbs if n[0] == 0xA3]:
        for ext in _children(der, _children(der, holder)[0]):
            parts = _children(der, ext)
            name, body = _value(der, parts[0]), _value(der, parts[-1])
            if name == OID_CRL_PLACES:
                cert["crl"] += _addresses(body)
                cert["places_raw"] = body
            elif name == OID_FRESH:
                cert["fresh"] += _addresses(body)
            elif name == OID_BASIC:
                cert["ca"] = any(n[0] == 1 and _value(body, n) != b"\0" for n in _children(body, _node(body, 0, len(body))))
            elif name == OID_AIA:
                for way in _children(body, _node(body, 0, len(body))):
                    two = _children(body, way)
                    if _value(body, two[0]) == OID_OCSP and two[1][0] == 0x86:
                        cert["ocsp"].append(_value(body, two[1]).decode("latin-1"))
            elif name == OID_EXT_KEY:
                cert["usages"] = [_value(body, n) for n in _children(body, _node(body, 0, len(body)))]
    return cert


def _addresses(body: bytes) -> list:
    """The web addresses inside a list of places."""
    return [body[m.end() - 7:m.end() - 7 + size].decode("latin-1") for m in re.finditer(rb"\x86(?:\x81(.)|([\x07-\x7f]))http(?:s:/|://)", body, re.S) if (size := (m[1] or m[2])[0])]


def _scope(body: bytes) -> dict:
    """What part of the certificates a list is about (IssuingDistributionPoint)."""
    out = {"only": None, "reasons": False, "indirect": False, "places": []}
    for n in _children(body, _node(body, 0, len(body))):
        if n[0] == 0xA0:
            out["places"] = [m[2] for m in re.finditer(rb"\x86(?:\x81.|([\x04-\x7f]))((?:https?|ldap|file):[^\x00-\x20\x80-\xff]+)", body[n[1]:n[2]], re.S)]
        elif n[0] in (0x81, 0x82, 0x85) and _value(body, n) != b"\0":
            out["only"] = {0x81: "user", 0x82: "ca", 0x85: "attribute"}[n[0]]
        elif n[0] == 0x83:
            out["reasons"] = True
        elif n[0] == 0x84:
            out["indirect"] = _value(body, n) != b"\0"
    return out


def _outside(found: dict, cert: dict) -> str | None:
    """Why a list says nothing about this certificate, although it comes from its issuer."""
    part = found["scope"]
    if found["unknown"]:
        return "the list has a rule that this tool does not know, so it is not used"
    if not part:
        return None
    if part["only"] == "attribute" or part["only"] and (part["only"] == "ca") != cert["ca"]:
        return "the list is only about " + {"user": "certificates of users and programs", "ca": "certificates of issuers", "attribute": "attribute certificates"}[part["only"]]
    if part["places"] and cert["places_raw"] and not any(p in cert["places_raw"] for p in part["places"]):
        return "the list is another part than the one this certificate names"
    return None


def _many(buf: bytes, node):
    at = node[1]
    while at < node[2]:
        one = _node(buf, at, node[2])
        yield one
        at = one[2]


def _reason(buf: bytes, node) -> str | None:
    for ext in _children(buf, node):
        parts = _children(buf, ext)
        if _value(buf, parts[0]) == OID_REASON:
            return REASONS.get(_value(buf, parts[-1])[-1], "unknown")
    return None


def read_crl(data: bytes, issuer: dict | None) -> dict:
    """{"issuer_raw", "made", "next", "revoked": {serial: (time, reason)}, "signature"}; raises _Bad when it is no such list."""
    if data[:11] == b"-----BEGIN ":
        import base64
        data = base64.b64decode(re.sub(rb"-----[^-]+-----|\s", b"", data))
    outer = _children(data, _node(data, 0, len(data)))
    tbs_node, parts = _want(outer, 0, 0x30, "a revocation list"), None
    parts = _children(data, tbs_node)
    i = 1 if parts[0][0] == 2 else 0
    res = {"issuer_raw": _value(data, parts[i + 1]), "issuer": None, "made": certchain._time(data, parts[i + 2]), "next": None, "revoked": {}, "signature": "not checked (the certificate of the issuer is not there)",
           "number": None, "base": None, "scope": None, "fresh": [], "unknown": False, "foreign": 0}
    res["issuer"] = certchain._name(data, parts[i + 1])
    for node in parts[i + 3:]:
        if node[0] in (0x17, 0x18):
            res["next"] = certchain._time(data, node)
        elif node[0] == 0x30:
            other = False                                                 # an entry can name another issuer; it holds for the entries behind it too
            for row in _many(data, node):
                kids = _children(data, row)
                if len(kids) > 2 and OID_ENTRY_ISSUER in data[kids[2][1]:kids[2][2]]:
                    other = res["issuer_raw"] not in data[kids[2][1]:kids[2][2]]
                if other:
                    res["foreign"] += 1
                    continue
                res["revoked"][_value(data, kids[0])] = certchain._time(data, kids[1]), (_reason(data, kids[2]) if len(kids) > 2 else None) or "not given"
        elif node[0] == 0xA0:
            for ext in _children(data, _children(data, node)[0]):
                kids = _children(data, ext)
                name, body = _value(data, kids[0]), _value(data, kids[-1])
                if name in (OID_NUMBER, OID_DELTA):
                    res["number" if name == OID_NUMBER else "base"] = int.from_bytes(_value(body, _node(body, 0, len(body))), "big")
                elif name == OID_PART:
                    res["scope"] = _scope(body)
                elif name == OID_FRESH:
                    res["fresh"] = _addresses(body)
                elif len(kids) > 2 and _value(data, kids[1]) != b"\0" and name != OID_ISSUER_KEY:
                    res["unknown"] = True
    if issuer and issuer["subject_raw"] == res["issuer_raw"]:
        alg = _value(data, _children(data, outer[1])[0])
        kind = certchain.RSA_SIG.get(alg) or certchain.EC_SIG.get(alg)
        raw = data[tbs_node[1] - certchain._header_len(data, tbs_node):tbs_node[2]]
        res["signature"] = "verified" if kind and (issuer["key_kind"] == "EC") == (alg in certchain.EC_SIG) and certchain._signature_ok(issuer["key"], kind, _value(data, outer[2])[1:], raw) else \
            "does NOT verify with the issuer's key" if kind else "not checked (a kind of signature that is not known)"
    return res


def _der(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    size = len(body)
    return bytes([tag]) + (bytes([size]) if size < 0x80 else bytes([0x80 | (size.bit_length() + 7) // 8]) + size.to_bytes((size.bit_length() + 7) // 8, "big")) + body


def ocsp_question(cert: dict, issuer: dict) -> bytes:
    """Names the issuer only as two hashes, and the number of the certificate; nothing about the case or the file."""
    alg = _der(0x30, _der(6, bytes.fromhex("2b0e03021a")), b"\x05\0")
    one = _der(0x30, alg, _der(4, hashlib.sha1(_der(0x30, issuer["subject_raw"]), usedforsecurity=False).digest()),
               _der(4, hashlib.sha1(issuer["key_bits_raw"], usedforsecurity=False).digest()), _der(2, cert["serial_raw"]))
    return _der(0x30, _der(0x30, _der(0x30, _der(0x30, one))))


def read_ocsp(data: bytes, cert: dict, issuer: dict) -> dict:
    """{"state": good, revoked or unknown, "made", "next", "signature", ...}"""
    outer = _children(data, _node(data, 0, len(data)))
    if _value(data, outer[0]) != b"\0":
        names = {1: "the question was not understood", 2: "an error on the server", 3: "try again later", 5: "a signed question is wanted", 6: "not allowed"}
        raise _Bad("the server refused: " + names.get(_value(data, outer[0])[0], "unknown reason"))
    holder = _children(data, _children(data, outer[1])[0])
    if _value(data, holder[0]) != OID_OCSP_BASIC:
        raise _Bad("a kind of answer that is not known")
    raw = _value(data, holder[1])
    parts = _children(raw, _node(raw, 0, len(raw)))
    body, alg, value = parts[0], _value(raw, _children(raw, parts[1])[0]), _value(raw, parts[2])[1:]
    fields = [n for n in _children(raw, body) if n[0] != 0xA0]
    res = {"state": None, "made": None, "next": None, "when": None, "reason": None, "signature": None}
    question = ocsp_question(cert, issuer)
    for row in _children(raw, next(n for n in fields if n[0] == 0x30)):
        kids = _children(raw, row)
        name = _children(raw, kids[0])
        if _value(raw, name[3]) != cert["serial_raw"] or _value(raw, name[1]) not in question or _value(raw, name[2]) not in question:
            continue
        res["state"] = {0x80: "good", 0xA1: "revoked", 0x82: "unknown"}.get(kids[1][0], "unknown")
        if kids[1][0] == 0xA1:
            inner = _children(raw, kids[1])
            res["when"] = certchain._time(raw, inner[0])
            res["reason"] = REASONS.get(_value(raw, _children(raw, inner[1])[0])[0], "unknown") if len(inner) > 1 else "not given"
        res["made"] = certchain._time(raw, kids[2])
        later = next((n for n in kids[3:] if n[0] == 0xA0), None)
        res["next"] = certchain._time(raw, _children(raw, later)[0]) if later else None
    if res["state"] is None:
        raise _Bad("the answer is about another certificate")
    signers = [issuer]
    if len(parts) > 3:
        for n in _children(raw, _children(raw, parts[3])[0]):
            helper = certificate(bytes(raw[n[1] - certchain._header_len(raw, n):n[2]]))
            if OID_OCSP_SIGNING in helper["usages"] and helper["issuer_raw"] == issuer["subject_raw"] and certchain._link(helper, issuer) == "verified" and helper["not_before"] <= res["made"] <= helper["not_after"]:
                signers.append(helper)
    kind = certchain.RSA_SIG.get(alg) or certchain.EC_SIG.get(alg)
    message = raw[body[1] - certchain._header_len(raw, body):body[2]]
    res["signature"] = "not checked (a kind of signature that is not known)" if not kind else "verified" if any(
        (s["key_kind"] == "EC") == (alg in certchain.EC_SIG) and certchain._signature_ok(s["key"], kind, value, message) for s in signers) else "does NOT verify with a key of the issuer"
    return res


def ask(url: str, body: bytes | None = None, seconds: float = 15.0) -> bytes:
    """One request to a public server. Addresses inside a private network are refused: the address comes from the evidence."""
    part = urlsplit(url)
    if part.scheme not in ("http", "https") or not part.hostname or part.username:
        raise _Bad("not an ordinary web address")
    for *_, where in socket.getaddrinfo(part.hostname, part.port or 80, type=socket.SOCK_STREAM):
        if not ipaddress.ip_address(where[0].split("%")[0]).is_global:
            raise _Bad(f"{part.hostname} leads to an address inside a private network")

    class Stay(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *_):
            return None                                                  # another server was not agreed to
    question = urllib.request.Request(url, data=body, headers={"User-Agent": "certificate-check"} | ({"Content-Type": "application/ocsp-request"} if body else {}))
    try:
        with urllib.request.build_opener(Stay).open(question, timeout=seconds) as answer:
            raw = answer.read(MAX_LIST + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise _Bad(f"no answer ({exc})") from None
    if len(raw) > MAX_LIST:
        raise _Bad("the answer is too large")
    return raw


def _join(answers: list) -> None:
    """A list of changes (delta) counts together with the full list it was made for: number `base` or a later one."""
    full = [a for a in answers if a.get("number") is not None and "base" not in a and a["state"] in ("revoked", "not on the list")]
    for a in [a for a in answers if a.get("base") is not None and a["state"] != "not known"]:
        fits = [f for f in full if a["base"] <= f["number"] <= (a["number"] or 0)]
        if a["state"] == "taken off the list":
            for f in fits:
                if f["state"] == "revoked":
                    f.update(state="was on hold, taken off the list later", why=f"see list number {a['number']}")
        elif a["state"] == "nothing new" and not fits:
            a.update(state="not known", why=f"it holds only the changes since list number {a['base']}, and that list was not given")


def check(certs: list, lists: list, hosts: set, now: str | None = None, fetch=ask, signed: dict | None = None, got: dict | None = None) -> list:
    """One row per certificate that is not self-signed. lists: [(name, bytes)]; hosts: servers the examiner agreed to.
    signed: {SHA-256 of a certificate: the time its time stamp gives}; got: takes the lists that were downloaded, by address."""
    now, rows, got, signed = now or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), [], {} if got is None else got, signed or {}
    for cert in certs:
        if cert["subject_raw"] == cert["issuer_raw"]:
            continue
        issuer = next((c for c in certs if c["subject_raw"] == cert["issuer_raw"] and certchain._link(cert, c) == "verified"), None)
        row = {"subject": cert["subject"], "issuer": cert["issuer"], "serial": cert["serial"], "servers": sorted({urlsplit(u).hostname or "?" for u in cert["crl"] + cert["ocsp"] + cert["fresh"]}), "answers": [], "for": cert.get("for", "signature"),
               "signed_at": signed.get(cert["thumbprint_sha256"])}
        rows.append(row)
        if issuer is None:
            row["answers"].append({"from": "-", "state": "not known", "why": "the certificate of its issuer is not in the file, so no list can be checked"})
            continue

        def note(source: str, state: str, made=None, later=None, **more):
            row["answers"].append({"from": source, "state": state, "made": made, "next": later, "old": bool(later and later < now), **more})

        def from_list(source: str, raw: bytes):
            found = read_crl(raw, issuer)
            if found["issuer_raw"] != issuer["subject_raw"]:
                return
            if found["signature"] != "verified":
                note(source, "not known", found["made"], found["next"], why=f"the signature of the list {found['signature']}")
                return
            hit, more = found["revoked"].get(cert["serial_raw"]), {"number": found["number"], **({"base": found["base"]} if found["base"] is not None else {})}
            why = _outside(found, cert)
            if why is None and not hit and found["scope"] and (found["scope"]["reasons"] or found["scope"]["indirect"] and found["foreign"]):
                why = "the list holds only some of the reasons" if found["scope"]["reasons"] else None
            if why:
                note(source, "not known", found["made"], found["next"], why=why, **more)
            elif found["base"] is None:
                note(source, "revoked" if hit else "not on the list", found["made"], found["next"], **more, **({"when": hit[0], "reason": hit[1]} if hit else {}))
            else:
                state = "nothing new" if not hit else "taken off the list" if hit[1] == REASONS[8] else "revoked"
                note(source, state, found["made"], found["next"], **more, **({"when": hit[0], "reason": hit[1]} if hit else {}))
            fresh.extend(u for u in found["fresh"] if u not in fresh)
        fresh = list(cert["fresh"])
        for name, raw in lists:
            try:
                from_list(f"file {name}", raw)
            except DAMAGE:
                note(f"file {name}", "not known", why="it could not be read as a revocation list")
        todo = cert["ocsp"] + cert["crl"]
        while todo or fresh:
            url = todo.pop(0) if todo else fresh.pop(0)
            if urlsplit(url).hostname not in hosts or any(a["from"].endswith(" " + url) for a in row["answers"]):
                continue
            try:
                if url in cert["ocsp"]:
                    answer = read_ocsp(fetch(url, ocsp_question(cert, issuer)), cert, issuer)
                    fine = answer["signature"] == "verified"
                    note(f"OCSP {url}", answer["state"] if fine else "not known", answer["made"], answer["next"], **({"when": answer["when"], "reason": answer["reason"]} if answer["state"] == "revoked" and fine else {}),
                         **({} if fine else {"why": f"its signature {answer['signature']}"}))
                else:
                    if url not in got:
                        got[url] = fetch(url, None)
                    from_list(f"CRL {url}", got[url])
            except DAMAGE as exc:
                note(url, "not known", why=str(exc) if isinstance(exc, _Bad) else "the answer could not be read")
        _join(row["answers"])
        row["downloads"] = {u: hashlib.sha256(b).hexdigest() for u, b in got.items()}
    return rows


def finding(rows: list) -> dict:
    taken = [r for r in rows if any(a["state"] == "revoked" for a in r["answers"])]
    asked = [r for r in rows if any(a["state"] in ("good", "not on the list", "revoked", "was on hold, taken off the list later") for a in r["answers"])]
    lines = []
    for r in rows:
        lines.append(f"{r['subject']!r} (number {r['serial']}, issuer {r['issuer']!r}){', for the time stamp' if r.get('for') == 'time stamp' else ''}:")
        for a in r["answers"]:
            lines.append(f"  {a['from']}: {a['state']}" + (f" since {a['when']}, reason: {a['reason']}" if a.get("when") else "") + (f"; made {a['made']}, next {a.get('next') or 'not given'}" if a.get("made") else "")
                         + ("; this answer is out of date" if a.get("old") else "") + (f"; list number {a['number']}" if a.get("number") is not None else "") + (f", holds only the changes since number {a['base']}" if a.get("base") is not None else "") + (f"; {a['why']}" if a.get("why") else ""))
            if a["state"] == "revoked" and a.get("when") and r.get("signed_at"):
                early = r["signed_at"] < a["when"]
                lines.append(f"    The time stamp of the signature says {r['signed_at']}: " + (f"BEFORE the certificate was taken back{', but a stolen key is often used before the theft is noticed' if 'stolen' in str(a.get('reason')) else ''}." if early else "the certificate had been taken back ALREADY."))
        if not r["answers"]:
            lines.append("  no list was given for it; it names these servers: " + (", ".join(r["servers"]) or "none"))
    title = f"Certificate revocation: {len(taken)} of {len(rows)} certificates were taken back by their issuer" if taken else f"Certificate revocation: {len(asked)} of {len(rows)} certificates looked up, none of them on a list of taken-back ones" if asked else "Certificate revocation: nothing could be looked up"
    return {"title": title, "severity": "medium" if taken else "info", "confidence": "high" if asked else "low", "tags": ["signature", "revocation"],
            "detail": "\n".join(lines + ["A signature made before the certificate was taken back, with a time stamp, can still count. Being on no list says nothing about the program."]),
            "not_checked": ["certificates whose issuer is not in the file", *(["whether the time of signing lies before or after the revocation (no time stamp that fits)"] if any(not r.get("signed_at") for r in taken) else []),
                            "lists that were not given and servers that were not named", "lists at LDAP addresses", "lists signed by somebody else than the issuer"]}
