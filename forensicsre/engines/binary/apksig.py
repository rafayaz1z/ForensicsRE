"""Signatures of Android packages (re-36, gap G67): scheme v1 (files in META-INF), v2, v3 and v3.1 (a block in front of the table of contents).

Analogy: v1 puts a seal on every page of a book, v2 and v3 one seal on the closed book. A seal shows that nothing changed since; it does not say who the sealer really is.
Written from the public description at source.android.com. Nothing is installed or run.
"""
from __future__ import annotations

import base64
import hashlib
import io
import struct
import time
import zipfile
import zlib

from . import certchain, ecdsa
from .authenticode import _Bad, _children, _node, _value, _want

HISTORY = 0x3BA06F8C                                                          # v3: the older keys of the signer, each vouching for the next one
BLOCKS = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}
# id: (hash, kind of signature); 0x042x hash the file as a tree (fs-verity)
WAYS = {0x0101: ("sha256", "PSS"), 0x0102: ("sha512", "PSS"), 0x0103: ("sha256", "RSA"), 0x0104: ("sha512", "RSA"), 0x0201: ("sha256", "EC"), 0x0202: ("sha512", "EC"),
        0x0301: ("sha256", "DSA"), 0x0421: ("sha256", "RSA tree"), 0x0423: ("sha256", "EC tree"), 0x0425: ("sha256", "DSA tree")}
STAMPS = {0x2B09189E: 1, 0x6DFF800D: 2}                                       # the source stamp: which store or developer brought the app out (reva-final-07)
STAMP_FILE = "stamp-cert-sha256"
STAMP_TIME, STAMP_HISTORY = 0xE43C5946, 0x9D6303F7
SCHEMES = {1: "v1", 2: "v2", 3: "v3", 31: "v3.1"}
PIECE = 1 << 20
MAX_PART = 64 << 20


def _parts(raw: bytes) -> list:
    """A row of values, each with its length in front."""
    out, p = [], 0
    while p < len(raw):
        size, = struct.unpack_from("<I", raw, p)
        if p + 4 + size > len(raw):
            raise _Bad("a length in the signature block is too large")
        out.append(raw[p + 4:p + 4 + size])
        p += 4 + size
    return out


def _take(raw: bytes, p: int) -> tuple:
    size, = struct.unpack_from("<I", raw, p)
    if p + 4 + size > len(raw):
        raise _Bad("a length in the signature block is too large")
    return raw[p + 4:p + 4 + size], p + 4 + size


def _pss(key: tuple, name: str, signature: bytes, message: bytes) -> bool:
    """RFC 8017 section 9.1.2, the length of the salt is that of the hash."""
    n, e = key
    bits, size = n.bit_length() - 1, hashlib.new(name).digest_size
    length = (bits + 7) // 8
    if len(signature) != (n.bit_length() + 7) // 8:
        return False
    value = pow(int.from_bytes(signature, "big"), e, n)
    if value.bit_length() > 8 * length:
        return False
    em = value.to_bytes(length, "big")
    masked, want = em[:length - size - 1], em[length - size - 1:-1]
    if em[-1:] != b"\xbc" or length < 2 * size + 2:
        return False
    mask = b"".join(hashlib.new(name, want + struct.pack(">I", i)).digest() for i in range(len(masked) // size + 1))[:len(masked)]
    block = bytearray(a ^ b for a, b in zip(masked, mask))
    block[0] &= 0xFF >> 8 * length - bits
    if any(block[:-size - 1]) or block[-size - 1] != 1:
        return False
    return hashlib.new(name, bytes(8) + hashlib.new(name, message).digest() + bytes(block[-size:])).digest() == want


def _dsa(key: tuple, name: str, signature: bytes, message: bytes) -> bool:
    """FIPS 186-4 section 4.7."""
    p, q, g, y = key
    r, s = (int.from_bytes(_value(signature, n), "big") for n in _children(signature, _node(signature, 0, len(signature))))
    if not (p > 2 and q > 2 and 0 < r < q and 0 < s < q):
        return False
    size, digest = q.bit_length(), hashlib.new(name, message).digest()
    z, w = int.from_bytes(digest, "big") >> max(0, 8 * len(digest) - size), pow(s, -1, q)
    return pow(g, z * w % q, p) * pow(y, r * w % q, p) % p % q == r


def _signed(cert: dict, kind: str, name: str, signature: bytes, message: bytes) -> bool | None:
    """None: this kind of key is not checked."""
    key = cert["key"]
    if "DSA" in kind and cert.get("dsa") and cert["dsa"][0].bit_length() <= 8192:
        return _dsa(cert["dsa"], name, signature, message)
    if not key or "DSA" in kind:
        return None
    if kind.startswith("EC") != (key[0] == "EC"):
        return False
    if kind == "PSS":
        return _pss(key, name, signature, message)
    return ecdsa.verify(key, name, signature, message) if key[0] == "EC" else certchain._signature_ok(key, name, signature, message)


def _digest(data: bytes, areas: list, name: str) -> bytes:
    rows = []
    for area in areas:
        view = memoryview(area)
        for at in range(0, len(view), PIECE):
            piece = view[at:at + PIECE]
            h = hashlib.new(name, b"\xa5" + struct.pack("<I", len(piece)))
            h.update(piece)
            rows.append(h.digest())
    return hashlib.new(name, b"\x5a" + struct.pack("<I", len(rows)) + b"".join(rows)).digest()


def _tree(areas: list) -> bytes:
    """fs-verity with SHA-256, pages of 4 KiB and a salt of eight zeros; the length of the whole input stands behind the root."""
    data = b"".join(bytes(a) + b"\0" * (-len(a) % 4096 if i == 0 else 0) for i, a in enumerate(areas))
    size, level = len(data), data
    while True:
        level = b"".join(hashlib.sha256(bytes(8) + level[i:i + 4096].ljust(4096, b"\0")).digest() for i in range(0, len(level), 4096))
        if len(level) <= 4096:
            return hashlib.sha256(bytes(8) + level.ljust(4096, b"\0")).digest() + struct.pack("<Q", size)


def _history(raw: bytes) -> dict:
    """The older keys of a v3 signature, the oldest first: every one signs the certificate of the next."""
    version, = struct.unpack_from("<I", raw, 0)
    out, last, way, good = [], None, None, True
    for node in _parts(raw[4:]):
        block, p = _take(node, 0)
        flags, next_way = struct.unpack_from("<II", node, p)
        signature = _take(node, p + 8)[0]
        der, q = _take(block, 0)
        cert = certchain._cert(der, _node(der, 0, len(der)))
        if last is not None:
            name, kind = WAYS.get(way, (None, ""))
            fits = _signed(last, kind, name, signature, block) if name and struct.unpack_from("<I", block, q)[0] == way else False
            good = False if fits is False or good is False else None if fits is None or good is None else True
        out.append({"subject": cert["subject"], "thumbprint_sha256": cert["thumbprint_sha256"], "flags": flags})
        last, way = cert, next_way
    return {"version": version, "signers": out, "fits": good}


def _one(value: bytes, scheme: str, areas: list, data: bytes) -> list:
    out = []
    for signer in _parts(_take(value, 0)[0]):
        block, p = _take(signer, 0)
        low = high = None
        if scheme != "v2":
            low, high = struct.unpack_from("<II", signer, p)
            p += 8
        signatures, p = _take(signer, p)
        public, p = _take(signer, p)
        digests, q = _take(block, 0)
        chain, q = _take(block, q)
        certs = [certchain._cert(c, _node(c, 0, len(c))) for c in _parts(chain)]
        row = {"scheme": scheme, "certificate": {k: certs[0][k] for k in ("subject", "issuer", "not_before", "not_after", "thumbprint_sha256", "key_kind", "key_bits")} if certs else None,
               "content": [], "signature": [], "android": [low, high] if low is not None else None}
        row["key_fits"] = bool(certs) and public in certs[0]["tbs"]
        row["digests"], row["stamped"] = [], []
        more = _parts(_take(block, q if scheme == "v2" else q + 8)[0])
        for pair in more:
            if scheme != "v2" and struct.unpack_from("<I", pair, 0)[0] == HISTORY:
                row["history"] = _history(pair[4:])
                if not any(s["thumbprint_sha256"] == certs[0]["thumbprint_sha256"] for s in row["history"]["signers"]) if certs else False:
                    row["history"]["fits"] = False
        for pair in _parts(digests):
            way, = struct.unpack_from("<I", pair, 0)
            stored = _take(pair, 4)[0]
            row["digests"].append(stored.hex())
            row["stamped"].append(({0x0101: 1, 0x0103: 1, 0x0201: 1, 0x0301: 1, 0x0102: 2, 0x0104: 2, 0x0202: 2}.get(way, 3), stored))
            name, kind = WAYS.get(way, (None, f"unknown (0x{way:04x})"))
            row["content"].append({"hash": f"{name or kind}{' tree' if 'tree' in kind else ''}", "fits": None if not name else (_tree(areas) if "tree" in kind else _digest(data, areas, name)) == stored})
        for pair in _parts(signatures):
            way, = struct.unpack_from("<I", pair, 0)
            name, kind = WAYS.get(way, (None, f"unknown (0x{way:04x})"))
            row["signature"].append({"kind": f"{kind} with {name}" if name else kind, "fits": _signed(certs[0], kind, name, _take(pair, 4)[0], block) if name and certs else None})
        out.append(row)
    return out


def _lines(raw: bytes) -> list:
    """[(whole section as bytes, {key: value})] of a manifest file; long lines go on with a space."""
    out, start, data = [], 0, raw
    while start < len(data):
        ends = [(i, len(m)) for m in (b"\r\n\r\n", b"\n\n", b"\r\r") if (i := data.find(m, start)) >= 0]
        stop = min(ends)[0] + min(ends)[1] if ends else len(data)
        part = data[start:stop]
        values = {}
        for line in part.replace(b"\r\n ", b"").replace(b"\n ", b"").decode("utf-8", "replace").splitlines():
            key, sep, value = line.partition(": ")
            if sep:
                values[key.lower()] = value
        out.append((part, values))
        start = stop
    return out


def _stored(values: dict, end: str, content: bytes) -> bool | None:
    """Compares with the strongest hash of the section; None when there is none."""
    for label, name in (("sha-512", "sha512"), ("sha-384", "sha384"), ("sha-256", "sha256"), ("sha1", "sha1"), ("sha-1", "sha1")):
        if f"{label}-digest{end}" in values:
            try:
                return base64.b64decode(values[f"{label}-digest{end}"]) == hashlib.new(name, content, usedforsecurity=False).digest()
            except ValueError:
                return False
    return None


def _detached(raw: bytes, content: bytes) -> dict:
    """A PKCS#7 signature over `content`, which stands in another file."""
    signed = _children(raw, _want(_children(raw, _want(_children(raw, _want([_node(raw, 0, len(raw))], 0, 0x30, "the signature")), 1, 0xA0, "the signed data")), 0, 0x30, "the signed data"))
    holder = next((n for n in signed[3:] if n[0] == 0xA0), None)
    certs = [certchain._cert(raw, n) for n in _children(raw, holder)] if holder else []
    info = _children(raw, _want(_children(raw, signed[-1]), 0, 0x30, "the signer"))
    serial = _value(raw, _children(raw, info[1])[1]).hex().lstrip("0").upper() or "0"
    cert = next((c for c in certs if c["serial"] == serial), None)
    if cert is None:
        raise _Bad("the certificate of the signer is not in the file")
    name, message, at = certchain.DIGEST_OIDS.get(_value(raw, _children(raw, info[2])[0])), content, 3
    if info[3][0] == 0xA0:
        node, at = info[3], 4
        message = b"\x31" + raw[node[1] - certchain._header_len(raw, node) + 1:node[2]]
        stored = next((_value(raw, _children(raw, pair[1])[0]) for pair in (_children(raw, a) for a in _children(raw, node)) if _value(raw, pair[0]) == certchain_digest), None)
        if not name or stored != hashlib.new(name, content, usedforsecurity=False).digest():
            return {"cert": cert, "fits": False, "kind": name}
    return {"cert": cert, "fits": _signed(cert, cert["key_kind"] if cert["key_kind"] in ("EC", "DSA") else "RSA", name, _value(raw, info[at + 1]), message) if name else None, "kind": name}


certchain_digest = bytes.fromhex("2a864886f70d010904")


def _content(data: bytes, info, notes: list) -> bytes:
    """The content of one file, read by the table of contents like Android does; v1 does not protect the name that stands in front of it."""
    at = info.header_offset
    name, extra = struct.unpack_from("<HH", data, at + 26)
    if bytes(data[at + 30:at + 30 + name]) != info.orig_filename.encode("utf-8" if info.flag_bits & 0x800 else "cp437", "replace"):
        notes.append(f"the name in front of the file {info.filename!r} is not the one in the table of contents (v1 does not protect it)")
    raw = data[at + 30 + name + extra:at + 30 + name + extra + info.compress_size]
    if data[at:at + 4] != b"PK\x03\x04" or info.compress_type not in (0, 8):
        return b"\0 cannot be unpacked"                                  # its hash fits nothing
    try:
        return bytes(raw) if not info.compress_type else zlib.decompressobj(-15).decompress(raw, MAX_PART)
    except zlib.error:
        return b"\0 cannot be unpacked"


def _v1(data: bytes, notes: list) -> list:
    out = []
    with zipfile.ZipFile(io.BytesIO(data)) as box:
        names = [i.filename for i in box.infolist()]
        sizes = {i.filename: i.file_size for i in box.infolist()}
        infos = {i.filename: i for i in box.infolist()}
        sheets = [n for n in names if n.upper().startswith("META-INF/") and n.upper().endswith(".SF") and n.count("/") == 1]
        if not sheets or "META-INF/MANIFEST.MF" not in sizes:
            return out
        main = box.read("META-INF/MANIFEST.MF")
        sections = {v["name"]: (raw, v) for raw, v in _lines(main) if "name" in v}
        wrong, unnamed, unread = [], [], 0
        for name in dict.fromkeys(names):
            if name.endswith("/") or name.upper().startswith("META-INF/") and name.upper().endswith((".SF", ".RSA", ".DSA", ".EC", "MANIFEST.MF")):
                continue
            if name not in sections:
                unnamed.append(name)
            elif sizes[name] > MAX_PART:
                unread += 1
            elif _stored(sections[name][1], "", _content(data, infos[name], notes)) is not True:
                wrong.append(name)
        gone = [n for n in sections if n not in sizes]
        if unread:
            notes.append(f"v1: {unread} files over {MAX_PART >> 20} MiB were not compared")
        if len(names) != len(set(names)):
            notes.append("v1: a file name stands more than once in the package; only one of them was compared")
        for sheet in sheets:
            raw = box.read(sheet)
            block = next((n for e in (".RSA", ".DSA", ".EC") for n in names if n.upper() == sheet.upper()[:-3] + e), None)
            rows = _lines(raw)
            whole = _stored(rows[0][1], "-manifest", main) if rows else None
            each = all(_stored(v, "", sections[v["name"]][0]) is True if v["name"] in sections else False for _, v in rows[1:] if "name" in v) if whole is not True else True
            row = {"scheme": "v1", "certificate": None, "key_fits": True, "android": None, "also": rows[0][1].get("x-android-apk-signed") if rows else None,
                   "content": [{"hash": "every file against the manifest", "fits": not wrong and not gone and not unnamed}, {"hash": "manifest against the signed list", "fits": whole is True or each}],
                   "signature": [], "wrong": wrong[:50], "unnamed": unnamed[:50], "missing": gone[:50]}
            if block:
                got = _detached(box.read(block), raw)
                row["certificate"] = {k: got["cert"][k] for k in ("subject", "issuer", "not_before", "not_after", "thumbprint_sha256", "key_kind", "key_bits")}
                row["signature"] = [{"kind": f"{got['cert']['key_kind']} with {got['kind']}", "fits": got["fits"]}]
            out.append(row)
    return out


def _plain_tree(data: bytes, salt: bytes) -> tuple:
    """(root, tree) of a v4 signature: SHA-256 over pages of 4 KiB, page by page up to one page; the salt stands in front. The tree is stored with the top first."""
    level, tree = data, b""
    while True:
        level = b"".join(hashlib.sha256(salt + bytes(level[i:i + 4096]).ljust(4096, b"\0")).digest() for i in range(0, len(level), 4096))
        level += bytes(-len(level) % 4096)
        tree = level + tree
        if len(level) <= 4096:
            return hashlib.sha256(salt + level).digest(), tree


def is_v4(raw: bytes) -> bool:
    """Is this the content of an .idsig file (the v4 signature, which stands beside the .apk)?"""
    return len(raw) > 60 and raw[:4] == b"\2\0\0\0" and 45 <= struct.unpack_from("<I", raw, 4)[0] <= 200 and raw[8:13] == b"\1\0\0\0\x0c"


def v4(raw: bytes, data: bytes | None = None, others: list | tuple = ()) -> dict:
    """The v4 signature of an .idsig file, compared with the package `data` when it is given. others: the signers read from the package itself."""
    res = {"ok": False, "error": None, "signers": [], "notes": []}
    try:
        if not is_v4(raw):
            raise _Bad("not a v4 signature of the known form")
        info, p = _take(raw, 4)
        signers, p = _take(raw, p)
        way, pages = struct.unpack_from("<IB", info, 0)
        salt, q = _take(info, 5)
        root, _ = _take(info, q)
        kept = _take(raw, p)[0] if p < len(raw) else None                 # the whole tree can stand behind the signature
        top, tree = _plain_tree(memoryview(data), salt) if data is not None else (None, None)
        fits = None if data is None else top == root and kept in (None, b"", tree)
        rows, p = [], 0
        block = "v4"
        while p < len(signers):
            if rows:                                                      # v4.1: the same for the newer key of a v3.1 signature
                block, p = "v4.1", p + 4
                part, p = _take(signers, p)
                inner, r = part, 0
            else:
                inner, r = signers, p
            digest, r = _take(inner, r)
            der, r = _take(inner, r)
            extra, r = _take(inner, r)
            public, r = _take(inner, r)
            kind_id, = struct.unpack_from("<I", inner, r)
            signature, r = _take(inner, r + 4)
            p = p if rows else r
            cert = certchain._cert(der, _node(der, 0, len(der)))
            name, kind = WAYS.get(kind_id, (None, f"unknown (0x{kind_id:04x})"))
            good = None
            if data is not None and name:
                body = struct.pack("<QIB", len(data), way, pages) + b"".join(struct.pack("<I", len(x)) + x for x in (salt, root, digest, der, extra))
                good = _signed(cert, kind, name, signature, struct.pack("<I", len(body) + 4) + body)
            same = [s for s in others if s["scheme"] in ("v2", "v3", "v3.1")]
            known = next((s for s in same if digest.hex() in s.get("digests", ())), None)
            row = {"scheme": block, "certificate": {k: cert[k] for k in ("subject", "issuer", "not_before", "not_after", "thumbprint_sha256", "key_kind", "key_bits")}, "android": None,
                   "content": [{"hash": "sha256 tree", "fits": fits}] + ([{"hash": "the same as in the package", "fits": known is not None}] if same else []),
                   "signature": [{"kind": f"{kind} with {name}" if name else kind, "fits": good}], "key_fits": public in cert["tbs"], "apk_digest": digest.hex()}
            if known and not any((s["certificate"] or {}).get("thumbprint_sha256") == cert["thumbprint_sha256"] for s in same):
                row["key_fits"] = False
                res["notes"].append(f"{block} is signed by another certificate than the package itself")
            rows.append(row)
        res["signers"], res["ok"] = rows, True
    except DAMAGE as exc:
        res["error"] = f"could not parse: {exc if isinstance(exc, _Bad) else 'the v4 signature is damaged'}"
    return res


DAMAGE = (_Bad, ValueError, struct.error, IndexError, KeyError, zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError, zlib.error)


def _stamp(kind: int, raw: bytes, signers: list, data: bytes, infos: dict) -> dict:
    """The source stamp: another signer signs the hashes that stand in the signatures of the app."""
    with zipfile.ZipFile(io.BytesIO(data)) as box:
        named = box.read(STAMP_FILE) if infos.get(STAMP_FILE, 0) == 32 else None
        main = box.read("META-INF/MANIFEST.MF") if 0 < infos.get("META-INF/MANIFEST.MF", 0) <= MAX_PART else None
    block = _take(raw, 0)[0]
    der, p = _take(block, 0)
    cert = certchain._cert(der, _node(der, 0, len(der)))
    out = {"certificate": {k: cert[k] for k in ("subject", "issuer", "not_before", "not_after", "thumbprint_sha256", "key_kind", "key_bits")}, "time": None, "history": None,
           "named": None if named is None else named.hex() == cert["thumbprint_sha256"].lower(), "schemes": []}
    have = {}
    for s in signers:
        if s["scheme"] in ("v2", "v3", "v3.1"):
            have.setdefault(s["scheme"], set()).update(s["stamped"])
    if main is not None:
        have["v1"] = {(4, hashlib.sha256(main).digest())}

    def message(name: str) -> bytes:
        rows = b"".join(struct.pack("<III", 8 + len(d), n, len(d)) + d for n, d in sorted(have[name]))
        return rows

    def fits(signatures: bytes, text: bytes) -> bool | None:
        states = []
        for pair in _parts(signatures):
            way, = struct.unpack_from("<I", pair, 0)
            name, sort = WAYS.get(way, (None, ""))
            states.append(_signed(cert, sort, name, _take(pair, 4)[0], text) if name else None)
        return False if False in states or not states else None if None in states else True
    if kind == 1:                                                         # the first form: only the hashes of v2 and v3 together
        signatures = _take(block, p)[0]
        both = set().union(*(have.get(n, ()) for n in ("v2", "v3")))
        have["v2 and v3"] = both
        out["schemes"].append({"scheme": "v2 and v3", "fits": fits(signatures, message("v2 and v3")) if both else None})
        return out
    signed, p = _take(block, p)
    said = set()
    for part in _parts(signed):
        number, = struct.unpack_from("<I", part, 0)
        name = SCHEMES.get(number, f"scheme {number}")
        said.add(name)
        out["schemes"].append({"scheme": name, "fits": fits(_take(part, 4)[0], message(name)) if have.get(name) else False if name in SCHEMES.values() else None})
    out["schemes"] += [{"scheme": n, "fits": False} for n in ("v2", "v3") if n in have and n not in said]       # a signature the stamp knows nothing about
    if p < len(block):
        more, p = _take(block, p)
        for pair in _parts(_take(more, 0)[0]):
            number, = struct.unpack_from("<I", pair, 0)
            if number == STAMP_TIME and len(pair) >= 12:
                out["time"] = struct.unpack_from("<q", pair, 4)[0]
            elif number == STAMP_HISTORY:
                out["history"] = _history(pair[4:])
        if p < len(block):
            out["schemes"].append({"scheme": "its own notes (time, older keys)", "fits": fits(_take(block, p)[0], more)})
    return out


def read(data: bytes, beside: bytes | None = None) -> dict:
    """{"ok", "error", "signers": [...], "notes"}. beside: the content of the .idsig file that belongs to the package."""
    res = {"ok": False, "error": None, "signers": [], "notes": [], "stamp": None}
    damage = DAMAGE
    try:
        end = data.rfind(b"PK\x05\x06")
        if end < 0:
            raise _Bad("it is not a ZIP file")
        table, = struct.unpack_from("<I", data, end + 16)
        found, stamps = [], []
        if data[table - 16:table] == b"APK Sig Block 42":
            size, = struct.unpack_from("<Q", data, table - 24)
            start = table - size - 8
            if start < 0 or struct.unpack_from("<Q", data, start)[0] != size:
                raise _Bad("the length of the signature block does not fit")
            view = memoryview(data)
            tail = bytearray(data[end:])
            struct.pack_into("<I", tail, 16, start)
            areas, p = [view[:start], view[table:end], bytes(tail)], start + 8
            while p + 12 <= table - 24:
                long, kind = struct.unpack_from("<QI", data, p)
                if long < 4 or p + 8 + long > table - 24:
                    raise _Bad("a part of the signature block is too long")
                if kind in BLOCKS:
                    found.append(BLOCKS[kind])
                    try:
                        res["signers"] += _one(bytes(data[p + 12:p + 8 + long]), BLOCKS[kind], areas, data)
                    except damage as exc:
                        res["notes"].append(f"{BLOCKS[kind]}: could not parse ({exc if isinstance(exc, _Bad) else 'the block is damaged'})")
                elif kind in STAMPS:
                    stamps.append((STAMPS[kind], bytes(data[p + 12:p + 8 + long])))
                p += 8 + long
        try:
            first = _v1(data, res["notes"])
        except damage as exc:
            first = []
            res["notes"].append(f"v1: could not parse ({exc if isinstance(exc, _Bad) else 'its files are damaged'})")
        for row in first:
            for number in (row["also"] or "").replace(" ", "").split(","):
                if number in ("2", "3") and not any(f.startswith(f"v{number}") for f in found):
                    res["notes"].append(f"the v1 signature says that a v{number} signature exists, but there is none: it was taken out")
        res["signers"], res["ok"] = first + res["signers"], True
        with zipfile.ZipFile(io.BytesIO(data)) as box:
            infos = {i.filename: i.file_size for i in box.infolist()}
        if stamps:
            kind, raw = max(stamps)
            try:
                res["stamp"] = _stamp(kind, raw, res["signers"], data, infos)
            except damage as exc:
                res["notes"].append(f"source stamp: could not parse ({exc if isinstance(exc, _Bad) else 'the block is damaged'})")
        elif STAMP_FILE in infos:
            res["notes"].append("the package names the certificate of a source stamp, but the stamp itself is not there: it was taken out, or the package was signed again")
        if beside is not None:
            extra = v4(beside, data, res["signers"])
            res["signers"] += extra["signers"]
            res["notes"] += extra["notes"] + ([f"v4: {extra['error']}"] if extra["error"] else [])
    except damage as exc:
        res["error"] = f"could not parse: {exc if isinstance(exc, _Bad) else 'the package is damaged'}"
    return res


def finding(res: dict) -> dict:
    limits = ["who the signer really is: most Android certificates are made by the signer, and no list was asked", "whether the same signer signed earlier versions of the app; whether the signer of a source stamp is a known store",
              "a v4 signature (.idsig) is a file of its own and only checked when it is in the same set or the same case"]
    if not res["ok"]:
        return {"title": "App signature: could not be read", "severity": "info", "confidence": "high", "detail": f"Reason: {res['error']}.", "tags": ["signature", "android"], "not_checked": ["the signature", *limits]}
    if not res["signers"]:
        return {"title": "App signature: none found", "severity": "low", "confidence": "high", "tags": ["signature", "android"], "not_checked": limits,
                "detail": "\n".join(["No signature of scheme v1, v2 or v3 was read. Android does not install such a package.", *res["notes"]])}
    bad, open_, lines = [], [], []
    word = {True: "fits", False: "does NOT fit", None: "not checked"}
    for s in res["signers"]:
        states = [c["fits"] for c in s["content"] + s["signature"]] + [s["key_fits"]] + ([s["history"]["fits"]] if s.get("history") else [])
        (bad if False in states else open_ if None in states or not s["signature"] else []).append(s["scheme"])
        c = s["certificate"] or {}
        lines.append(f"Scheme {s['scheme']}: " + "; ".join([f"content ({x['hash']}) {word[x['fits']]}" for x in s["content"]] + [f"signature ({x['kind']}) {word[x['fits']]}" for x in s["signature"]] or ["nothing to compare"]))
        if not s["signature"]:
            lines.append("  no signature value was found for it")
        if not s["key_fits"]:
            lines.append("  its key is not the key of its certificate")
        lines.append(f"  certificate: {c.get('subject')!r}, valid {c.get('not_before')} to {c.get('not_after')}, {c.get('key_kind')} {c.get('key_bits')} bits, SHA-256 {c.get('thumbprint_sha256')}")
        if past := s.get("history"):
            old = [x for x in past["signers"] if x["thumbprint_sha256"] != c.get("thumbprint_sha256")]
            lines.append(f"  the signer changed the key: the older keys {word[past['fits']].replace('fits', 'vouch for the new one').replace('does NOT fit', 'do NOT vouch for the new one')}: "
                         + "; ".join(f"{x['subject']!r} ({x['thumbprint_sha256'][:16]}...)" for x in old[:10]))
        for key, what in (("wrong", "changed files"), ("unnamed", "files that are not in the signed list"), ("missing", "files that are gone")):
            if s.get(key):
                lines.append(f"  {what}: {', '.join(s[key][:10])}" + (" ..." if len(s[key]) > 10 else ""))
    if stamp := res.get("stamp"):
        states = [x["fits"] for x in stamp["schemes"]] + [stamp["named"]] + ([stamp["history"]["fits"]] if stamp["history"] else [])
        (bad if False in states else open_ if None in states else []).append("source stamp")
        c = stamp["certificate"]
        when = f", made {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(stamp['time']))} UTC as it says itself" if stamp["time"] is not None and 0 <= stamp["time"] < 1 << 33 else ""
        lines.append("Source stamp (who brought the app out): " + "; ".join(f"{x['scheme']} {word[x['fits']]}" for x in stamp["schemes"]) + when)
        lines.append(f"  certificate: {c['subject']!r}, SHA-256 {c['thumbprint_sha256']}" + {True: ", the one the package names", False: ", NOT the one the package names", None: "; the package names none"}[stamp["named"]])
    names = ", ".join(dict.fromkeys(s["scheme"] for s in res["signers"]))
    odd = any("taken out" in n for n in res["notes"])
    how = f"does NOT fit ({', '.join(dict.fromkeys(bad))})" if bad else "a signature was taken out" if odd else f"read, not fully checked ({', '.join(dict.fromkeys(open_))})" if open_ else "the package fits its signature"
    return {"title": f"App signature ({names}): {how}", "severity": "medium" if bad or odd else "info", "confidence": "high", "tags": ["signature", "android"], "not_checked": limits,
            "detail": "\n".join(lines + [f"Note: {n}" for n in res["notes"]] + ["A fitting signature shows that the package is as its signer left it. It says nothing about what the app does."])}


def bundle(data: bytes) -> dict:
    """The signature of an app bundle (.aab): scheme v1, the way jarsigner signs every .jar. The same form as read()."""
    res = {"ok": False, "error": None, "signers": [], "notes": [], "stamp": None}
    try:
        res["signers"], res["ok"] = _v1(data, res["notes"]), True
    except DAMAGE as exc:
        res["error"] = f"could not parse: {exc if isinstance(exc, _Bad) else 'the signature files are damaged'}"
    return res


def bundle_finding(res: dict) -> dict:
    out = finding(res)
    out["title"] = out["title"].replace("App signature", "App bundle signature").replace("the package fits", "the bundle fits")
    if res["ok"] and not res["signers"]:
        out.update(severity="info", detail="\n".join(["No signature was read. A bundle is signed only when it is sent to a store.", *res["notes"]]))
    elif res["ok"]:
        out["detail"] += "\nThe signature of a bundle is that of the person who sends it to the store; phones never see it, the store signs the .apk files anew."
    return out
