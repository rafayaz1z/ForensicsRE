"""Checks signatures made with elliptic curve keys (re-21, gap G3): P-256, P-384 and P-521, checking only, no signing.

Analogy: the signer proves that they know a secret number without telling it; anyone can do the sum with the public point and see whether it
comes out. The sums are those of FIPS 186-5 and SEC 1, the numbers of the curves are public constants.
"""
from __future__ import annotations

import hashlib

# object id of the curve: (name, prime, b, order, generator x, generator y); a is always -3
CURVES = {
    bytes.fromhex("2a8648ce3d030107"): (
        "P-256", 2**256 - 2**224 + 2**192 + 2**96 - 1, 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296, 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
    bytes.fromhex("2b81040022"): (
        "P-384", 2**384 - 2**128 - 2**96 + 2**32 - 1,
        0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
        0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F),
    bytes.fromhex("2b81040023"): (
        "P-521", 2**521 - 1,
        0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
        0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
        0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
        0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650),
}


def _double(p, q):
    x, y, z = p
    if not y or not z:
        return 0, 1, 0
    s, m = 4 * x * y * y % q, 3 * (x - z * z) * (x + z * z) % q
    nx = (m * m - 2 * s) % q
    return nx, (m * (s - nx) - 8 * pow(y, 4, q)) % q, 2 * y * z % q


def _add(p, r, q):
    if not p[2]:
        return r
    if not r[2]:
        return p
    a, b = p[2] * p[2] % q, r[2] * r[2] % q
    u, v, s, t = p[0] * b % q, r[0] * a % q, p[1] * b * r[2] % q, r[1] * a * p[2] % q
    if u == v:
        return _double(p, q) if s == t else (0, 1, 0)
    h, w = v - u, t - s
    hh = h * h % q
    hhh, uu = h * hh % q, u * hh % q
    nx = (w * w - hhh - 2 * uu) % q
    return nx, (w * (uu - nx) - s * hhh) % q, h * p[2] * r[2] % q


def key(curve: bytes, point: bytes):
    """("EC", curve, x, y) or None when the curve is not known or the point is not on it."""
    if curve not in CURVES:
        return None
    _, q, b, *_ = CURVES[curve]
    size = (q.bit_length() + 7) // 8
    if len(point) != 2 * size + 1 or point[0] != 4:
        return None
    x, y = int.from_bytes(point[1:size + 1], "big"), int.from_bytes(point[size + 1:], "big")
    if x >= q or y >= q or (y * y - x * x * x + 3 * x - b) % q:
        return None
    return "EC", curve, x, y


def bits(k) -> int:
    return CURVES[k[1]][1].bit_length()


def _numbers(signature: bytes):
    """r and s from their DER form, read strictly."""
    if len(signature) < 8 or signature[0] != 0x30:
        return None
    at = 2 if signature[1] < 128 else 3 if signature[1] == 0x81 else 0
    if not at or len(signature) != at + signature[at - 1]:
        return None
    out = []
    for _ in range(2):
        if at + 2 > len(signature) or signature[at] != 2 or at + 2 + signature[at + 1] > len(signature):
            return None
        out.append(int.from_bytes(signature[at + 2:at + 2 + signature[at + 1]], "big", signed=True))
        at += 2 + signature[at + 1]
    return out if at == len(signature) else None


def verify(k, hash_name: str, signature: bytes, message: bytes) -> bool:
    _, q, _, n, gx, gy = CURVES[k[1]]
    pair = _numbers(signature)
    if not pair or not all(0 < v < n for v in pair):
        return False
    r, s = pair
    digest = hashlib.new(hash_name, message, usedforsecurity=False).digest()
    e = int.from_bytes(digest, "big") >> max(0, 8 * len(digest) - n.bit_length())
    w = pow(s, -1, n)
    u, v = e * w % n, r * w % n
    g, p = (gx, gy, 1), (k[2], k[3], 1)
    both, total = _add(g, p, q), (0, 1, 0)
    for i in range(max(u.bit_length(), v.bit_length()) - 1, -1, -1):
        total = _double(total, q)
        pick = (u >> i & 1) | (v >> i & 1) << 1
        if pick:
            total = _add(total, (None, g, p, both)[pick], q)
    if not total[2]:
        return False
    back = pow(total[2], -2, q)
    return total[0] * back % q % n == r
