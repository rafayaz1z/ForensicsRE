"""LAB ONLY (G3, re-12): puts an old-style countersignature (PKCS#9, no RFC 3161) into a signed lab program.
    python3 make_countersignature.py SIGNED.exe CERT.pem KEY.pem YYMMDDHHMMSSZ OUT.exe [bare|other]
bare: the RSA block holds the hash without its label (seen on real old stamps). other: the stamp of another signature."""
import hashlib
import struct
import sys

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, load_pem_private_key


def der(tag, *parts):
    body = b"".join(parts)
    size = len(body)
    head = bytes([size]) if size < 128 else bytes([0x80 | (size.bit_length() + 7) // 8]) + size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag]) + head + body


def node(b, at):
    size, p = b[at + 1], at + 2
    if size & 0x80:
        n = size & 0x7F
        size, p = int.from_bytes(b[p:p + n], "big"), p + n
    return b[at], at, p, p + size


def kids(b, n):
    at, out = n[2], []
    while at < n[3]:
        out.append(node(b, at))
        at = out[-1][3]
    return out


src, cert_file, key_file, when, dst = sys.argv[1:6]
mode = sys.argv[6] if len(sys.argv) > 6 else ""
data = open(src, "rb").read()
cert = x509.load_pem_x509_certificate(open(cert_file, "rb").read())
key = load_pem_private_key(open(key_file, "rb").read(), None).private_numbers()
pe = struct.unpack_from("<I", data, 0x3C)[0]
directory = pe + 24 + (112 if struct.unpack_from("<H", data, pe + 24)[0] == 0x20B else 96) + 4 * 8
off, _size = struct.unpack_from("<II", data, directory)
blob = data[off + 8:off + struct.unpack_from("<I", data, off)[0]]

top = node(blob, 0)
content_type, explicit = kids(blob, top)[:2]
signed = kids(blob, explicit)[0]
parts = kids(blob, signed)
info = kids(blob, parts[-1])[0]
value = kids(blob, info)[5]
assert value[0] == 4
digest = hashlib.sha1(blob[value[2]:value[3]] + (b"x" if mode == "other" else b"")).digest()

OID = lambda h: der(6, bytes.fromhex(h))  # noqa: E731
sha1 = der(0x30, OID("2b0e03021a"), b"\x05\x00")
attributes = [der(0x30, OID("2a864886f70d010903"), der(0x31, OID("2a864886f70d010701"))),
              der(0x30, OID("2a864886f70d010905"), der(0x31, der(0x17, when.encode()))),
              der(0x30, OID("2a864886f70d010904"), der(0x31, der(4, digest)))]
body = b"".join(attributes)
h = hashlib.sha1(der(0x31, body)).digest()
if mode != "bare":
    h = bytes.fromhex("3021300906052b0e03021a05000414") + h
n, d = key.public_numbers.n, key.d
k = (n.bit_length() + 7) // 8
signature = pow(int.from_bytes(b"\x00\x01" + b"\xff" * (k - len(h) - 3) + b"\x00" + h, "big"), d, n).to_bytes(k, "big")
serial = cert.serial_number
counter = der(0x30, b"\x02\x01\x01", der(0x30, cert.issuer.public_bytes(), der(2, serial.to_bytes(serial.bit_length() // 8 + 1, "big"))), sha1,
              der(0xA0, body), der(0x30, OID("2a864886f70d010101"), b"\x05\x00"), der(4, signature))
new_info = der(0x30, blob[info[2]:value[3]], der(0xA1, der(0x30, OID("2a864886f70d010906"), der(0x31, counter))))
new_signed = der(0x30, blob[signed[2]:parts[-1][1]], der(0x31, new_info))
new = der(0x30, blob[content_type[1]:content_type[3]], der(0xA0, new_signed))
table = struct.pack("<IHH", len(new) + 8, 0x200, 2) + new
table += b"\0" * (-len(table) % 8)
out = bytearray(data[:off] + table)
struct.pack_into("<I", out, directory + 4, len(table))
open(dst, "wb").write(out)
print(dst, len(out))
