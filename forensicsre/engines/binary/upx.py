"""UPX pack header (piece 4, first step; gap G4). Finds the header UPX writes into a packed program ("UPX!" followed by
version, format, method, level, sizes, filter and a checksum) and reads it. Unpacking: upx_unpack.py.

Analogy: reading the label on a vacuum-packed bag (what is inside, how big it was) without opening the bag.

Layout (UPX 3 and 4, header version 10 and up): magic "UPX!", version, format, method, level (1 byte each), adler32
of the unpacked and packed data, unpacked size, packed size, original file size (4 bytes each; big-endian for format
numbers 128 and up), filter, filter parameter, n_mru, checksum = sum of the bytes after the magic modulo 251. A header
is taken only when the checksum fits and the version is 10 to 20. Names are given only for numbers checked against
upx 4.2.4 itself (lab/oracle_upx.py); other numbers are shown as numbers.
"""
from __future__ import annotations

import struct

MAGIC = b"UPX!"
SIZE = 32
MAX_HITS = 10_000
FORMATS = {9: "win32/pe", 36: "win64/pe", 12: "linux/i386", 22: "linux/amd64", 23: "linux/arm", 30: "linux/mipsel",
           39: "linux/ppc64le", 42: "linux/arm64", 137: "linux/mips"}
METHODS = {2: "NRV2B", 5: "NRV2D", 8: "NRV2E", 14: "LZMA"}


def _read(h: bytes, offset: int) -> dict | None:
    version, fmt, method, level = h[4:8]
    if not 10 <= version <= 20 or sum(h[4:31]) % 251 != h[31]:
        return None
    if fmt < 128:
        u_adler, c_adler, u_len, c_len, u_file = struct.unpack("<5I", h[8:28])
    else:                                                # big-endian formats: the two sizes come first
        u_len, c_len, u_adler, c_adler, u_file = struct.unpack(">5I", h[8:28])
    return {"offset": offset, "version": version, "format_number": fmt, "format": FORMATS.get(fmt, f"format {fmt}"),
            "method_number": method, "method": METHODS.get(method, f"method {method}"), "level": level,
            "original_size": u_file, "unpacked_size": u_len, "packed_size": c_len, "filter": h[28],
            "filter_cto": h[29], "unpacked_adler32": f"{u_adler:08x}", "packed_adler32": f"{c_adler:08x}"}


def find(data: bytes) -> dict | None:
    """The last valid pack header in the file (ELF programs carry the main one at the end), or None."""
    found, pos = None, -1
    for _ in range(MAX_HITS):
        pos = data.find(MAGIC, pos + 1)
        if pos < 0 or pos + SIZE > len(data):
            break
        found = _read(data[pos:pos + SIZE], pos) or found
    return found


# Structure checks that say "packed" about a section. For a file with UPX section names they are one finding.
SECTION_SIGNS = ("packer_section_name", "writable_executable_section", "raw_size_zero", "high_entropy_section")


def group(anomalies: list, unpacked: bool = False) -> dict | None:
    """One finding for the packing signs in the sections of a Windows program that uses UPX section names, or None
    (no UPX section name, or fewer than two signs: then each sign stays its own finding)."""
    signs = [a for a in anomalies if a["id"] in SECTION_SIGNS and a["severity"] in ("medium", "high")]
    if len(signs) < 2 or not any(a["id"] == "packer_section_name" and "the UPX packer" in a["text"] for a in signs):
        return None
    return {
        "title": f"UPX-packed file: {len(signs)} packing signs in its sections",
        "detail": "\n".join([f"- {a['text']} ({a['id']})" for a in signs]
                            + ["", "These signs belong together: UPX makes such sections in every file it packs. "
                                   "Ordinary programs use UPX too. Indicators, not proof."]),
        "severity": "high" if any(a["severity"] == "high" for a in signs) else "medium", "confidence": "medium",
        "tags": ["anomaly", "upx-sections", *dict.fromkeys(a["id"] for a in signs)],
        "not_checked": ["did not run the file", *([] if unpacked else ["the program was not unpacked"]),
                        "whether UPX really made these sections: the names can be copied"],
        "signs": signs,
    }


def finding(res: dict | None, opened: dict | None = None) -> dict | None:
    """opened: the result of upx_unpack.unpack(), when it was tried."""
    if not res:
        return None
    done = bool(opened) and opened["status"] == "unpacked"
    return {
        "title": f"UPX packing header read: {res['format']}, method {res['method']}",
        "detail": "\n".join([
            f"UPX header version {res['version']} at byte {res['offset']}.",
            f"Original file size: {res['original_size']} bytes; unpacked data {res['unpacked_size']} bytes, packed "
            f"data {res['packed_size']} bytes.",
            f"Method {res['method']} (number {res['method_number']}), level {res['level']}, filter "
            f"{res['filter']:#04x}/{res['filter_cto']:#04x}.",
            "Packing hides the program's real code and imports from a reader; packing alone is common and also used "
            "by ordinary programs.",
            *([f"Not unpacked: {opened['reason']}."] if opened and not done else []),
        ]),
        "severity": "info", "confidence": "high", "tags": ["packer", "upx"],
        "not_checked": [
            "who packed the program, and why",
            "other packers",
        ] if done else [
            "the UPX header was read as a label only: a copied or fake UPX header in another program would be reported "
            "the same way",
            "the packed contents were not checked",
            "the program was not unpacked: its real code, imports and strings were not read",
            "other packers",
        ],
    }
