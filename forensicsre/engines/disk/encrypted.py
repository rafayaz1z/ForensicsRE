"""Encrypted-files check (demo build item 5, 2026-12-14): signs that many files on a volume were encrypted, as
ransomware does. Standard library only; works on the bytes the disk readers extracted, never on the image again.

Analogy: a library where most books suddenly read as random letters, all with the same new sticker on the spine,
and a letter on the desk asking for money. Any one of these can have an ordinary cause; together they are worth a
look. It is an indicator, never proof.

Signs (each counted only from files whose content is in hand):
  A. at least MIN_FILES files of MIN_SIZE bytes or more whose first HEAD bytes have entropy >= entropy.HIGH and no
     known file header (archives, pictures, PDFs and the like are high-entropy by design and are left out);
  B. at least half of those (and at least MIN_FILES) share one final extension; "appended" counts the names that
     still have an extension before it (report.pdf.locked);
  C. possible ransom notes: text-like files whose name matches NOTE_NAME with two or more NOTE_WORDS in the text, or
     any text-like file with three or more.
A finding when A and (B or C): medium severity and confidence with all three signs, low otherwise.
"""
from __future__ import annotations

import re
from collections import Counter

from forensicsre.engines.binary import entropy

HEAD = 64 * 1024
MIN_SIZE = 512
MIN_FILES = 5
SHARE = 0.5
MAX_LISTED = 30
KNOWN_HEADERS = (
    (b"PK\x03\x04", "ZIP"), (b"PK\x05\x06", "ZIP"), (b"PK\x07\x08", "ZIP"), (b"\xff\xd8\xff", "JPEG"),
    (b"\x89PNG\r\n\x1a\n", "PNG"), (b"GIF87a", "GIF"), (b"GIF89a", "GIF"), (b"%PDF", "PDF"),
    (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "RAR"), (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"), (b"\x28\xb5\x2f\xfd", "zstd"), (b"RIFF", "RIFF (WAV, AVI, WebP)"), (b"OggS", "Ogg"),
    (b"fLaC", "FLAC"), (b"ID3", "MP3"), (b"\x1a\x45\xdf\xa3", "Matroska/WebM"), (b"MZ", "Windows program"),
    (b"\x7fELF", "ELF program"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE (old Office)"),
    (b"SQLite format 3\x00", "SQLite"), (b"MSCF", "CAB"), (b"\xed\xab\xee\xdb", "RPM"), (b"!<arch>", "ar/deb"),
    (b"II*\x00", "TIFF"), (b"MM\x00*", "TIFF"), (b"BM", "BMP"), (b"wOFF", "WOFF"), (b"wOF2", "WOFF2"),
    (b"\x00\x00\x01\x00", "ICO"), (b"-----BEGIN", "PEM"), (b"\x30\x82", "DER certificate or key"),
)
NOTE_NAME = re.compile(r"(read[_ -]?me|how[_ -]?to|decrypt|restore|recover|unlock|ransom|instruction|!!!|_help_|"
                       r"files[_ -]?encrypted|attention)", re.I)
NOTE_EXT = (".txt", ".html", ".htm", ".hta", ".rtf", ".url", ".md", "")
NOTE_WORDS = re.compile(rb"(encrypted|decrypt|bitcoin|\bbtc\b|monero|ransom|private key|tor browser|\.onion|"
                        rb"\bpayment\b|\bwallet\b)", re.I)
NOT_CHECKED = [
    "entropy was measured on the first 64 KiB only; files encrypted only in part, or whose header was kept, may not "
    "be seen",
    "file headers were compared with a fixed list; a format not on the list with high entropy is counted as "
    "\"no known header\"",
    "encrypted containers, password-protected archives and backups made on purpose by a user look the same; the "
    "check does not say who encrypted the files or when",
]


def _ext(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    return "." + name.rsplit(".", 1)[1].lower() if "." in name.strip(".") else ""


def _known(head: bytes):
    for magic, name in KNOWN_HEADERS:
        if head.startswith(magic):
            return name
    if len(head) >= 12 and head[4:8] == b"ftyp":
        return "MP4/HEIC/MOV"
    return None


def _texty(head: bytes) -> bool:
    if not head:
        return False
    sample = head[:4096]
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    printable = sum(1 for c in sample if 32 <= c < 127 or c in (9, 10, 13) or c >= 0x80)
    return printable / len(sample) > 0.9


def assess(files) -> dict:
    """files: [{"path", "size", "head": first HEAD bytes or None (content not in hand), "volume"}]."""
    r = {"checked": 0, "not_checked": 0, "small": 0, "known_format_high": 0, "high_no_header": [], "notes": [],
         "top_extension": None, "appended": 0, "indicator": None}
    for f in files:
        head = f.get("head")
        if head is None:
            r["not_checked"] += 1
            continue
        if f["size"] < MIN_SIZE:
            r["small"] += 1
        else:
            r["checked"] += 1
            e = entropy.shannon(head[:HEAD])
            if e >= entropy.HIGH:
                if _known(head):
                    r["known_format_high"] += 1
                else:
                    r["high_no_header"].append({"path": f["path"], "volume": f.get("volume"), "size": f["size"],
                                                "entropy": e})
        if _texty(head) and f["size"] <= 1024 * 1024:
            words = sorted({m.decode("latin-1").lower() for m in NOTE_WORDS.findall(head)})
            name = f["path"].rsplit("/", 1)[-1]
            if (NOTE_NAME.search(name) and _ext(f["path"]) in NOTE_EXT and len(words) >= 2) or len(words) >= 3:
                r["notes"].append({"path": f["path"], "volume": f.get("volume"), "words": words})
    high = r["high_no_header"]
    exts = Counter(_ext(h["path"]) for h in high)
    if exts:
        ext, n = exts.most_common(1)[0]
        r["top_extension"] = (ext, n)
        r["appended"] = sum(1 for h in high if _ext(h["path"]) == ext and ext
                            and _ext(h["path"][:-len(ext)]))
    sign_a = len(high) >= MIN_FILES
    sign_b = sign_a and r["top_extension"] and r["top_extension"][0] and \
        r["top_extension"][1] >= max(MIN_FILES, SHARE * len(high))
    sign_c = bool(r["notes"])
    if sign_a and (sign_b or sign_c):
        r["indicator"] = _indicator(r, bool(sign_b), sign_c)
    return r


def _indicator(r, sign_b, sign_c) -> dict:
    high, top = r["high_no_header"], r["top_extension"]
    all_three = sign_b and sign_c
    signs = [f"{len(high)} files with high entropy (random-looking content) and no known file header"]
    if sign_b:
        signs.append(f"{top[1]} of them end in {top[0]!r}" + (f", {r['appended']} with the extension added after "
                                                              f"another one" if r["appended"] else ""))
    if sign_c:
        signs.append(f"{len(r['notes'])} possible ransom note" + ("s" if len(r["notes"]) != 1 else ""))
    title = (f"Possible encrypted files: {len(high)} high-entropy files without a known header"
             + (f", {top[1]} ending in {top[0]}" if sign_b else "")
             + ((", a possible ransom note" if len(r["notes"]) == 1 else f", {len(r['notes'])} possible ransom notes")
                if sign_c else ""))
    detail = ("Signs found: " + "; ".join(signs) + ".\n"
              "Together these signs match files encrypted by ransomware. This is an indicator, not proof: encrypted "
              "containers, password-protected archives or backups made on purpose look the same, and the check says "
              "nothing about who encrypted the files or when.\n"
              "Files (entropy of the first 64 KiB, bits per byte):\n"
              + "\n".join(f"  {h['path']} ({h['volume']}): {h['size']:,} bytes, entropy {h['entropy']:.2f}"
                          for h in high[:MAX_LISTED])
              + (f"\n  ... and {len(high) - MAX_LISTED} more (all in the work file)" if len(high) > MAX_LISTED else "")
              + ("\nPossible ransom notes (note words found):\n" + "\n".join(
                  f"  {n['path']} ({n['volume']}): {', '.join(n['words'])}" for n in r["notes"][:MAX_LISTED])
                 if r["notes"] else "")
              + f"\nLeft out as normal: {r['known_format_high']} high-entropy files with a known header (archives, "
                f"pictures, PDFs and the like); {r['small']} files under {MIN_SIZE} bytes were not judged.")
    return {"id": "encrypted_files", "title": title, "severity": "medium" if all_three else "low",
            "confidence": "medium" if all_three else "low", "detail": detail,
            "tags": ["disk", "encrypted_files", "ransomware_pattern"], "not_checked": [
                "only files in use that the disk analysis extracted were checked; "
                f"files in use that were not extracted (size or count limits, content not readable): {r['not_checked']:,}; "
                "deleted and carved files were not checked"] + NOT_CHECKED}


def summary_line(r: dict) -> str:
    top = r["top_extension"]
    return (f"Encrypted-file check (extracted files only): {r['checked']} checked, {r['small']} under {MIN_SIZE} "
            f"bytes, {r['not_checked']} not extracted; high entropy without a known file header "
            f"{len(r['high_no_header'])}"
            + (f" (most common extension {top[0] or 'none'!r}: {top[1]})" if top else "")
            + f"; known formats with high entropy {r['known_format_high']}; possible ransom notes {len(r['notes'])}"
            + ("; see the encrypted-files finding." if r["indicator"] else "; signs not enough for a finding."))


def public(r: dict) -> dict:
    """The result for the work file (no bytes)."""
    return {k: v for k, v in r.items() if k != "indicator"} | {"indicator": bool(r["indicator"])}
