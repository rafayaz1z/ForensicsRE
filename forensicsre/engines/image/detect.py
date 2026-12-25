"""File type by content, never by name (Stage 2a), and the name-versus-content check.

Analogy: reading the first page of a book instead of its cover. The first bytes ("magic numbers") decide the type;
the file name only gives what the name claims, so a mismatch ("name says .jpg, content is a Windows program") can be
reported. Standard library only; reads only the bytes given.
"""
from __future__ import annotations

IMAGE_KINDS = ("jpeg", "png", "gif", "bmp", "webp", "tiff", "heif", "avif", "ico")
EXECUTABLE_KINDS = ("pe", "elf", "macho")
ARCHIVE_KINDS = ("zip", "rar", "7z", "gzip", "bzip2", "xz", "cab", "chm", "tar")
SCRIPT_KINDS = ("script", "html", "php")
DOCUMENT_KINDS = ("pdf", "ole")

EXTENSIONS = {"jpg": "jpeg", "jpeg": "jpeg", "jpe": "jpeg", "jfif": "jpeg", "png": "png", "gif": "gif",
              "bmp": "bmp", "dib": "bmp", "webp": "webp", "tif": "tiff", "tiff": "tiff", "heic": "heif",
              "heif": "heif", "avif": "avif", "ico": "ico", "exe": "pe", "dll": "pe", "sys": "pe", "zip": "zip",
              "pdf": "pdf"}


def detect(data: bytes) -> str:
    """The type of the bytes by their content: one of the kinds above, "text" or "unknown"."""
    d = data[:64]
    if d[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if d[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if d[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if d[:4] == b"RIFF" and d[8:12] == b"WEBP":
        return "webp"
    if d[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    if d[4:8] == b"ftyp":
        brand = d[8:12]
        if brand in (b"avif", b"avis"):
            return "avif"
        if brand in (b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1", b"heim", b"heis"):
            return "heif"
        return "unknown"
    if d[:2] == b"BM" and len(d) >= 18 and int.from_bytes(d[14:18], "little") in (12, 16, 40, 52, 56, 64, 108, 124):
        return "bmp"
    if d[:4] == b"\x00\x00\x01\x00" and len(d) >= 6 and 0 < int.from_bytes(d[4:6], "little") < 256:
        return "ico"
    if d[:2] == b"MZ":
        return "pe"
    if d[:4] == b"\x7fELF":
        return "elf"
    if d[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if d[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if d[:6] == b"Rar!\x1a\x07":
        return "rar"
    if d[:4] == b"RE~^" and len(d) > 6 and d[6] & 0x80:          # RAR 1.4
        return "rar"
    if d[:8] == b"PK\x07\x08PK\x03\x04":                        # first part of a split ZIP
        return "zip"
    if d[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if d[:2] == b"\x1f\x8b":
        return "gzip"
    if d[:3] == b"BZh":
        return "bzip2"
    if d[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if d[:4] == b"MSCF":
        return "cab"
    if d[:4] == b"ITSF":
        return "chm"
    if d[:5] == b"%PDF-":
        return "pdf"
    if d[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"
    if data[257:262] == b"ustar":
        return "tar"
    low = d.lstrip()[:16].lower()
    if d[:2] == b"#!":
        return "script"
    if low.startswith(b"<?php"):
        return "php"
    if low.startswith((b"<html", b"<!doctype", b"<script")):
        return "html"
    if d and all(32 <= b < 127 or b in (9, 10, 13) for b in d):
        return "text"
    return "unknown"


def category(kind: str) -> str:
    """image, executable, archive, script, document, text or unknown."""
    if kind in IMAGE_KINDS:
        return "image"
    if kind in EXECUTABLE_KINDS:
        return "executable"
    if kind in ARCHIVE_KINDS:
        return "archive"
    if kind in SCRIPT_KINDS:
        return "script"
    if kind in DOCUMENT_KINDS:
        return "document"
    if kind == "text":
        return "text"
    return "unknown"


def name_kind(name: str | None):
    """The type the file name claims (from its extension), or None."""
    if not name or "." not in str(name):
        return None
    return EXTENSIONS.get(str(name).rsplit(".", 1)[1].lower())


def name_mismatch(name: str | None, kind: str):
    """{"name_says", "content_says"} when the extension names one type and the content is another; else None."""
    claimed = name_kind(name)
    if claimed is None or claimed == kind:
        return None
    return {"name_says": claimed, "content_says": kind}


def appended_kind(blob: bytes) -> dict:
    """What data after the end of a picture looks like: {"type", "category"}; padding is recognised."""
    if not blob:
        return {"type": "none", "category": "none"}
    if blob.count(b"\x00") == len(blob) or blob.count(b"\xff") == len(blob):
        return {"type": "padding", "category": "padding"}
    kind = detect(blob)
    return {"type": kind, "category": category(kind)}
