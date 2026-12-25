"""Fingerprints (hashes) for evidence.

Analogy: a hash is a fingerprint of a file. If even one byte changes,
the fingerprint changes completely. We read the file once, read-only.
"""
from __future__ import annotations

import hashlib
import os
import threading

CHUNK = 1024 * 1024  # read 1 MiB at a time so huge files do not fill memory

# GUI v2 (2026-12-23): an optional progress callback for this thread only, called after every chunk with
# (bytes done, file size). The GUI's job runner sets it to show hashing progress and to stop at Cancel (the callback
# raises). Without a callback nothing changes. The callback never sees file content.
_progress = threading.local()


def set_progress(callback) -> None:
    """Set (or clear with None) the progress callback of the current thread."""
    _progress.fn = callback


def hash_bytes(data: bytes) -> dict:
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        "size": len(data),
    }


def hash_file(path) -> dict:
    """Return sha256, md5 and size of a file. Opens it read-only ('rb')."""
    sha = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    size = 0
    report = getattr(_progress, "fn", None)
    with open(path, "rb") as handle:  # 'rb' = read only. We never write to evidence.
        total = os.fstat(handle.fileno()).st_size if report else 0
        while True:
            chunk = handle.read(CHUNK)
            if not chunk:
                break
            sha.update(chunk)
            md5.update(chunk)
            size += len(chunk)
            if report:
                report(size, max(total, size))
    return {"sha256": sha.hexdigest(), "md5": md5.hexdigest(), "size": size}
