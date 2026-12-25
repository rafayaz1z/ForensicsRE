"""Evidence copier: a raw image of a source, with fingerprints (branch copy-01, plan Stage 4).

Analogy: copying an old book page by page. Every page is read, written down and added to a running fingerprint; a page that
cannot be read stays blank and its number goes on a list; then both books are laid side by side and compared once more.

Rules:
  * the source is opened O_RDONLY; there is no code here that writes to it;
  * the copy is written to DEST.partial (created new, never replaced) and gets its name only after the second read fits;
  * a block that fails is read again sector by sector; what still fails becomes zeros and is listed;
  * nothing is deleted: after an error or a difference the unfinished file stays, with a name that says so;
  * a disk (Linux) is copied only with device=True and only when the kernel has it marked read-only, nothing on it is
    mounted or in use and the destination is not on it. Windows disks are refused.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from pathlib import Path

from .. import TOOL_NAME, __version__
from ..engines.disk.reader import device_problem
from .custody import utc_now

BLOCK = 1024 * 1024
SECTOR = 512
SPARE = 16 * 1024 * 1024                      # free space that must be left after the copy
MAX_LISTED = 10_000
SHOWN = 30
NOT_CHECKED = [
    "copying a real disk: this copier was tested only on our own image files, never on a real disk",
    "whether the source was write-protected by hardware; this program only opens it for reading",
    "areas that a disk hides from the system (HPA, DCO), spare sectors of an SSD and firmware",
    "whether the second read came from the disk or from the memory of the operating system (it can keep data it has read)",
]


class CopyRefused(ValueError):
    """Nothing was written; the text says why."""


class Source:
    """The thing to copy, open for reading only."""

    def __init__(self, path, size=None):
        self.handle = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        self.passes = 1
        self.size = os.fstat(self.handle).st_size if size is None else size

    def read_at(self, offset: int, length: int) -> bytes:
        os.lseek(self.handle, offset, os.SEEK_SET)
        parts, left = [], length
        while left:
            b = os.read(self.handle, left)
            if not b:
                break
            parts.append(b)
            left -= len(b)
        return b"".join(parts)

    def close(self):
        os.close(self.handle)


def device_rules(facts: dict, dest_device: str) -> str | None:
    """Why a disk with these facts must not be copied, or None."""
    if not facts["read_only"]:
        return ("the system has not marked this disk read-only (the live USB does that at the start; by hand: "
                "blockdev --setro DISK)")
    if facts["mounted"]:
        return f"a file system on this disk is mounted ({'; '.join(facts['mounted'][:3])})"
    if facts["holders"]:
        return f"this disk is in use by another device ({', '.join(facts['holders'][:3])})"
    if dest_device in facts["family"]:
        return "the destination is on the source disk"
    if facts["size"] <= 0:
        return "the size of this disk is not known"
    return None


def _check(source, dest: Path, device: bool) -> tuple:
    """(source path, its size or None for a file, sector size, facts). Raises CopyRefused."""
    text = str(source)
    if device_problem(str(dest)):
        raise CopyRefused("the destination is a device, not a file")
    if device_problem(text):
        if not device:
            raise CopyRefused("the source is a device; add --device to copy a disk (Linux only)")
        from .. import platform
        facts = platform.disk_facts(text)
        if facts is None:
            raise CopyRefused("copying a device is not built for this system (Linux only); on Windows use another imager and "
                              "add its image as evidence")
    else:
        facts = None
        try:
            mode = os.stat(text).st_mode
        except OSError as exc:
            raise CopyRefused(f"source not found or not readable: {text} ({exc.strerror})") from None
        if not stat.S_ISREG(mode):
            raise CopyRefused(f"the source is not a regular file: {text}")
    if not dest.parent.is_dir():
        raise CopyRefused(f"the destination folder does not exist: {dest.parent}")
    if os.path.lexists(dest):
        if facts is None and dest.exists() and os.path.samefile(dest, text):
            raise CopyRefused("the destination is the source itself")
        raise CopyRefused(f"the destination exists already: {dest}. Nothing is ever replaced.")
    for ending in (".partial", ".unverified"):
        if os.path.lexists(str(dest) + ending):
            raise CopyRefused(f"the file of an earlier copy exists: {dest}{ending}. Choose another name.")
    if facts:
        n = os.stat(dest.parent).st_dev
        problem = device_rules(facts, f"{os.major(n)}:{os.minor(n)}")
        if problem:
            raise CopyRefused(problem)
    size = facts["size"] if facts else os.stat(text).st_size
    free = shutil.disk_usage(dest.parent).free
    if free < size + SPARE:
        raise CopyRefused(f"too little space: the copy needs {size:,} bytes and {SPARE:,} spare, {free:,} are free")
    return (text if facts else str(Path(text).resolve())), (facts["size"] if facts else None), facts


class _Bad:
    """Ranges of unreadable sectors, in order."""

    def __init__(self):
        self.ranges, self.sectors, self.bytes = [], 0, 0

    def add(self, number, length, reason):
        self.sectors += 1
        self.bytes += length
        last = self.ranges[-1] if self.ranges else None
        if last and last["last"] == number - 1 and last["reason"] == reason:
            last["last"] = number
        elif len(self.ranges) < MAX_LISTED:
            self.ranges.append({"first": number, "last": number, "reason": reason})


def _block(source: Source, offset: int, length: int, bad: _Bad | None) -> bytes:
    """One block; sectors that fail are zeros (and go to `bad` when given)."""
    try:
        data = source.read_at(offset, length)
        failed = False
    except OSError:
        data, failed = b"", True
    if failed:
        parts = []
        for at in range(offset, offset + length, SECTOR):
            n = min(SECTOR, offset + length - at)
            try:
                b = source.read_at(at, n)
            except OSError as exc:
                b = bytes(n)
                if bad is not None:
                    bad.add(at // SECTOR, n, exc.strerror or type(exc).__name__)
            parts.append(b)
        data = b"".join(parts)
    if len(data) != length:
        raise ValueError(f"the source became shorter while it was read (at byte {offset + len(data):,})")
    return data


def _write(handle: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(handle, view):]


def _forget(handle: int) -> None:
    """Ask the system to drop its copy in memory, so the next read comes from the disk (Linux; a request only)."""
    if hasattr(os, "posix_fadvise"):
        os.posix_fadvise(handle, 0, 0, os.POSIX_FADV_DONTNEED)


def _second_read(source: Source, partial: Path, size: int, bad: list, sha256: str) -> int | None:
    """Read source and copy again side by side. The first differing byte, or None when everything fits. Sectors listed as
    unreadable are compared with zeros only (they may be readable now; that is not a difference)."""
    source.passes = 2
    _forget(source.handle)
    sha = hashlib.sha256()
    with open(partial, "rb") as copy:
        for at in range(0, size, BLOCK):
            n = min(BLOCK, size - at)
            b = copy.read(n)
            sha.update(b)
            a = bytearray(_block(source, at, n, None))
            for r in bad:
                x, y = max(at, r["first"] * SECTOR), min(at + n, (r["last"] + 1) * SECTOR)
                if x < y:
                    a[x - at:y - at] = bytes(y - x)
            if a != b:
                return at + next((i for i, (p, q) in enumerate(zip(a, b)) if p != q), min(len(a), len(b)))
        if copy.read(1):
            return size
    return None if sha.hexdigest() == sha256 else 0


def copy(case, source, dest, device: bool = False, progress=None) -> dict:
    """Copy source to dest and record it in the case. Raises CopyRefused before anything is written, OSError or
    ValueError when the copy stops. result["verified"] is False when the second read differs."""
    dest = Path(os.path.abspath(str(dest))) if not device_problem(str(dest)) else Path(str(dest))
    names = {"source": str(source), "destination": str(dest)}
    try:
        path, size, facts = _check(source, dest, device)
    except CopyRefused as exc:
        case.custody.record("copy_refused", {**names, "reason": str(exc)})
        raise
    before = os.stat(path)
    case.custody.record("copy_started", {**names, "device": facts is not None, "mode": "source opened read-only"})
    partial, bad = Path(str(dest) + ".partial"), _Bad()
    md5, sha = hashlib.md5(usedforsecurity=False), hashlib.sha256()
    started = utc_now()
    src = None
    try:
        src = Source(path, size)
        size = src.size
        out = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        try:
            for at in range(0, size, BLOCK):
                data = _block(src, at, min(BLOCK, size - at), bad)
                md5.update(data)
                sha.update(data)
                _write(out, data)
                if progress:
                    progress(at + len(data), size)
            os.fsync(out)
            _forget(out)
        finally:
            os.close(out)
        if len(bad.ranges) >= MAX_LISTED:
            raise ValueError(f"more than {MAX_LISTED:,} separate unreadable places; the copy was stopped")
        differs = _second_read(src, partial, size, bad.ranges, sha.hexdigest())
        after = os.stat(path)
        changed = facts is None and (after.st_size, after.st_mtime_ns) != (before.st_size, before.st_mtime_ns)
        final = dest if differs is None and not changed else Path(str(dest) + ".unverified")
        if os.path.lexists(final):
            raise ValueError(f"{final} appeared while the copy was made; the copy stays as {partial}")
        os.rename(partial, final)
    except (OSError, ValueError) as exc:
        case.custody.record("copy_failed", {**names, "reason": str(exc), "left_behind": str(partial)
                                            if partial.exists() else None})
        raise
    finally:
        if src is not None:
            src.close()
    result = {**names, "written_as": str(final), "size": size, "md5": md5.hexdigest(), "sha256": sha.hexdigest(),
              "verified": final == dest, "differs_at": differs, "source_changed": changed,
              "unreadable": bad.ranges, "unreadable_sectors": bad.sectors, "unreadable_bytes": bad.bytes,
              "sector_size": SECTOR, "device": facts is not None, "started": started, "finished": utc_now()}
    _save(case, result)
    return result


def _save(case, r: dict) -> None:
    lines = [f"Source: {r['source']}", f"Copy: {r['written_as']}", f"Size: {r['size']:,} bytes",
             f"MD5: {r['md5']}", f"SHA-256: {r['sha256']}",
             "Second read: source and copy were read again and are equal." if r["verified"] else
             "Second read: " + ("the source changed while it was copied." if r["differs_at"] is None else
                                f"source and copy differ, first at byte {r['differs_at']:,}.")]
    if r["unreadable"]:
        lines.append(f"Unreadable: {r['unreadable_sectors']:,} sectors of {SECTOR} bytes ({r['unreadable_bytes']:,} bytes). They "
                     "are zeros in the copy, and the fingerprints above include these zeros:")
        lines += [f"  sector{'' if u['first'] == u['last'] else 's'} {u['first']:,}"
                  + ("" if u["first"] == u["last"] else f" to {u['last']:,}") + f": {u['reason']}"
                  for u in r["unreadable"][:SHOWN]]
        if len(r["unreadable"]) > SHOWN:
            lines.append(f"  and {len(r['unreadable']) - SHOWN:,} more places (work file)")
    else:
        lines.append("Unreadable sectors: none.")
    name = Path(r["written_as"]).name
    title = (f"Copy made and read twice: {name}" if r["verified"] else f"Copy does not fit its source: {name}") + (
        f", {r['unreadable_sectors']:,} unreadable sectors" if r["unreadable"] else "")
    f = case.findings.add(source="copier", title=title, detail="\n".join(lines), confidence="high",
                          severity="high" if not r["verified"] else "medium" if r["unreadable"] else "info",
                          location=r["written_as"], tags=["copy"] + (["unreadable-sectors"] if r["unreadable"] else []),
                          not_checked=NOT_CHECKED + (["the content of the unreadable sectors"] if r["unreadable"] else []))
    r["finding"] = f.id
    work = case.dir / "work"
    work.mkdir(exist_ok=True)
    report = work / f"copy-{len(list(work.glob('copy-[0-9][0-9][0-9].json'))) + 1:03d}.json"
    raw = json.dumps({"tool": {"name": TOOL_NAME, "version": __version__}, "result": r}, indent=2,
                     ensure_ascii=False).encode("utf-8", "replace")
    report.write_bytes(raw)
    r["report_path"] = str(report)
    keep = ("source", "written_as", "size", "md5", "sha256", "verified", "differs_at", "unreadable_sectors", "device")
    case.custody.record("copy_finished" if r["verified"] else "copy_not_verified", {
        **{k: r[k] for k in keep}, "unreadable": r["unreadable"][:100], "finding": f.id,
        "outputs": {report.name: {"sha256": hashlib.sha256(raw).hexdigest()}}})
