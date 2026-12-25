"""LAB ONLY (run on Linux). NTFS file content (owner request 2026-12-14): our SHA-256 of each file's unnamed $DATA
against Sleuth Kit's `icat` (the default $DATA of the same MFT record). Sleuth Kit is a lab oracle, never part of the
product.

A. Every image given with --image PATH[@BYTE_OFFSET] (the NTFS volume starts at that byte; default 0).
B. Unless --no-build: a new 128 MiB image made with mkntfs and an ntfs-3g loop mount (sudo -n; written only inside
   --work, which must not exist), holding what the older images lack: a 3 MiB file (several 1 MiB chunks), a
   fragmented file (written into the gaps left by deleted one-cluster files), a sparse file (holes), a compressed file
   (folder with the compressed attribute, mount option `compression`), an alternate data stream, and a deleted
   non-resident file.
For every file record our reader reads (all records, no extraction): equal / differ / not read by us (reason; the
icat result is shown) / icat failed. Expected "not read": compressed and encrypted $DATA (gap G41).
Usage: python3 lab/ntfs_content_oracle.py --image IMG[@OFF] ... --work DIR --out FILE [--no-build]
"""
import argparse
import hashlib
import os
import random
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.disk import ImageReader, ntfs  # noqa: E402

MIB = 1024 * 1024


def run(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, **kw)
    return p.returncode, p.stdout, p.stderr.decode("utf-8", errors="replace")


def must(cmd, **kw):
    code, out, err = run(cmd, **kw)
    if code:
        raise SystemExit(f"{' '.join(map(str, cmd))} failed: {err[-300:]}")
    return out


def unmount(mnt: Path):
    """umount, retried: ntfs-3g (FUSE) can stay busy for a moment after the last write."""
    for _ in range(10):
        os.sync()
        if run(["sudo", "-n", "umount", str(mnt)])[0] == 0:
            return
        time.sleep(1)
    raise SystemExit(f"umount {mnt} failed (busy)")


def build(work: Path) -> Path:
    work.mkdir(parents=True)
    img, mnt = work / "content.img", work / "mnt"
    mnt.mkdir()
    with open(img, "wb") as f:
        f.truncate(128 * MIB)
    must(["mkntfs", "-F", "-Q", "-q", "-L", "content", str(img)])
    loop = must(["sudo", "-n", "losetup", "--show", "-f", str(img)]).decode().strip()
    try:
        uid, gid = os.getuid(), os.getgid()
        must(["sudo", "-n", "mount", "-t", "ntfs-3g", "-o",
              f"compression,streams_interface=windows,uid={uid},gid={gid}", loop, str(mnt)])
        try:
            rnd = random.Random(20261214)
            (mnt / "small.txt").write_bytes(b"resident text\n")
            (mnt / "three-mib.bin").write_bytes(rnd.randbytes(3 * MIB + 123))
            (mnt / "gaps").mkdir()
            for i in range(40):
                (mnt / "gaps" / f"f{i:02d}.bin").write_bytes(rnd.randbytes(4096))
            os.sync()
            for i in range(0, 40, 2):
                (mnt / "gaps" / f"f{i:02d}.bin").unlink()
            os.sync()
            (mnt / "fragmented.bin").write_bytes(rnd.randbytes(70 * 1024 + 5))
            with open(mnt / "interleaved-a.bin", "ab") as fa, open(mnt / "interleaved-b.bin", "ab") as fb:
                for _ in range(24):                          # appends in turn, synced: many runs per file
                    for fh in (fa, fb):
                        fh.write(rnd.randbytes(8192))
                        fh.flush()
                        os.fsync(fh.fileno())
            with open(mnt / "sparse.bin", "wb") as f:
                f.write(b"start" * 100)
                f.seek(5 * MIB)
                f.write(b"middle" * 1000)
                f.truncate(9 * MIB + 7)
            (mnt / "packed").mkdir()
            os.setxattr(mnt / "packed", "system.ntfs_attrib_be", (0x810).to_bytes(4, "big"))   # folder + compressed
            (mnt / "packed" / "text.txt").write_bytes(b"compress me please " * 20000)
            (mnt / "with-ads.txt").write_bytes(b"main stream\n")
            (mnt / "with-ads.txt:Zone.Identifier").write_bytes(b"[ZoneTransfer]\r\nZoneId=3\r\n")
            (mnt / "doomed.bin").write_bytes(rnd.randbytes(200 * 1024))
            os.sync()
            (mnt / "doomed.bin").unlink()
            os.sync()
        finally:
            unmount(mnt)
    finally:
        run(["sudo", "-n", "losetup", "-d", loop])
    return img


def build_fragmented(work: Path) -> Path:
    """An 8 MiB volume filled with one-cluster files, every other one deleted, then a 160 KiB file written: the only
    free space is the one-cluster gaps, so the file must be fragmented (ntfs-3g keeps files in one run when it can)."""
    img, mnt = work / "frag.img", work / "mnt-frag"
    mnt.mkdir()
    with open(img, "wb") as f:
        f.truncate(8 * MIB)
    must(["mkntfs", "-F", "-Q", "-q", "-L", "frag", str(img)])
    loop = must(["sudo", "-n", "losetup", "--show", "-f", str(img)]).decode().strip()
    try:
        must(["sudo", "-n", "mount", "-t", "ntfs-3g", "-o", f"uid={os.getuid()},gid={os.getgid()}", loop, str(mnt)])
        try:
            rnd = random.Random(1214)
            (mnt / "fill").mkdir()
            n = 0
            try:
                while n < 5000:
                    (mnt / "fill" / f"{n:04d}.bin").write_bytes(rnd.randbytes(4096))
                    n += 1
            except OSError:
                pass
            os.sync()
            for i in range(0, n, 2):
                (mnt / "fill" / f"{i:04d}.bin").unlink(missing_ok=True)
            os.sync()
            (mnt / "pieces.bin").write_bytes(rnd.randbytes(160 * 1024 + 9))
            os.sync()
        finally:
            unmount(mnt)
    finally:
        run(["sudo", "-n", "losetup", "-d", loop])
    return img


def compare(img: Path, off: int, lines: list) -> dict:
    size = img.stat().st_size
    with ImageReader(img, read_budget=8 << 30, seconds=3600) as r:
        res = ntfs.read_volume(r, base=off, max_records=100_000)
    tally = {"equal": 0, "differ": 0, "not_read_by_us": 0, "icat_failed": 0}
    if "records_read" not in res:
        lines.append(f"\n== {img.name} (volume at byte {off}): NOT READ: {res.get('error')}")
        return tally
    lines.append(f"\n== {img.name} (volume at byte {off}, image {size:,} bytes): {res['records_read']} records read; "
                 f"content counts {res.get('content')}")
    for rec in res["records"]:
        if "content" not in rec or rec["content"] == "no unnamed $DATA stream":
            continue
        pieces = [len(a.get("runs") or []) for a in rec.get("attributes", []) if a["type"] == "0x80"
                  and not a.get("stream_name") and not a["resident"]]
        name = rec.get("path") or (rec.get("names") or ["?"])[0]
        state = "deleted " if not rec.get("in_use") else ""
        code, data, err = run(["icat", "-o", str(off // 512), str(img), str(rec["number"])])
        theirs = hashlib.sha256(data).hexdigest() if code == 0 else None
        if "sha256" not in rec:
            tally["not_read_by_us"] += 1
            lines.append(f"  NOT READ BY US {state}record {rec['number']} {name}: {rec['content']}; icat "
                         + (f"{len(data):,} bytes {theirs[:16]}" if theirs else f"failed ({err.strip()[:80]})"))
        elif theirs is None:
            tally["icat_failed"] += 1
            lines.append(f"  ICAT FAILED {state}record {rec['number']} {name}: {err.strip()[:120]}")
        elif theirs == rec["sha256"] and len(data) == rec["content_size"]:
            tally["equal"] += 1
            lines.append(f"  equal {state}record {rec['number']} {name}: {len(data):,} bytes {theirs[:16]}"
                         + (f", {sum(pieces)} data runs" if sum(pieces) > 1 else "")
                         + (f" ({rec['content_note']})" if rec.get("content_note") else ""))
        else:
            tally["differ"] += 1
            lines.append(f"  DIFFER {state}record {rec['number']} {name}: ours {rec['content_size']:,} bytes "
                         f"{rec['sha256'][:16]}, icat {len(data):,} bytes {theirs[:16]}")
    lines.append(f"  {img.name}: {tally}")
    return tally


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", action="append", default=[])
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--no-build", action="store_true")
    a = ap.parse_args()
    work = Path(a.work).expanduser()
    if work.exists():
        raise SystemExit("--work must not exist")
    targets = []
    for spec in a.image:
        path, _, off = spec.partition("@")
        targets.append((Path(path).expanduser(), int(off or 0)))
    if not a.no_build:
        targets.append((build(work), 0))
        targets.append((build_fragmented(work), 0))
    else:
        work.mkdir(parents=True)
    lines = [f"NTFS content oracle: our SHA-256 of the unnamed $DATA against Sleuth Kit icat "
             f"({run(['icat', '-V'])[1].decode().strip()}); Python {sys.version.split()[0]}"]
    total = {"equal": 0, "differ": 0, "not_read_by_us": 0, "icat_failed": 0}
    for img, off in targets:
        for k, v in compare(img, off, lines).items():
            total[k] += v
    lines.append(f"\nTOTAL over {len(targets)} images: {total}")
    Path(a.out).expanduser().write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[-1:]))


if __name__ == "__main__":
    main()
