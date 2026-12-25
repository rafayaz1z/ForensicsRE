"""LAB ONLY. Read a written live USB stick back and compare it with the ISO, over the ISO's length.

    py -3.14 lab/verify_usb.py --disk 1 --serial 00112233AABB ^
        --iso lab\\out\\forensicsre-live-ec24cb1-20261216-232526.iso ^
        --sha256 05134aeb4b8af9faaaf4558a5b44f6bacd31dc8d994a0807d4effbedd84e58ae      (Windows, administrator)
    sudo python3 lab/verify_usb.py --device /dev/sdb --iso ... --sha256 ...           (Linux)

Step 1 hashes the ISO and stops if it is not the expected SHA-256. Step 2 checks that the disk is the stick:
Windows: one read-only `Get-Disk -Number N` query (bus USB, SD or MMC; not the boot or system disk; the serial
number given; at least as large as the ISO). Linux: the device must be one that lab/find_usb.py lists. Step 3
opens the raw disk read-only, reads exactly as many bytes as the ISO has, and compares them chunk by chunk and by
SHA-256. A stick holds more bytes than the ISO; the bytes after the ISO's length are not read.

This script only reads. It opens every file and the disk in mode "rb" and holds no call that writes, formats,
cleans or changes a disk. Reading a whole disk needs administrator (Windows) or root (Linux) rights.
Exit code: 0 PASS (equal), 1 FAIL (different or short), 2 refused (wrong ISO, wrong disk, no rights).
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

CHUNK = 1024 * 1024          # 1 MiB, a multiple of every sector size (512, 4096)
SECTOR = 4096                # raw disk reads are rounded up to whole 4 KiB, then cut to the ISO's length
REMOVABLE_BUS = {"USB", "SD", "MMC"}


class Refused(Exception):
    """The check cannot be done safely or correctly (wrong ISO, wrong disk, no rights)."""


def sha256_file(path: Path) -> tuple[str, int]:
    h, n = hashlib.sha256(), 0
    with open(path, "rb") as f:
        while block := f.read(CHUNK):
            h.update(block)
            n += len(block)
    return h.hexdigest(), n


def read_exact(f, want: int) -> bytes:
    """Read `want` bytes (rounded up to whole sectors for raw disks), then cut to `want`. Short only at the end."""
    ask = -(-want // SECTOR) * SECTOR
    parts, got = [], 0
    while got < ask:
        block = f.read(ask - got)
        if not block:
            break
        parts.append(block)
        got += len(block)
    return b"".join(parts)[:want]


def compare_streams(iso_f, dev_f, length: int, chunk: int = CHUNK) -> dict:
    """Compare the first `length` bytes of both streams. Returns hashes, first different offset, bytes read."""
    if chunk <= 0 or chunk % SECTOR:
        raise ValueError(f"chunk must be a positive multiple of {SECTOR}")
    h_iso, h_dev = hashlib.sha256(), hashlib.sha256()
    first_diff, diff_chunks, done = None, 0, 0
    while done < length:
        want = min(chunk, length - done)
        a = read_exact(iso_f, want)
        b = read_exact(dev_f, want)
        h_iso.update(a)
        h_dev.update(b)
        if a != b:
            diff_chunks += 1
            if first_diff is None:
                first_diff = done + next((i for i in range(min(len(a), len(b))) if a[i] != b[i]),
                                         min(len(a), len(b)))
        if len(b) < want or len(a) < want:
            done += min(len(a), len(b))
            break
        done += want
    return {"length": length, "read": done, "iso_sha256": h_iso.hexdigest(), "dev_sha256": h_dev.hexdigest(),
            "first_diff": first_diff, "diff_chunks": diff_chunks,
            "equal": done == length and first_diff is None and h_iso.digest() == h_dev.digest()}


def windows_disk_info(number: int) -> dict:
    cmd = (f"Get-Disk -Number {int(number)} | Select-Object Number,FriendlyName,SerialNumber,Size,BusType,"
           "IsBoot,IsSystem | ConvertTo-Json -Compress")
    p = subprocess.run(["powershell.exe", "-NoProfile", "-Command", cmd], capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    if p.returncode or not p.stdout.strip():
        raise Refused(f"Get-Disk -Number {number} failed: {p.stderr.strip()[:300]}")
    return json.loads(p.stdout)


def check_windows_disk(info: dict, serial: str, iso_len: int) -> str:
    """Refuse unless the disk is a removable stick with this serial, not boot/system, large enough."""
    bus = str(info.get("BusType"))
    if bus not in REMOVABLE_BUS:
        raise Refused(f"disk {info.get('Number')} is on bus {bus}, not USB, SD or MMC")
    if info.get("IsBoot") or info.get("IsSystem"):
        raise Refused(f"disk {info.get('Number')} is the boot or system disk")
    have = str(info.get("SerialNumber") or "").strip().upper()
    if not serial or have != serial.strip().upper():
        raise Refused(f"disk {info.get('Number')} has serial {have or '(none)'}, not {serial}")
    if int(info.get("Size") or 0) < iso_len:
        raise Refused(f"disk {info.get('Number')} ({info.get('Size')} bytes) is smaller than the ISO ({iso_len})")
    return f"disk {info.get('Number')}, {str(info.get('FriendlyName') or '').strip()}, serial {have}, " \
           f"{int(info.get('Size'))} bytes, bus {bus}"


def check_linux_device(device: str, iso_len: int) -> str:
    spec = importlib.util.spec_from_file_location("find_usb", Path(__file__).resolve().parent / "find_usb.py")
    fu = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fu)
    name = os.path.basename(os.path.realpath(device))
    rows = {r["id"]: r for r in fu.linux_rows()}
    if name not in rows:
        raise Refused(f"{device} is not a removable disk listed by lab/find_usb.py (a partition such as sdb1 "
                      "is not accepted; give the whole disk, such as /dev/sdb)")
    r = rows[name]
    if r["size"] < iso_len:
        raise Refused(f"{device} ({r['size']} bytes) is smaller than the ISO ({iso_len})")
    return f"/dev/{name}, {r['model']}, {r['size']} bytes, bus {r['bus']}"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Read a live USB stick back and compare it with the ISO (read only).")
    ap.add_argument("--iso", required=True, type=Path)
    ap.add_argument("--sha256", required=True, help="expected SHA-256 of the ISO (64 hex characters)")
    ap.add_argument("--disk", type=int, help="Windows disk number from lab/find_usb.py")
    ap.add_argument("--serial", help="Windows: the stick's serial number (Get-Disk SerialNumber)")
    ap.add_argument("--device", help="Linux: the whole disk, such as /dev/sdb")
    a = ap.parse_args(argv)
    try:
        expected = a.sha256.strip().lower()
        if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
            raise Refused("--sha256 must be 64 hex characters")
        print(f"1. ISO: {a.iso}")
        iso_sha, iso_len = sha256_file(a.iso)
        print(f"   SHA-256 {iso_sha}  ({iso_len} bytes)")
        if iso_sha != expected:
            raise Refused(f"the ISO's SHA-256 is not the expected {expected}")
        print("   matches the expected SHA-256")
        system = platform.system()
        if system == "Windows":
            if a.disk is None or not a.serial:
                raise Refused("on Windows give --disk and --serial")
            who = check_windows_disk(windows_disk_info(a.disk), a.serial, iso_len)
            raw = rf"\\.\PhysicalDrive{a.disk}"
        elif system == "Linux":
            if not a.device:
                raise Refused("on Linux give --device, such as /dev/sdb")
            who = check_linux_device(a.device, iso_len)
            raw = a.device
        else:
            raise Refused(f"not supported on {system}")
        print(f"2. Stick: {who}")
        print(f"3. Reading the first {iso_len} bytes of {raw} (read only) ...")
        try:
            with open(a.iso, "rb") as iso_f, open(raw, "rb", buffering=0) as dev_f:
                r = compare_streams(iso_f, dev_f, iso_len)
        except PermissionError:
            raise Refused("no rights to read the whole disk: run in an administrator PowerShell (Windows) "
                          "or with sudo (Linux)")
    except Refused as e:
        print(f"REFUSED: {e}. Nothing was read from the stick; nothing was written.")
        return 2
    print(f"   ISO     SHA-256 {r['iso_sha256']}")
    print(f"   stick   SHA-256 {r['dev_sha256']}  (first {r['read']} bytes)")
    if r["equal"]:
        print(f"READ-BACK RESULT: PASS (the stick's first {iso_len} bytes equal the ISO). Nothing was written.")
        return 0
    why = (f"only {r['read']} of {iso_len} bytes could be read" if r["read"] < iso_len else
           f"first difference at byte offset {r['first_diff']}, {r['diff_chunks']} of "
           f"{-(-iso_len // CHUNK)} MiB chunks differ")
    print(f"READ-BACK RESULT: FAIL ({why}). Write the stick again with Rufus in DD Image mode. Nothing was written.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
