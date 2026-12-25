"""LAB ONLY. List removable disks (USB sticks, SD cards) so the right one can be picked before writing the live ISO.

    py -3.14 lab/find_usb.py        (Windows)
    python3 lab/find_usb.py         (Linux)

It only reads. Windows: one read-only PowerShell query, `Get-Disk` (number, model, size, bus, boot and system
flags). Linux: files under /sys/block. A disk is listed when it is on a USB, SD or MMC bus (Linux: removable flag
or a USB path); the disk Windows boots from or runs on, and on Linux the disk holding "/", are never listed, even
when they are on USB. Loop, RAM, zram and optical devices are left out.
This script never writes, formats, cleans or changes any disk; writing the ISO is done by hand with Rufus
(docs/REAL_BOOT_TEST.md), after checking the number shown here against the stick's size and model.
"""
from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
from pathlib import Path

REMOVABLE_BUS = {"USB", "SD", "MMC"}
SKIP_PREFIX = ("loop", "ram", "zram", "sr", "fd", "dm-", "md", "nbd")


def human(n: int) -> str:
    for unit, size in (("TiB", 1024 ** 4), ("GiB", 1024 ** 3), ("MiB", 1024 ** 2)):
        if n >= size:
            v = n / size
            return f"{v:.2f} {unit}" if v < 10 and unit == "TiB" else f"{v:.1f} {unit}"
    return f"{n} bytes"


def windows_rows(text: str) -> list[dict]:
    if not text.strip():
        return []
    data = json.loads(text)
    if isinstance(data, dict):
        data = [data]
    rows = []
    for d in data:
        if str(d.get("BusType")) not in REMOVABLE_BUS or d.get("IsBoot") or d.get("IsSystem"):
            continue
        rows.append({"id": str(d.get("Number")), "size": int(d.get("Size") or 0),
                     "model": str(d.get("FriendlyName") or "").strip(), "bus": str(d.get("BusType"))})
    return rows


def windows_query() -> str:
    cmd = ("Get-Disk | Select-Object Number,FriendlyName,Size,BusType,IsBoot,IsSystem | "
           "ConvertTo-Json -Compress")
    p = subprocess.run(["powershell.exe", "-NoProfile", "-Command", cmd], capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    if p.returncode:
        raise SystemExit(f"Get-Disk failed: {p.stderr.strip()[:300]}")
    return p.stdout


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def linux_root_disks(sys_block=Path("/sys/block")) -> set[str]:
    """The disk(s) holding the running system's "/" (read from /proc/mounts and /sys)."""
    out = set()
    for line in _read(Path("/proc/mounts")).splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "/" and parts[0].startswith("/dev/"):
            name = os.path.basename(os.path.realpath(parts[0]))
            for disk in sys_block.iterdir() if sys_block.is_dir() else []:
                if disk.name == name or (disk / name).exists():
                    out.add(disk.name)
    return out


def linux_rows(sys_block=Path("/sys/block"), root_disks=None, link=os.path.realpath) -> list[dict]:
    root_disks = linux_root_disks(sys_block) if root_disks is None else root_disks
    rows = []
    for d in sorted(sys_block.iterdir()) if sys_block.is_dir() else []:
        if d.name.startswith(SKIP_PREFIX) or d.name in root_disks:
            continue
        removable = _read(d / "removable") == "1"
        usb = "/usb" in str(link(d))
        if not (removable or usb):
            continue
        sectors = _read(d / "size")
        rows.append({"id": d.name, "size": int(sectors) * 512 if sectors.isdigit() else 0,
                     "model": _read(d / "device" / "model"), "bus": "USB" if usb else "removable"})
    return rows


def main() -> int:
    system = platform.system()
    if system == "Windows":
        rows, head = windows_rows(windows_query()), "Disk number"
    elif system == "Linux":
        rows, head = linux_rows(), "Device"
    else:
        print(f"Not supported on {system}.")
        return 2
    if not rows:
        print("No removable disk found (USB, SD or MMC). Plug in the stick and run this again.")
        return 1
    print(f"{head:<12} {'Size':>10}  {'Bus':<10} Model")
    for r in rows:
        print(f"{r['id']:<12} {human(r['size']):>10}  {r['bus']:<10} {r['model']}")
    print("Only removable disks are shown; the system and boot disks never are. Nothing was written.")
    print("Before writing the ISO, check that the size and model match the stick in your hand.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
