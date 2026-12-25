"""Read the serial-console log of a live-USB boot test and decide PASS or FAIL (branch live-usb, 2026-12-14).

The self-test inside the live system (/usr/local/sbin/forensicsre-selftest) prints one line per check:
    FRE-CHECK <name> ok|FAIL <details>
between "FRE-SELFTEST BEGIN" and "FRE-SELFTEST RESULT PASS|FAIL". This parser does not trust the script's own
RESULT line alone: PASS needs BEGIN, every required check present with "ok", no check with FAIL, at least one
read-only evidence disk, and the script's own RESULT PASS. Since branch selftest-realhw (2026-12-15) the line
"FRE-SELFTEST MODE qemu|real" says which checks are required: qemu (and old logs without the line) all twelve;
real only release, start, ro, no-mount and no-swap, and "skipped" is accepted only for the QEMU-only checks.

    python3 parse_selftest.py serial.log      prints a summary, exit 0 on PASS, 1 on FAIL
    python3 parse_selftest.py --tty1 serial.log   did tty1 reach the ForensicsRE menu as examiner (branch fix-autologin)
"""
from __future__ import annotations

import re
import sys

QEMU_ONLY = ["write-refused", "mount-ro", "touch-refused", "image-copy", "analyze", "report", "custody"]
REQUIRED_REAL = ["release", "start", "ro", "no-mount", "no-swap"]
REQUIRED = REQUIRED_REAL + QEMU_ONLY          # qemu mode (and old logs without a MODE line)
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
LINE = re.compile(r"FRE-CHECK (\S+) (ok|FAIL|skipped)\b ?(.*)")
MODE = re.compile(r"FRE-SELFTEST MODE (qemu|real)\b")


def parse(log: str) -> dict:
    lines = [ANSI.sub("", ln).strip() for ln in log.replace("\r", "\n").split("\n")]
    begun = any("FRE-SELFTEST BEGIN" in ln for ln in lines)
    claimed = next((m.group(1) for ln in lines for m in [re.search(r"FRE-SELFTEST RESULT (PASS|FAIL)", ln)] if m),
                   None)
    mode = next((m.group(1) for ln in lines for m in [MODE.search(ln)] if m), "qemu")
    required = REQUIRED_REAL if mode == "real" else REQUIRED
    checks, failed, ro_disks, skipped = {}, [], [], []
    for ln in lines:
        m = LINE.search(ln)
        if not m:
            continue
        name, state, detail = m.groups()
        checks.setdefault(name, []).append((state, detail))
        if state == "skipped" and name not in skipped:
            skipped.append(name)
        if state == "FAIL" and name not in failed:
            failed.append(name)
        if name == "ro" and state == "ok":
            dm = re.match(r"(\S+) ro=1", detail)
            if dm:
                ro_disks.append(dm.group(1))
    # a check that applies must have an "ok" line; skipped is allowed only for QEMU-only checks in real mode
    missing = [n for n in required if not any(s == "ok" for s, _ in checks.get(n, []))]
    bad_skip = [n for n in skipped if n in required or n not in QEMU_ONLY]
    ok = begun and claimed == "PASS" and not missing and not failed and not bad_skip and bool(ro_disks)
    return {"result": "PASS" if ok else "FAIL", "mode": mode, "skipped": skipped, "begun": begun, "claimed": claimed, "missing": missing,
            "failed": failed, "ro_disks": ro_disks,
            "checks": {k: [f"{s} {d}".strip() for s, d in v] for k, v in checks.items()}}


GUARD = re.compile(r"\[\s*([\d.]+)\].*FRE-GUARD (\S+) ro (\S+) (ok|FAIL)")
GUARD_ANY = re.compile(r"\[\s*([\d.]+)\].*FRE-GUARD ")
PROBE = re.compile(r"\[\s*([\d.]+)\]\s+(?:EXT[234]-fs|FAT-fs|ntfs3|ntfs)\s*\(?((?:sd|vd)[a-z]+\d*)\)?")


def guard_order(log: str) -> dict:
    """Did the read-only guard reach every disk before the first mount (probe) of that disk? Uses the kernel
    timestamps of the "FRE-GUARD <stage> ro <dev> ok" lines and of the filesystem drivers' mount messages
    (EXT4-fs, FAT-fs, ntfs3) for sd*/vd* devices. ok needs at least one guard line."""
    lines = [ANSI.sub("", ln) for ln in log.replace("\r", "\n").split("\n")]
    guarded, probes = {}, {}
    first_guard = None
    for ln in lines:
        m = GUARD_ANY.search(ln)
        if m and first_guard is None:
            first_guard = float(m.group(1))
        m = GUARD.search(ln)
        if m and m.group(4) == "ok":
            guarded.setdefault(m.group(3), float(m.group(1)))
        m = PROBE.search(ln)
        if m:
            probes.setdefault(m.group(2), float(m.group(1)))
    unguarded = []
    for dev, t in probes.items():
        base = dev.rstrip("0123456789")
        g = min([guarded[d] for d in (dev, base) if d in guarded], default=None)
        if g is None or g > t:
            unguarded.append(dev)
    first_probe = min(probes.values(), default=None)
    ok = first_guard is not None and not unguarded and (first_probe is None or first_guard < first_probe)
    return {"ok": ok, "first_guard": first_guard, "first_probe": first_probe, "probed": sorted(probes),
            "unguarded": sorted(unguarded), "guarded": guarded}


TTY1_PARTS = [("menu banner", re.compile(r"ForensicsRE live system  \(commit=")),
              ("menu choices", re.compile(r"1\) List disks")),
              ("examiner shell", re.compile(r"examiner@forensicsre:"))]
LOGIN_ERRORS = ("Authentication failure", "Login incorrect")


def tty1_screen(log: str) -> dict:
    """Did the first console (tty1) reach the ForensicsRE menu? The boot test types on tty1: menu choice 5 (shell),
    then a command that copies the screen text of tty1 (/dev/vcs1) to the serial console. So the menu text can be in
    the serial log only when examiner was logged in on tty1 and the menu ran there; a serial login prompt is not
    enough (it appears without any account)."""
    text = ANSI.sub("", log).replace("\r", "")
    missing = [name for name, pattern in TTY1_PARTS if not pattern.search(text)]
    errors = [e for e in LOGIN_ERRORS if e in text]
    return {"ok": not missing and not errors, "missing": missing, "errors": errors}


def main(argv):
    if len(argv) > 2 and argv[1] == "--tty1":
        with open(argv[2], encoding="utf-8", errors="replace") as f:
            t = tty1_screen(f.read())
        print(f"tty1: missing: {t['missing'] or 'none'}; login errors: {t['errors'] or 'none'}")
        print(f"TTY1 MENU RESULT: {'PASS' if t['ok'] else 'FAIL'}")
        return 0 if t["ok"] else 1
    if len(argv) > 2 and argv[1] == "--guard":
        with open(argv[2], encoding="utf-8", errors="replace") as f:
            g = guard_order(f.read())
        print(f"guard: first FRE-GUARD line at {g['first_guard']} s, first mount of an sd/vd disk at "
              f"{g['first_probe']} s; disks mounted: {g['probed'] or 'none'}; mounted before the guard: "
              f"{g['unguarded'] or 'none'}")
        print(f"GUARD ORDER RESULT: {'PASS' if g['ok'] else 'FAIL'}")
        return 0 if g["ok"] else 1

    with open(argv[1], encoding="utf-8", errors="replace") as f:
        r = parse(f.read())
    for name, items in r["checks"].items():
        for item in items:
            print(f"  {name}: {item}")
    print(f"begin seen: {r['begun']}; script says: {r['claimed']}; missing: {r['missing'] or 'none'}; "
          f"failed: {r['failed'] or 'none'}; mode: {r['mode']}; skipped: {r['skipped'] or 'none'}; "
          f"read-only disks: {r['ro_disks']}")
    print(f"BOOT TEST RESULT: {r['result']}")
    return 0 if r["result"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
