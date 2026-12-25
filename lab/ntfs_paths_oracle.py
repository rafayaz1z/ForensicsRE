"""NTFS path oracle (lab only, run on Linux): our NTFS paths (demo build item 2) against ntfs-3g's ntfsls.

A. The existing oracle images (made by lab/ntfs_oracle.py, folder given with --images): for every (record, path)
   pair that `ntfsls -R -i -a -s -f IMAGE` prints, our reader (all records read) must give the same path for that
   record. Our in-use named records that ntfsls does not print are listed (expected: none apart from records ntfsls
   cannot show, such as extension records).
B. A new image with nested folders (depth 4), Urdu, Chinese and space names, and deleted files and a deleted folder,
   made with mkntfs and a loop mount (sudo -n; written only inside --work, which must not exist). Same comparison for
   the in-use records. Deleted records: ntfsls cannot list them, so our paths for them are printed for review (the
   Sleuth Kit check of item 3 compares deleted paths).
Writes only inside --work and --out. ntfs-3g is a lab oracle, never part of the product.
Usage: python3 lab/ntfs_paths_oracle.py --images ~/forensicsre-6e3/ntfs-oracle-1214c --work ~/forensicsre-6e3/X --out FILE
"""
import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.disk import ImageReader, ntfs  # noqa: E402

TREE = {"Projects/Falcon/2024/Q4/plan.txt": b"plan\n", "Projects/Falcon/2024/Q4/budget.csv": b"a,b\n1,2\n",
        "Projects/Falcon/notes with spaces.txt": b"n\n", "Projects/اردو/فائل.txt": b"urdu\n",
        "Projects/中文/文件.txt": b"zh\n", "Docs/report.docx": b"R" * 5000, "Docs/big.bin": bytes(range(256)) * 400,
        "Old/keep.txt": b"k\n", "Old/Sub/deep.txt": b"d\n"}
DELETE = ["Docs/report.docx", "Projects/Falcon/2024/Q4/budget.csv"]
DELETE_DIRS = ["Old/Sub"]


def run(cmd):
    p = subprocess.run(cmd, capture_output=True)
    return p.returncode, p.stdout.decode("utf-8", errors="replace"), p.stderr.decode("utf-8", errors="replace")


def ntfsls_pairs(img):
    code, out, err = run(["ntfsls", "-R", "-i", "-a", "-s", "-f", str(img)])
    pairs, folder = [], None
    for line in out.splitlines():
        m = re.match(r"^(/.*):$", line)
        if m:
            folder = m.group(1)
            continue
        m = re.match(r"^\s*(\d+)\s(.*)$", line)
        if m and folder is not None and m.group(2) not in (".", ".."):
            pairs.append((int(m.group(1)), folder.rstrip("/") + "/" + m.group(2)))
    return code, pairs, err


def ours(img):
    with ImageReader(img, read_budget=1 << 34, seconds=600) as r:
        res = ntfs.read_volume(r, max_records=1_000_000)
    return res


def compare(name, img, lines, show_deleted=False):
    res = ours(img)
    by = {r["number"]: r for r in res["records"]}
    code, pairs, err = ntfsls_pairs(img)
    match = diff = 0
    for num, path in pairs:
        r = by.get(num)
        mine = r.get("path") if r else None
        if mine == path:
            match += 1
        else:
            # ntfsls may print the DOS 8.3 name of a record as a second entry; ours uses the long name
            dos = r and any(f["namespace"] == 2 and path.endswith("/" + f["name"]) for f in r.get("fn", []))
            if dos:
                lines.append(f"    {name} record {num}: ntfsls {path!r} is the DOS name; ours {mine!r} (not counted)")
                continue
            diff += 1
            lines.append(f"    {name} record {num}: ntfsls {path!r}, ours {mine!r}  <-- DIFFERENT"
                         + (f" ({r.get('path_problem')})" if r and r.get("path_problem") else ""))
    listed = {n for n, _ in pairs}
    extra = [r for r in res["records"] if r.get("in_use") and r.get("names") and r["number"] not in listed
             and r["number"] != 5 and not r.get("base_record")]
    lines.append(f"  {name}: ntfsls exit {code}, {len(pairs)} entries; same path {match}, different {diff}; records "
                 f"read {res['records_read']}, paths {res['paths']}")
    for r in extra[:20]:
        lines.append(f"    ours only (in use, not printed by ntfsls): record {r['number']} {r.get('path')!r}")
    if show_deleted:
        for d in res["deleted"]:
            lines.append(f"    deleted record {d['number']}: our path {d.get('path')!r}"
                         + (f" ({d['path_problem']})" if d.get("path_problem") else ""))
    return match, diff


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--images", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    work = Path(a.work).expanduser()
    if work.exists():
        raise SystemExit("--work must not exist")
    work.mkdir(parents=True)
    lines = ["NTFS path oracle: our ntfs.read_volume() paths against ntfsls (ntfs-3g)",
             run(["ntfsls", "--version"])[1].strip().splitlines()[0] if shutil.which("ntfsls") else "ntfsls missing",
             f"Python {sys.version.split()[0]}", ""]
    total = [0, 0]
    lines.append("A. Existing oracle images (" + str(Path(a.images).expanduser()) + ")")
    for img in sorted(Path(a.images).expanduser().glob("*.img")):
        m, d = compare(img.name, img, lines)
        total[0] += m
        total[1] += d
    lines.append("")
    lines.append("B. New image: nested folders, Urdu/Chinese/space names, deleted files and a deleted folder")
    img = work / "nested.img"
    mnt = work / "mnt"
    mnt.mkdir()
    with open(img, "wb") as f:
        f.truncate(64 * 1024 * 1024)
    steps = [["mkntfs", "-F", "-Q", "-L", "PATHS", str(img)],
             ["sudo", "-n", "mount", "-t", "ntfs-3g", "-o", "loop", str(img), str(mnt)]]
    for cmd in steps:
        code, out, err = run(cmd)
        if code:
            raise SystemExit(f"{cmd[0]} failed: {err[-300:]}")
    try:
        for rel, data in TREE.items():
            p = mnt / rel
            run(["sudo", "-n", "mkdir", "-p", str(p.parent)])
            subprocess.run(["sudo", "-n", "tee", str(p)], input=data, capture_output=True, check=True)
        run(["sync"])
        for rel in DELETE:
            run(["sudo", "-n", "rm", str(mnt / rel)])
        for rel in DELETE_DIRS:
            run(["sudo", "-n", "rm", "-r", str(mnt / rel)])
    finally:
        run(["sudo", "-n", "umount", str(mnt)])
    lines.append(f"  planted: {len(TREE)} files; deleted files {DELETE}; deleted folder {DELETE_DIRS}")
    m, d = compare("nested.img", img, lines, show_deleted=True)
    total[0] += m
    total[1] += d
    lines.append("")
    lines.append(f"TOTAL: {total[0]} of {total[0] + total[1]} ntfsls paths equal to ours; {total[1]} different")
    Path(a.out).expanduser().write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[-3:]))


if __name__ == "__main__":
    main()
