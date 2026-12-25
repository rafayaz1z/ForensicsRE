"""LAB ONLY. Hand-count oracle for the encrypted-files check (demo build item 5). Run on the Ubuntu lab VM.

  python3 lab/demo/b_encrypted.py build --out DIR      (sudo for loop devices; DIR must not exist)
  python3 lab/demo/b_encrypted.py check --expected DIR/expected.json --work CASE/work/E001-disk-001.json

build: a 96 MiB image, MBR with FAT32 (40 MiB) and ext4 (54 MiB). On each volume the same plan:
  * ordinary files: 12 text documents (low entropy), 3 JPEG, 2 PNG, 2 ZIP, 2 PDF (high entropy but a known header),
    1 gzip, 4 small files under 512 bytes;
  * "encrypted" files: 9 files whose content is random bytes (a stand-in for encryption; nothing is run, nothing
    harmful is written) named like originals with ".locked" appended (report.docx.locked);
  * decoys: one user container "vault.hc" (random, no header, no shared extension) and a README.txt with install text;
  * notes: HOW_TO_RESTORE_FILES.txt in two folders (ransom-note wording).
expected.json is the hand count taken from this plan (not from ForensicsRE): files with high entropy and no known
header, the ".locked" count, the appended count, notes, known-format high-entropy files, small files.
check: compares the numbers in the disk work file's "encrypted_files" with expected.json and prints each line.
"""
import argparse
import gzip
import io
import json
import random
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import image_builders as I  # noqa: E402

MIB = 1024 * 1024
NOTE = ("ATTENTION!\nAll your files are encrypted with a strong key.\nTo decrypt them, pay 0.05 bitcoin to the wallet "
        "below and send the payment proof.\nInstall Tor Browser and open the .onion address.\n") * 4
LOREM = "The quarterly plan covers staff, servers, travel and training. Figures are in the appendix.\n"


def sh(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, **kw)
    if p.returncode:
        raise SystemExit(f"{' '.join(map(str, cmd))} failed: {p.stderr.decode(errors='replace')[-300:]}")
    return p.stdout.decode(errors="replace")


def plan(tag):
    r = random.Random(f"b-{tag}")
    files = {}
    for i in range(12):
        files[f"/Documents/doc{i:02d}.txt"] = (LOREM * (20 + i)).encode()
    for i in range(3):
        files[f"/Pictures/photo{i}.jpg"] = I.jpeg(comment=b"x") + r.randbytes(4000)
    for i in range(2):
        files[f"/Pictures/shot{i}.png"] = I.png() + r.randbytes(3000)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
            z.writestr(zipfile.ZipInfo("data.bin", (2024, 1, 1, 0, 0, 0)), r.randbytes(5000))
        files[f"/Archive/pack{i}.zip"] = buf.getvalue()
        files[f"/Documents/scan{i}.pdf"] = b"%PDF-1.4\n" + r.randbytes(6000)
    files["/Archive/logs.gz"] = gzip.compress(r.randbytes(4000), mtime=0)
    for i in range(4):
        files[f"/Documents/tiny{i}.txt"] = r.randbytes(200)
    for name in ("budget.xlsx", "report.docx", "plan.pptx", "notes.txt", "contract.pdf", "photo9.jpg", "db.sqlite",
                 "mail.pst", "invoice.docx"):
        files[f"/Work/{name}.locked"] = r.randbytes(r.randint(3000, 9000))
    files["/Private/vault.hc"] = r.randbytes(20000)
    files["/README.txt"] = b"Install with ./setup.sh, then run make install. See LICENSE for terms.\n" * 10
    files["/Work/HOW_TO_RESTORE_FILES.txt"] = NOTE.encode()
    files["/Documents/HOW_TO_RESTORE_FILES.txt"] = NOTE.encode()
    return files


def expected_for(files):
    high = [p for p in files if p.endswith(".locked") or p.endswith(".hc")]
    return {"high_no_header": len(high), "top_extension": [".locked", sum(p.endswith(".locked") for p in files)],
            "appended": sum(p.endswith(".locked") for p in files),
            "notes": sum(p.endswith("HOW_TO_RESTORE_FILES.txt") for p in files),
            "known_format_high": sum(p.endswith((".jpg", ".png", ".zip", ".pdf", ".gz")) and "/Work/" not in p
                                     for p in files),
            "small": sum("/tiny" in p for p in files)}


def build(out: Path):
    out.mkdir(parents=True)
    img = out / "encrypted.img"
    with open(img, "wb") as f:
        f.truncate(96 * MIB)
    sh(["sfdisk", "-q", str(img)], input=b"label: dos\nstart=2048, size=40MiB, type=c\nsize=54MiB, type=83\n")
    loop = sh(["sudo", "-n", "losetup", "-P", "--show", "-f", str(img)]).strip()
    expected = {"volumes": {}, "total": {}}
    try:
        sh(["sudo", "-n", "mkfs.vfat", "-F", "32", "-n", "BFAT", f"{loop}p1"])
        sh(["sudo", "-n", "mkfs.ext4", "-q", "-F", "-L", "BEXT", f"{loop}p2"])
        for n, fs in ((1, "vfat"), (2, "ext4")):
            files = plan(n)
            stage = out / f"stage{n}"
            for path, data in files.items():
                q = stage / path.lstrip("/")
                q.parent.mkdir(parents=True, exist_ok=True)
                q.write_bytes(data)
            mnt = out / f"mnt{n}"
            mnt.mkdir()
            sh(["sudo", "-n", "mount", "-t", fs, f"{loop}p{n}", str(mnt)])
            try:
                sh(["sudo", "-n", "cp", "-r", f"{stage}/.", str(mnt)])
                sh(["sync"])
            finally:
                sh(["sudo", "-n", "umount", str(mnt)])
            expected["volumes"][f"V{n}"] = expected_for(files)
    finally:
        subprocess.run(["sudo", "-n", "losetup", "-d", loop], capture_output=True)
    tot = {}
    for v in expected["volumes"].values():                   # sum the per-volume hand counts
        for k, x in v.items():
            tot[k] = tot.get(k, 0) + (x[1] if isinstance(x, list) else x)
    tot["top_extension"] = [".locked", tot["top_extension"]]
    expected["total"] = tot
    (out / "expected.json").write_text(json.dumps(expected, indent=2), encoding="utf-8")
    img.chmod(0o444)
    print(json.dumps(expected["total"]))


def check(expected_path, work_path):
    exp = json.loads(Path(expected_path).expanduser().read_text(encoding="utf-8"))["total"]
    got = json.loads(Path(work_path).expanduser().read_text(encoding="utf-8"))["encrypted_files"]
    ours = {"high_no_header": len(got["high_no_header"]), "top_extension": got["top_extension"],
            "appended": got["appended"], "notes": len(got["notes"]), "known_format_high": got["known_format_high"],
            "small": got["small"]}
    bad = 0
    for k, v in exp.items():
        same = ours[k] == v
        bad += not same
        print(f"{'equal' if same else 'DIFFER'}  {k}: hand count {v}, ForensicsRE {ours[k]}")
    print(f"finding made: {got['indicator']}; not extracted (not checked): {got['not_checked']}; checked: "
          f"{got['checked']}")
    print(f"TOTAL: {len(exp) - bad} of {len(exp)} counts equal")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--out", required=True)
    c = sub.add_parser("check")
    c.add_argument("--expected", required=True)
    c.add_argument("--work", required=True)
    a = ap.parse_args()
    if a.cmd == "build":
        out = Path(a.out).expanduser()
        if out.exists():
            raise SystemExit("--out must not exist")
        build(out)
    else:
        check(a.expected, a.work)


if __name__ == "__main__":
    main()
