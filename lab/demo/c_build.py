"""LAB ONLY. Demo scenario 3 (tool comparison): build a test disk image with planted files and its ground truth.

Run on the Ubuntu lab VM (needs sudo for losetup, mkfs and mount; writes only inside --out, which must not exist):
    python3 lab/demo/c_build.py --out ~/forensicsre-6e3/demo-c

Image (sparse file, 2,560 MiB): MBR with
    p1 FAT32 (type 0x0c, 600 MiB), p2 NTFS (type 0x07, 800 MiB), p3 ext4 (type 0x83, 800 MiB),
and about 350 MiB of unpartitioned space at the end. Each filesystem gets the same planted tree (text, a 6 MiB
binary, PNG, JPEG, GIF, ZIP, PDF, nested folders, a name with spaces and an Urdu name); three files per filesystem
are deleted after a sync. Five pictures and a PDF are written straight into the unpartitioned space (carving
targets). Every planted item, with its SHA-256, goes to ground_truth_c.json (format forensicsre-groundtruth/1,
docs/GROUND_TRUTH_FORMAT.md). The finished image is made read-only (chmod 444).
Content is synthetic and deterministic (fixed seeds); nothing from the host or any person is copied in.
"""
import argparse
import hashlib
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
SIZE_MIB = 2560
PARTS = [("V1", "FAT32", "c", 600), ("V2", "NTFS", "7", 800), ("V3", "ext4", "83", 800)]


def sh(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, **kw)
    if p.returncode:
        raise SystemExit(f"{' '.join(map(str, cmd))} failed: {p.stderr.decode(errors='replace')[-400:]}")
    return p.stdout.decode(errors="replace")


def pdf(text: str) -> bytes:
    body = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode()
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
            b"<< /Length " + str(len(body)).encode() + b" >>\nstream\n" + body + b"\nendstream"]
    out = bytearray(b"%PDF-1.4\n")
    offs = []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += f"{i} 0 obj\n".encode() + o + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offs)
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


def zip_bytes(seed: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(3):
            info = zipfile.ZipInfo(f"part{i}.txt", date_time=(2024, 5, 1, 12, 0, 0))
            z.writestr(info, f"archive {seed} part {i}\n" * 50)
    return buf.getvalue()


def tree(tag: str) -> dict:
    """The planted files for one volume: path -> bytes (deterministic per tag)."""
    rnd = random.Random(f"demo-c-{tag}")
    return {
        "/Projects/Falcon/2024/Q4/plan.txt": f"Falcon plan ({tag})\n".encode() * 40,
        "/Projects/Falcon/2024/Q4/budget.csv": f"item,amount\nservers,{rnd.randint(1, 9999)}\n".encode() * 30,
        "/Projects/Falcon/notes with spaces.txt": f"notes {tag}\n".encode() * 15,
        "/Projects/اردو/فائل.txt": f"urdu {tag}\n".encode() * 10,
        "/Docs/report.pdf": pdf(f"Quarterly report {tag}"),
        "/Docs/archive.zip": zip_bytes(len(tag)),
        "/Docs/big.bin": rnd.randbytes(6 * MIB),
        "/Pictures/photo.jpg": I.jpeg(width=80, height=60, comment=f"photo {tag}".encode()),
        "/Pictures/diagram.png": I.png(width=48 + len(tag), height=24),
        "/Pictures/anim.gif": I.gif(comment=f"gif {tag}".encode()),
    }


DELETE = ["/Projects/Falcon/2024/Q4/budget.csv", "/Docs/report.pdf", "/Pictures/diagram.png"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    out = Path(a.out).expanduser()
    if out.exists():
        raise SystemExit("--out must not exist")
    out.mkdir(parents=True)
    img = out / "compare.img"
    with open(img, "wb") as f:
        f.truncate(SIZE_MIB * MIB)
    layout = "label: dos\n" + "".join(
        f"{'start=2048, ' if i == 0 else ''}size={mib}MiB, type={t}\n" for i, (_, _, t, mib) in enumerate(PARTS))
    sh(["sfdisk", "-q", str(img)], input=layout.encode())
    parts = json.loads(sh(["sfdisk", "-J", str(img)]))["partitiontable"]["partitions"]
    loop = sh(["sudo", "-n", "losetup", "-P", "--show", "-f", str(img)]).strip()
    items, volumes, log = [], [], []
    try:
        sh(["sudo", "-n", "mkfs.vfat", "-F", "32", "-n", "DEMOFAT", f"{loop}p1"])
        sh(["sudo", "-n", "mkntfs", "-Q", "-F", "-L", "DEMONTFS", f"{loop}p2"])
        sh(["sudo", "-n", "mkfs.ext4", "-q", "-F", "-L", "DEMOEXT", f"{loop}p3"])
        for n, ((vid, fs, _, _), p) in enumerate(zip(PARTS, parts), 1):
            volumes.append({"id": vid, "start": p["start"] * 512, "fs": fs})
            mnt = out / f"mnt{n}"
            mnt.mkdir()
            opts = {"FAT32": ["-t", "vfat", "-o", "utf8,shortname=mixed"], "NTFS": ["-t", "ntfs-3g"],
                    "ext4": ["-t", "ext4"]}[fs]
            sh(["sudo", "-n", "mount", *opts, f"{loop}p{n}", str(mnt)])
            try:
                files = tree(vid)
                stage = out / f"stage{n}"
                for path, data in files.items():
                    q = stage / path.lstrip("/")
                    q.parent.mkdir(parents=True, exist_ok=True)
                    q.write_bytes(data)
                sh(["sudo", "-n", "cp", "-r", f"{stage}/.", str(mnt)])
                sh(["sync"])
                for path in DELETE:
                    sh(["sudo", "-n", "rm", str(mnt / path.lstrip("/"))])
                sh(["sync"])
                for path, data in files.items():
                    items.append({"id": f"{vid}-{len(items) + 1:03d}",
                                  "kind": "deleted_file" if path in DELETE else "file", "volume": vid,
                                  "path": path, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})
                log.append(f"{vid} {fs}: {len(files)} files written, {len(DELETE)} deleted")
            finally:
                sh(["sudo", "-n", "umount", str(mnt)])
    finally:
        subprocess.run(["sudo", "-n", "losetup", "-d", loop], capture_output=True)
    # carving targets in the unpartitioned space after the last partition
    end = max(p["start"] + p["size"] for p in parts) * 512
    carve = [I.png(width=100, height=50), I.png(width=33, height=77), I.jpeg(width=120, height=90,
                                                                            comment=b"carve target"),
             I.gif(comment=b"carve gif"), I.jpeg(width=64, height=64, comment=b"second carve jpeg"),
             pdf("carve target pdf")]
    with open(img, "r+b") as f:
        off = end + 5 * MIB + 123          # not sector aligned on purpose
        for data in carve:
            f.seek(off)
            f.write(data)
            items.append({"id": f"C{len(items) + 1:03d}", "kind": "carve", "offset": off, "size": len(data),
                          "sha256": hashlib.sha256(data).hexdigest()})
            off += len(data) + 3 * MIB + 77
    log.append(f"{len(carve)} carving targets written after byte {end}")
    h = hashlib.sha256()
    with open(img, "rb") as f:
        while chunk := f.read(8 * MIB):
            h.update(chunk)
    truth = {"format": "forensicsre-groundtruth/1",
             "image": {"name": img.name, "size": img.stat().st_size, "sha256": h.hexdigest()},
             "built_by": "lab/demo/c_build.py (mkfs.vfat, mkntfs, mkfs.ext4, loop mounts; synthetic content)",
             "volumes": volumes, "items": items}
    (out / "ground_truth_c.json").write_text(json.dumps(truth, indent=2, ensure_ascii=False), encoding="utf-8")
    img.chmod(0o444)
    (out / "build.log").write_text("\n".join(log) + "\n", encoding="utf-8")
    print("\n".join(log))
    print(f"image {img} {img.stat().st_size} bytes sha256 {h.hexdigest()}; {len(items)} planted items")


if __name__ == "__main__":
    main()
