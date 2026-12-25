"""LAB ONLY. Demo scenario 2 (ransomware with double extortion): build one 2 GiB disk image and its ground truth.

Run on the Ubuntu lab VM (sudo for losetup, mkfs and mount; writes only inside --out, which must not exist):
    python3 lab/demo/b_build.py --out ~/forensicsre-6e3/demo-b

Image (sparse file, 2,048 MiB), MBR with
    p1 ext4  1,400 MiB = the file server's share (/srv/share),
    p2 FAT32   600 MiB = the attacker's staging area (/mnt/stage; FAT so that carving can find the deleted archive,
                         G48: ext free space is not carved).
Planted (every step with its time goes to planted_actions_b.json):
  1. 60 synthetic documents in /docs (text, CSV, PDF, ZIP, JPEG, PNG; each over 512 bytes, the smallest 623) and the lab marker files.
  2. lab/demo/ransom_sim.py, run as the normal user on the mounted lab volumes only: archive x.zip of all documents
     in the staging area, one "upload" line in /logs/transfer.log (no connection is made), each document encrypted
     with AES-256-CBC (openssl) to NAME.locked and the original deleted, README_RESTORE.txt in every folder,
     the archive deleted.
No real malware is used or written. The passphrase is in planted_actions_b.json, so every file can be decrypted.
Content is synthetic and deterministic (fixed seeds) except the AES salts. The image is made read-only (chmod 444).
"""
import argparse
import hashlib
import json
import os
import random
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import image_builders as I  # noqa: E402
import ransom_sim as S  # noqa: E402
from c_build import pdf, sh, zip_bytes  # noqa: E402

MIB = 1024 * 1024
SIZE_MIB = 2048
PARTS = [("V1", "ext4", "83", 1400), ("V2", "FAT32", "c", 600)]
PASSPHRASE = "forensicsre-demo-b-2026"


def doc(i: int) -> tuple[str, bytes]:
    rnd = random.Random(f"share-{i}")
    sub = ("finance", "hr", "projects")[i % 3]
    kind = i % 6
    if kind == 0:
        return f"{sub}/memo_{i:02d}.txt", (f"Memo {i}: quarterly plan, staff list and supplier terms.\n" * 40).encode()
    if kind == 1:
        return f"{sub}/ledger_{i:02d}.csv", "".join(f"{j},{rnd.randint(1, 99999)},EUR\n" for j in range(120)).encode()
    if kind == 2:
        return f"{sub}/contract_{i:02d}.pdf", pdf(f"Contract {i} " + "terms " * 150)
    if kind == 3:
        return f"{sub}/bundle_{i:02d}.zip", zip_bytes(200 + i)
    if kind == 4:
        return f"{sub}/scan_{i:02d}.jpg", I.jpeg(width=120, height=90, comment=f"scan {i} ".encode() * 60)
    return f"{sub}/chart_{i:02d}.png", I.png(width=200 + i, height=120,
                                              texts=[("Description", f"Chart {i}: monthly figures " * 40)])


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    out = Path(a.out).expanduser()
    if out.exists():
        raise SystemExit("--out must not exist")
    out.mkdir(parents=True)
    img = out / "scenario2.img"
    with open(img, "wb") as f:
        f.truncate(SIZE_MIB * MIB)
    layout = "label: dos\n" + "".join(
        f"{'start=2048, ' if i == 0 else ''}size={mib}MiB, type={t}\n" for i, (_, _, t, mib) in enumerate(PARTS))
    sh(["sfdisk", "-q", str(img)], input=layout.encode())
    parts = json.loads(sh(["sfdisk", "-J", str(img)]))["partitiontable"]["partitions"]
    volumes = [{"id": vid, "start": p["start"] * 512, "fs": fs} for (vid, fs, _, _), p in zip(PARTS, parts)]
    docs = dict(doc(i) for i in range(1, 61))
    uid, gid = os.getuid(), os.getgid()
    loop = sh(["sudo", "-n", "losetup", "-P", "--show", "-f", str(img)]).strip()
    share, stage = out / "mnt_share", out / "mnt_stage"
    share.mkdir(), stage.mkdir()
    actions = []
    try:
        sh(["sudo", "-n", "mkfs.ext4", "-q", "-F", "-L", "SHARE", f"{loop}p1"])
        sh(["sudo", "-n", "mkfs.vfat", "-F", "32", "-n", "STAGE", f"{loop}p2"])
        sh(["sudo", "-n", "mount", "-t", "ext4", f"{loop}p1", str(share)])
        sh(["sudo", "-n", "chown", f"{uid}:{gid}", str(share)])
        sh(["sudo", "-n", "mount", "-t", "vfat", "-o", f"utf8,shortname=mixed,uid={uid},gid={gid}", f"{loop}p2",
            str(stage)])
        try:
            S.mark(share)
            S.mark(share / "docs")
            S.mark(stage)
            for rel, data in docs.items():
                p = share / "docs" / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
            sh(["sync"])
            actions.append({"time": now(), "step": 1, "action": "60 documents and lab marker files written"})
            res = S.simulate(share / "docs", stage, share / "logs" / "transfer.log", PASSPHRASE)
            sh(["sync"])
            actions.append({"time": now(), "step": 2, "action": "lab/demo/ransom_sim.py: archive, upload log line, "
                            "AES encryption to .locked, originals deleted, ransom notes, archive deleted",
                            "result": res})
        finally:
            sh(["sudo", "-n", "umount", str(share)])
            sh(["sudo", "-n", "umount", str(stage)])
    finally:
        subprocess.run(["sudo", "-n", "losetup", "-d", loop], capture_output=True)
    H = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    items = []
    for n, e in enumerate(res["encrypted"], 1):
        items.append({"id": f"L{n:02d}", "kind": "file", "volume": "V1", "path": f"/docs/{e['locked']}",
                      "size": e["locked_size"], "sha256": e["locked_sha256"]})
        items.append({"id": f"O{n:02d}", "kind": "deleted_file", "volume": "V1", "path": f"/docs/{e['original']}",
                      "size": e["size"], "sha256": e["original_sha256"]})
    note = S.NOTE_TEXT.encode()
    for n, rel in enumerate(res["notes"], 1):
        items.append({"id": f"N{n}", "kind": "file", "volume": "V1", "path": f"/docs/{rel}", "size": len(note),
                      "sha256": H(note)})
    log_bytes = (res["log_line"] + "\n").encode()
    items.append({"id": "LOG", "kind": "file", "volume": "V1", "path": "/logs/transfer.log", "size": len(log_bytes),
                  "sha256": H(log_bytes)})
    arch = res["archive"]
    items.append({"id": "ZIP-DEL", "kind": "deleted_file", "volume": "V2", "path": f"/{arch['name']}",
                  "size": arch["size"], "sha256": arch["sha256"]})
    with open(img, "rb") as f:
        f.seek(volumes[1]["start"])
        raw = f.read(PARTS[1][3] * MIB)
    if raw.find(b"PK\x03\x04") < 0:
        raise SystemExit("the deleted archive's bytes are not in the staging volume (not written before deletion?)")
    off = volumes[1]["start"] + raw.find(b"PK\x03\x04")
    items.append({"id": "ZIP-CARVE", "kind": "carve", "offset": off, "size": arch["size"], "sha256": arch["sha256"]})
    del raw
    items += [
        {"id": "I-ENC", "kind": "indicator", "tag": "encrypted_files", "mentions": [".locked"],
         "label": "many encrypted .locked files are reported"},
        {"id": "I-NOTE", "kind": "indicator", "tag": "encrypted_files", "mentions": [S.NOTE_NAME],
         "label": "the ransom note is named"},
        {"id": "I-EXFIL", "kind": "indicator", "tag": "exfiltration", "mentions": [arch["name"]],
         "label": "the upload line in /logs/transfer.log is reported as a possible exfiltration trace"}]
    h = hashlib.sha256()
    with open(img, "rb") as f:
        while chunk := f.read(8 * MIB):
            h.update(chunk)
    truth = {"format": "forensicsre-groundtruth/1",
             "image": {"name": img.name, "size": img.stat().st_size, "sha256": h.hexdigest()},
             "built_by": "lab/demo/b_build.py (mkfs.ext4, mkfs.vfat, loop mounts, lab/demo/ransom_sim.py with openssl "
                         "AES-256-CBC; synthetic content)",
             "volumes": volumes, "items": items}
    (out / "ground_truth_b.json").write_text(json.dumps(truth, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / "planted_actions_b.json").write_text(json.dumps({
        "image_sha256": h.hexdigest(), "passphrase": PASSPHRASE, "actions": actions,
        "not_scored": ["the upload itself (no network recording in this build; the log line is scored as a file and "
                       "as indicator I-EXFIL)", "the lab marker files (lab labels, not part of the story)"]},
        indent=2), encoding="utf-8")
    img.chmod(0o444)
    log = [f"V1 ext4: 60 documents encrypted to .locked, {len(res['notes'])} notes, log line",
           f"V2 FAT32: archive {arch['name']} {arch['size']} bytes written then deleted (zip header at byte {off})",
           f"image {img.name} {img.stat().st_size} bytes sha256 {h.hexdigest()}; {len(items)} ground-truth items"]
    (out / "build.log").write_text("\n".join(log) + "\n", encoding="utf-8")
    print("\n".join(log))


if __name__ == "__main__":
    main()
