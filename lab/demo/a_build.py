"""LAB ONLY. Demo scenario 1 (insider cover-up): build one 2 GiB disk image and its ground truth.

Run on the Ubuntu lab VM (sudo for losetup, mkfs and mount; writes only inside --out, which must not exist):
    python3 lab/demo/a_build.py --out ~/forensicsre-6e3/demo-a

Image (sparse file, 2,048 MiB), MBR with
    p1 NTFS 1,400 MiB  = the employee's data disk ("D:"),
    p2 FAT32  600 MiB  = the USB stick ("E:"; one image instead of two so that one evidence item tells the story).
Planted, in this order (every step with its time goes to planted_actions.json):
  1. 40 synthetic documents in /Projects/Falcon on the data disk, and /Pictures/site_photo.jpg (camera EXIF).
  2. The folder is copied to the stick (/Falcon, times kept: cp --preserve=timestamps, as Windows Explorer does).
  3. On the stick 10 copies are deleted and 5 renamed.
  4. On the data disk 2 originals are deleted.
  5. The photo is "edited": rewritten with Software "GIMP 2.10.38", a later ModifyDate and other picture data.
  6. The modified and accessed times of 8 originals are set back to 2025-03-04 10:00:00 (`touch -m -a -d`). On NTFS
     this changes $STANDARD_INFORMATION only; $FILE_NAME keeps the real times.
Not planted (no Windows guest in this build): the cleared Security event log and USB device history (registry).
Content is synthetic and deterministic (fixed seeds). The image is made read-only (chmod 444).
"""
import argparse
import hashlib
import json
import random
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import image_builders as I  # noqa: E402
from c_build import pdf, sh, zip_bytes  # noqa: E402

MIB = 1024 * 1024
SIZE_MIB = 2048
PARTS = [("V1", "NTFS", "7", 1400), ("V2", "FAT32", "c", 600)]
DEL_USB = [3, 6, 9, 12, 15, 18, 21, 24, 27, 30]
REN_USB = {2: "old_notes_2.txt", 5: "misc_5.csv", 8: "backup_8.pdf", 11: "x11.txt", 14: "tmp_14.csv"}
DEL_DATA = [38, 39]
RETIME = [1, 4, 7, 10, 13, 16, 19, 22]
RETIME_TO = "2025-03-04 10:00:00"


def doc(i: int) -> tuple[str, bytes]:
    rnd = random.Random(f"falcon-{i}")
    kind = i % 4
    if kind == 0:
        return f"falcon_design_{i:02d}.txt", (f"Falcon design note {i}: " + "drone wing spec " * 20 + "\n").encode() * 8
    if kind == 1:
        return f"falcon_costs_{i:02d}.csv", "".join(f"part{j},{rnd.randint(1, 9999)}\n" for j in range(150)).encode()
    if kind == 2:
        return f"falcon_report_{i:02d}.pdf", pdf(f"Falcon report {i} confidential")
    return f"falcon_archive_{i:02d}.zip", zip_bytes(100 + i)


def exif(software=None, modify="2026:12:01 09:15:00"):
    ifd0 = [(0x010F, 2, "DemoCam"), (0x0110, 2, "DC-100"), (0x0132, 2, modify)]
    if software:
        ifd0.append((0x0131, 2, software))
    return I.tiff(ifd0=ifd0, exif=[(0x9003, 2, "2026:12:01 09:15:00"), (0x9004, 2, "2026:12:01 09:15:00")])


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
    img = out / "scenario1.img"
    with open(img, "wb") as f:
        f.truncate(SIZE_MIB * MIB)
    layout = "label: dos\n" + "".join(
        f"{'start=2048, ' if i == 0 else ''}size={mib}MiB, type={t}\n" for i, (_, _, t, mib) in enumerate(PARTS))
    sh(["sfdisk", "-q", str(img)], input=layout.encode())
    parts = json.loads(sh(["sfdisk", "-J", str(img)]))["partitiontable"]["partitions"]
    volumes = [{"id": vid, "start": p["start"] * 512, "fs": fs} for (vid, fs, _, _), p in zip(PARTS, parts)]
    docs = {i: doc(i) for i in range(1, 41)}
    photo_orig = I.jpeg(width=96, height=72, exif=exif(), comment=b"site photo, original")
    photo_edit = I.jpeg(width=96, height=72, exif=exif("GIMP 2.10.38", "2026:12:13 22:41:07"),
                        comment=b"site photo, sign removed", dqt=None)
    actions, items = [], []
    stage = out / "stage"
    for i, (name, data) in docs.items():
        (stage / "Projects/Falcon").mkdir(parents=True, exist_ok=True)
        (stage / "Projects/Falcon" / name).write_bytes(data)
    (stage / "Pictures").mkdir()
    (stage / "Pictures/site_photo.jpg").write_bytes(photo_orig)
    loop = sh(["sudo", "-n", "losetup", "-P", "--show", "-f", str(img)]).strip()
    m1, m2 = out / "mnt_data", out / "mnt_usb"
    m1.mkdir(), m2.mkdir()
    try:
        sh(["sudo", "-n", "mkntfs", "-Q", "-F", "-L", "DATA", f"{loop}p1"])
        sh(["sudo", "-n", "mkfs.vfat", "-F", "32", "-n", "USBSTICK", f"{loop}p2"])
        sh(["sudo", "-n", "mount", "-t", "ntfs-3g", f"{loop}p1", str(m1)])
        sh(["sudo", "-n", "mount", "-t", "vfat", "-o", "utf8,shortname=mixed", f"{loop}p2", str(m2)])
        try:
            sh(["sudo", "-n", "cp", "-r", f"{stage}/.", str(m1)])
            sh(["sync"])
            actions.append({"time": now(), "step": 1, "action": "documents created", "volume": "V1",
                            "paths": [f"/Projects/Falcon/{n}" for n, _ in docs.values()] + ["/Pictures/site_photo.jpg"]})
            time.sleep(2)
            sh(["sudo", "-n", "cp", "-r", "--preserve=timestamps", str(m1 / "Projects/Falcon"), str(m2 / "Falcon")])
            sh(["sync"])
            actions.append({"time": now(), "step": 2, "action": "folder copied to the USB stick (times kept)",
                            "from": "V1:/Projects/Falcon", "to": "V2:/Falcon", "files": 40})
            time.sleep(2)
            for i in DEL_USB:
                sh(["sudo", "-n", "rm", str(m2 / "Falcon" / docs[i][0])])
            for i, new in REN_USB.items():
                sh(["sudo", "-n", "mv", str(m2 / "Falcon" / docs[i][0]), str(m2 / "Falcon" / new)])
            sh(["sync"])
            actions.append({"time": now(), "step": 3, "action": "copies deleted and renamed on the stick",
                            "deleted": [f"/Falcon/{docs[i][0]}" for i in DEL_USB],
                            "renamed": {f"/Falcon/{docs[i][0]}": f"/Falcon/{n}" for i, n in REN_USB.items()}})
            for i in DEL_DATA:
                sh(["sudo", "-n", "rm", str(m1 / "Projects/Falcon" / docs[i][0])])
            sh(["sync"])
            actions.append({"time": now(), "step": 4, "action": "originals deleted on the data disk",
                            "deleted": [f"/Projects/Falcon/{docs[i][0]}" for i in DEL_DATA]})
            time.sleep(2)
            (stage / "edited.jpg").write_bytes(photo_edit)
            sh(["sudo", "-n", "cp", str(stage / "edited.jpg"), str(m1 / "Pictures/site_photo.jpg")])
            sh(["sync"])
            actions.append({"time": now(), "step": 5, "action": "photo edited (GIMP named in EXIF, later ModifyDate)",
                            "path": "V1:/Pictures/site_photo.jpg",
                            "sha256_before": hashlib.sha256(photo_orig).hexdigest(),
                            "sha256_after": hashlib.sha256(photo_edit).hexdigest()})
            for i in RETIME:
                sh(["sudo", "-n", "touch", "-m", "-a", "-d", RETIME_TO, str(m1 / "Projects/Falcon" / docs[i][0])])
            sh(["sync"])
            actions.append({"time": now(), "step": 6, "action": f"modified/accessed times set back to {RETIME_TO} "
                            "(local time of the VM) with touch", "volume": "V1",
                            "paths": [f"/Projects/Falcon/{docs[i][0]}" for i in RETIME]})
        finally:
            sh(["sudo", "-n", "umount", str(m1)])
            sh(["sudo", "-n", "umount", str(m2)])
    finally:
        subprocess.run(["sudo", "-n", "losetup", "-d", loop], capture_output=True)
    H = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    for i, (name, data) in docs.items():
        items.append({"id": f"D{i:02d}", "kind": "deleted_file" if i in DEL_DATA else "file", "volume": "V1",
                      "path": f"/Projects/Falcon/{name}", "size": len(data), "sha256": H(data)})
    items.append({"id": "P01", "kind": "file", "volume": "V1", "path": "/Pictures/site_photo.jpg",
                  "size": len(photo_edit), "sha256": H(photo_edit)})
    for i, (name, data) in docs.items():
        path = f"/Falcon/{REN_USB.get(i, name)}"
        items.append({"id": f"U{i:02d}", "kind": "deleted_file" if i in DEL_USB else "file", "volume": "V2",
                      "path": path, "size": len(data), "sha256": H(data)})
    items += [
        {"id": "I-USB-DEL", "kind": "indicator", "tag": "fat_deleted",
         "label": "deleted entries on the USB stick are reported"},
        {"id": "I-DATA-DEL", "kind": "indicator", "tag": "ntfs_deleted",
         "mentions": [docs[i][0] for i in DEL_DATA], "label": "the 2 deleted originals on the data disk are named"},
        {"id": "I-PHOTO", "kind": "indicator", "tag": "image_edited", "mentions": ["GIMP"],
         "label": "the edited photo: editing software named"}]
    for i in RETIME:
        items.append({"id": f"I-TIME-{i:02d}", "kind": "indicator", "tag": "ntfs_si_fn_times",
                      "mentions": [docs[i][0]], "label": f"times set back on {docs[i][0]}"})
    h = hashlib.sha256()
    with open(img, "rb") as f:
        while chunk := f.read(8 * MIB):
            h.update(chunk)
    truth = {"format": "forensicsre-groundtruth/1",
             "image": {"name": img.name, "size": img.stat().st_size, "sha256": h.hexdigest()},
             "built_by": "lab/demo/a_build.py (mkntfs, mkfs.vfat, loop mounts, cp, rm, mv, touch; synthetic content)",
             "volumes": volumes, "items": items}
    (out / "ground_truth_a.json").write_text(json.dumps(truth, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / "planted_actions_a.json").write_text(json.dumps({
        "image_sha256": h.hexdigest(), "actions": actions,
        "not_scored": ["renames on the stick (the old names are not an item kind; the new names are scored as files)",
                       "which stick files are copies of data-disk files (same SHA-256; scored as files on both)",
                       "cleared Security event log and USB device history: not planted (no Windows guest)"]},
        indent=2), encoding="utf-8")
    img.chmod(0o444)
    log = [f"V1 NTFS: 40 documents + photo, {len(DEL_DATA)} deleted, {len(RETIME)} retimed, photo edited",
           f"V2 FAT32: 40 copies, {len(DEL_USB)} deleted, {len(REN_USB)} renamed",
           f"image {img.name} {img.stat().st_size} bytes sha256 {h.hexdigest()}; {len(items)} ground-truth items"]
    (out / "build.log").write_text("\n".join(log) + "\n", encoding="utf-8")
    print("\n".join(log))


if __name__ == "__main__":
    main()
