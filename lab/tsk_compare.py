"""LAB ONLY. Sleuth Kit as an oracle: list a disk image's partitions, files, folders and deleted entries with
mmls / fls / icat and write them as a found list (forensicsre-found/1, docs/GROUND_TRUTH_FORMAT.md), which
`run.py score --compare "Sleuth Kit=FILE"` then compares with ForensicsRE and the ground truth.

Sleuth Kit is never part of the product: this script runs in the lab VM only, and the product reads its output file.
Reads the image only (Sleuth Kit opens it read-only); writes only --out and --log.
    python3 lab/tsk_compare.py --image IMG --out tsk_found.json --log tsk_raw.txt

Per partition that fsstat can read: `fls -r -p -o START` (every entry, deleted ones marked *); for every regular
file (allocated or deleted) `icat` (deleted: `icat -r`, Sleuth Kit's recovery) gives the bytes for SHA-256 and size;
folders have no hash. Left out, and counted in the log: virtual entries ($MBR, $FAT1, $OrphanFiles and the
orphan files under it, which have no path), the FAT volume label entry (the volume's name, not a file) and NTFS named
streams such as "$Secure:$SDS" (a stream of a file, not a separate file; the found-list format has no streams).
"""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

LINE = re.compile(r"^(?P<t1>[-a-z])/(?P<t2>[-a-z])\s+(?P<del>\*\s+)?(?P<addr>[0-9][0-9-]*)(?P<realloc>\(realloc\))?:"
                  r"\t(?P<name>.*)$")
MAX_FILE = 256 * 1024 * 1024


def run(cmd):
    p = subprocess.run(cmd, capture_output=True)
    return p.returncode, p.stdout, p.stderr.decode("utf-8", errors="replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--log", required=True)
    a = ap.parse_args()
    img = str(Path(a.image).expanduser())
    log = []
    version = run(["fls", "-V"])[1].decode().strip().replace("The Sleuth Kit ver ", "")
    log.append(f"Sleuth Kit {version}")
    code, out, err = run(["mmls", img])
    log.append("$ mmls IMAGE\n" + out.decode("utf-8", errors="replace"))
    starts = []
    for line in out.decode().splitlines():
        m = re.match(r"^\s*\d+:\s+\S+\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)$", line)
        if m and not re.search(r"Unallocated|Primary Table|Extended", m.group(4)):
            starts.append(int(m.group(1)))
    items = []
    for start in starts:
        code, fsout, err = run(["fsstat", "-o", str(start), img])
        fstype = next((ln.split(":", 1)[1].strip() for ln in fsout.decode(errors="replace").splitlines()
                       if ln.startswith("File System Type:")), None)
        log.append(f"partition at sector {start}: fsstat exit {code}, type {fstype}")
        if code:
            continue
        code, lst, err = run(["fls", "-r", "-p", "-o", str(start), img])
        text = lst.decode("utf-8", errors="replace")
        log.append(f"$ fls -r -p -o {start} IMAGE (exit {code})\n{text}")
        left_out = {"virtual or orphan": 0, "volume label": 0, "named stream": 0}
        for line in text.splitlines():
            m = LINE.match(line)
            if not m:
                if re.match(r"^[vV]/[vV] ", line):
                    left_out["virtual or orphan"] += 1
                continue
            if m["t1"] == "v" or m["t2"] == "v" or m["name"].startswith("$OrphanFiles"):
                left_out["virtual or orphan"] += 1
                continue
            if m["name"].endswith("(Volume Label Entry)"):
                left_out["volume label"] += 1
                continue
            if fstype == "NTFS" and ":" in m["name"].rsplit("/", 1)[-1]:
                left_out["named stream"] += 1
                continue
            kind = "folder" if "d" in (m["t1"], m["t2"]) else "file" if "r" in (m["t1"], m["t2"]) or \
                (m["t1"] == "-" and m["t2"] == "-") else None
            if kind is None:
                continue
            deleted = bool(m["del"]) or bool(m["realloc"])
            it = {"volume_start": start * 512, "path": "/" + m["name"], "type": kind, "deleted": deleted,
                  "size": None, "sha256": None}
            if kind == "file":
                cmd = ["icat"] + (["-r"] if deleted else []) + ["-o", str(start), img, m["addr"]]
                code, data, err = run(cmd)
                if code == 0 and len(data) <= MAX_FILE:
                    it["size"] = len(data)
                    it["sha256"] = hashlib.sha256(data).hexdigest()
                else:
                    log.append(f"icat {m['addr']} ({it['path']}): exit {code}, {len(data)} bytes, {err.strip()[:200]}")
            items.append(it)
        log.append(f"left out at sector {start}: {left_out}")
    h = hashlib.sha256()
    with open(img, "rb") as f:
        while chunk := f.read(8 * 1024 * 1024):
            h.update(chunk)
    found = {"format": "forensicsre-found/1", "tool": {"name": "The Sleuth Kit", "version": version},
             "image_sha256": h.hexdigest(), "items": items}
    Path(a.out).expanduser().write_text(json.dumps(found, indent=1, ensure_ascii=False), encoding="utf-8")
    Path(a.log).expanduser().write_text("\n".join(log) + "\n", encoding="utf-8")
    kinds = {}
    for it in items:
        k = ("deleted " if it["deleted"] else "") + it["type"]
        kinds[k] = kinds.get(k, 0) + 1
    print(f"Sleuth Kit {version}: {len(items)} entries {kinds}; image sha256 {h.hexdigest()}")


if __name__ == "__main__":
    main()
