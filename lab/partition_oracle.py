"""Partition-table oracle (lab only, Ubuntu, no sudo): images made with sfdisk / sgdisk on plain files inside the
folder given, read back with `sfdisk -J` (JSON dump), and compared with our parser (forensicsre/engines/disk):
partition start, size and type for every partition. Nothing outside the folder is written.
Usage (inside the unpacked tree): python3 lab/partition_oracle.py --dir ../part-oracle --out ../part-oracle.txt
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines import disk  # noqa: E402

MIB = 2048  # sectors

SCRIPTS = {
    "mbr-primary": ("dos", "start=2048, size=20480, type=c, bootable\nstart=22528, size=40960, type=83\n"
                           "start=63488, size=10240, type=82\n"),
    "mbr-logical": ("dos", "start=2048, size=10240, type=83\nstart=12288, size=100000, type=f\n"
                           "size=20480, type=83\nsize=20480, type=7\nsize=10240, type=82\n"),
    "mbr-gaps": ("dos", "start=4096, size=8192, type=83\nstart=65536, size=8192, type=8e\n"),
    "gpt-basic": ("gpt", "start=2048, size=20480, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name=\"EFI\"\n"
                         "start=22528, size=40960, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=\"root\"\n"
                         "start=63488, size=10240, type=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F, name=\"swap\"\n"),
    "gpt-windows": ("gpt", "start=2048, size=204800, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B\n"
                           "size=32768, type=E3C9E316-0B5C-4DB8-817D-F92DF00215AE\n"
                           "size=100000, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name=\"Basic data partition\"\n"
                           "size=20480, type=DE94BBA4-06D1-4D40-A16A-BFD50179D6AC\n"),
}
SGDISK = {
    "sgdisk-mixed": ["-n", "1:2048:+10M", "-t", "1:ef00", "-c", "1:boot", "-n", "2:0:+20M", "-t", "2:8300",
                     "-c", "2:\u0627\u0631\u062f\u0648 name", "-n", "3:0:+5M", "-t", "3:8e00"],
}


def ours(path):
    with disk.ImageReader(path) as r:
        res = disk.analyze_image(r)
    return res, [(p["start"], p["sectors"], str(p["type"]).lower()) for p in res["partitions"]]


def theirs(path):
    out = subprocess.run(["sfdisk", "-J", str(path)], capture_output=True, text=True, check=True).stdout
    pt = json.loads(out)["partitiontable"]
    rows = []
    for p in pt["partitions"]:
        t = p["type"].lower()
        if pt["label"] == "dos":
            t = f"0x{int(t, 16):02x}"
            if int(t, 16) in (0x05, 0x0F, 0x85):
                continue                              # extended container: we list it in the MBR, not as a volume
        rows.append((p["start"], p["size"], t))
    return pt["label"], sorted(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    d = Path(a.dir)
    d.mkdir()
    lines = ["Partition oracle (lab only): sfdisk/sgdisk images on plain files, compared with sfdisk -J", ""]
    total = agree = 0
    for name in list(SCRIPTS) + list(SGDISK):
        img = d / f"{name}.img"
        subprocess.run(["truncate", "-s", "200M", str(img)], check=True)
        if name in SCRIPTS:
            label, script = SCRIPTS[name]
            subprocess.run(["sfdisk", "-q", str(img)], input=f"label: {label}\n" + script, text=True, check=True,
                           capture_output=True)
        else:
            subprocess.run(["sgdisk", "-o", *SGDISK[name], str(img)], check=True, capture_output=True)
            p = subprocess.run(["sgdisk", "-p", str(img)], capture_output=True, text=True)
            lines.append(f"[{name}] sgdisk -p:\n" + p.stdout)
        label, want = theirs(img)
        res, got = ours(img)
        got = sorted(got)
        lines.append(f"[{name}] label {label}; scheme ours {res['scheme']}; ok {res['ok']}; "
                     f"incomplete {res['incomplete_steps']}")
        if res.get("gpt"):
            g = res["gpt"]
            lines.append(f"  GPT header CRC {g['primary']['header_crc_ok']}, entries CRC {g['entries_crc_ok']}, "
                         f"backup entries CRC {g['backup_entries_crc_ok']}, backup differs {g['backup_differs']}")
            lines.append("  names: " + ", ".join(repr(p.get("name")) for p in res["partitions"]))
        for w, o in zip(want, got + [None] * (len(want) - len(got))):
            for i, field in enumerate(("start", "size", "type")):
                total += 1
                same = o is not None and w[i] == o[i]
                agree += same
                if not same:
                    lines.append(f"  DIFF {field}: sfdisk {w[i]!r}, ours {o[i] if o else None!r}")
        if len(got) != len(want):
            lines.append(f"  DIFF count: sfdisk {len(want)}, ours {len(got)}")
        lines.append(f"  sfdisk: {want}")
        lines.append(f"  ours:   {got}")
    lines.append("")
    lines.append(f"Fields compared: {total}; agree: {agree}; differ: {total - agree}")
    Path(a.out).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(lines[-1])


if __name__ == "__main__":
    main()
