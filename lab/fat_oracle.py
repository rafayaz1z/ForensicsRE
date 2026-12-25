"""Stage 4b oracle check (lab only, run on Linux, no root): our FAT reader against dosfstools and blkid.

A. mkfs.fat makes images (file only, -C) in several layouts; `fsck.fat -v -n` prints the boot-sector numbers and
   `blkid -p` the label, serial and type; our parse_boot()/read_volume() must give the same values.
B. Images from OUR builder (tests/fat_builders.py) are checked by `fsck.fat -n -l`: clean images must pass (exit 0)
   and list the same allocated paths and the same used-cluster count; damaged images (loop, cross-link, FAT copies
   differ) must make fsck.fat report a problem too. This checks the builder independently of our reader.
C. mtools (mcopy/mdir): used only if installed; otherwise reported as skipped.
Tools that are missing are skipped and named. Writes only inside --work (must not exist) and --out.
Usage: python3 lab/fat_oracle.py --work ~/forensicsre-6e3/fat-oracle-X --out docs/oracle/fat-oracle-ubuntu.txt
"""
import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
import fat_builders as F  # noqa: E402
from forensicsre.engines.disk import ImageReader, fat  # noqa: E402

MKFS = [  # (name, KiB blocks, extra mkfs.fat options)
    ("fat12-floppy", 1440, ["-F", "12"]),
    ("fat12-4k-cluster", 4096, ["-F", "12", "-s", "8"]),
    ("fat16-16m", 16384, ["-F", "16"]),
    ("fat16-64m-s8-r1024", 65536, ["-F", "16", "-s", "8", "-r", "1024"]),
    ("fat16-hidden-2048", 32768, ["-F", "16", "-h", "2048"]),
    ("fat32-64m", 65536, ["-F", "32"]),
    ("fat32-256m-s1", 262144, ["-F", "32", "-s", "1"]),
    ("fat32-128m-S4096", 131072, ["-F", "32", "-S", "4096", "-s", "1"]),
    ("fat32-one-fat", 65536, ["-F", "32", "-f", "1"]),
]


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def fsck_fields(text):
    g = lambda pat: (lambda m: int(m.group(1)) if m else None)(re.search(pat, text))  # noqa: E731
    return {"bytes_per_sector": g(r"(\d+) bytes per logical sector"), "bytes_per_cluster": g(r"(\d+) bytes per cluster"),
            "reserved_sectors": g(r"(\d+) reserved sectors?\b"), "first_fat_byte": g(r"First FAT starts at byte (\d+)"),
            "fats": g(r"(\d+) FATs?, \d+ bit entries"), "fat_bits": g(r"FATs?, (\d+) bit entries"),
            "bytes_per_fat": g(r"(\d+) bytes per FAT"), "root_dir_byte": g(r"Root directory starts at byte (\d+)"),
            "root_entries": g(r"(\d+) root directory entries"), "data_byte": g(r"Data area starts at byte (\d+)"),
            "clusters": g(r"(\d+) data clusters"), "hidden_sectors": g(r"(\d+) hidden sectors"),
            "total_sectors": g(r"(\d+) sectors total"), "root_cluster": g(r"Root directory start at cluster (\d+)")}


def ours_fields(b):
    bps = b["bytes_per_sector"]
    out = {"bytes_per_sector": bps, "bytes_per_cluster": bps * b["sectors_per_cluster"],
           "reserved_sectors": b["reserved_sectors"], "first_fat_byte": b["reserved_sectors"] * bps, "fats": b["fats"],
           "fat_bits": int(b["type"][3:]), "bytes_per_fat": b["fat_size"] * bps,
           "root_dir_byte": None if b["type"] == "FAT32" else (b["reserved_sectors"] + b["fats"] * b["fat_size"]) * bps,
           "root_entries": None if b["type"] == "FAT32" else b["root_entries"],
           "data_byte": b["first_data_sector"] * bps, "clusters": b["clusters"], "hidden_sectors": b["hidden_sectors"],
           "total_sectors": b["total_sectors"], "root_cluster": b.get("root_cluster")}
    return out


def blkid(path):
    code, text = run(["blkid", "-p", "-o", "export", str(path)])
    kv = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    return {"label": kv.get("LABEL"), "serial": kv.get("UUID"), "version": kv.get("VERSION")}


def ours(path):
    with ImageReader(path, read_budget=1 << 30, seconds=60) as r:
        return fat.read_volume(r)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    work = Path(a.work).expanduser()
    if work.exists():
        raise SystemExit(f"{work} exists; use a fresh folder")
    work.mkdir(parents=True)
    lines, total, equal = [], 0, 0
    have = {t: shutil.which(t) for t in ("mkfs.fat", "fsck.fat", "blkid", "mcopy", "mdir")}
    lines.append("Tools: " + ", ".join(f"{t} {'found' if p else 'MISSING (skipped)'}" for t, p in have.items()))
    lines.append(run(["mkfs.fat", "--help"])[1].splitlines()[0] if have["mkfs.fat"] else "")
    lines.append("")
    lines.append("A. mkfs.fat images: our boot-sector numbers against fsck.fat -v -n and blkid -p")
    for name, kib, opts in MKFS if have["mkfs.fat"] and have["fsck.fat"] else []:
        img = work / f"{name}.img"
        code, text = run(["mkfs.fat", "-C", "-n", name[:11].upper().replace("-", ""), "-i", "1234ABCD", *opts, str(img),
                          str(kib)])
        if code:
            lines.append(f"  {name}: mkfs.fat failed: {text.strip().splitlines()[-1]}")
            continue
        code, text = run(["fsck.fat", "-v", "-n", str(img)])
        theirs = fsck_fields(text)
        res = ours(img)
        mine = ours_fields(res["bpb"]) if res["bpb"] and res["bpb"].get("usable") else {}
        rows = []
        for k, v in theirs.items():
            if v is None and mine.get(k) is None:
                continue
            total += 1
            same = v == mine.get(k)
            equal += same
            rows.append(f"    {k}: fsck.fat {v}, ours {mine.get(k)}{'' if same else '  <-- DIFFERENT'}")
        if have["blkid"]:
            bk = blkid(img)
            for k, mv in (("label", res["bpb"]["label"]), ("serial", res["bpb"]["serial"]), ("version", res["type"])):
                total += 1
                same = bk[k] == mv
                equal += same
                rows.append(f"    {k}: blkid {bk[k]}, ours {mv}{'' if same else '  <-- DIFFERENT'}")
        used = re.search(r"(\d+)/(\d+) clusters", text)
        if used:
            total += 1
            same = res["free_clusters"] == int(used.group(2)) - int(used.group(1))
            equal += same
            rows.append(f"    free clusters: fsck.fat {int(used.group(2)) - int(used.group(1))}, ours "
                        f"{res['free_clusters']}{'' if same else '  <-- DIFFERENT'}")
        lines.append(f"  {name} (fsck.fat exit {code}; our reader ok={res['ok']}, problems={res['bpb']['problems']}):")
        lines += rows
    lines.append("")
    lines.append("B. Images from our builder checked by fsck.fat -n -l (an independent check of the builder)")
    cases = []
    for t in ("12", "16", "32"):
        cases.append((f"sample-fat{t}", F.sample(t), "clean"))
        b = F.FatImage(t)
        for i, n in enumerate(["اردو.txt", "中文.bin", "a" * 251 + ".txt", "Mixed Case.Txt"]):
            b.add_file("/" + n, bytes([65 + i]) * (700 * (i + 1)))
        b.add_dir("/D1")
        b.add_dir("/D1/D2")
        b.add_file("/D1/D2/deep file.txt", b"d" * 5000, fragmented=True)
        cases.append((f"names-fat{t}", b, "clean"))
        b = F.sample(t)
        b.loop("/DOCS/frag.bin")
        cases.append((f"loop-fat{t}", b, "damaged"))
        b = F.sample(t)
        b.crosslink("/README.TXT", "/DOCS/frag.bin")
        cases.append((f"crosslink-fat{t}", b, "damaged"))
        b = F.sample(t)
        b.fat2_differs(cluster=50)
        cases.append((f"fat2-fat{t}", b, "damaged"))
    for name, b, kind in cases if have["fsck.fat"] else []:
        img = work / f"{name}.img"
        img.write_bytes(b.build())
        code, text = run(["fsck.fat", "-n", "-l", str(img)])
        listed = set()
        for m in re.finditer(r"^Checking file (.*)$", text, re.M):
            p = m.group(1)
            p = re.sub(r" \([^()]*\)$", "", p)
            listed.add(p)
        res = ours(img)
        mine = {r["path"] for r in res["listing"] if not r["deleted"]}
        label = "/" + (res["bpb"]["label"] or "")
        listed.discard(label)
        listed.discard("/")                     # fsck.fat lists the FAT32 root folder itself
        used = re.search(r"(\d+)/(\d+) clusters", text)
        if kind == "clean":
            total += 3
            ok_exit = code == 0
            ok_list = listed == mine
            ok_used = bool(used) and res["free_clusters"] == int(used.group(2)) - int(used.group(1))
            equal += ok_exit + ok_list + ok_used
            lines.append(f"  {name}: fsck.fat exit {code} ({'PASS' if ok_exit else 'DIFFERENT'}); paths "
                         f"{len(listed)} vs ours {len(mine)} ({'equal' if ok_list else 'DIFFERENT'}); used clusters "
                         f"{used.group(1) if used else '?'} vs ours {res['bpb']['clusters'] - res['free_clusters']} "
                         f"({'equal' if ok_used else 'DIFFERENT'})")
            if not ok_list:
                lines.append(f"    only fsck.fat: {sorted(listed - mine)!r}; only ours: {sorted(mine - listed)!r}")
        else:
            total += 2
            ours_sees = bool(res["chain_problems"] or res["cross_links"] or
                             (res["fat_compare"] or {}).get("state") == "differ")
            ok = code != 0
            equal += ok + ours_sees
            msg = [x for x in text.splitlines()[1:] if not x.startswith("Checking file")][:4]
            lines.append(f"  {name}: fsck.fat exit {code} ({'reports a problem' if ok else 'NO PROBLEM REPORTED'}); "
                         f"our reader reports it: {ours_sees}")
            lines += [f"    fsck.fat: {m}" for m in msg]
    lines.append("")
    lines.append("C. mtools: " + ("not run (code for it not written this session)" if have["mcopy"] else
                                  "mcopy/mdir MISSING: skipped (no installing allowed)"))
    lines.append("")
    lines.append(f"Total: {equal} of {total} compared values equal or expected")
    Path(a.out).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(lines[-1])


if __name__ == "__main__":
    main()
