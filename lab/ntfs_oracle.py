"""NTFS oracle check (lab only, run on Linux, no root): our NTFS reader against ntfs-3g's ntfsinfo.

A. mkntfs makes images (file only, -F -Q) in several layouts; `ntfsinfo -m -f` prints sector, cluster and MFT record
   size, the MFT and MFT-mirror cluster and the volume size; our parse_boot() must give the same values.
B. ntfscp copies files into two of the images (no mount, no root): ASCII, Urdu, Chinese and 200-character names, a
   resident and a non-resident file. For every MFT record our reader marks in use, `ntfsinfo -i N -f` is compared:
   in-use and folder flags, sequence number, hard links, attribute types in order, $FILE_NAME names, the
   $STANDARD_INFORMATION and $FILE_NAME creation times (to the second; ntfsinfo prints seconds), and the first $DATA
   attribute's resident flag and size.
C. Deleted records: no tool here deletes a file without mounting (no root), so not compared; said so.
Writes only inside --work (must not exist) and --out.
Usage: python3 lab/ntfs_oracle.py --work ~/forensicsre-6e3/ntfs-oracle-X --out ../ntfs-oracle-ubuntu.txt
"""
import argparse
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.disk import ImageReader, ntfs  # noqa: E402

LAYOUTS = [("ntfs-16m", 16, []), ("ntfs-64m-c512", 64, ["-c", "512"]), ("ntfs-64m-c65536", 64, ["-c", "65536"]),
           ("ntfs-32m-s4096", 32, ["-s", "4096"]), ("ntfs-32m-c1024", 32, ["-c", "1024"])]
FILES = [("hello world.txt", b"hello\n"), ("اردو فائل.txt", b"urdu\n"),
         ("中文.bin", b"x" * 300), ("n" * 196 + ".txt", b"long\n"), ("big.bin", bytes(range(256)) * 400)]


def run(cmd):
    p = subprocess.run(cmd, capture_output=True)
    return p.returncode, (p.stdout + p.stderr).decode("utf-8", errors="replace")


def field(text, name):
    m = re.search(rf"^\s*{re.escape(name)}:\s*(\S+)", text, re.M)
    return int(m.group(1)) if m and m.group(1).isdigit() else (m.group(1) if m else None)


def ntfsinfo_record(text):
    out = {"flags": (re.search(r"MFT Record Flags:\s*(.*)$", text, re.M) or [None, ""])[1].split(),
           "sequence": field(text, "MFT Record Seq. Numb."), "hard_links": field(text, "Number of Hard Links"),
           "types": [int(t, 16) for t in re.findall(r"^Dumping attribute \S+ \((0x[0-9a-f]+)\)", text, re.M)],
           "names": re.findall(r"^\s*Filename:\s*'(.*)'$", text, re.M)}
    blocks = re.split(r"^Dumping attribute ", text, flags=re.M)[1:]

    def t(block):
        m = re.search(r"File Creation Time:\s*(.*) UTC", block)
        return datetime.strptime(m.group(1).strip(), "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc) if m else None

    si = next((b for b in blocks if b.startswith("$STANDARD_INFORMATION")), None)
    fn = next((b for b in blocks if b.startswith("$FILE_NAME")), None)
    data = next((b for b in blocks if b.startswith("$DATA")), None)
    out["si_created"] = t(si) if si else None
    out["fn_created"] = t(fn) if fn else None
    if data:
        out["data_resident"] = "Yes" in (re.search(r"Resident:\s*(\S+)", data) or [None, ""])[1]
        out["data_size"] = field(data, "Data size")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    work = Path(a.work).expanduser()
    if work.exists():
        raise SystemExit(f"{work} exists; use a fresh folder")
    work.mkdir(parents=True)
    have = {t: shutil.which(t) for t in ("mkntfs", "ntfsinfo", "ntfscp")}
    lines = ["Tools: " + ", ".join(f"{t} {'found' if p else 'MISSING (skipped)'}" for t, p in have.items()),
             run(["ntfsinfo", "--version"])[1].strip().splitlines()[0] if have["ntfsinfo"] else "", ""]
    total = equal = 0
    lines.append("A. mkntfs images: our boot sector against ntfsinfo -m -f")
    images = []
    for name, mib, opts in LAYOUTS if have["mkntfs"] and have["ntfsinfo"] else []:
        img = work / f"{name}.img"
        with open(img, "wb") as f:
            f.truncate(mib * 1024 * 1024)
        code, text = run(["mkntfs", "-F", "-Q", "-q", "-L", name[:16], *opts, str(img)])
        if code:
            lines.append(f"  {name}: mkntfs failed (exit {code}): {text.strip().splitlines()[-1]}")
            continue
        images.append((name, img))
        code, text = run(["ntfsinfo", "-m", "-f", str(img)])
        with ImageReader(img, read_budget=1 << 30, seconds=60) as r:
            b = ntfs.parse_boot(r.read(0, 512))
        pairs = [("sector size", field(text, "Sector Size"), b.get("bytes_per_sector")),
                 ("cluster size", field(text, "Cluster Size"), b.get("cluster_size")),
                 ("MFT record size", field(text, "MFT Record Size"), b.get("record_size")),
                 ("MFT cluster", field(text, "LCN of Data Attribute for FILE_MFT"), b.get("mft_lcn")),
                 ("MFT mirror cluster", field(text, "LCN of Data Attribute for File_MFTMirr"), b.get("mftmirr_lcn")),
                 ("volume size in clusters", field(text, "Volume Size in Clusters"),
                  b["total_sectors"] // b["sectors_per_cluster"] if b.get("usable") else None)]
        lines.append(f"  {name} (ntfsinfo exit {code}; our boot sector usable={b['usable']}, problems={b['problems']}):")
        for k, theirs, ours in pairs:
            total += 1
            equal += theirs == ours
            lines.append(f"    {k}: ntfsinfo {theirs}, ours {ours}{'' if theirs == ours else '  <-- DIFFERENT'}")
    lines.append("")
    lines.append("B. Files copied in with ntfscp; every in-use MFT record compared with ntfsinfo -i N -f")
    for name, img in [x for x in images if x[0] in ("ntfs-16m", "ntfs-64m-c512")] if have["ntfscp"] else []:
        for i, (fname, data) in enumerate(FILES):
            src = work / f"src-{i}.bin"
            src.write_bytes(data)
            code, text = run(["ntfscp", "-f", str(img), str(src), fname])
            if code:
                lines.append(f"  {name}: ntfscp {fname!r} failed: {text.strip()[-200:]}")
        with ImageReader(img, read_budget=1 << 30, seconds=60) as r:
            res = ntfs.read_volume(r)
        compared = differ = 0
        for rec in res["records"]:
            if rec["state"] != "in use":
                continue
            code, text = run(["ntfsinfo", "-i", str(rec["number"]), "-f", str(img)])
            if code:
                lines.append(f"  {name} record {rec['number']}: ntfsinfo exit {code}")
                continue
            th = ntfsinfo_record(text)
            mine_data = next((x for x in rec["attributes"] if x["type"] == "0x80"), None)
            def sec(t):
                # raw 0 is "not set" for us; ntfsinfo prints it as 1601-01-01 00:00:00 (same raw value)
                if t is None:
                    return None
                return ntfs.EPOCH if t["raw"] == 0 else (t["value"].replace(microsecond=0) if t["value"] else None)

            si = sec(rec["si"]["created"]) if rec.get("si") else None
            fn = sec(rec["fn"][0]["times"]["created"]) if rec.get("fn") else None
            if rec.get("si") and rec["si"]["created"]["raw"] == 0:
                lines.append(f"  {name} record {rec['number']}: $STANDARD_INFORMATION created is raw 0 (ours 'not set', "
                             "ntfsinfo 1601-01-01); compared as the same raw value")
            pairs = [("in use", "IN_USE" in th["flags"], rec["in_use"]),
                     ("folder", "DIRECTORY" in th["flags"], rec["is_dir"]),
                     ("sequence", th["sequence"], rec["sequence"]), ("hard links", th["hard_links"], rec["hard_links"]),
                     ("attribute types", th["types"], [int(x["type"], 16) for x in rec["attributes"]]),
                     ("names", th["names"], rec["names"]), ("SI created", th["si_created"], si),
                     ("FN created", th["fn_created"], fn)]
            if "data_resident" in th and mine_data:
                pairs += [("$DATA resident", th["data_resident"], mine_data["resident"]),
                          ("$DATA size", th["data_size"], mine_data["size"])]
            for k, theirs, ours in pairs:
                total += 1
                compared += 1
                if theirs == ours:
                    equal += 1
                else:
                    differ += 1
                    lines.append(f"  {name} record {rec['number']} {k}: ntfsinfo {theirs!r}, ours {ours!r}  <-- DIFFERENT")
        user = [r for r in res["records"] if r["state"] == "in use" and r["number"] >= 16]
        lines.append(f"  {name}: {sum(1 for r in res['records'] if r['state'] == 'in use')} in-use records "
                     f"({len(user)} at number 16 or above: "
                     f"{', '.join(repr(r['names'][0]) for r in user if r.get('names'))}); {compared} values compared, "
                     f"{differ} different; our fixup errors {len(res['fixup_errors'])}, record problems "
                     f"{len(res['record_problems'])}")
    lines.append("")
    lines.append("C. Deleted records: not compared (deleting a file needs mounting or ntfsrm; no root, no install).")
    lines.append("")
    lines.append(f"Total: {equal} of {total} compared values equal")
    Path(a.out).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(lines[-1])


if __name__ == "__main__":
    main()
