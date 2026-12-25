"""LAB ONLY (run on Linux). Our timeline (run.py timeline) against Sleuth Kit's `fls -m` body file and `mactime`.

For every partition of --image that fsstat reads: `fls -r -m / -z UTC -o START` gives one body line per name with
atime, mtime, ctime and crtime (NTFS: also a "($FILE_NAME)" line). `mactime -b BODY -d -y -z UTC` makes Sleuth Kit's
own sorted timeline (saved, counted). The comparison uses (volume, path, M/A/C/B, whole second):
  ours: FAT modified M, accessed A, created B; NTFS $STANDARD_INFORMATION and $FILE_NAME modified M, accessed A,
        mft_modified C, created B; ext modified M, accessed A, changed C, created B (ext "deleted" has no body field);
  theirs: every non-zero time of every body line, without "(deleted)" markers; virtual entries, $OrphanFiles and NTFS
        named streams (name:stream) left out (counted).
FAT times have no zone: both sides use the stored value (-z UTC). Sleuth Kit is a lab oracle, never in the product.
Usage: python3 lab/timeline_oracle.py --image IMG --timeline CASE/work/timeline-001.csv --out FILE --work DIR
"""
import argparse
import csv
import re
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

LETTER = {"modified": "M", "accessed": "A", "changed": "C", "mft_modified": "C", "created": "B"}
SRC = {"FAT folder entry": "", "NTFS $STANDARD_INFORMATION": "", "NTFS $FILE_NAME": " ($FILE_NAME)",
       "ext inode": ""}


def run(cmd):
    p = subprocess.run(cmd, capture_output=True)
    return p.returncode, p.stdout.decode("utf-8", errors="replace"), p.stderr.decode("utf-8", errors="replace")


def epoch(sort_time):
    dt = datetime.strptime(sort_time[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--timeline", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--work", required=True)
    a = ap.parse_args()
    img, work = str(Path(a.image).expanduser()), Path(a.work).expanduser()
    work.mkdir(parents=True)
    lines = [f"Timeline oracle: ours ({a.timeline}) against Sleuth Kit {run(['fls', '-V'])[1].strip()} fls -m and "
             "mactime"]
    starts = []
    for ln in run(["mmls", img])[1].splitlines():
        m = re.match(r"^\s*\d+:\s+\S+\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)$", ln)
        if m and not re.search(r"Unallocated|Primary Table|Extended", m.group(4)):
            starts.append(int(m.group(1)))
    theirs, skipped, mac_lines, stream_only = set(), Counter(), 0, set()
    for s in starts:
        if run(["fsstat", "-o", str(s), img])[0]:
            continue
        code, body, err = run(["fls", "-r", "-m", "/", "-z", "UTC", "-o", str(s), img])
        (work / f"body-{s}.txt").write_text(body, encoding="utf-8")
        code, mac, err = run(["mactime", "-b", str(work / f"body-{s}.txt"), "-d", "-y", "-z", "UTC"])
        (work / f"mactime-{s}.csv").write_text(mac, encoding="utf-8")
        mac_lines += max(0, len(mac.splitlines()) - 1)
        for row in body.splitlines():
            f = row.split("|")
            if len(f) < 11:
                continue
            name = f[1]
            plain = re.sub(r" \(deleted(-realloc)?\)$", "", name)
            base_name = plain.replace(" ($FILE_NAME)", "").rsplit("/", 1)[-1]
            if plain.startswith("/$OrphanFiles") or f[3].startswith("v") or f[3].startswith("V"):
                skipped["virtual or orphan"] += 1
                continue
            if ":" in base_name:
                skipped["named stream"] += 1
                stream_only.add((s * 512, plain.split(":", 1)[0]))
                continue
            if f[3].startswith("V") or "(Volume Label Entry)" in plain:
                skipped["volume label"] += 1
                continue
            for letter, v in zip("AMCB", f[7:11]):        # body order: atime, mtime, ctime, crtime
                if v not in ("0", ""):
                    theirs.add((s * 512, plain, letter, int(v)))
    with open(Path(a.timeline).expanduser(), encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    vols = {}
    ours = set()
    lost_first = 0
    for r in rows:
        if r["source"] not in SRC or r["event"] not in LETTER:
            continue
        head, _, last = r["item"].rpartition("/")
        if last.startswith("?"):
            # deleted FAT short name: the first character is lost; ForensicsRE shows it as '?', Sleuth Kit as '_'
            r["item"] = f"{head}/_{last[1:]}"
            lost_first += 1
        m = re.search(r"\((?:partition|whole)", r["volume"] or "")
        vols.setdefault(r["volume"], None)
        ours.add((r["volume"], r["item"] + SRC[r["source"]], LETTER[r["event"]], epoch(r["sort_time"])))
    # map our volume names ("partition MBR 2") to start bytes by order of appearance in mmls
    names = sorted(vols, key=lambda v: int(re.search(r"(\d+)$", v).group(1)) if re.search(r"(\d+)$", v) else 0)
    by_start = dict(zip(names, [s * 512 for s in starts]))
    ours = {(by_start.get(v), p, l, t) for v, p, l, t in ours}
    lines.append(f"Partitions read by Sleuth Kit: {[s * 512 for s in starts]}; our volumes: {by_start}")
    lines.append(f"Sleuth Kit body times: {len(theirs)} (left out: {dict(skipped)}); mactime lines: {mac_lines}")
    lines.append(f"Our times compared: {len(ours)} (FAT, NTFS, ext; ext 'deleted' and picture times have no body "
                 "field)")
    lines.append(f"Deleted FAT short names whose lost first character we show as '?' (Sleuth Kit: '_'), compared "
                 f"with '_': {lost_first} times")
    explained = Counter()
    for start in sorted({t[0] for t in theirs} | {t[0] for t in ours if t[0] is not None}):
        t_set = {x for x in theirs if x[0] == start}
        o_set = {x for x in ours if x[0] == start}
        lines.append(f"\n== volume at byte {start}: equal {len(t_set & o_set)}, only Sleuth Kit {len(t_set - o_set)}, "
                     f"only ours {len(o_set - t_set)}")
        plain_paths = {(x[0], x[1], x[2]) for x in t_set}
        ours_keys = {(x[0], x[1], x[2]) for x in o_set}
        for tag, diff in (("ONLY SLEUTH KIT", t_set - o_set), ("ONLY OURS", o_set - t_set)):
            for x in sorted(diff, key=lambda x: (x[1], x[2]))[:60]:
                bare = x[1].replace(" ($FILE_NAME)", "")
                if tag == "ONLY OURS" and bare == "/":
                    why = "root folder: fls -m does not list it"
                elif tag == "ONLY OURS" and (x[0], bare) in stream_only and (x[0], x[1], x[2]) not in plain_paths:
                    why = "Sleuth Kit lists this file only as named streams (left out above)"
                elif tag == "ONLY SLEUTH KIT" and (x[0], x[1], x[2]) not in ours_keys:
                    why = "no time of this kind for this path in our list (ours: not set)"
                else:
                    why = "UNEXPLAINED"
                explained[why] += 1
                lines.append(f"  {tag} {x[1]} {x[2]} "
                             f"{datetime.fromtimestamp(x[3], timezone.utc):%Y-%m-%d %H:%M:%S}  [{why}]")
    lines.append(f"\nTOTAL: equal {len(theirs & ours)}, only Sleuth Kit {len(theirs - ours)}, only ours "
                 f"{len(ours - theirs)}; differences by reason: {dict(explained)}")
    Path(a.out).expanduser().write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(lines[-1])


if __name__ == "__main__":
    main()
