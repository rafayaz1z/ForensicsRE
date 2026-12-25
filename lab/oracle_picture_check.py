"""LAB ONLY. Oracle comparison for the picture readers (session d task 3b).

  pick:    choose up to N files from a picture-scan record file (status ok; jpeg/png/gif/bmp/tiff on Windows, every
           format on Linux), spread over formats and folders, and write their paths to a list file.
  compare: run our readers on each listed file (read only) and compare with an oracle's records:
             --drawing FILE  JSON lines from lab/oracle_drawing.ps1 (System.Drawing: width, height, Make, Model,
                             DateTime, DateTimeOriginal)
             --file-cmd FILE output of `file -b -- PATH` lines written as "PATH<TAB>description" (width x height)

    py -3.14 lab/oracle_picture_check.py pick --records lab/out/x.jsonl --n 300 --list lab/out/oracle-list.txt
    py -3.14 lab/oracle_picture_check.py compare --list ... --drawing lab/out/oracle-drawing.jsonl --report docs/oracle/...
"""
import argparse
import collections
import json
import random
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
FIELDS = {"Make": "IFD0.Make", "Model": "IFD0.Model", "DateTime": "IFD0.DateTime",
          "DateTimeOriginal": "EXIF.DateTimeOriginal"}


def pick(a):
    recs = [json.loads(x) for x in open(a.records, encoding="utf-8")]
    ok = [r for r in recs if r["status"] == "ok" and (a.formats is None or r.get("format") in a.formats)]
    by = collections.defaultdict(list)
    for r in ok:
        by[r.get("format")].append(r)
    rnd = random.Random(20261212)
    for v in by.values():
        rnd.shuffle(v)
    chosen = []
    while len(chosen) < a.n and any(by.values()):
        for k in sorted(by):
            if by[k] and len(chosen) < a.n:
                chosen.append(by[k].pop())
    exif_first = [r for r in ok if r.get("exif") and r not in chosen]
    rnd.shuffle(exif_first)
    # make sure files with EXIF are present: swap in up to a third of the list
    for i, r in enumerate(exif_first[: a.n // 3]):
        chosen[-(i + 1)] = r
    Path(a.list).write_text("\n".join(r["path"] for r in chosen) + "\n", encoding="utf-8", newline="\n")
    print(f"picked {len(chosen)} of {len(ok)}: " + ", ".join(f"{k} {v}" for k, v in
                                                          collections.Counter(r.get('format') for r in chosen).items()))


def ours(path):
    from forensicsre.engines import image
    with open(path, "rb") as h:
        data = h.read(256 * 1024 * 1024 + 1)
    p = image.parse(data, name=Path(path).name)
    tags = {}
    for ex in p.get("exif", []):
        for k, v in ex["tags"].items():
            tags.setdefault(k, v)
    return p, tags


def compare(a):
    paths = [x for x in Path(a.list).read_text(encoding="utf-8").splitlines() if x]
    lines = []
    tally = collections.Counter()
    diffs = []
    if a.drawing:
        recs = {}
        for x in open(a.drawing, encoding="utf-8-sig"):
            r = json.loads(x)
            recs[r["path"]] = r
        for path in paths:
            o = recs.get(path)
            if o is None or o.get("status") != "ok":
                tally["oracle could not read"] += 1
                diffs.append(f"oracle could not read: {path} ({(o or {}).get('error')})")
                continue
            p, tags = ours(path)
            for field, val in (("width", p.get("width")), ("height", p.get("height"))):
                tally[f"{field} compared"] += 1
                if val == o.get(field):
                    tally[f"{field} equal"] += 1
                else:
                    diffs.append(f"{field}: ours {val} oracle {o.get(field)}: {path}")
            for field, key in FIELDS.items():
                theirs, mine = o.get(field), tags.get(key)
                if theirs is None and mine is None:
                    continue
                tally[f"{field} compared"] += 1
                if isinstance(mine, str) and isinstance(theirs, str) and mine.strip() == theirs.strip():
                    tally[f"{field} equal"] += 1
                else:
                    diffs.append(f"{field}: ours {mine!r} oracle {theirs!r}: {path}")
        lines.append(f"Oracle: System.Drawing (GDI+) on {len(paths)} files")
    if a.file_cmd:
        out = {}
        for x in open(a.file_cmd, encoding="utf-8", errors="replace"):
            if "\t" in x:
                k, v = x.rstrip("\n").split("\t", 1)
                out[k] = v
        for path in paths:
            desc = out.get(path, "")
            # file(1) forms: JPEG "precision 8, 445x570", WebP "3839+1x2159+1" (width-1 + 1), PNG/GIF/BMP "W x H";
            # never the JPEG "density 72x72" (resolution, not size)
            m = (re.search(r"precision \d+, (\d{1,6})x(\d{1,6})", desc)
                 or re.search(r"(\d{1,6})\+1x(\d{1,6})\+1", desc)
                 or re.search(r"(?<!density )(?<![\d.])(\d{1,6}) ?x ?(\d{1,6})(?![\d.])", desc))
            if m and "+1x" in m.group(0):
                m = type("M", (), {"group": lambda self, i, g=m: str(int(g.group(i)) + 1)})()
            if not m:
                tally["file gives no size"] += 1
                continue
            p, _ = ours(path)
            tally["size compared"] += 1
            if (p.get("width"), p.get("height")) == (int(m.group(1)), int(m.group(2))):
                tally["size equal"] += 1
            else:
                diffs.append(f"size: ours {p.get('width')}x{p.get('height')} file says {desc[:120]!r}: {path}")
        lines.append(f"Oracle: file(1) on {len(paths)} files")
    lines += [f"  {k}: {v}" for k, v in sorted(tally.items())]
    lines += ["", f"Differences ({len(diffs)}):"] + [f"  {d}" for d in diffs[:200]]
    Path(a.report).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines[:40]))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("pick")
    s.add_argument("--records", required=True)
    s.add_argument("--n", type=int, default=300)
    s.add_argument("--list", required=True)
    s.add_argument("--formats", nargs="*")
    s = sub.add_parser("compare")
    s.add_argument("--list", required=True)
    s.add_argument("--drawing")
    s.add_argument("--file-cmd")
    s.add_argument("--report", required=True)
    a = ap.parse_args()
    pick(a) if a.cmd == "pick" else compare(a)


if __name__ == "__main__":
    main()
