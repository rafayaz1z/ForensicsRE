"""LAB ONLY (session 2026-12-13, task 1d). Compares our picture parser with an EXIF oracle, field by field.

windows mode: the JSON lines of lab/exif_oracle_build.ps1 (what System.Drawing wrote and read back) against what
forensicsre.engines.image.parse reads from the same files: Make, Model, Software, DateTime, DateTimeOriginal,
Orientation, GPS latitude/longitude with their references, width and height.
file mode (Ubuntu): the output of `file -b` for each picture against our Make, Model and DateTime (file prints
"manufacturer=..., model=..., datetime=..." for EXIF in JPEG).
Prints counts and every difference; synthetic test files only. Reads files, writes only --report.

    py -3.14 lab/exif_oracle_compare.py windows lab/out/exif-oracle-drawing.jsonl lab/out/exif-oracle --report X
    python3 lab/exif_oracle_compare.py file FILE_OUTPUT.txt DIR --report X        (FILE_OUTPUT: "name: file -b text")
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines import image  # noqa: E402

FIELDS = (("Make", "0x010F", "IFD0.Make"), ("Model", "0x0110", "IFD0.Model"), ("Software", "0x0131", "IFD0.Software"),
          ("DateTime", "0x0132", "IFD0.DateTime"), ("DateTimeOriginal", "0x9003", "EXIF.DateTimeOriginal"),
          ("Orientation", "0x0112", "IFD0.Orientation"), ("GPSLatitudeRef", "0x0001", "GPS.GPSLatitudeRef"),
          ("GPSLatitude", "0x0002", "GPS.GPSLatitude"), ("GPSLongitudeRef", "0x0003", "GPS.GPSLongitudeRef"),
          ("GPSLongitude", "0x0004", "GPS.GPSLongitude"))


def ours(path):
    p = image.parse(Path(path).read_bytes(), Path(path).name)
    tags = p["exif"][0]["tags"] if p.get("exif") else {}
    return p, tags


def norm(v):
    if isinstance(v, list) and len(v) == 1 and not isinstance(v[0], list):
        return v[0]
    if isinstance(v, list):
        return [norm(x) if isinstance(x, list) else x for x in v]
    return v


def windows(records, folder):
    rows, diffs, agree, total = [], [], 0, 0
    for line in Path(records).read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        p, tags = ours(Path(folder) / rec["file"])
        back = rec.get("read_back") or {}
        checks = [("width", back.get("width"), p.get("width")), ("height", back.get("height"), p.get("height"))]
        for name, gdi, key in FIELDS:
            if gdi in back or key in tags:
                checks.append((name, back.get(gdi), norm(tags.get(key))))
        for name, a, b in checks:
            total += 1
            if a == b:
                agree += 1
            else:
                diffs.append(f"{rec['file']} {name}: System.Drawing {a!r}, ours {b!r}")
        written = rec["written"]
        for name in ("Make", "Model", "Software", "DateTime", "DateTimeOriginal", "Orientation"):
            total += 1
            got = norm(tags.get(dict((f[0], f[2]) for f in FIELDS)[name]))
            if got == written[name]:
                agree += 1
            else:
                diffs.append(f"{rec['file']} {name}: written {written[name]!r}, ours {got!r}")
        rows.append(rec["file"])
    return [f"Files: {len(rows)}; fields compared: {total}; agree: {agree}; differ: {len(diffs)}",
            "(each file: width, height and every EXIF field System.Drawing read back, compared with ours; plus the six "
            "values the builder wrote, compared with ours)"] + (["Differences:"] + diffs if diffs else ["Differences: none"])


# A value ends where the next "key=" item, ", GPS-Data" or the closing "]" starts (a value may hold ", ").
END = r"(?=, [a-zA-Z-]+=|, GPS-Data|\])"
FILE_RE = {"Make": r"manufacturer=(.*?)" + END, "Model": r"model=(.*?)" + END, "DateTime": r"datetime=(.*?)" + END}


def filecmd(listing, folder):
    total, agree, diffs, n = 0, 0, [], 0
    for line in Path(listing).read_text(encoding="utf-8").splitlines():
        if ": " not in line:
            continue
        name, text = line.split(": ", 1)
        n += 1
        _, tags = ours(Path(folder) / name)
        mine = {"Make": tags.get("IFD0.Make"), "Model": tags.get("IFD0.Model"), "DateTime": tags.get("IFD0.DateTime")}
        for field, rx in FILE_RE.items():
            m = re.search(rx, text)
            total += 1
            theirs = m.group(1) if m else None
            if theirs == mine[field]:
                agree += 1
            else:
                diffs.append(f"{name} {field}: file {theirs!r}, ours {mine[field]!r}")
    return [f"Files: {n}; fields compared: {total}; agree: {agree}; differ: {len(diffs)}"] + \
        (["Differences:"] + diffs if diffs else ["Differences: none"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=("windows", "file"))
    ap.add_argument("records")
    ap.add_argument("folder")
    ap.add_argument("--report", required=True)
    a = ap.parse_args()
    lines = windows(a.records, a.folder) if a.mode == "windows" else filecmd(a.records, a.folder)
    Path(a.report).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
