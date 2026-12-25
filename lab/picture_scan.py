"""LAB ONLY. Read-only robustness scan of the picture readers and checks on real files (Stage 2, session d task 3a).

Walks the given folders, keeps files that are pictures BY CONTENT (first 32 bytes, forensicsre/engines/image/detect.py,
never by name), up to --limit files, and runs forensicsre.engines.image.parse + checks.checks on each in worker
processes. Files are only opened for reading; nothing is run, nothing is written outside --out (records, JSON lines)
and --report (summary). No case, no custody, no findings. Links are not followed. The project folder is skipped.

    py -3.14 lab/picture_scan.py --folder C:\\Windows\\Web --folder ... --limit 20000 --out lab/out/x.jsonl --report docs/oracle/y.txt
    python3 lab/picture_scan.py --folder /usr/share --folder /usr/lib ...                                   (Ubuntu)
"""
import argparse
import collections
import json
import os
import platform
import sys
import time
import traceback
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
MAX_SIZE = 256 * 1024 * 1024


def candidates(folders, limit):
    from forensicsre.engines.image import detect
    found, looked, errors = [], 0, 0
    project = str(ROOT).lower()
    for folder in folders:
        for dirpath, dirnames, filenames in os.walk(folder, onerror=lambda e: None, followlinks=False):
            if dirpath.lower().startswith(project):
                dirnames[:] = []
                continue
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                try:
                    if os.path.islink(p) or not os.path.isfile(p):
                        continue
                    size = os.path.getsize(p)
                    if size < 8:
                        continue
                    with open(p, "rb") as h:
                        head = h.read(32)
                except OSError:
                    errors += 1
                    continue
                looked += 1
                kind = detect.detect(head)
                if detect.category(kind) == "image":
                    found.append((p, size, kind))
                    if len(found) >= limit:
                        return found, looked, errors
    return found, looked, errors


def scan_one(item):
    path, size, kind = item
    rec = {"path": path, "size": size, "head_type": kind}
    t0 = time.monotonic()
    try:
        from forensicsre.engines import image
        from forensicsre.engines.image import checks
        if size > MAX_SIZE:
            rec.update(status="too_large")
            return rec
        with open(path, "rb") as h:
            data = h.read(MAX_SIZE + 1)
        parsed = image.parse(data, name=os.path.basename(path))
        res = checks.checks(parsed, os.path.basename(path))
        rec.update(status="ok" if parsed.get("ok") else "unparsed", format=parsed.get("format"),
                   error=parsed.get("error"), width=parsed.get("width"), height=parsed.get("height"),
                   incomplete=[s["step"] + ": " + s["reason"] for s in parsed.get("incomplete_steps", [])],
                   warnings=len(parsed.get("warnings", [])),
                   indicators=[[i["id"], i["severity"]] for i in res["indicators"]], attention=res["attention"],
                   ai=res["ai"]["level"], exif=len(parsed.get("exif", [])), xmp=len(parsed.get("xmp", [])),
                   appended=parsed.get("appended"), text_indicators=len(res["text_indicators"]))
    except OSError as exc:
        rec.update(status="read_error", error=str(exc))
    except Exception as exc:  # a crash of our code: the number that must be 0
        rec.update(status="crash", error=f"{type(exc).__name__}: {exc}", trace=traceback.format_exc()[-2000:])
    rec["seconds"] = round(time.monotonic() - t0, 3)
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--folder", action="append", required=True)
    ap.add_argument("--limit", type=int, default=20000)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--out", required=True)
    ap.add_argument("--report", required=True)
    a = ap.parse_args()
    t0 = time.monotonic()
    items, looked, errors = candidates(a.folder, a.limit)
    t_find = time.monotonic() - t0
    recs = []
    with ProcessPoolExecutor(max_workers=a.workers) as pool:
        futs = [pool.submit(scan_one, it) for it in items]
        for f in as_completed(futs):
            recs.append(f.result())
    recs.sort(key=lambda r: r["path"])
    with open(a.out, "w", encoding="utf-8", newline="\n") as h:
        for r in recs:
            h.write(json.dumps(r, ensure_ascii=False) + "\n")
    st = collections.Counter(r["status"] for r in recs)
    fmt = collections.Counter(r.get("format") or r["head_type"] for r in recs)
    att = collections.Counter(r.get("attention") for r in recs if r["status"] in ("ok", "unparsed"))
    ai = collections.Counter(r.get("ai") for r in recs if r["status"] in ("ok", "unparsed"))
    ind = collections.Counter(f"{i}/{s}" for r in recs for i, s in r.get("indicators", []))
    inc = collections.Counter(x.split(": ", 1)[0] + ": " + x.split(": ", 1)[1].split(" (")[0]
                              for r in recs for x in r.get("incomplete", []))
    errs = collections.Counter((r.get("error") or "")[:90] for r in recs if r["status"] == "unparsed")
    slow = sorted(recs, key=lambda r: -r.get("seconds", 0))[:5]
    L = [f"Picture robustness scan (lab/picture_scan.py), {time.strftime('%Y-%m-%d %H:%M')} local time",
         f"System: {platform.system()} {platform.release()}, Python {platform.python_version()}",
         f"Folders: {', '.join(a.folder)}; limit {a.limit}; read only, nothing run, links not followed",
         f"Files looked at (first 32 bytes): {looked}; unreadable while looking: {errors}; "
         f"pictures by content: {len(items)} (search {t_find:.0f} s, total {time.monotonic() - t0:.0f} s)",
         "", "Status: " + ", ".join(f"{k} {v}" for k, v in sorted(st.items())),
         f"CRASHES (exceptions from our code): {st.get('crash', 0)}",
         "Formats: " + ", ".join(f"{k} {v}" for k, v in fmt.most_common()),
         "Attention: " + ", ".join(f"{k} {v}" for k, v in att.most_common()),
         "AI-image estimate: " + ", ".join(f"{k} {v}" for k, v in ai.most_common()),
         "", "Indicators (id/severity: files):"] + [f"  {k}: {v}" for k, v in sorted(ind.items())] + \
        ["", "Incomplete steps (step: reason: files):"] + [f"  {k}: {v}" for k, v in inc.most_common(20)] + \
        ["", "Unparsed, by reason (top 15):"] + [f"  {v:6d}  {k}" for k, v in errs.most_common(15)] + \
        ["", "Slowest 5 files:"] + [f"  {r.get('seconds')} s  {r['size']} bytes  {r['path']}" for r in slow]
    crashes = [r for r in recs if r["status"] == "crash"]
    if crashes:
        L += ["", "Crashes:"] + [f"  {r['path']}: {r['error']}" for r in crashes[:50]]
    Path(a.report).write_text("\n".join(L) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(L))


if __name__ == "__main__":
    main()
