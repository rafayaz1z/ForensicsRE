"""LAB ONLY. Deleted file recovery (GUI v2 round 3, item 3b): ForensicsRE's run.py recover against Sleuth Kit
(icat -r, from lab/tsk_compare.py's found list) and against the planted ground truth, file by file by SHA-256.

    py -3.14 lab/recover_compare.py --recover WORK/E001-recover-001.json --tsk scenario1-tsk.json \
        --truth lab/demo/truth/scenario1.json --out docs/oracle/recover-scenario1.txt

Matching: the volume (byte offset of its start) and the path, compared without case (FAT short names keep no case;
a lost first character is "?" here and "_" in Sleuth Kit);
an entry not found by path is matched by its name and size within the volume. Only deleted regular files are compared.
Reads the three files only; writes only --out (and --json when given).
"""
import argparse
import json
from collections import Counter
from pathlib import Path


def load(p):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def norm(path):
    """Without case; a lost first character of a deleted FAT short name is "?" here and "_" in Sleuth Kit."""
    return str(path).lower().replace("?", "_")


def key(start, path):
    return (int(start), norm(path))


def name_size(start, path, size):
    return (int(start), norm(path).rsplit("/", 1)[-1], size)


def fs_of(listing):
    return {"fat": "FAT", "ntfs": "NTFS", "ext4": "ext"}.get(listing.split("-")[3], "?")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recover", required=True)
    ap.add_argument("--listings", required=True, help="the case work folder (to read each listing's base offset)")
    ap.add_argument("--tsk", required=True)
    ap.add_argument("--truth", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--json")
    a = ap.parse_args()
    ours = load(a.recover)
    work = Path(a.listings)
    base = {}
    for r in ours["results"]:
        if r["listing"] not in base:
            base[r["listing"]] = load(work / r["listing"]).get("base") or 0
    tsk = [i for i in load(a.tsk)["items"] if i.get("deleted") and i.get("type") == "file"]
    truth = load(a.truth)
    vstart = {v["id"]: v["start"] for v in truth["volumes"]}
    planted = [dict(i, start=vstart[i["volume"]]) for i in truth["items"] if i.get("kind") == "deleted_file"]

    tsk_by = {key(i["volume_start"], i["path"]): i for i in tsk}
    tsk_ns = {}
    for i in tsk:
        tsk_ns.setdefault(name_size(i["volume_start"], i["path"], i.get("size")), []).append(i)
    rows, tally = [], Counter()
    for r in ours["results"]:
        start = base[r["listing"]]
        fs = fs_of(r["listing"])
        t = tsk_by.get(key(start, r["path"]))
        if t is None and r.get("size") is not None:
            c = tsk_ns.get(name_size(start, r["path"], r.get("size"))) or []
            t = c[0] if len(c) == 1 else None
        rec = bool(r.get("stored_as"))
        tally[(fs, "tried")] += 1
        tally[(fs, "recovered")] += rec
        verdict = "-"
        if t is None:
            verdict = "no Sleuth Kit entry"
            tally[(fs, "no tsk entry")] += 1
        elif rec and t.get("sha256") == r.get("sha256"):
            verdict = "same SHA-256"
            tally[(fs, "match tsk")] += 1
        elif rec:
            verdict = f"different (Sleuth Kit {str(t.get('sha256'))[:12]}..., {t.get('size')} bytes)"
            tally[(fs, "differ tsk")] += 1
        else:
            verdict = f"Sleuth Kit gives {t.get('size')} bytes, {str(t.get('sha256'))[:12]}..."
            tally[(fs, "tsk only")] += 1
        rows.append((fs, r["path"], r["state"], r.get("confidence") or "-", r.get("size"),
                     (r.get("sha256") or "")[:16], verdict, r["why"] if not rec else ""))

    ours_by = {}
    for r in ours["results"]:
        if r.get("stored_as"):
            ours_by.setdefault((base[r["listing"]], r["sha256"]), []).append(r)
    ours_all = {(base[r["listing"]], r.get("sha256")) for r in ours["results"] if r.get("stored_as")}
    tsk_all = {(i["volume_start"], i.get("sha256")) for i in tsk}
    prow, ptally = [], Counter()
    for p in planted:
        fs = next(v["fs"] for v in truth["volumes"] if v["id"] == p["volume"])
        o = (p["start"], p["sha256"]) in ours_all
        s = (p["start"], p["sha256"]) in tsk_all
        ptally[(fs, "planted")] += 1
        ptally[(fs, "ours")] += o
        ptally[(fs, "tsk")] += s
        prow.append((fs, p["path"], p["size"], "yes" if o else "no", "yes" if s else "no"))

    out = [f"Deleted file recovery: ForensicsRE run.py recover vs Sleuth Kit icat -r vs planted truth",
           f"recover work file: {Path(a.recover).name}; Sleuth Kit found list: {Path(a.tsk).name} "
           f"({load(a.tsk)['tool']['name']} {load(a.tsk)['tool']['version']}); truth: {Path(a.truth).name}",
           f"image SHA-256 (Sleuth Kit run): {load(a.tsk)['image_sha256']}", "",
           "Per file system (entries ForensicsRE tried = deleted file entries in its listings):"]
    for fs in sorted({k[0] for k in tally}):
        out.append(f"  {fs}: tried {tally[(fs, 'tried')]}, recovered {tally[(fs, 'recovered')]}, same SHA-256 as "
                   f"Sleuth Kit {tally[(fs, 'match tsk')]}, different {tally[(fs, 'differ tsk')]}, Sleuth Kit gives "
                   f"bytes where we refused {tally[(fs, 'tsk only')]}, no Sleuth Kit entry {tally[(fs, 'no tsk entry')]}")
    out.append("")
    out.append("Planted deleted files (truth): recovered with the planted SHA-256")
    for fs in sorted({k[0] for k in ptally}):
        out.append(f"  {fs}: planted {ptally[(fs, 'planted')]}, ForensicsRE {ptally[(fs, 'ours')]}, "
                   f"Sleuth Kit {ptally[(fs, 'tsk')]}")
    out.append("")
    out.append("File by file (ForensicsRE):")
    for fs, path, state, conf, size, sha, verdict, why in rows:
        out.append(f"  [{fs}] {path}: {state} ({conf}), {size if size is not None else '-'} bytes {sha}; "
                   f"vs Sleuth Kit: {verdict}" + (f"; why: {why}" if why else ""))
    out.append("")
    out.append("Planted, file by file (path, size, ForensicsRE has the planted SHA-256, Sleuth Kit has it):")
    for fs, path, size, o, s in prow:
        out.append(f"  [{fs}] {path} ({size} bytes): ForensicsRE {o}, Sleuth Kit {s}")
    Path(a.out).write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    if a.json:
        Path(a.json).write_text(json.dumps({"tally": {f"{k[0]}|{k[1]}": v for k, v in tally.items()},
                                            "planted": {f"{k[0]}|{k[1]}": v for k, v in ptally.items()}}, indent=1),
                                encoding="utf-8", newline="\n")
    print("\n".join(out[:4 + len({k[0] for k in tally}) + 3 + len({k[0] for k in ptally})]))


if __name__ == "__main__":
    main()
