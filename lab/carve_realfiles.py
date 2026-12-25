"""LAB ONLY (Ubuntu). Carving check with real files (session 2026-12-14b).

    python3 lab/carve_realfiles.py WORK_FOLDER

Picks real JPEG, PNG, GIF, PDF and ZIP-format files (read only, by content, up to PER_TYPE each, at most 4 MiB) from
/usr/share, writes them one after another into a lab raw image in WORK_FOLDER with random filler between them (zeros
or random bytes), and carves the image with forensicsre/engines/carve. The placement is the answer key: every placed
file should be found at its offset with its exact length and SHA-256. Writes only inside WORK_FOLDER; the source files
are only read; nothing found is opened or run.
"""
import hashlib
import os
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.carve import carve  # noqa: E402
from forensicsre.engines.disk import ImageReader  # noqa: E402

PER_TYPE = 30
MAX = 4 << 20
SIGS = {"jpeg": b"\xff\xd8\xff", "png": b"\x89PNG\r\n\x1a\n", "gif": b"GIF8", "pdf": b"%PDF-", "zip": b"PK\x03\x04"}


def pick():
    rnd = random.Random(1214)
    found = {k: [] for k in SIGS}
    for top in ("/usr/share",):
        for dirpath, _, names in os.walk(top):
            for n in names:
                p = os.path.join(dirpath, n)
                try:
                    if os.path.islink(p) or not os.path.isfile(p) or not 64 <= os.path.getsize(p) <= MAX:
                        continue
                    with open(p, "rb") as f:
                        head = f.read(8)
                except OSError:
                    continue
                for k, s in SIGS.items():
                    if head.startswith(s) and len(found[k]) < 400:
                        found[k].append(p)
    return {k: sorted(rnd.sample(v, min(PER_TYPE, len(v)))) for k, v in found.items()}


def main():
    work = Path(sys.argv[1]).resolve()
    work.mkdir(parents=True, exist_ok=True)
    rnd = random.Random(14)
    chosen = pick()
    items = [(k, p) for k, ps in chosen.items() for p in ps]
    rnd.shuffle(items)
    img = work / "carve-real.img"
    placed = []
    with open(img, "wb") as out:
        for kind, p in items:
            gap = rnd.choice([0, 512, 4096, 12345])
            out.write(bytes(gap) if rnd.random() < 0.5 else rnd.randbytes(gap))
            data = Path(p).read_bytes()
            placed.append({"type": kind, "path": p, "offset": out.tell(), "length": len(data),
                           "sha256": hashlib.sha256(data).hexdigest()})
            out.write(data)
        out.write(bytes(4096))
    with ImageReader(img, read_budget=1 << 31, seconds=600) as r:
        res = carve(r, [("the whole image", 0, r.size)])
    got = {f["offset"]: f for f in res["files"]}
    lines = [f"Carving check with real files (lab/carve_realfiles.py), image {img.name}, {img.stat().st_size} bytes, "
             f"{len(placed)} files placed: " + ", ".join(f"{k} {len(v)}" for k, v in chosen.items())]
    exact = 0
    by_type = {}
    for pl in placed:
        f = got.get(pl["offset"])
        ok = f is not None and f["length"] == pl["length"] and f["sha256"] == pl["sha256"]
        exact += ok
        t = by_type.setdefault(pl["type"], {"placed": 0, "exact": 0, "confidence": {}})
        t["placed"] += 1
        t["exact"] += ok
        if f is not None:
            t["confidence"][f["confidence"]] = t["confidence"].get(f["confidence"], 0) + 1
        if not ok:
            why = "not carved" if f is None else f"carved as {f['type']}, length {f['length']} (placed {pl['length']})"
            skip = next((s["reason"] for s in res["skipped"] if s["offset"] == pl["offset"]), "")
            lines.append(f"  NOT EXACT {pl['type']} {pl['path']} at {pl['offset']}: {why}" +
                         (f"; reason: {skip}" if skip else ""))
    extra = [f for f in res["files"] if f["offset"] not in {p["offset"] for p in placed}]
    for k, t in sorted(by_type.items()):
        lines.append(f"  {k}: {t['exact']}/{t['placed']} exact; confidence of what was carved {t['confidence']}")
    lines.append(f"  carved at an offset where no file was placed: {len(extra)}; nested start markers: "
                 f"{res['nested']}; incomplete steps: {res['incomplete_steps']}")
    lines.append(f"RESULT: {exact}/{len(placed)} placed files carved exactly (offset, length and SHA-256)")
    text = "\n".join(lines) + "\n"
    print(text)
    (work / "carve-real.txt").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
