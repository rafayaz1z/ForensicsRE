"""LAB ONLY (G3, re-21, Windows): our catalog reader against Windows' own answers. Reads only.
    py -3.14 lab/oracle_catalogs.py ANSWERS.csv      (made by: Get-ChildItem C:\\Windows\\System32\\*.exe | Get-AuthenticodeSignature | Select Path,Status,SignatureType | Export-Csv)"""
import csv
import glob
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import catalog  # noqa: E402


def one(path):
    r = catalog.read(Path(path).read_bytes())
    return path, r["ok"], r["error"], r["hashes"], r["members"], r["without_hash"], catalog.state(r) if r["ok"] else None


if __name__ == "__main__":
    start, index, states, errors = time.monotonic(), {}, Counter(), Counter()
    files = glob.glob(r"C:\Windows\System32\CatRoot\*\*.cat")
    with ProcessPoolExecutor(6) as ex:
        members = 0
        for path, ok, error, hashes, n, without, how in ex.map(one, files, chunksize=40):
            states[how] += 1
            errors[error] += not ok
            members += n
            for h in hashes:
                index[h] = path
    print(f"{len(files)} catalogs, {members} entries, {len(index)} hashes, {time.monotonic() - start:.0f} s; {dict(states)}; errors {dict(errors)}")
    answers = Counter()
    for row in csv.DictReader(open(sys.argv[1], encoding="utf-8-sig")):
        try:
            data = Path(row["Path"]).read_bytes()
            ours = any(h in index for h in catalog.file_hashes(data).values())
        except Exception as exc:
            answers["not read " + type(exc).__name__] += 1
            continue
        key = (row["SignatureType"], row["Status"], "in a catalog" if ours else "not found")
        answers[key] += 1
        if row["SignatureType"] == "Catalog" and not ours and answers[key] < 4:
            print("  not found by us:", row["Path"], len(data) % 8)
    for k, n in answers.most_common():
        print(n, k)
