"""LAB ONLY (vx-04, in the VM): in which line each PostgreSQL release refuses an unknown protocol version. The server names that line in its answer.
   python3 make_postgres_lines.py TAGS.txt OUT.json     TAGS.txt: one tag of github.com/postgres/postgres per line; the sources are read, only numbers are kept."""
import hashlib
import json
import re
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

PLACES = ("src/backend/postmaster/postmaster.c", "src/backend/tcop/backend_startup.c")


def one(tag):
    numbers = [int(n) for n in re.findall(r"\d+", tag)]
    if numbers[0] < 7 or numbers[0] == 7 and numbers[1:2] < [4]:
        return None
    version = ".".join(map(str, numbers))
    for place in PLACES[::-1] if numbers[0] >= 17 else PLACES[:1]:
        try:
            data = urllib.request.urlopen(urllib.request.Request(f"https://raw.githubusercontent.com/postgres/postgres/{tag}/{place}", headers={"User-Agent": "lab"}), timeout=60).read()
        except urllib.error.HTTPError as exc:
            print(tag, place, exc)
            continue
        lines = data.decode("latin-1").splitlines()
        at = next((i for i, line in enumerate(lines) if "unsupported frontend protocol" in line), None)
        if at is None:
            continue
        first = next(i for i in range(at, at - 8, -1) if "ereport(" in lines[i])
        last = next(i for i in range(at, at + 8) if lines[i].rstrip().endswith(";"))
        return version, place.rsplit("/", 1)[1], first + 1, last + 1, hashlib.sha256(data).hexdigest()
    print(tag, "not found")
    return None


with ThreadPoolExecutor(8) as pool:
    rows = [r for r in pool.map(one, open(sys.argv[1]).read().split()) if r]
digest = hashlib.sha256("".join(sorted(r[4] for r in rows)).encode()).hexdigest()
json.dump([list(r[:4]) for r in rows], open(sys.argv[2], "w"))
print(len(rows), "releases, hash over the hashes of all files", digest)
