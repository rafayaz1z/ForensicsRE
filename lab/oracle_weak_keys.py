"""LAB ONLY (vx-15): our weak-key check against Debian's own blacklist files (the data ssh-vulnkey used) and against the public
set of weak keys made again from the broken generator (github.com/g0tmi1k/debian-ssh, common_keys; file names are the MD5 fingerprints).
    python3 lab/oracle_weak_keys.py BLACKLIST-FOLDER KEYS-FOLDER [GOOD-KEYS-FOLDER]"""
import hashlib
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import weakkeys  # noqa: E402

black = {p.name.split(".", 1)[1]: set(l for l in p.read_text().split() if re.fullmatch(r"[0-9a-f]{20}", l)) for p in Path(sys.argv[1]).glob("blacklist.*")}


def vulnkey(blob):
    """What ssh-vulnkey did: the last 20 hex digits of the MD5 fingerprint in blacklist.TYPE-BITS."""
    g = weakkeys.group(blob)
    return None if g not in black else hashlib.md5(blob).hexdigest()[-20:] in black[g]


for folder in sys.argv[2:]:
    counts, names_ok, n = {}, 0, 0
    for path in sorted(Path(folder).rglob("*.pub")):
        for blob, _ in weakkeys.keys_in_text(path.read_text()):
            n += 1
            ours = weakkeys.judge(blob)
            names_ok += path.name.split("-")[0] == ours["md5"]
            key = (ours["state"], vulnkey(blob))
            counts[key] = counts.get(key, 0) + 1
    print(f"{folder}: {n} keys; file name = our MD5 fingerprint for {names_ok}")
    for (state, theirs), c in sorted(counts.items(), key=str):
        print(f"  ours {state!r:18} blacklist {theirs!r:6}: {c}")
