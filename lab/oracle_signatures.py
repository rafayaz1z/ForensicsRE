"""LAB ONLY (re-36).   python3 lab/oracle_signatures.py apk FILE...       each app and two changed copies against apksigner (in the VM)
   py -3.14 lab/oracle_signatures.py pe MAX FOLDER...                      Windows programs with several signatures, every one compared (no second tool)
   py -3.14 lab/oracle_signatures.py cat FOLDER                            catalogs with page hashes"""
import os
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import apksig, authenticode, catalog, pe  # noqa: E402

if sys.argv[1] == "apk":
    same = total = 0
    for path in map(Path, sys.argv[2:]):
        good = path.read_bytes()
        for label, at in (("as it is", None), ("changed content", good.rfind(b"PK\1\2") // 2), ("changed name", 80), ("changed index", good.rfind(b"PK\1\2") + 12)):
            data = bytearray(good)
            if at:
                data[at] ^= 1
            copy = Path("/tmp") / f"re36-{path.name}"
            copy.write_bytes(data)
            # level 24 and more reads v2 and v3; v1 is asked for alone with level 21 to 23
            out = subprocess.run(["apksigner", "verify", "--verbose", "--print-certs", "--min-sdk-version", "28", str(copy)], capture_output=True, text=True).stdout
            old = subprocess.run(["apksigner", "verify", "--verbose", "--min-sdk-version", "21", "--max-sdk-version", "23", str(copy)], capture_output=True, text=True).stdout
            mid = subprocess.run(["apksigner", "verify", "--verbose", "--min-sdk-version", "24", "--max-sdk-version", "27", str(copy)], capture_output=True, text=True).stdout
            theirs = {s: f"Verified using {s} scheme" in o and re.search(rf"{s} scheme [^:]*: true", o) is not None for s, o in (("v1", old), ("v2", mid), ("v3", out))}
            res = apksig.read(bytes(data))
            ours = {s: False for s in theirs}
            for r in res["signers"]:
                ours[r["scheme"]] = r["key_fits"] and all(x["fits"] for x in r["content"] + r["signature"])
            total += 1
            same += ours == theirs
            if ours != theirs or not at:
                print(path.name, label, "equal" if ours == theirs else "DIFFERENT", "ours", ours, "apksigner", theirs)
            finger = re.search(r"certificate SHA-256 digest: (\w+)", out)
            if not at and finger and finger[1] not in {r["certificate"]["thumbprint_sha256"] for r in res["signers"]}:
                print("  OTHER CERTIFICATE")
    print(f"{same} of {total} answers equal")
elif sys.argv[1] == "pe":
    count, start, states = 0, time.monotonic(), Counter()
    for folder in sys.argv[3:]:
        for base, _, names in os.walk(folder):
            for name in names:
                path = os.path.join(base, name)
                if count >= int(sys.argv[2]) or time.monotonic() - start > 60 or not name.lower().endswith((".exe", ".dll", ".sys")) or os.path.getsize(path) > 8 << 20:
                    continue
                data = Path(path).read_bytes()
                res = authenticode.check(data, pe.parse(data))
                if res and res.get("more"):
                    count += 1
                    states.update(f"{m['algorithm']} {m['status']}" + ("" if not m["pages"] else " pages fit" if m["pages"].get("equal") == m["pages"].get("pages") else " pages " + str(m["pages"])[:80]) for m in res["more"])
                    if any(m["status"] != "match" for m in res["more"]):
                        print(name, res["more"][0]["reason"], res["status"])
    print(count, "programs with more than one signature; further ones:", dict(states))
else:
    start, found = time.monotonic(), 0
    for path in Path(sys.argv[2]).rglob("*.cat"):
        if time.monotonic() - start > 60:
            break
        data = path.read_bytes()
        if authenticode.PAGE_CLASS in data:
            res = catalog.read(data)
            found += 1
            print(path.name, "members", res["members"], "with page hashes", len(res["pages"]), "unreadable", res["page_notes"])
            if found > 5:
                break
    print("catalogs with page hashes:", found)
