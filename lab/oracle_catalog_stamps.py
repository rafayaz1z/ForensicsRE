"""LAB ONLY (reva-final-04, G3, Windows): time stamp and root of security catalogs against signtool (Windows SDK). Reads only.
    py -3.14 lab/oracle_catalog_stamps.py SIGNTOOL STEP      (every STEP-th catalog of CatRoot)"""
import glob
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import catalog, stamps  # noqa: E402

store, count = stamps.from_this_computer(), Counter()
for path in sorted(glob.glob(r"C:\Windows\System32\CatRoot\*\*.cat"))[::int(sys.argv[2])]:
    out = subprocess.run([sys.argv[1], "verify", "/pa", "/v", "/debug", path], capture_output=True, text=True, errors="replace").stdout
    r = catalog.read(Path(path).read_bytes(), store)
    stamp = r["chain"].get("timestamp") or {}
    when = re.search(r"The signature is timestamped: (.+)", out)
    theirs = datetime.strptime(when[1].strip(), "%a %b %d %H:%M:%S %Y").astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if when else None
    count["catalogs"] += 1
    count["signtool verifies"] += "Successfully verified" in out
    count["both say it verifies, root trusted, stamp fits"] += "Successfully verified" in out and bool(r["chain"].get("root")) and bool(stamp.get("ok")) and "verifies" in catalog.state(r)
    count["same time"] += theirs == stamp.get("time")
    if theirs != stamp.get("time"):
        print(path, theirs, stamp.get("time"))
    names = re.findall(r"Issued to: (.+)", out)
    count["same signer"] += bool(names) and any(r["chain"]["signer"]["subject"].startswith(n.strip()) for n in names)
print(dict(count))
