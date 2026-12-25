"""LAB ONLY (vx-04): our version comparison against Debian's own (dpkg --compare-versions) for the limits that NVD names for a few programs.
   on Windows: py -3.14 lab/oracle_version_order.py dump INDEX PAIRS.json       in the VM: python3 oracle_version_order.py check PAIRS.json"""
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ASKED = [("samba", "samba", "3.0.20"), ("postgresql", "postgresql", "8.3.0"), ("postgresql", "postgresql", "8.3.7"), ("php", "php", "5.2.4"), ("proftpd", "proftpd", "1.3.1"), ("ruby-lang", "ruby", "1.8"),
         ("oracle", "mysql", "5.0.51"), ("mysql", "mysql", "5.0.51"), ("apache", "tomcat", "5.5"), ("isc", "bind", "9.4.2")]
if sys.argv[1] == "dump":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from forensicsre.engines.scan import cvedata
    index, rows = cvedata.Index(sys.argv[2]), set()
    for vendor, product, version in ASKED:
        for r in index.db.execute("select version, si, se, ei, ee from product where vendor=? and product=?", (vendor, product)):
            rows |= {(product, version, limit, cvedata.compare(version, limit)) for limit in r if limit and limit not in ("*", "-")}
    json.dump(sorted(rows), open(sys.argv[3], "w"))
    print(len(rows), "pairs")
else:
    rows = json.load(open(sys.argv[2]))

    def dpkg(row):
        _, a, b, ours = row
        for word, value in (("lt", -1), ("gt", 1)):
            if subprocess.run(["dpkg", "--compare-versions", a, word, b], capture_output=True).returncode == 0:
                return value, row
        return 0, row
    with ThreadPoolExecutor(8) as pool:
        bad = [(theirs, *row) for theirs, row in pool.map(dpkg, rows) if theirs != row[3]]
    print(len(rows), "pairs,", len(rows) - len(bad), "equal; different:", bad[:30])
