"""LAB ONLY (va-09): Debian's list next to NVD, product by product, and the OSV ranges against the version lists in OSV itself.
    py -3.14 lab/oracle_second_lists.py INDEX"""
import json
import sys
import time
from collections import Counter
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import cvedata, secondlists  # noqa: E402

PROGRAMS = [("openbsd", "openssh", "9.6", "p1"), ("openbsd", "openssh", "10.2", "p1"), ("f5", "nginx", "1.24.0", ""), ("f5", "nginx", "1.28.3", ""), ("lighttpd", "lighttpd", "1.4.60", ""),
            ("apache", "http_server", "2.4.58", ""), ("thekelleys", "dnsmasq", "2.90", ""), ("isc", "bind", "9.18.28", ""), ("exim", "exim", "4.97", ""), ("vsftpd_project", "vsftpd", "3.0.3", ""),
            ("dropbear_ssh_project", "dropbear_ssh", "2022.83", ""), ("nlnetlabs", "unbound", "1.19.0", ""), ("proftpd", "proftpd", "1.3.8", ""), ("openprinting", "cups", "2.4.7", "")]
with closing(cvedata.Index(sys.argv[1])) as x:
    print("product: ids in both lists, only NVD, only Debian")
    for vendor, product, version, update in PROGRAMS:
        hits = [h["id"] for h in x.match(vendor, product, version, update)["hits"]]
        second = secondlists.debian(x.db, vendor, product, version + update)
        r = secondlists.against(hits, second) if second else None
        known = {c for (c,) in x.db.execute("select cve from deb where source=?", (second["source"],))} if second else set()
        gone = sum(c in known for c in r["only_nvd"]) if r else 0
        print(f"{product} {version}{update}: " + (f"{len(r['both'])}, {len(r['only_nvd'])} (of them {gone} in Debian's list with another answer), {len(r['only_debian'])}" if r else "not in Debian's list"))
    t, c, shown = time.monotonic(), Counter(), []
    for row in x.db.execute("select * from osv"):
        ranges, versions = json.loads(row["ranges"]), json.loads(row["versions"])
        if ranges and time.monotonic() - t < 50:
            for v in versions:
                got = [secondlists.in_events(v, e) for e in ranges]
                what = "inside" if any(got) else "unreadable version" if None in got else "OUTSIDE"
                c[what] += 1
                if what == "OUTSIDE" and len(shown) < 8:
                    shown.append((row["id"], row["name"], v, row["ranges"][:150]))
    print("OSV, versions listed by name against our reading of the ranges:", dict(c))
    print(*shown, sep="\n")
