"""LAB ONLY (va-03): our offline match against the vulners lists in Nmap files, for the same CPE names.
    py -3.14 lab/oracle_cve_match.py INDEX.sqlite SCAN.xml ..."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import cvedata, nmap  # noqa: E402

index = cvedata.Index(sys.argv[1])
for name in sys.argv[2:]:
    scan = nmap.read(Path(name).read_bytes())
    for host in scan.hosts:
        for p in host.ports:
            theirs = {e.id: e.score for e in p.cves}
            for text in p.cpes:
                c = cvedata.cpe(text)
                if not c or text.startswith("cpe:/o"):
                    continue
                ours = {h["id"]: h for h in index.match(*c)["hits"]}
                plain = {k for k, h in ours.items() if not h["only"]}
                print(f"{Path(name).name} port {p.number} {c}: ours {len(ours)} ({len(plain)} without a condition), vulners {len(theirs)}, both {len(ours.keys() & theirs.keys())}")
                print("   only ours   :", sorted(ours.keys() - theirs.keys())[:30])
                for i in sorted(theirs.keys() - ours.keys())[:40]:
                    row = index.db.execute("select listed, status, text from cve where id=?", (i,)).fetchone()
                    rules = [tuple(r)[3:9] for r in index.db.execute("select * from product where cve=? and product=?", (i, c[1]))][:4]
                    print("   only vulners:", i, dict(row)["listed"] if row else "not in NVD files", row and row["status"], rules, (row["text"][:110] if row else ""))
