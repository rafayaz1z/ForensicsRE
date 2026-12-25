"""LAB ONLY (vx-05, in the VM): the packages inside each snap against OpenSCAP with the same OVAL list.
   python3 lab/oracle_snap_parts.py LIST.xml.bz2 ...      For each snap a small folder with var/lib/dpkg/status is written and oscap looks at that folder."""
import bz2
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import installed, snapparts  # noqa: E402

rows, notes = snapparts.read("/")
work, equal, total = Path("snaporacle"), 0, 0
work.mkdir(exist_ok=True)
for path in sys.argv[1:]:
    listed = installed.read_list(path)
    plain = work / Path(path).name.removesuffix(".bz2")
    plain.write_bytes(bz2.open(path).read())
    for s in rows:
        if s["release"] != listed["release"] or not s["packages"]:
            continue
        root = work / s["name"]
        (root / "var/lib/dpkg/info").mkdir(parents=True, exist_ok=True)
        (root / "etc").mkdir(exist_ok=True)
        number = next(n for n, c in snapparts.RELEASES.items() if c == s["release"])
        (root / "etc/os-release").write_text(f'NAME="Ubuntu"\nID=ubuntu\nVERSION_ID="{number}"\nVERSION_CODENAME={s["release"]}\nUBUNTU_CODENAME={s["release"]}\n')
        (root / "etc/lsb-release").write_text(f"DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE={number}\nDISTRIB_CODENAME={s['release']}\n")
        (root / "var/lib/dpkg/status").write_text("".join(f"Package: {n}\nStatus: install ok installed\nArchitecture: amd64\nVersion: {v[0][0]}\nMaintainer: x\nDescription: x\n\n" for n, v in s["packages"].items()))
        ran = subprocess.run(["oscap", "oval", "eval", str(plain)], capture_output=True, text=True, env={**os.environ, "OSCAP_PROBE_ROOT": str(root.resolve())})
        theirs = {m for m, word in re.findall(r"^Definition (\S+): (\w+)", ran.stdout, re.M) if word == "true"}
        ids = {}
        text = plain.read_text(encoding="utf-8")
        for ident, title in re.findall(r'<definition[^>]* id="([^"]+)"[^>]*class="patch"[^>]*>.*?<title>([^<]+)</title>', text, re.S) or re.findall(r'<definition class="patch" id="([^"]+)"[^>]*>.*?<title>([^<]+)</title>', text, re.S):
            ids[ident] = title.split(" ")[0]
        names = {ids[t] for t in theirs if t in ids}
        single = {n: v[:1] for n, v in s["packages"].items()}
        ours = {e["id"] for e in installed.check(listed, single, s["release"])["open"] if e["fix"]}
        total, equal = total + 1, equal + (ours == names)
        print(s["name"], s["release"], len(s["packages"]), "packages; ours", len(ours), "oscap", len(names), "only ours", sorted(ours - names)[:5], "only oscap", sorted(names - ours)[:5], ran.stderr[:150].replace("\n", " "))
print(equal, "of", total, "snaps equal;", notes)
