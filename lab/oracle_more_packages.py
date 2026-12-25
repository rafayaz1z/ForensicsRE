"""LAB ONLY (va-11). In the VM:  python3 lab/oracle_more_packages.py lists RPMROOT      our lists against snap list, pip list, rpm -qa
On the PC:  py -3.14 lab/oracle_more_packages.py debian INDEX STATUS FIXED.txt CODENAME      Debian entries against debsecan --only-fixed"""
import json
import re
import subprocess
import sys
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.scan import cvedata, morepackages, secondlists  # noqa: E402


def out(*a):
    return subprocess.run(a, capture_output=True, text=True, check=True).stdout


def show(what, ours, theirs):
    print(f"{what}: ours {len(ours)}, theirs {len(theirs)}, equal {len(ours & theirs)}; only ours {sorted(ours - theirs)[:12]}; only theirs {sorted(theirs - ours)[:12]}")


if sys.argv[1] == "lists":
    rows, notes = morepackages.snaps("/")
    show("snap list", {(r["name"], r["version"], r["revision"]) for r in rows}, {tuple(l.split()[:3]) for l in out("snap", "list", "--unicode=never").splitlines()[1:]})
    rows, more = morepackages.python("/")
    show("pip list", {(secondlists.normal(r["name"]), r["version"]) for r in rows if r["where"].startswith("/usr/")},
         {(secondlists.normal(r["name"]), r["version"]) for r in json.loads(out("/usr/bin/python3", "-m", "pip", "list", "--format", "json"))})
    print("python in other places:", len([r for r in rows if not r["where"].startswith("/usr/")]), "notes", more)
    rows, more = morepackages.rpm(sys.argv[2])
    show("rpm -qa", {(r["name"], r.get("epoch", "0"), r["version"], r["release"], r["arch"]) for r in rows},
         {tuple(l.split()) for l in out("rpm", "--root", str(Path(sys.argv[2]).resolve()), "--dbpath", "/var/lib/rpm", "-qa", "--qf", "%{NAME} %{EPOCHNUM} %{VERSION} %{RELEASE} %{ARCH}\n").splitlines()})
    print("rpm notes", more)
else:
    _, _, index, status, fixed, codename = sys.argv
    with closing(cvedata.Index(index)) as x:
        got = morepackages.debian(x.db, Path(status).read_text(encoding="utf-8"), codename)
    ours = {(r[2], p) for r in got["repaired"] for p in r[5]}
    theirs = {tuple(l.split()[:2]) for l in Path(fixed).read_text().splitlines() if l.strip()}
    show("debsecan --only-fixed", ours, theirs)
    print("entries compared", got["checked"], "without repair", len(got["open"]))
