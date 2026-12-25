"""LAB ONLY: our registry readers against RECmd and its plugins (Eric Zimmerman, MIT licence) on public test files.
  py -3.14 lab/oracle_registry.py RECmd.exe OUT-FOLDER HIVE [HIVE ...]     Amcache.hve or NTUSER.DAT files
Only the batch file lab/oracle_registry.reb is used; the tool is always given a file."""
import csv
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.windows import amcache, regf, traces  # noqa: E402

TOTAL = [0, 0]


def compare(name, ours, theirs):
    a, b = Counter(ours), Counter(theirs)
    fields = len(next(iter(b or a or [()])))
    wrong = (a - b) + (b - a)
    TOTAL[0] += fields * max(sum(a.values()), sum(b.values()))
    TOTAL[1] += sum(wrong.values())
    print(f"    {name}: ours {sum(a.values())}, tool {sum(b.values())}, rows that differ {sum(wrong.values())}")
    for row in list((a - b))[:5]:
        print("      only ours", ascii(row)[:300])
    for row in list((b - a))[:5]:
        print("      only tool", ascii(row)[:300])


def second(text):
    return (text or "")[:19].replace("T", " ")


def tables(tool, hive, out):
    folder = Path(tempfile.mkdtemp(dir=out))
    run = subprocess.run([tool, "-f", str(hive), "--bn", str(ROOT / "lab/oracle_registry.reb"), "--nl", "--recover", "false", "--csv", str(folder)],
                         capture_output=True, text=True, timeout=100)
    found = {}
    for p in folder.rglob("*.csv"):
        rows = list(csv.DictReader(p.open(encoding="utf-8-sig", newline="")))
        found["all" if "Batch" in p.name else p.name.split("_")[1]] = rows
    if not found:
        print("  the tool wrote nothing:", run.returncode, run.stdout[-300:])
    return found


def main():
    tool, out = str(Path(sys.argv[1]).resolve()), Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    for name in sys.argv[3:]:
        path = Path(name).resolve()
        root = regf.Hive(path.read_bytes()).root
        t = tables(tool, path, out)
        print(f"  {path.parent.name}/{path.name}")
        if amcache.looks_like(root):
            a, plain = amcache.read(root), lambda x: (x or "").strip()
            compare("files (path, time, SHA-1, maker, product, version)",
                    [(f["path"], second(f["noted"]), plain(f["sha1"]), plain(f["publisher"]), plain(f["product"]), plain(f["version"])) for f in a["files"]],
                    [(r["Path"], second(r["Timestamp"]), r["SHA1"], *(plain(r[k]) for k in ("Publisher", "ProductName", "Version"))) for r in t["InventoryApplicationFile"]])
            compare("programs (name, time, version, maker, source, folder)",
                    [(plain(p["name"]), second(p["noted"]), *(plain(p[k]) for k in ("version", "publisher", "source", "folder"))) for p in a["programs"]],
                    [(plain(r["Name"]), second(r["Timestamp"]), *(plain(r[k]) for k in ("Version", "Publisher", "Source", "RootDirPath"))) for r in t["InventoryApplication"]])
        elif traces.kind(root) == "NTUSER":
            u = traces.user(root)
            tail = lambda x: re.sub(r"^UEME_RUN\w+:", "", x).rsplit("\\", 1)[-1]
            starts = lambda r: int(r["RunCounter"]) - (5 if xp and int(r["RunCounter"]) > 5 else 0)       # the tool shows the raw counter of Windows XP; Plaso also takes off 5
            xp = any(r["ProgramName"].startswith("UEME_RUN") for r in t.get("UserAssist", []))
            span = lambda x: sum(int(n) * m for n, m in zip(re.findall(r"\d+", x or ""), (86400, 3600, 60, 1)))
            compare("programs started (last part of the name, starts, last start, seconds in front)",
                    [(tail(p["program"]), p["runs"], second(p["last"]), p.get("focus_seconds", 0)) for p in u["programs"]],
                    [(tail(r["ProgramName"].replace("Unmapped GUID: ", "")), starts(r), second(r["LastExecuted"]), span(r["FocusTime"])) for r in t.get("UserAssist", [])
                     if (int(r["RunCounter"]) or r["LastExecuted"]) and not re.match(r"UEME_CTL|UEME_UI|UEME_RUN\w+$", r["ProgramName"])])
            rows = list({(r["Extension"], r["ValueName"], r["MruPosition"]): r for r in t.get("RecentDocs", [])}.values())       # the tool lists sub-lists twice
            compare("recent names (place in the list, name)", list(enumerate(u["recent_files"])), [(int(r["MruPosition"]), r["TargetName"]) for r in rows if r["Extension"] == "RecentDocs"])
            kinds = {r["Extension"] for r in rows} - {"RecentDocs"}
            compare("newest name of each kind (kind, name, time, number of names)", [(k["type"], k["newest"], second(k["opened"]), k["names"]) for k in u["recent_by_type"]],
                    [(k, r["TargetName"], second(r["OpenedOn"]), sum(x["Extension"] == k for x in rows)) for k in kinds for r in rows if r["Extension"] == k and r["MruPosition"] == "0"])
            compare("Run box (place, text)", list(enumerate(u["run_box"])), [(int(r["MruPosition"]), r["Executable"]) for r in t.get("RunMRU", [])])
            compare("typed paths", [(x,) for x in u["typed_paths"]], [(r["ValueData"],) for r in t["all"] if r["Description"] == "TypedPaths" and r["ValueName"].startswith("url")])
    print(f"TOTAL {TOTAL[0]} checks, {TOTAL[1]} rows that differ")


main()
