"""LAB ONLY: the Windows rows of our timeline CSV against the tables of Eric Zimmerman's tools (MIT licence) for the same public files.
  py -3.14 lab/oracle_timeline_windows.py TIMELINE.csv TOOL-FOLDER OUT-FOLDER NTUSER AMCACHE SYSTEM JUMPLIST     logs next to a file are used by the tools too"""
import csv
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
tools, out = Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve()
ours = list(csv.DictReader(open(sys.argv[1], encoding="utf-8", newline="")))
files = [Path(a).resolve() for a in sys.argv[4:8]]
bad = total = 0


def run(tool, *args):
    folder = Path(tempfile.mkdtemp(dir=out))
    p = subprocess.run([str(tools / tool), *map(str, args), "--csv", str(folder)], capture_output=True, text=True, timeout=100)
    made = {}
    for c in folder.rglob("*.csv"):
        made[c.name] = list(csv.DictReader(c.open(encoding="utf-8-sig", newline="")))
    return made or print(tool, "wrote nothing:", p.stdout[-300:]) or {}


def table(made, word):
    return next((v for k, v in made.items() if word in k), [])


def compare(name, source, events, evidence, theirs):
    global bad, total
    a = Counter(r["time"][:19] for r in ours if r["source"] == source and r["event"] in events and r["evidence"] == evidence)
    b = Counter(t[:19].replace("T", " ") for t in theirs if t)
    wrong = sum(((a - b) + (b - a)).values())
    bad, total = bad + wrong, total + max(sum(a.values()), sum(b.values()))
    print(f"  {name}: ours {sum(a.values())}, tool {sum(b.values())}, different {wrong}", list((a - b))[:3], list((b - a))[:3])


reb = ROOT / "lab/oracle_registry.reb"
recmd = "fx-RECmd/RECmd/RECmd.exe"
with ThreadPoolExecutor(4) as pool:
    user = pool.submit(run, recmd, "-f", files[0], "--bn", reb, "--recover", "false")
    am = pool.submit(run, recmd, "-f", files[1], "--bn", reb, "--recover", "false")
    shim = pool.submit(run, "fx-AppCompatCacheParser/AppCompatCacheParser.exe", "-f", files[2])
    jump = pool.submit(run, "fx-JLECmd/JLECmd.exe", "-f", files[3])
compare("UserAssist, last run", "UserAssist", {"last run"}, "E001", [r["LastExecuted"] for r in table(user.result(), "UserAssist") if not r["ProgramName"].startswith("UEME_")])
compare("AmCache files, first noted", "AmCache", {"first noted"}, "E002", [r["Timestamp"] for r in table(am.result(), "InventoryApplicationFile_")])
compare("AmCache programs", "AmCache", {"installed program noted"}, "E002", [r["Timestamp"] for r in table(am.result(), "InventoryApplication_")])
compare("ShimCache, file last modified", "ShimCache", {"file last modified"}, "E003", [r["LastModifiedTimeUTC"] for r in table(shim.result(), "")])
rows = table(jump.result(), "Automatic")
compare("jump list, last opened", "jump list", {"last opened"}, "E005", [r["LastModified"] for r in rows])
for field in ("Created", "Modified", "Accessed"):
    compare(f"jump list, target {field.lower()}", "jump list", {f"target {field.lower()}"}, "E005", [r[f"Target{field}"] for r in rows])
print(f"TOTAL {total} times, {bad} different")
