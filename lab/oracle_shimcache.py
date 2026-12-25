"""LAB ONLY: our ShimCache reader against AppCompatCacheParser (Eric Zimmerman, MIT licence) on public test files.
  py -3.14 lab/oracle_shimcache.py AppCompatCacheParser.exe OUT-FOLDER FILE [FILE ...]
A .bin file (only the value) is put into a small hive first (tests/hive_builder.py). The tool is always given a file with -f:
without it, it would read the registry of this PC."""
import csv
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from hive_builder import build_hive  # noqa: E402
from forensicsre.engines.windows import regf, shimcache  # noqa: E402


def wrap(value):
    def key(values=(), **keys):
        return {"values": list(values), "keys": keys}
    return build_hive(key(Select=key([(n, 4, struct.pack("<I", 1)) for n in ("Current", "Default", "LastKnownGood")]), ControlSet001=key(Control=key(**{
        "Session Manager": key(AppCompatCache=key([("AppCompatCache", 3, value)]))}))))


def main():
    tool, out = str(Path(sys.argv[1]).resolve()), Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    checks = different = 0
    for n, name in enumerate(sys.argv[3:]):
        path = Path(name).resolve()
        if path.suffix == ".bin":
            wrapped = out / f"{path.stem}.hive"
            wrapped.write_bytes(wrap(path.read_bytes()))
            path = wrapped
        ours = shimcache.from_system(regf.Hive(path.read_bytes()).root)
        table = out / f"{n}-{path.stem}.csv"
        run = subprocess.run([tool, "-f", str(path), "--nl", "-c", str(int(ours["control_set"][-3:])), "--csv", str(out), "--csvf", table.name], capture_output=True, text=True, timeout=60)
        if not table.exists():
            print(f"  {path.name}: the tool wrote no table (exit {run.returncode}): {run.stdout.strip().splitlines()[-3:]}; ours: {ours['problem'] or len(ours['entries'])}")
            continue
        rows = list(csv.DictReader(table.open(encoding="utf-8-sig", newline="")))
        if ours["problem"]:
            print(f"  {path.name}: refused by us ({ours['problem']}); the tool has {len(rows)} rows; not counted")
            continue
        a = [(" ".join(e["path"].split()), (e["file_modified"] or "")[:19].replace("T", " ")) for e in ours["entries"]]
        b = [(" ".join(r["Path"].split()), "" if r["LastModifiedTimeUTC"].startswith("1601") else r["LastModifiedTimeUTC"]) for r in rows]
        wrong = [(x, y) for x, y in zip(a, b) if x != y]
        checks, different = checks + 1 + 2 * max(len(a), len(b)), different + (len(a) != len(b)) + len(wrong) + abs(len(a) - len(b))
        print(f"  {path.name}: {ours['layout']}, ours {len(a)}, tool {len(b)}, different {len(wrong)}, notes {ours['notes']}")
        for w in wrong[:6]:
            print("    DIFFERENT", *map(repr, w))
    print(f"TOTAL {checks} checks (number of entries, path, date), {different} different")


main()
