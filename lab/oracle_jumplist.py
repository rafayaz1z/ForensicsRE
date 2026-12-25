"""LAB ONLY: our jump list reader against JLECmd (Eric Zimmerman, MIT licence) on public test files.
  py -3.14 lab/oracle_jumplist.py JLECmd.exe FOLDER OUT-FOLDER      every *Destinations-ms below FOLDER
JLECmd adds its own translation to some paths ("knownfolder:{...} ==> Downloads"); only the stored part before " ==> " is compared."""
import csv
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.windows import jumplist  # noqa: E402
from forensicsre.engines.windows.regf import NotReadable  # noqa: E402

DRIVES = {"Fixed": "fixed", "Removable": "removable", "Network": "network", "CD-ROM": "CD or DVD"}


def when(text):
    return text[:19].replace(" ", "T") + "+00:00" if text and not text.startswith(("0001", "1601")) else None


def main():
    tool, folder, out = str(Path(sys.argv[1]).resolve()), Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    before = set(out.glob("*.csv"))
    run = subprocess.run([tool, "-d", str(folder), "--csv", str(out), "-q"], capture_output=True, text=True, timeout=100)
    print("JLECmd exit", run.returncode)
    theirs = {}
    for path in sorted(set(out.glob("*.csv")) - before):
        for row in csv.DictReader(path.open(encoding="utf-8-sig", newline="")):
            theirs.setdefault(row["SourceFile"].lower(), []).append(row)
    checks = different = 0
    for path in sorted(folder.rglob("*Destinations-ms")):
        if not path.is_file():
            continue
        try:
            ours = jumplist.read(path.read_bytes(), path.name)
        except NotReadable as exc:
            print(f"  {path.name}: refused by us: {exc}; rows of the tool: {len(theirs.get(str(path).lower(), []))}")
            continue
        rows = theirs.get(str(path).lower(), [])
        pairs = [("entries", len(ours["entries"]), len(rows))]
        auto = ours["kind"] == "automatic"
        by_number = {e["number"]: e for e in ours["entries"]}
        for i, r in enumerate(rows):
            e = by_number.get(int(r["EntryNumber"])) if auto else ours["entries"][i] if i < len(ours["entries"]) else None
            if e is None:
                pairs.append(("entry present", None, r.get("EntryNumber", i)))
                continue
            k = e["link"] or {}
            if auto:
                pairs += [("path", e["path"], r["Path"].split(" ==> ")[0]), ("time", e["time"], when(r["LastModified"])), ("computer", e["host"] or "", r["Hostname"]),
                          ("pinned", e["pinned"], r["PinStatus"] == "True")]
                if ours["version"] > 1:
                    pairs.append(("counter", e["count"], int(r["InteractionCount"])))
            drive = next((v for t, v in DRIVES.items() if r["DriveType"].startswith(t)), None)
            pairs += [("program number", ours["app_id"], r["AppId"].lower()), ("target created", k.get("created"), when(r["TargetCreated"])),
                      ("target modified", k.get("modified"), when(r["TargetModified"])), ("target accessed", k.get("accessed"), when(r["TargetAccessed"])),
                      ("size", k.get("size"), int(r["FileSize"] or 0)), ("drive", k.get("drive_type"), drive),
                      ("serial", (k.get("serial") or "").replace("-", ""), r["VolumeSerialNumber"].rjust(8, "0") if r["VolumeSerialNumber"] else ""),
                      ("label", k.get("label") or "", r["VolumeLabel"]), ("arguments", k.get("arguments") or "", r["Arguments"]),
                      ("machine", k.get("machine") or "", r["MachineID"])]
            if r["LocalPath"]:
                pairs.append(("local path", k.get("target"), r["LocalPath"]))
        known = {r["AppIdDescription"] for r in rows} - {"Unknown AppId"}
        if known:
            pairs.append(("program name in the list", known.pop() in (ours["app_name"] or ""), True))
        wrong = [p for p in pairs if p[1] != p[2]]
        checks, different = checks + len(pairs), different + len(wrong)
        print(f"  {path.parent.name}/{path.name}: {len(rows)} rows, {len(pairs)} checks, {len(wrong)} different; notes {len(ours['notes'])}")
        for p in wrong[:12]:
            print("    DIFFERENT", *map(repr, p))
    print(f"TOTAL {checks} checks, {different} different")


main()
