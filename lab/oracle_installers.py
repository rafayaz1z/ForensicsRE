"""LAB ONLY (re-27, in the VM): NSIS against 7z, cabinets against cabextract, MSI against msiinfo, Inno Setup paths against innoextract.   python3 lab/oracle_installers.py FILE..."""
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import cabinet, installers, packages, pe  # noqa: E402
from forensicsre.engines.document import ole  # noqa: E402


def out(*cmd):
    return subprocess.run(cmd, capture_output=True).stdout


total = Counter()


def cabinets(label, data):
    path = Path("/tmp") / f"re27-{label}.cab"
    path.write_bytes(data)
    res, good, other = cabinet.read(data), 0, Counter()
    for e, blob, why in cabinet.members(data, res, 1 << 28):
        if blob is None:
            other[why] += 1
        elif out("cabextract", "-q", "-p", "-F", e["name"].replace("[", "\\["), str(path)) == blob:
            good += 1
        else:
            other["different"] += 1
    total.update({"cabinet files equal": good, "cabinet files different": other["different"]})
    print(f"  {label}: {len(res['entries'])} files, equal {good}, {dict(other) or 'no others'}")


for path in map(Path, sys.argv[1:]):
    data = path.read_bytes()
    print(path.name)
    if path.suffix == ".cab":
        cabinets(path.stem, data)
    elif path.suffix == ".msi":
        book = installers.msi(ole.Ole(data))
        rows = [r.split("\t") for r in out("msiinfo", "export", str(path), "File").decode().splitlines()[3:]]
        same = sorted((r[0], int(r[3])) for r in rows) == sorted((f["key"], f["size"]) for f in book["files"])
        total.update({"MSI file tables equal": same, "MSI file tables different": not same})
        print("  file table equal:", same, len(rows), "custom actions:", len(book["actions"]))
        for name, blob in book["members"]:
            if blob[:4] == b"MSCF":
                cabinets(f"{path.stem}-{name}", blob)
    else:
        res = packages.read(data, pe.parse(data))
        if res["kind"] == "NSIS":
            good = [out("7z", "e", "-so", "-bd", str(path), name.replace("$INSTDIR/", "")) == blob for name, blob in res["members"]]
            total.update({"NSIS files equal": sum(good), "NSIS files different": len(good) - sum(good)})
            print(f"  {res['about']}: equal {sum(good)} of {len(good)}", res["notes"])
        elif res["kind"] == "WiX bundle":
            for name, blob in res["members"]:
                cabinets(name.replace(" ", "-"), blob)
        else:
            text = out("innoextract", "-l", "-s", str(path)).decode()
            want = {w.strip().lower() for w in text.splitlines() if w.strip()}
            have = {e["name"].replace("{", "").replace("}", "").replace("\\", "/").lower() for e in res["entries"]}
            print(f"  {res['about']}: paths {len(have)}; innoextract lists {len(want)}, of them found {len(want & have)}; missing {sorted(want - have)[:6]}")
            total.update({"Inno paths found": len(want & have), "Inno paths missing": len(want - have)})
print(dict(total))
