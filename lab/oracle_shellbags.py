"""LAB ONLY: our shellbag reader against hivexml + libfwsi (JSON made in the Ubuntu VM by oracle_shellbags_vm.py).
  py -3.14 lab/oracle_shellbags.py out.json FOLDER-WITH-THE-HIVES"""
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.windows import regf, shellbags, shellitem  # noqa: E402

checks = wrong = 0
CATEGORY = shellitem.CATEGORIES
for file, theirs in json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")).items():
    s = shellbags.read(regf.Hive((Path(sys.argv[2]) / file).read_bytes()).root)
    ours, kinds, unread, here = {f["bag"]: f for f in s["folders"]}, Counter(), Counter(), 0
    names = json.loads((ROOT / "forensicsre/data/shell_names.json").read_text(encoding="utf-8"))["names"]
    def same(what, bag, a, b):
        global checks, wrong
        checks += 1
        if a != b:
            wrong += 1
            print("    different", what, bag, ascii(a)[:120], ascii(b)[:120])
    same("number of folders", "", len(ours), len(theirs))
    for bag, t in theirs.items():
        o = ours.get(bag) or {}
        last = o.get("path", "")
        same("key time", bag, o.get("key_written"), t["written"] and t["written"].replace("Z", "+00:00"))
        kind = t["class"]
        kinds[kind] += 1
        time = lambda x: x and x + "+00:00"
        if kind == "file_entry":
            name = t.get("long") or t.get("name")
            same("name", bag, last.endswith("\\" + name) or last == name, True)
            for f in ("modified", "created", "accessed"):
                same(f, bag, o.get(f), time(t.get(f)))
            if t.get("file"):
                same("file number", bag, (o["mft_entry"], o["mft_sequence"]), (t["file"] & 0xFFFFFFFFFFFF, t["file"] >> 48))
        elif kind == "volume" and t.get("name"):
            same("drive", bag, last, t["name"])
        elif kind == "network_location":
            same("network name", bag, last.endswith(t["location"]), True)
        elif kind in ("root_folder", "control_panel_item", "users_property_view", "volume") and (n := t.get("shell_folder_identifier") or t.get("identifier") or t.get("known_folder_identifier")):
            same("numbered folder", bag, last.endswith(names.get(n.lower(), "{" + n.lower() + "}")), True)
        elif kind == "control_panel_category":
            same("category", bag, last.endswith(CATEGORY[t["identifier"]]), True)
        else:
            unread[(kind, o.get("kind"))] += 1
    print(f"  {file}: {len(theirs)} folders; kinds {dict(kinds)}; name not given by libfwsi (its kind, ours): {dict(unread)}")
print(f"TOTAL {checks} checks, {wrong} different")
