"""Lab only: make forensicsre/data/shell_names.json from the YAML tables of libyal/winshl-kb (Apache License 2.0).
  py -3.14 -I lab/make_shell_names.py FOLDER-WITH-YAML COMMIT"""
import hashlib
import json
import re
import sys
from pathlib import Path

folder, names, seen = Path(sys.argv[1]), {}, {}
for file, field in (("observed_controlpanel_items.yaml", "module_name"), ("observed_knownfolders.yaml", "display_name"), ("observed_shellfolders.yaml", "name")):
    raw = (folder / file).read_bytes()
    seen[file] = hashlib.sha256(raw).hexdigest()
    for part in raw.decode("utf-8").split("\n---\n"):
        number, name = re.search(r"^identifier: ([0-9a-f-]{36})\s*$", part, re.M), re.search(rf'^{field}: "?([^"\n]+)"?\s*$', part, re.M)
        if number and name and not name[1].startswith("@"):
            names[number[1]] = name[1]
names["20d04fe0-3aea-1069-a2d8-08002b30309d"] = "This PC"              # its name since Windows 10; the table says My Computer
names["f02c1a0d-be21-4350-88b0-7367fc96ef3c"] = "Network"              # the table has an internal name
out = {"source": "github.com/libyal/winshl-kb, commit " + sys.argv[2], "sha256": seen,
       "license": "Apache License 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Changed here: three tables joined into one list of names; This PC and Network renamed.",
       "names": dict(sorted(names.items()))}
Path(__file__).resolve().parent.parent.joinpath("forensicsre/data/shell_names.json").write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
print(len(names), "names")
