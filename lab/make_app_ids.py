"""Lab only: make forensicsre/data/app_ids.json from AppIDs.txt of Eric Zimmerman's JumpList project (MIT licence).
  py -3.14 lab/make_app_ids.py AppIDs.txt COMMIT"""
import hashlib
import json
import re
import sys
from pathlib import Path

raw = Path(sys.argv[1]).read_bytes()
names = {}
for number, name in re.findall(r'^"([0-9A-Fa-f]{1,16})"\|"(.+)"\s*$', raw.decode("utf-8-sig"), re.M):
    key = number.lower().rjust(16, "0")
    if name not in names.setdefault(key, []):
        names[key].append(name)
out = {"source": "AppIDs.txt of github.com/EricZimmerman/JumpList, commit " + sys.argv[2], "sha256": hashlib.sha256(raw).hexdigest(),
       "license": "MIT License, Copyright (c) Eric R. Zimmerman. Permission is granted, free of charge, to use, copy, modify, merge, publish, distribute, "
                  "sublicense and sell copies, provided this notice is included. Provided \"as is\", without warranty of any kind.",
       "names": {k: " or ".join(v) for k, v in sorted(names.items())}}
Path(__file__).resolve().parent.parent.joinpath("forensicsre/data/app_ids.json").write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
print(len(out["names"]), "program ids")
