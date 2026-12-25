"""LAB ONLY: forensicsre/data/api_names.json from the export tables of this PC's Windows system files (our own PE reader).
    py -3.14 lab/make_api_names.py"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import pe  # noqa: E402

DLLS = ("kernel32 ntdll user32 advapi32 ws2_32 wininet winhttp shell32 urlmon crypt32 psapi ole32 gdi32 iphlpapi netapi32 "
        "bcrypt ncrypt dnsapi shlwapi dbghelp secur32 wtsapi32 userenv samlib vaultcli mpr setupapi amsi").split()
out, all_names = {}, set()
for name in DLLS:
    path = Path("C:/Windows/System32") / f"{name}.dll"
    if not path.exists():
        print("not there:", path)
        continue
    r = pe.parse_file(path)
    names = sorted({e["name"] for e in r["exports"]["functions"] if e.get("name") and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{3,79}", e["name"])}
                   - all_names)
    all_names |= set(names)
    out[name] = names
    print(name, len(names))
target = Path(__file__).resolve().parent.parent / "forensicsre" / "data" / "api_names.json"
target.write_text(json.dumps({"format": "forensicsre-api-names/1", "made_from": "export tables of Windows 10.0.26200, System32, by lab/make_api_names.py; "
                              "a name stands under the first library that has it", "libraries": out}, separators=(",", ":")).replace("],", "],\n"),
                  encoding="utf-8", newline="\n")
print(len(all_names), target.stat().st_size)
