"""LAB ONLY (reva-final-04, G3, Windows): value, certificates and time stamp of further signatures against signtool verify /all. Reads only.
    py -3.14 lab/oracle_further_signatures.py SIGNTOOL COUNT FOLDER ..."""
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import authenticode, pe, stamps  # noqa: E402

store, count = stamps.from_this_computer(), Counter()
for folder in sys.argv[3:]:
    for path in sorted(Path(folder).rglob("*")):
        if count["programs"] >= int(sys.argv[2]):
            break
        if path.suffix.lower() not in (".exe", ".dll", ".sys"):
            continue
        try:
            if path.stat().st_size > 60 << 20:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        parsed = pe.parse(data)
        if not (parsed.get("certificate") or {}).get("present"):
            continue
        r = authenticode.check(data, parsed, store)
        if not r or not r.get("more"):
            continue
        out = subprocess.run([sys.argv[1], "verify", "/pa", "/all", "/v", str(path)], capture_output=True, text=True, errors="replace")
        text = out.stdout + out.stderr
        parts = re.split(r"\nSignature Index: ", text)[1:]
        times = [datetime.strptime(m[1].strip(), "%a %b %d %H:%M:%S %Y").astimezone(timezone.utc).strftime("%Y-%m-%d") if (m := re.search(r"The signature is timestamped: (.+)", p)) else None for p in parts][1:]
        ours = [(m[1] if (m := re.search(r"time stamp (\d{4}-\d\d-\d\d)", (x["chain"] or {}).get("summary", ""))) else None) for x in r["more"]]
        count["programs"] += 1
        count["further signatures"] += len(r["more"])
        count["signtool: all verified"] += "Number of errors: 0" in text or not re.search(r"SignTool Error", text)
        good = all(x["chain"] and not x["chain"]["broken"] and x["chain"]["signature_value_checked"] and not x["chain"]["stamp_wrong"] for x in r["more"])
        count["ours: all further ones verify"] += good
        count["same number and same dates"] += sorted(map(str, times)) == sorted(map(str, ours))
        if sorted(map(str, times)) != sorted(map(str, ours)) or good != (not re.search(r"SignTool Error", text)):
            print(path.name, times, ours, [x["chain"] and x["chain"]["summary"] for x in r["more"]], re.findall(r"SignTool Error.*", text)[:2])
print(dict(count))
