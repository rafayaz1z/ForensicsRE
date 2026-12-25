"""LAB ONLY (reva-final-07, G67), in the Ubuntu VM: the resource table of a bundle (protobuf) against the table of the .apk it was made from.
    python3 lab/oracle_aab_table.py NEWFOLDER APK...      (aapt2 turns the .apk into the form of a bundle; our reader of the .apk form was checked with aapt in re-28)"""
import subprocess
import sys
import zipfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import android, android_set  # noqa: E402

out = Path(sys.argv[1])
out.mkdir()
total, shown = Counter(), 0


def rows(table):
    """The two tools that build apps number the entries of a list from 0x01000001 or from 0x02000000: only their order counts here."""
    return {(n, name, v): (one, [x for _, x in many] if name.startswith("array/") else sorted(many)) for n, name, v, one, many in table["items"]}


for i, apk in enumerate(sys.argv[2:]):
    to = out / f"{i}.apk"
    r = subprocess.run(["aapt2", "convert", "--output-format", "proto", "-o", str(to), apk], capture_output=True, text=True)
    if r.returncode or not to.exists():
        print("aapt2 could not convert", apk, (r.stderr or r.stdout)[:200])
        continue
    want = android.resources(zipfile.ZipFile(apk).read("resources.arsc"))
    got = android_set.table(zipfile.ZipFile(to).read("resources.pb"))
    a, b = rows(want), rows(got)
    total.update(apps=1, items=len(a), same=sum(b.get(k) == v for k, v in a.items()), extra=len(set(b) - set(a)))
    for k in sorted(set(b) - set(a))[:2]:
        print("ONLY OURS", hex(k[0]), k[1:], str(b[k])[:80])
    for k, v in a.items():
        if b.get(k) != v and shown < 25:
            shown += 1
            print(Path(apk).name, hex(k[0]), k[1:], str(v)[:160], "| ours", str(b.get(k))[:160])
print(dict(total))
