"""LAB ONLY: lab/hidden_more_samples.sh against its own truth.tsv: hit rate per way of hiding.
    python3 lab/oracle_hidden_more.py FOLDER"""
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, hidden, hidden_more, pe, strings  # noqa: E402

folder, planted, found, results, used = Path(sys.argv[1]), Counter(), Counter(), {}, set()
for line in (folder / "truth.tsv").read_text(encoding="utf-8").splitlines():
    name, kind, key, text = line.split("\t")
    if name not in results:
        data = (folder / f"{name}.prog").read_bytes()
        parsed, s = (elf if data[:4] == b"\x7fELF" else pe).parse(data), strings.extract(data)
        r = hidden_more.decode(data, parsed, s)
        results[name] = [x["decoded"] for x in r["texts"]] + [x["decoded"] for x in hidden.decode(data, s)["xor"]], [x["text"] for x in r["stack"]]
    marked = "plain note" not in text and ("Software" not in text) or kind in ("rc4", "stack")
    label = kind + ("" if marked else " (no marker word in the text)")
    planted[label] += 1
    hit = next((i for i, t in enumerate(results[name][kind == "stack"]) if text[1:] in t), None)
    found[label] += hit is not None
    if hit is not None:
        used.add((name, kind == "stack", hit))
for k in planted:
    print(f"  {k:42} {found[k]:3} of {planted[k]}")
extra = [(n, t) for n, (a, b) in results.items() for st, items in ((False, a), (True, b)) for i, t in enumerate(items) if (n, st, i) not in used]
print("not planted but reported:", len(extra), extra[:12])
