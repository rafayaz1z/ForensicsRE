"""LAB ONLY (rx-02): counts which letter follows which in our own documents and writes forensicsre/data/letter_pairs.json.   py -3.14 lab/make_letter_pairs.py"""
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.binary import letters  # noqa: E402

text = "\n".join(p.read_text(encoding="utf-8") for p in sorted(ROOT.glob("docs/*.md")) + [ROOT / "CLAUDE.md", ROOT / "QUICKSTART.md"])
text = re.sub(r"\b[0-9a-f]{7,64}\b|[|`*#]|[^\x20-\x7e]", " ", text)
text = re.sub(r" +", " ", text)
row = [letters.KIND[b] for b in text.encode()]
pairs, single = Counter(zip(row, row[1:])), Counter(row)
n, size = len(letters.KINDS), {k: list(letters.KIND).count(i) for i, k in enumerate(letters.KINDS)}
table = []
for a in range(n):
    total = sum(pairs[a, b] for b in range(n))
    # log2 of how likely this pair is, against any of the 95 letters by chance; 0.5 for a pair never seen
    table.append([round(math.log2((pairs[a, b] + 0.5) / (total + 0.5 * n) / size[letters.KINDS[b]] * 95), 1) for b in range(n)])
out = {"made_from": f"the project's own documents, {len(text)} letters", "kinds": letters.KINDS, "pairs": table}
(ROOT / "forensicsre" / "data" / "letter_pairs.json").write_text(json.dumps(out, separators=(",", ":")).replace("],[", "],\n[") + "\n", encoding="utf-8", newline="\n")
print(out["made_from"])
