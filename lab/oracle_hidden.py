"""Lab only: our hidden-text decoder against planted answers (lab/hidden_plant.sh). Read only, never run.

    py -3.14 lab/oracle_hidden.py FOLDER        FOLDER holds p*.exe and truth.tsv
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import hidden, strings  # noqa: E402


def main():
    folder = Path(sys.argv[1])
    truth = [line.split("\t") for line in (folder / "truth.tsv").read_text(encoding="utf-8").splitlines() if line]
    found, wrong, extra = 0, [], 0
    results = {}
    for name in sorted({t[0] for t in truth}):
        data = (folder / name).read_bytes()
        results[name] = hidden.decode(data, strings.extract(data))
    for name, kind, key, text in truth:
        r = results[name]
        if kind == "base64":
            ok = any(x["decoded"] == text for x in r["base64"])
        else:
            ok = any(x["key"] == int(key) and x["decoded"] == text for x in r["xor"])
        found += ok
        if not ok:
            wrong.append((name, kind, key, text, [(x.get("key"), x["decoded"][:80]) for x in (r["base64"] + r["xor"])]))
    planted = {(t[0], t[3]) for t in truth}
    for name, r in results.items():
        extra += sum((name, x["decoded"]) not in planted for x in r["base64"] + r["xor"])
    print(f"planted {len(truth)}, found exactly {found}, missed {len(wrong)}, reported but not planted {extra}")
    for w in wrong[:20]:
        print("MISSED", *w)


if __name__ == "__main__":
    main()
