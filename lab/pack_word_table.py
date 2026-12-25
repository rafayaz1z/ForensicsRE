"""LAB ONLY (reva-more-04): writes the result of lab/make_word_table.py as the small text table the product reads (forensicsre/data/arm64_words.txt).
    py -3.14 lab/pack_word_table.py IN.json OUT.txt"""
import json
import sys


def runs(slot):
    """[start, [[bit, weight], ...]] as "start+weight*bit:length", one part for each row of bits that double."""
    base, fields = slot
    out, fields = [], sorted(fields)
    while fields:
        bit, weight = fields.pop(0)
        n = 1
        while fields and fields[0] == [bit + n, weight * 2 ** n]:
            fields.pop(0)
            n += 1
        out.append(f"{weight}*{bit}:{n}")
    return ",".join([str(base), *out])


def line(p):
    cells = [f"{p['mask']:08x}", f"{p['value']:08x}", p["name"], p["text"], " ".join(map(runs, p["slots"])), " ".join(f"{m}:{v}" for m, v in p["not"]),
             ",".join(map(str, p["zero"])), ",".join(map(str, p["stack"])), " ".join(f"{a}:{b}:{c}" for a, b, c in p["plus"])]
    return "|".join(cells).rstrip("|")


if __name__ == "__main__":
    rows = json.load(open(sys.argv[1], encoding="utf-8"))["patterns"]
    rows.sort(key=lambda p: (-bin(p["mask"]).count("1"), p["mask"], p["value"]))
    with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(map(line, rows)) + "\n")
    print(len(rows), "rows")
