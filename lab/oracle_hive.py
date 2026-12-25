"""Lab only: every key (path, last-written time) and value (name, type, SHA-256 of the data) of a registry hive, one line each.
  Windows:   py -3.14 lab/oracle_hive.py ours HIVE > ours.txt
  Ubuntu VM: python3 oracle_hive.py hivex HIVE > hivex.txt        (python3-hivex; answer key, never part of the product)
  compare:   py -3.14 lab/oracle_hive.py compare ours.txt hivex.txt"""
import hashlib
import pathlib
import sys


def line(path, name, kind, data):
    return f"V {path!r} {name!r} {kind} {len(data)} {hashlib.sha256(data).hexdigest()[:24]}"


def ours(file):
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
    from forensicsre.engines.windows import regf
    hive = regf.Hive(pathlib.Path(file).read_bytes())

    def walk(key, path):
        yield f"K {path!r} {key.written}"
        for v in key.values():
            yield line(path, v.name, v.kind, v.data)
        for child in key.subkeys():
            yield from walk(child, path + "\\" + child.name)
    yield from walk(hive.root, "")
    for note in hive.notes:
        print("note:", note, file=sys.stderr)


def other(file):
    import hivex
    h = hivex.Hivex(file)

    def walk(node, path):
        yield f"K {path!r} {h.node_timestamp(node)}"
        for v in h.node_values(node):
            kind, data = h.value_value(v)
            yield line(path, h.value_key(v), kind & 0xFFFFFFFF, data)
        for child in h.node_children(node):
            yield from walk(child, path + "\\" + h.node_name(child))
    yield from walk(h.root(), "")


def compare(a, b):
    one, two = (sorted(pathlib.Path(p).read_text(encoding="utf-8").splitlines()) for p in (a, b))
    left, right = set(one) - set(two), set(two) - set(one)
    print(f"ForensicsRE {len(one)} lines, hivex {len(two)} lines ({sum(x[0] == 'K' for x in two)} keys, "
          f"{sum(x[0] == 'V' for x in two)} values); only ours {len(left)}, only hivex {len(right)}")
    for label, rows in (("ours ", left), ("hivex", right)):
        for row in sorted(rows)[:8]:
            print(f"  {label}: {row[:240]}")


if __name__ == "__main__":
    sys.setrecursionlimit(5000)
    if sys.argv[1] == "compare":
        compare(*sys.argv[2:4])
    else:
        sys.stdout.reconfigure(encoding="utf-8", newline="\n")
        for text in (ours if sys.argv[1] == "ours" else other)(sys.argv[2]):
            print(text)
