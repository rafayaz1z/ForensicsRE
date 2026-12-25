"""LAB ONLY (Linux): compare our ZIP listing (forensicsre/engines/binary/ziplist.py) with 7-Zip (`7z l -slt`) on real
archives. Fields: name, size, compressed size, encrypted, CRC, folder. Read only; 7-Zip only lists.
    python3 lab/oracle_zip.py OUT.txt FILE_OR_FOLDER...
"""
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import ziplist  # noqa: E402

EXT = (".zip", ".jar", ".whl", ".docx", ".xlsx", ".pptx", ".apk", ".egg", ".odt", ".epub", ".xpi")


def oracle(path):
    out = subprocess.run(["7z", "l", "-slt", "-tzip", "-p-", path], capture_output=True, text=True,
                         errors="replace").stdout
    items, cur, started = [], None, False
    for line in out.splitlines():
        if line.startswith("----------"):
            started = True
            continue
        if not started:
            continue
        if line.startswith("Path = "):
            cur = {"name": line[7:]}
            items.append(cur)
        elif cur is not None and " = " in line:
            k, v = line.split(" = ", 1)
            cur[k] = v
    return [{"name": i["name"], "size": int(i.get("Size") or 0), "compressed_size": int(i.get("Packed Size") or 0),
             "encrypted": i.get("Encrypted") == "+", "crc32": (i.get("CRC") or "").lower().rjust(8, "0") if i.get("CRC") else None,
             "is_folder": i.get("Folder") == "+"} for i in items]


def ours(path):
    r = ziplist.read(Path(path).read_bytes())
    if not r["ok"]:
        return None, r["error"]
    return [{"name": e["name"].rstrip("/"), "size": e["size"], "compressed_size": e["compressed_size"],
             "encrypted": e["encrypted"], "crc32": None if e["is_folder"] else e["crc32"],
             "is_folder": e["is_folder"]} for e in r["entries"]], None


def files(args):
    for a in args:
        if os.path.isdir(a):
            for root, _d, fs in os.walk(a):
                for f in fs:
                    if f.lower().endswith(EXT):
                        yield os.path.join(root, f)
        else:
            yield a


def main():
    out, n_files, n_entries, n_fields, bad, unread = sys.argv[1], 0, 0, 0, [], []
    for path in sorted(set(files(sys.argv[2:]))):
        if os.path.islink(path) or os.path.getsize(path) > 64 << 20:
            continue
        theirs = oracle(path)
        mine, err = ours(path)
        if mine is None:
            unread.append(f"{path}: {err} (7-Zip lists {len(theirs)})")
            continue
        n_files += 1
        if len(mine) != len(theirs):
            bad.append(f"{path}: {len(mine)} entries, 7-Zip {len(theirs)}")
            continue
        for a, b in zip(mine, theirs):
            n_entries += 1
            for k in a:
                if k == "crc32" and (b[k] is None or a["is_folder"]):
                    continue
                n_fields += 1
                if (a[k].replace("\\", "/") if k == "name" else a[k]) != (b[k].replace("\\", "/") if k == "name" else b[k]):
                    bad.append(f"{path}: {a['name']!r} {k}: ours {a[k]!r}, 7-Zip {b[k]!r}")
    head = [f"archives read {n_files}, entries {n_entries}, fields compared {n_fields}, differences {len(bad)}, "
            f"could not parse {len(unread)}"]
    Path(out).write_text("\n".join(head + ["", "Differences:"] + bad[:200] + ["", "Could not parse:"] + unread) + "\n",
                         encoding="utf-8")
    print("\n".join(head + bad[:15] + unread[:10]))


if __name__ == "__main__":
    main()
