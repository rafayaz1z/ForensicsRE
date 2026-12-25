"""LAB ONLY (Linux): compare our UPX header reader (forensicsre/engines/binary/upx.py) with upx itself
(`upx --fileinfo` and `upx -l`): format, UPX version, method, level, filter, original size. Read only; upx only lists.
    python3 lab/oracle_upx.py OUT.txt FILE...
"""
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import upx  # noqa: E402


def theirs(path):
    info = subprocess.run(["upx", "--fileinfo", path], capture_output=True, text=True).stdout
    listed = subprocess.run(["upx", "-l", path], capture_output=True, text=True).stdout
    m = re.search(r"\[[^,\]]+, ([^\]]+)\]\s+\d+ bytes, compressed by UPX (\d+), method (\d+), level (\d+), "
                  r"filter (0x[0-9a-f]+)/(0x[0-9a-f]+)", info)
    s = re.search(r"^\s+(\d+) ->\s+\d+\s", listed, re.M)
    if not m or not s:
        return None
    return {"format": m.group(1), "version": int(m.group(2)), "method_number": int(m.group(3)),
            "level": int(m.group(4)), "filter": int(m.group(5), 16), "filter_cto": int(m.group(6), 16),
            "original_size": int(s.group(1))}


def main():
    lines, fields, diff = [], 0, 0
    for path in sys.argv[2:]:
        t, o = theirs(path), upx.find(Path(path).read_bytes())
        if t is None or o is None:
            lines.append(f"{path}: upx {'lists it' if t else 'does not list it'}, ours "
                         f"{'found a header' if o else 'found none'}")
            diff += (t is None) != (o is None)
            continue
        for k, v in t.items():
            fields += 1
            if o[k] != v:
                diff += 1
                lines.append(f"{path}: {k} ours {o[k]!r} upx {v!r}")
    head = f"files {len(sys.argv) - 2}, fields compared {fields}, differences {diff}"
    Path(sys.argv[1]).write_text("\n".join([head] + lines) + "\n", encoding="utf-8")
    print(head)
    print("\n".join(lines[:20]))


if __name__ == "__main__":
    main()
