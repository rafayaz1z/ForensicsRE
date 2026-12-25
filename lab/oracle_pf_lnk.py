"""Lab only: compare our Prefetch and shortcut readers with sccainfo and lnkinfo (Ubuntu: libscca-utils, liblnk-utils).

    python3 lab/oracle_pf_lnk.py FOLDER        every .pf and .lnk in it; run where the two tools are installed
"""
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.windows import lnk, prefetch  # noqa: E402


def when(text):
    m = re.match(r"(\w{3} \d\d, \d{4} \d\d:\d\d:\d\d)", text)
    return datetime.strptime(m[1], "%b %d, %Y %H:%M:%S").strftime("%Y-%m-%dT%H:%M:%S+00:00") if m else None


def rows(tool, path):
    out = subprocess.run([tool, str(path)], capture_output=True, text=True, check=True).stdout
    return [(a.strip(), b.strip()) for a, b in re.findall(r"^\t+([^\t\n]+?)\t+: ?(.*)$", out, re.M)]


def values(pairs, start):
    return [b for a, b in pairs if a.startswith(start)]


def main():
    good = bad = 0
    for path in sorted(Path(sys.argv[1]).rglob("*")):
        data = path.read_bytes() if path.is_file() else b""
        if path.suffix == ".pf":
            p, o = prefetch.read(data), rows("sccainfo", path)
            pairs = [("name", p.name, values(o, "Executable")[0]), ("runs", p.run_count, int(values(o, "Run count")[0])),
                     ("hash", int(p.hash, 16), int(values(o, "Prefetch hash")[0], 16)),
                     ("times", p.times, [t for t in map(when, values(o, "Last run time")) if t]),
                     ("files", p.files, values(o, "Filename:")),
                     ("devices", [v["device"] for v in p.volumes], values(o, "Device path")),
                     ("created", [v["created"] for v in p.volumes], [when(x) for x in values(o, "Creation time")]),
                     ("serials", [int(v["serial"].replace("-", ""), 16) for v in p.volumes],
                      [int(x, 16) for x in values(o, "Serial number")])]
        elif path.suffix == ".lnk":
            s, o = lnk.read(data), rows("lnkinfo", path)
            one = lambda key: (values(o, key) or [None])[0]          # the link's own lines come before the shell items
            path_of = lambda key: one(key) and one(key).replace("\\\\", "\\")
            drive = one("Drive type")
            pairs = [("target", s.target if s.drive_type else None, path_of("Local path")), ("size", s.size, int(one("File size").split()[0])),
                     ("drive", s.drive_type, drive and drive.split(" (")[0].lower()), ("label", s.label, one("Volume label") or None),
                     ("serial", s.serial and int(s.serial.replace("-", ""), 16), one("Drive serial") and int(one("Drive serial"), 16)),
                     ("created", s.created, when(one("Creation time"))), ("modified", s.modified, when(one("Modification time"))),
                     ("accessed", s.accessed, when(one("Access time"))), ("relative", s.relative, path_of("Relative path")),
                     ("working", s.working_dir, path_of("Working directory")), ("machine", s.machine, one("Machine identifier"))]
        else:
            continue
        wrong = [x for x in pairs if x[1] != x[2]]
        good, bad = good + len(pairs) - len(wrong), bad + len(wrong)
        print(f"{path.name}: {len(pairs) - len(wrong)} of {len(pairs)} fields equal")
        for x in wrong:
            print("  DIFFERENT", *map(repr, x))
    print(f"fields equal {good}, different {bad}")


if __name__ == "__main__":
    main()
