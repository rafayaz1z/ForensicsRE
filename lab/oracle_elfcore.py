"""LAB ONLY (reva-final-10, G1, Ubuntu VM): our reading of core dumps against what the program printed about itself and against GNU readelf -n (and gdb for x86-64).
   python3 lab/oracle_elfcore.py FOLDER"""
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.engines.binary import elf, elfcore  # noqa: E402

c = Counter()


def check(name, what, ours, theirs):
    c[what, ours == theirs] += 1
    if ours != theirs:
        print("different:", name, what, str(ours)[:120], "|", str(theirs)[:120])


for f in sorted(Path(sys.argv[1]).glob("*.core")):
    data = f.read_bytes()
    p = elf.parse(data)
    core = elfcore.read(data, p)
    if not core:
        print("NOT READ", f.name, p.get("error"))
        continue
    said = f.with_suffix(".said").read_text(errors="replace")
    pid, ppid, uid = map(int, re.search(r"pid (\d+) ppid (\d+) uid (\d+)", said).groups())
    check(f.name, "process number", core["pid"], pid)
    check(f.name, "threads", len(core["threads"]), 2)
    if "gcore" not in f.name:
        check(f.name, "signal", core["signal_name"], "SIGABRT" if "abort" in f.name else "SIGSEGV")
        if "fault" in f.name and core["fault_address"] is not None:
            check(f.name, "address", hex(core["fault_address"]), "0x1230")
    else:
        check(f.name, "parent", core["parent"], ppid)
        check(f.name, "user", core["user"], uid)
        check(f.name, "signal", core["signal_name"], "SIGSEGV")
        check(f.name, "address", core["fault_address"], 0x1230)
        check(f.name, "place in the file", (core["threads"][0]["where"] or "").rsplit("/", 1)[-1][:9], "crash-dyn")
    check(f.name, "words", (core["arguments"] or "").split(" ")[-2:], ["two", "words"])
    text = subprocess.run(["readelf", "-n", "-W", str(f)], capture_output=True).stdout.decode("utf-8", "replace")
    theirs = [(int(a, 16), int(b, 16), n) for a, b, _o, n in re.findall(r"(?m)^\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\n\s+(.+)$", text)]
    check(f.name, "files in memory", [(x["start"], x["end"], x["name"]) for x in core["files"]], theirs)
    exe = f.parent / ("crash-" + ("dyn" if "gcore" in f.name else f.name.rsplit("-", 1)[0]))
    if "fault" in f.name and "gcore" not in f.name and core["threads"][0]["pc"] is not None:
        table = [(s["value"], s["size"], s["name"]) for s in elf.parse(exe.read_bytes()).get("functions", []) or [] if isinstance(s, dict) and "value" in s]
        nm = subprocess.run(["readelf", "-sW", str(exe)], capture_output=True).stdout.decode()
        at = [(int(m[1], 16), int(m[2], 0)) for m in re.finditer(r"([0-9a-f]+)\s+(\d+|0x[0-9a-f]+) FUNC\s+LOCAL.* crash(?:\.\w+)*\n", nm)]
        check(f.name, "place in the code", any(a & ~1 <= core["threads"][0]["pc"] < a + n + 4 for a, n in at), True)
    if "gcore" in f.name:
        out = subprocess.run(["gdb", "-batch", "-ex", "info registers rip rsp", str(exe), str(f)], capture_output=True).stdout.decode("utf-8", "replace")
        got = re.findall(r"(?m)^r[is]p\s+0x([0-9a-f]+)", out)
        check(f.name, "registers as gdb", [core["threads"][0]["pc"], core["threads"][0]["sp"]], [int(x, 16) for x in got])
print({k: v for (k, ok), v in c.items() if ok}, "| different:", {k: v for (k, ok), v in c.items() if not ok})
