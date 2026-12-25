"""LAB ONLY: the registry and event traces of branch win-01 against tools that are not ours.
  py -3.14 lab/oracle_traces.py live           this computer's own SYSTEM and SOFTWARE facts against Windows itself (CIM, tzutil,
                                               Get-NetConnectionProfile, reg query, w32tm). Prints numbers only, no names.
  py -3.14 lab/oracle_traces.py logs FOLDER    System.evtx and Security.evtx of the lab VM against Get-WinEvent
  python3  lab/oracle_traces.py hivex HIVE     (Ubuntu, python3-hivex) raw background-run values and services as JSON
  py -3.14 lab/oracle_traces.py hive HIVE JSON our reading of the same hive against that JSON; times through w32tm /ntte"""
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
TOTAL = [0, 0]


def ps(script):
    p = subprocess.run(["powershell", "-NoProfile", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + script], capture_output=True)
    return p.stdout.decode("utf-8-sig", "replace")


def compare(name, ours, theirs):
    a, b = set(ours), set(theirs)
    TOTAL[0] += len(a | b)
    TOTAL[1] += len(a ^ b)
    print(f"{name:58} tool {len(b):5}  ours {len(a):5}  missing {len(b - a):3}  only ours {len(a - b):3}")
    return a ^ b


def live():
    import winreg
    from forensicsre.engines.windows import traces
    from forensicsre.platform.live_windows import LiveKey
    system = traces.system(LiveKey(winreg.HKEY_LOCAL_MACHINE, "SYSTEM"))
    soft = traces.software(LiveKey(winreg.HKEY_LOCAL_MACHINE, "SOFTWARE"))
    d = json.loads(ps("""$o=Get-CimInstance Win32_OperatingSystem
@{s=@(Get-CimInstance Win32_BaseService|select Name,StartMode);c=$o.CSName;b=$o.BuildNumber;i=$o.InstallDate.ToUniversalTime().ToString('s')
u=@(Get-CimInstance Win32_UserProfile|select SID,LocalPath);n=@(Get-NetConnectionProfile|select -Expand Name)
p=@(Get-Package -ProviderName Programs -IncludeWindowsInstaller|select Name,Version)}|ConvertTo-Json -Depth 4 -Compress"""))
    start = {"at boot": "boot", "by the system": "system", "automatic": "auto", "on demand": "manual", "disabled": "disabled"}
    names = {s["Name"].lower() for s in d["s"]}
    compare("services and drivers (name, start)", {(s["name"].lower(), start.get(s["start"])) for s in system["services"] if s["name"].lower() in names},
            {(s["Name"].lower(), (s["StartMode"] or "").lower()) for s in d["s"]})
    compare("computer name, build, installation date", {system["computer"].lower(), soft["build"], soft["installed_at"][:19]}, {d["c"].lower(), d["b"], d["i"]})
    zone = subprocess.run(["tzutil", "/g"], capture_output=True, text=True).stdout.strip().removesuffix("_dstoff")
    compare("time zone", {system["time_zone"]}, {zone})
    now = -datetime.now().astimezone().utcoffset().total_seconds() / 60
    compare("minutes behind UTC", {system["minutes_behind_utc"]}, {int(now)})
    compare("user folders (SID, folder)", {(u["sid"], u["folder"].lower().replace("%systemroot%", "c:\\windows")) for u in soft["users"]}, {(u["SID"], u["LocalPath"].lower()) for u in d["u"]})
    if soft["networks"]:
        compare("network of this moment in the list", {n for n in d["n"] if n in {x["name"] for x in soft["networks"]}}, set(d["n"]))
    else:
        print("networks: Windows shows this list to administrators only; not compared")
    have = {p["Name"].strip() for p in d["p"]}
    compare("programs of Get-Package that are in our list", {p for p in have if p in {x["name"].strip() for x in soft["programs"] + traces.installed(
        LiveKey(winreg.HKEY_CURRENT_USER, "Software"))}}, have)
    raw = subprocess.run(["reg", "query", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Windows", "/v", "ShutdownTime"], capture_output=True, text=True).stdout
    compare("last shutdown (reg query and w32tm)", {system["last_shutdown"]}, {w32tm(re.search(r"REG_BINARY\s+([0-9A-F]+)", raw)[1])})


def w32tm(hexa):
    number = int.from_bytes(bytes.fromhex(hexa)[:8], "little")
    text = subprocess.run(["w32tm", "/ntte", str(number)], capture_output=True, text=True).stdout
    m = re.match(r"(\d+) (\d+):(\d+):(\d+)", text)                       # days since 1601 and the time in UTC, before the local text
    return datetime.fromtimestamp((int(m[1]) - 134774) * 86400 + int(m[2]) * 3600 + int(m[3]) * 60 + int(m[4]), timezone.utc).isoformat()


def logs(folder):
    from forensicsre.engines.windows import evtx, meaning
    for name in ("System", "Security"):
        path = Path(folder, f"{name}.evtx").resolve()
        groups = {g["id"]: g for g in meaning.explain(evtx.read(path.read_bytes()))}
        rows = json.loads(ps(f"""@(Get-WinEvent -Path '{path}'|%{{@{{r=$_.RecordId;i=$_.Id;p=$_.ProviderName;t=$_.TimeCreated.ToUniversalTime().ToString('s');m=$_.Message;
x=@($_.Properties|%{{"$($_.Value)"}})}}}})|ConvertTo-Json -Depth 4 -Compress"""))
        rows = rows if isinstance(rows, list) else [rows]

        def key(line):
            m = re.match(r"(\S+) (\S+) UTC, record (\d+)", line)
            return (int(m[3]), f"{m[1]}T{m[2]}")
        want = {(r["r"], r["t"]): r for r in rows if r["p"] == "Service Control Manager" and r["i"] == 7045}
        got = {key(line): line for line in groups.get("service_installed", {"lines": []})["lines"]}
        compare(f"{name}: services installed (record, time)", got, want)
        compare(f"{name}: service name and program in our line", {k for k in got if k in want and all(x in got[k] for x in want[k]["x"][:2])}, want)
        want = {(r["r"], r["t"]) for r in rows if (r["p"].lower(), r["i"]) in {("eventlog", 6005), ("eventlog", 6006), ("eventlog", 6008),
                ("microsoft-windows-kernel-general", 12), ("microsoft-windows-kernel-general", 13)}}
        compare(f"{name}: start and stop (record, time)", {key(x) for x in groups.get("power", {"lines": []})["lines"]}, want)
        clock = [r for r in rows if r["p"].lower() == "microsoft-windows-kernel-general" and r["i"] == 1]
        print(f"  clock events in the log: {len(clock)}, a minute or more: {groups.get('clock_changed', {'count': 0})['count']}")
        for r in clock:
            print("   Windows says:", re.sub(r"\s+", " ", r["m"])[:150])


def hivex(file):
    import hivex as lib
    h = lib.Hivex(file)

    def down(node, path):
        for part in path.split("\\"):
            node = h.node_get_child(node, part) if node else None
        return node
    base, out = down(h.root(), "ControlSet001\\Services"), {"runs": [], "services": []}
    for service in ("bam", "dam"):
        users = down(base, f"{service}\\State\\UserSettings")
        for u in h.node_children(users) if users else []:
            for v in h.node_values(u):
                kind, data = h.value_value(v)
                if kind == 3 and len(data) >= 8:
                    out["runs"].append([h.node_name(u), h.value_key(v), data[:8].hex()])
    for s in h.node_children(base):
        values = {h.value_key(v).lower(): h.value_value(v) for v in h.node_values(s)}
        if "type" in values:
            image = values.get("imagepath", (2, b""))[1].decode("utf-16-le").split("\0")[0]
            out["services"].append([h.node_name(s), int.from_bytes(values.get("start", (4, b"\xff\xff\xff\xff"))[1][:4], "little"), image])
    print(json.dumps(out))


def hive(file, answers):
    from forensicsre.engines.windows import regf, traces
    want, s = json.loads(Path(answers).read_text(encoding="utf-8-sig")), traces.system(regf.Hive(Path(file).read_bytes()).root)
    compare("background runs (user, program, time by w32tm)", {(r["sid"], r["program"], r["time"]) for r in s["background_runs"]},
            {(u, p, w32tm(x)) for u, p, x in want["runs"]})
    compare("services (name, start, program)", {(r["name"], r["start_stored"], r["program"]) for r in s["services"]},
            {(n, traces.START.get(x, "not given"), p) for n, x, p in want["services"]})


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    {"live": live, "logs": logs, "hivex": hivex, "hive": hive}[sys.argv[1]](*sys.argv[2:])
    if sys.argv[1] != "hivex":
        print(f"compared {TOTAL[0]}, different {TOTAL[1]}")
