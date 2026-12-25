"""LAB ONLY: the Live Response Collector against the tools of the system itself, on this computer. Prints numbers only, no
names, so nothing personal ends up in the repository.
Windows: Win32_Process, Win32_BaseService, Win32_LogicalDisk, Win32_OperatingSystem (CIM), netstat, arp, quser, reg query.
Linux: ps, ss, systemctl, who, findmnt, ip neigh, uptime.
The tools run before and after our collection. "missing": seen by the tool both times, not by us. "only ours": seen by us, by the
tool neither before nor after. A computer never stands still: a program or connection that lives only between the two lists of the tool
gives one row "only ours". So we list a second time at the end; "gone again" counts the rows "only ours" that are no longer there.
--save FILE keeps the differing rows (they hold personal data: use a folder that git ignores).
Usage: py -3.14 lab/oracle_live.py      python3 lab/oracle_live.py"""
import json
import ntpath
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from forensicsre.platform import live  # noqa: E402

WIN = sys.platform == "win32"


def sh(*a):
    p = subprocess.run(a, capture_output=True)
    return p.stdout.decode("oem" if WIN and a[0] != "powershell" else "utf-8", "replace")


def windows():
    text = sh("powershell", "-NoProfile", "-Command", """[Console]::OutputEncoding=[Text.Encoding]::UTF8
$o=Get-CimInstance Win32_OperatingSystem
@{p=@(Get-CimInstance Win32_Process|select ProcessId,ParentProcessId,Name,CommandLine,ExecutablePath);s=@(Get-CimInstance Win32_BaseService|select Name,State);
v=@(Get-CimInstance Win32_LogicalDisk|select DeviceID,VolumeSerialNumber,FileSystem);n=$o.CSName;b=$o.LastBootUpTime.ToUniversalTime().ToString('s')}|ConvertTo-Json -Depth 4 -Compress""")
    d = json.loads(text)
    out = {"processes (pid, parent, name)": {(p["ProcessId"], p["ParentProcessId"], p["Name"].lower()) for p in d["p"] if p["ProcessId"]},
           "command lines": {(p["ProcessId"], p["CommandLine"].strip()) for p in d["p"] if p["CommandLine"]},
           "program paths": {(p["ProcessId"], ntpath.normpath(p["ExecutablePath"]).lower()) for p in d["p"] if p["ExecutablePath"]},
           "services and drivers (name, state)": {(s["Name"].lower(), s["State"].lower()) for s in d["s"]},
           "volumes (letter, serial, file system)": {(v["DeviceID"], v["VolumeSerialNumber"], v["FileSystem"]) for v in d["v"] if v["VolumeSerialNumber"]},
           "computer name": {d["n"].lower()}, "start time (to 60 s)": {d["b"]}}
    net = set()
    for line in sh("netstat", "-ano").splitlines():
        f = line.split()
        if f and f[0] in ("TCP", "UDP"):
            state = {"LISTENING": "listening", "ESTABLISHED": "established"}.get(f[3]) if f[0] == "TCP" else None
            if f[0] == "UDP" or state:
                net.add((f[0], f[1], None if state != "established" else f[2], state, int(f[-1])))
    out["connections (listening, established, UDP)"] = net
    out["neighbours (IPv4 address, hardware)"] = {(m[1], m[2]) for m in re.finditer(r"^\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f-]{17})\s", sh("arp", "-a"), re.M)}
    out["sessions (number)"] = {int(m[1]) for m in re.finditer(r"^.{40}\s+(\d+)\s", sh("quser"), re.M)}
    run = set()
    for hive in ("HKLM\\SOFTWARE", "HKCU\\Software"):
        for lead in ("", "WOW6432Node\\"):
            for m in re.finditer(r"^    (.+?)    REG_(?:EXPAND_)?SZ    (.*?)\r?$", sh("reg", "query", f"{hive}\\{lead}Microsoft\\Windows\\CurrentVersion\\Run"), re.M):
                run.add((m[1], m[2]))
    out["autostart (Run keys)"] = run
    return out


def linux():
    out = {"processes (pid, parent, name)": set(), "command lines": set()}
    for line in sh("ps", "-eww", "-o", "pid=,ppid=,comm=").splitlines():
        a, b, c = line.split(None, 2)
        out["processes (pid, parent, name)"].add((int(a), int(b), c[:15]))
    for line in sh("ps", "-eww", "-o", "pid=,args=").splitlines():
        a, b = line.split(None, 1)
        if not b.startswith("["):
            out["command lines"].add((int(a), " ".join(b.split())))
    net = set()
    for line in sh("ss", "-tuanH").splitlines():
        f = line.split()
        state = {"LISTEN": "listening", "ESTAB": "established", "UNCONN": None}.get(f[1], "")
        if state != "":
            net.add((f[0].upper(), re.sub(r"%\w+", "", f[4]).replace("*", "[::]"), re.sub(r"%\w+", "", f[5]) if state == "established" or f[0] == "udp" and not
                     f[5].endswith(":*") else None))
    out["connections (listening, established, UDP)"] = net
    out["services (running)"] = {ln.split()[0] for ln in sh("systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain").splitlines()}
    out["sessions (terminal)"] = {ln.split()[1] for ln in sh("who").splitlines()} - {"seat0"}
    out["volumes (folder, device)"] = {tuple(ln.split()[:2]) for ln in sh("findmnt", "-rno", "TARGET,SOURCE").splitlines() if ln.split()[1].startswith("/")}
    out["neighbours (IPv4 address, hardware)"] = {(f[0], f[4]) for f in (ln.split() for ln in sh("ip", "-4", "neigh").splitlines()) if "lladdr" in f}
    out["start time (to 60 s)"] = {sh("date", "-u", "-d", "@" + sh("date", "-d", sh("uptime", "-s").strip(), "+%s").strip(), "+%Y-%m-%dT%H:%M:%S").strip()}
    out["computer name"] = {sh("uname", "-n").strip().lower()}
    return out


def ours():
    d = {n: part() for n, part in live.PARTS.items()}
    r = {n: x[0] for n, x in d.items()}
    s = r["system"][0]
    out = {"computer name": {s["computer"].lower()}, "start time (to 60 s)": {s["started_about"][:19]},
           "neighbours (IPv4 address, hardware)": {(x["address"], x["hardware"]) for x in r["neighbours"] if x["hardware"] not in ("", "00:00:00:00:00:00")}}
    if WIN:
        out.update({"processes (pid, parent, name)": {(p["pid"], p["parent"], p["name"].lower()) for p in r["processes"] if p["pid"]},
                    "command lines": {(p["pid"], p["command"].strip()) for p in r["processes"] if p["command"]},
                    "program paths": {(p["pid"], p["program"].lower()) for p in r["processes"] if p["program"]},
                    "services and drivers (name, state)": {(x["name"].lower(), str(x["state"]).replace("starting", "start pending")) for x in r["services"]},
                    "volumes (letter, serial, file system)": {(v["drive"], v["serial"].replace("-", ""), v["file_system"]) for v in r["volumes"] if v["serial"]},
                    "connections (listening, established, UDP)": {(c["protocol"], c["local"], c["remote"] if c["state"] == "established" else None, c["state"], c["pid"])
                                                                  for c in r["connections"] if c["state"] in ("listening", "established", None)},
                    "sessions (number)": {x["session"] for x in r["sessions"] if x["user"]},
                    "autostart (Run keys)": {(a["name"], a["command"]) for a in r["autostart"] if a["where"].endswith("\\Run") and "Policies" not in a["where"]}})
        out["neighbours (IPv4 address, hardware)"] = {(x["address"], x["hardware"]) for x in r["neighbours"] if x["kind"] in ("dynamic", "static") and x["hardware"]}
    else:
        out.update({"processes (pid, parent, name)": {(p["pid"], p["parent"], p["name"][:15]) for p in r["processes"]},
                    "command lines": {(p["pid"], " ".join(p["command"].split())) for p in r["processes"] if p["command"]},
                    "connections (listening, established, UDP)": {(c["protocol"], c["local"], c["remote"]) for c in r["connections"] if c["state"] in (
                        "listening", "established", None) or c["protocol"] == "UDP"},
                    "services (running)": {x["name"] for x in r["services"] if x["pid"] and x["kind"] == "service"},
                    "sessions (terminal)": {x["station"] for x in r["sessions"] if x["station"]},
                    "volumes (folder, device)": {(v["drive"], v["kind"]) for v in r["volumes"] if v["kind"].startswith("/")}})
    return out, {n: x[2] for n, x in d.items() if x[2]}


def near(rows):
    from datetime import datetime
    return {round(datetime.fromisoformat(t).timestamp()) for t in rows}


def main():
    tool = windows if WIN else linux
    before = tool()
    mine, problems = ours()
    after = tool()
    again, _ = ours()
    saved = open(sys.argv[2], "a", encoding="utf-8") if sys.argv[1:2] == ["--save"] else None
    total = wrong = short = 0
    print(f"{'part':46} {'tool':>6} {'ours':>6} {'missing':>8} {'only ours':>10} {'gone again':>11}")
    for name in before:
        a, b, m = before[name], after[name], mine[name]
        if name in ("program paths", "command lines"):                       # the tool shows nothing for some processes: not comparable
            m = {x for x in m if x[0] in {y[0] for y in a | b}}
        if name.startswith("start time"):
            good = min(abs(x - y) for x in near(a) for y in near(m)) <= 60
            missing, extra, gone = (0, 0, 0) if good else (1, 1, 0)
        else:
            rows = m - (a | b)
            missing, extra, gone = len((a & b) - m), len(rows), len(rows - again[name])
            if saved:
                saved.writelines(json.dumps([name, kind, r]) + "\n" for kind, some in (("missing", (a & b) - m), ("only ours", rows)) for r in some)
        total += len(a & b)
        wrong += missing + extra
        short += gone
        print(f"{name:46} {len(a & b):6} {len(m):6} {missing:8} {extra:10} {gone:11}")
    print(f"rows compared {total}, different {wrong}, of these gone again {short}; administrator: {live.is_admin()}; parts with a problem: {sorted(problems)}")


if __name__ == "__main__":
    main()
