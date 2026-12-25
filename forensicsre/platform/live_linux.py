"""Live facts of Linux (see live.py): files of the kernel under /proc, and /run, /etc. Every file is opened for reading only."""
from __future__ import annotations

import os
import platform
import re
import socket
import struct
from datetime import datetime, timezone
from pathlib import Path

TCP = {1: "established", 2: "syn sent", 3: "syn received", 4: "fin wait 1", 5: "fin wait 2", 6: "time wait", 7: "closed", 8: "close wait", 9: "last ack",
       10: "listening", 11: "closing"}


def is_admin() -> bool:
    return os.geteuid() == 0


def _text(path) -> str:
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def _time(seconds) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="seconds")


def _boot() -> int:
    return int(re.search(r"^btime (\d+)", _text("/proc/stat"), re.M)[1])


def system():
    now, u = datetime.now(timezone.utc), platform.uname()
    try:
        name = re.search(r'^PRETTY_NAME="?([^"\n]*)', _text("/etc/os-release"), re.M)
    except OSError:
        name = None
    row = {"computer": u.node, "system": f"{name[1] if name else u.system}, kernel {u.release}", "machine": u.machine, "time_utc": now.isoformat(timespec="seconds"),
           "time_local": now.astimezone().isoformat(timespec="seconds"), "running_seconds": int(float(_text("/proc/uptime").split()[0])),
           "started_about": _time(_boot())}
    return [row], ["/proc/uptime", "/proc/stat", "/etc/os-release", "computer name and clock"], []


def _pids():
    return sorted(int(n) for n in os.listdir("/proc") if n.isdigit())


def processes():
    rows, boot, tick, hidden = [], _boot(), os.sysconf("SC_CLK_TCK"), 0
    for pid in _pids():
        folder = f"/proc/{pid}"
        try:
            stat = _text(f"{folder}/stat")
            name, rest = stat[stat.index("(") + 1:stat.rindex(")")], stat[stat.rindex(")") + 2:].split()
            uid = os.stat(folder).st_uid
            command = Path(f"{folder}/cmdline").read_bytes().rstrip(b"\0").replace(b"\0", b" ").decode("utf-8", "replace")
        except (OSError, ValueError):
            continue                                                        # it ended while the list was made
        try:
            program = os.readlink(f"{folder}/exe")
        except OSError:
            program = None
            hidden += bool(command)
        rows.append({"pid": pid, "parent": int(rest[1]), "name": name, "threads": int(rest[17]), "program": program, "command": command or None,
                     "started": _time(boot + int(rest[19]) / tick), "uid": uid})
    return rows, ["/proc/PID/stat, cmdline and exe of every process"], [f"the program path of {hidden} processes is not shown to this user"] if hidden else []


def _address(text):
    host, port = text.split(":")
    raw = b"".join(struct.pack("=I", int(host[i:i + 8], 16)) for i in range(0, len(host), 8))
    return f"{socket.inet_ntop(socket.AF_INET, raw)}:{int(port, 16)}" if len(raw) == 4 else f"[{socket.inet_ntop(socket.AF_INET6, raw)}]:{int(port, 16)}"


def connections():
    owner, closed, rows, touched = {}, 0, [], []
    for pid in _pids():
        try:
            for fd in os.scandir(f"/proc/{pid}/fd"):
                try:
                    m = re.fullmatch(r"socket:\[(\d+)\]", os.readlink(fd.path))
                except OSError:
                    continue
                if m:
                    owner.setdefault(m[1], pid)
        except PermissionError:
            closed += 1
        except OSError:
            continue
    for name in ("tcp", "tcp6", "udp", "udp6"):
        path = f"/proc/net/{name}"
        if not os.path.exists(path):
            continue
        touched.append(path)
        for line in _text(path).splitlines()[1:]:
            f = line.split()
            state = int(f[3], 16)
            tcp = name.startswith("tcp")
            idle = f[2].endswith(":0000")
            rows.append({"protocol": name[:3].upper(), "local": _address(f[1]), "remote": None if idle else _address(f[2]),
                         "state": TCP.get(state, state) if tcp else None, "pid": owner.get(f[9]), "uid": int(f[7])})
    return rows, touched + ["/proc/PID/fd (which process owns which socket)"], [
        f"{closed} processes of other users were not opened; their connections have no process number"] if closed else []


def services():
    """The groups systemd keeps for its services: running ones only."""
    base, rows = "/sys/fs/cgroup", []
    for folder, folders, _ in os.walk(base):
        if folder.count("/") > 12:
            folders.clear()
        if folder.endswith(".service"):
            pids = []
            for inner, below, _ in os.walk(folder):                         # a service can sort its processes into groups of its own
                below[:] = [b for b in below if not b.endswith(".service")]
                try:
                    pids += [int(x) for x in _text(f"{inner}/cgroup.procs").split()]
                except (OSError, ValueError):
                    continue
            group = folder[len(base):]
            rows.append({"name": os.path.basename(folder), "title": None, "kind": "user service" if ".service/" in group else "service",
                         "state": "running" if pids else "no process", "pid": min(pids, default=None), "group": group})
    return rows, [f"{base} (names of the service groups)"], [] if rows else ["no systemd service groups were found"]


def sessions():
    rows, touched, problems = [], [], []
    path = "/run/utmp"
    if os.path.exists(path):
        touched.append(path)
        raw = Path(path).read_bytes()
        for at in range(0, len(raw) - 383, 384):
            kind, _, line, _, user, host = struct.unpack_from("<hxxi32s4s32s256s", raw, at)
            seconds = struct.unpack_from("<i", raw, at + 340)[0]
            if kind == 7:
                line, user, host = (x.split(b"\0")[0].decode("utf-8", "replace") for x in (line, user, host))
                rows.append({"session": None, "station": line, "state": "active", "user": user, "domain": None, "from": host or None, "since": _time(seconds)})
    folder = "/run/systemd/sessions"
    if os.path.isdir(folder):
        touched.append(folder)
        have = {r["station"] for r in rows}
        for name in sorted(os.listdir(folder)):
            try:
                facts = dict(line.split("=", 1) for line in _text(f"{folder}/{name}").splitlines() if "=" in line)
            except OSError:
                continue
            if facts.get("CLASS", "").startswith("user") and facts.get("TTY") not in have:
                rows.append({"session": name, "station": facts.get("TTY"), "state": facts.get("STATE"), "user": facts.get("USER"), "domain": None,
                             "from": facts.get("REMOTE_HOST"), "since": _time(int(facts["REALTIME"]) // 1_000_000) if facts.get("REALTIME", "").isdigit() else None})
    if not touched:
        problems.append("neither /run/utmp nor /run/systemd/sessions is there")
    return rows, touched, problems


def volumes():
    rows = []
    for line in _text("/proc/mounts").splitlines():
        device, folder, system_, options = (x.encode().decode("unicode_escape", "replace") for x in line.split(" ")[:4])
        if device.startswith("/") or system_ in ("nfs", "nfs4", "cifs", "fuse.sshfs", "overlay", "tmpfs"):
            rows.append({"drive": folder, "kind": device, "label": None, "serial": None, "file_system": system_,
                         "writable": "rw" in options.split(",")})
    return rows, ["/proc/mounts"], []


def neighbours():
    if not os.path.exists("/proc/net/arp"):
        return [], [], ["/proc/net/arp is not there"]
    rows = []
    for line in _text("/proc/net/arp").splitlines()[1:]:
        f = line.split()
        rows.append({"address": f[0], "hardware": f[3], "interface": f[5], "kind": f[2]})
    return rows, ["/proc/net/arp (IPv4)"], []


def autostart():
    rows, touched, problems = [], [], []
    for folder in ("/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/systemd/system",
                   "/etc/systemd/user", "/etc/xdg/autostart", "/etc/init.d", "/etc/profile.d", os.path.expanduser("~/.config/autostart"),
                   os.path.expanduser("~/.config/systemd/user")):
        if not os.path.isdir(folder):
            continue
        touched.append(f"{folder} (names only)")
        try:
            for e in sorted(os.scandir(folder), key=lambda e: e.name):
                rows.append({"whose": "user" if folder.startswith(os.path.expanduser("~")) else "computer", "where": folder, "name": e.name,
                             "command": os.readlink(e.path) if e.is_symlink() else None, "key_written": _time(e.stat(follow_symlinks=False).st_mtime)})
        except OSError as exc:
            problems.append(f"{folder}: {exc.strerror}")
    for path in ("/etc/crontab", "/etc/rc.local"):
        if os.path.exists(path):
            rows.append({"whose": "computer", "where": "/etc", "name": os.path.basename(path), "command": None, "key_written": _time(os.stat(path).st_mtime)})
            touched.append(f"{path} (name and date only)")
    return rows, touched, problems


PARTS = {"system": system, "processes": processes, "connections": connections, "services": services, "sessions": sessions, "volumes": volumes,
         "neighbours": neighbours, "autostart": autostart}
