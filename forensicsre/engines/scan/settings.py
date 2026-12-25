"""Weak settings of a Linux system, only read (va-05, gap G58): SSH server, rights of important files, accounts, open ports.

Each check names its source: the number in the "CIS Ubuntu Linux 24.04 LTS Benchmark" (numbers taken from the references of the SCAP Security Guide
0.1.79, profile Level 1 Server). Analogy: walking round a house with a checklist and noting which doors are not as the list wants them; no door is tried.
"Differs" means: not as the list recommends. It does not mean that somebody can get in.
"""
from __future__ import annotations

import glob
import ipaddress
import os
import re
import stat
from pathlib import Path

GUIDE = "CIS Ubuntu Linux 24.04 LTS Benchmark"
MAX_INCLUDES = 64
# what OpenSSH does when the option is not written (sshd_config(5), OpenSSH 10)
DEFAULTS = {"permitrootlogin": "prohibit-password", "permitemptypasswords": "no", "maxauthtries": "6", "logingracetime": "120", "maxsessions": "10", "maxstartups": "10:30:100",
            "clientaliveinterval": "0", "clientalivecountmax": "3", "hostbasedauthentication": "no", "ignorerhosts": "yes", "permituserenvironment": "no", "usepam": "no",
            "loglevel": "INFO", "banner": "none", "passwordauthentication": "yes", "x11forwarding": "no", "port": "22"}
WEAK = {"ciphers": r"(?:3des|blowfish|cast128|arcfour|rijndael|aes\d+-cbc)", "macs": r"(?:hmac-md5|hmac-ripemd|hmac-sha1-96|umac-64|hmac-sha1(?![\w-]*\d{3}))",
        "kexalgorithms": r"(?:diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1)"}


DENIED = ".forensicsre-denied"                                            # stands next to a file that the other computer did not let us read (va-18)


def _inside(system: Path, name: str) -> Path:
    return Path(system) / name.lstrip("/")


def _read(path: Path) -> str | None:
    """None: the file is not there. PermissionError goes up."""
    if path.with_name(path.name + DENIED).exists():
        raise PermissionError(f"{path.name}: not readable for the user of the login")
    try:
        return path.read_bytes()[:4 << 20].decode("utf-8", "replace")
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
        return None


# ------------------------------------------------------------------------------------------------ sshd_config
def _seconds(text: str) -> int | None:
    """"2m30s" -> 150"""
    if not re.fullmatch(r"(?:\d+[smhdw]?)+", text.lower(), re.ASCII):
        return None
    return sum(int(n) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[u] for n, u in re.findall(r"(\d+)([smhdw]?)", text.lower()))


def sshd(system) -> dict | None:
    """{"values": {option: (value, file and line)}, "match": [options inside Match blocks], "files", "notes"}; the first value wins, as sshd does it."""
    out = {"values": {}, "match": [], "files": [], "notes": []}

    def load(name: str, depth: int, inside: bool) -> bool:
        path = _inside(system, name)
        try:
            text = _read(path)
        except PermissionError:
            out["notes"].append(f"{name} may not be read with the rights of this user")
            return inside
        if text is None:
            return inside
        out["files"].append(name)
        for number, line in enumerate(text.splitlines(), 1):
            found = re.match(r"\s*([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.*?)\s*$", line)
            if not found or line.lstrip().startswith("#"):
                continue
            key, value = found[1].lower(), re.sub(r"\s+#.*$", "", found[2]).strip().strip('"')
            if key == "include":
                for pattern in value.split():
                    pattern = pattern if pattern.startswith("/") else "/etc/ssh/" + pattern
                    base = str(_inside(system, "/"))
                    for hit in sorted(glob.glob(os.path.join(glob.escape(base), pattern.lstrip("/")))):
                        if depth >= 16 or len(out["files"]) >= MAX_INCLUDES:
                            out["notes"].append("too many included files; the rest was not read")
                            break
                        load("/" + Path(hit).relative_to(base).as_posix(), depth + 1, inside)
            elif key == "match":
                inside = value.lower() != "all"
            elif inside:
                out["match"].append((key, value, f"{name}:{number}"))
            else:
                out["values"].setdefault(key, (value, f"{name}:{number}"))
        return inside

    if not _inside(system, "/etc/ssh/sshd_config").is_file():
        return None
    load("/etc/ssh/sshd_config", 0, False)
    return out


def _small(text, limit) -> bool | None:
    return 0 < int(text) <= limit if text.isascii() and text.isdigit() else None


def _starts(text: str) -> bool | None:
    parts = text.split(":")
    if not all(p.isascii() and p.isdigit() for p in parts) or len(parts) not in (1, 3):
        return None
    return int(parts[0]) <= 10 and (len(parts) == 1 or int(parts[1]) <= 30 and int(parts[2]) <= 60)


SSH = [   # (CIS number, what the list wants, option, test of the value)
    ("5.1.5", "a warning text before the login", "banner", lambda v: v.lower() != "none"),
    ("5.1.7", "ClientAliveInterval above 0 (silent connections end)", "clientaliveinterval", lambda v: None if _seconds(v) is None else _seconds(v) > 0),
    ("5.1.7", "ClientAliveCountMax above 0", "clientalivecountmax", lambda v: int(v) > 0 if v.isascii() and v.isdigit() else None),
    ("5.1.10", "HostbasedAuthentication no", "hostbasedauthentication", lambda v: v.lower() == "no"),
    ("5.1.11", "IgnoreRhosts yes", "ignorerhosts", lambda v: v.lower() == "yes"),
    ("5.1.13", "LoginGraceTime 1 to 60 seconds", "logingracetime", lambda v: None if _seconds(v) is None else 0 < _seconds(v) <= 60),
    ("5.1.14", "LogLevel INFO or VERBOSE", "loglevel", lambda v: v.upper() in ("INFO", "VERBOSE")),
    ("5.1.16", "MaxAuthTries 4 or less", "maxauthtries", lambda v: _small(v, 4)),
    ("5.1.17", "MaxSessions 10 or less", "maxsessions", lambda v: _small(v, 10)),
    ("5.1.18", "MaxStartups 10:30:60 or less", "maxstartups", _starts),
    ("5.1.19", "PermitEmptyPasswords no", "permitemptypasswords", lambda v: v.lower() == "no"),
    ("5.1.20", "PermitRootLogin no", "permitrootlogin", lambda v: v.lower() == "no"),
    ("5.1.21", "PermitUserEnvironment no", "permituserenvironment", lambda v: v.lower() == "no"),
    ("5.1.22", "UsePAM yes", "usepam", lambda v: v.lower() == "yes"),
]


def _row(number: str, wanted: str, state: bool | None, seen: str) -> dict:
    return {"source": f"{GUIDE} {number}", "wanted": wanted, "state": {True: "as recommended", False: "differs", None: "not known"}[state], "seen": seen}


def check_ssh(system) -> tuple:
    """(rows, facts, notes)"""
    conf = sshd(system)
    if conf is None:
        return [], {}, ["there is no /etc/ssh/sshd_config: the SSH server was not checked"]
    rows, values = [], conf["values"]

    def value(option):
        return values[option] if option in values else (DEFAULTS.get(option, ""), "not written, default of OpenSSH")
    named = [k for k in ("allowusers", "allowgroups", "denyusers", "denygroups") if k in values]
    rows.append(_row("5.1.4", "who may log in is limited (AllowUsers, AllowGroups, DenyUsers or DenyGroups)", bool(named), ", ".join(named) or "none of the four is written"))
    for number, wanted, option, good in SSH:
        text, where = value(option)
        rows.append(_row(number, wanted, good(text), f"{option} {text} ({where})"))
    for number, option in (("5.1.6", "ciphers"), ("5.1.12", "kexalgorithms"), ("5.1.15", "macs")):
        if option not in values or values[option][0][:1] in "+-^":
            rows.append(_row(number, f"no weak {option}", None, f"{option}: the program's own list is used; it is not in the file"))
            continue
        weak = [x for x in values[option][0].split(",") if re.match(WEAK[option], x.strip(), re.I)]
        rows.append(_row(number, f"no weak {option}", not weak, ("weak: " + ", ".join(weak)) if weak else f"none of the known weak ones ({values[option][1]})"))
    notes = list(conf["notes"])
    if conf["match"]:
        notes.append("Match blocks hold other values for some users or addresses; they were listed, not judged: " + "; ".join(f"{k} {v} ({w})" for k, v, w in conf["match"][:10]))
    facts = {k: value(k)[0] for k in ("port", "passwordauthentication", "x11forwarding")}
    return rows, facts, notes


# ------------------------------------------------------------------------------------------------ rights of files
FILES = [   # (CIS number, file, highest rights, groups that may own it)
    ("5.1.1", "/etc/ssh/sshd_config", 0o600, ("root",)), ("7.1.1", "/etc/passwd", 0o644, ("root",)), ("7.1.2", "/etc/passwd-", 0o644, ("root",)),
    ("7.1.3", "/etc/group", 0o644, ("root",)), ("7.1.4", "/etc/group-", 0o644, ("root",)), ("7.1.5", "/etc/shadow", 0o640, ("root", "shadow")),
    ("7.1.6", "/etc/shadow-", 0o640, ("root", "shadow")), ("7.1.7", "/etc/gshadow", 0o640, ("root", "shadow")), ("7.1.8", "/etc/gshadow-", 0o640, ("root", "shadow")),
    ("7.1.10", "/etc/security/opasswd", 0o600, ("root",)), ("7.1.10", "/etc/security/opasswd.old", 0o600, ("root",)),
    ("1.4.2", "/boot/grub/grub.cfg", 0o600, ("root",)), ("1.6.4", "/etc/motd", 0o644, ("root",)), ("1.6.5", "/etc/issue", 0o644, ("root",)), ("1.6.6", "/etc/issue.net", 0o644, ("root",)),
]


def _groups(system) -> dict:
    try:
        text = _read(_inside(system, "/etc/group")) or ""
    except PermissionError:
        text = ""
    return {int(p[2]): p[0] for p in (line.split(":") for line in text.splitlines()) if len(p) > 2 and p[2].isdigit()}


def judge_file(mode: int, uid: int, group: str, highest: int, groups: tuple) -> bool:
    return not stat.S_IMODE(mode) & ~highest & 0o7777 and uid == 0 and group in groups


def check_files(system, lstat=os.lstat) -> tuple:
    if os.name != "posix" and lstat is os.lstat:
        return [], ["rights and owners of files were not checked: this computer does not keep Linux rights"]
    names, rows, notes, work = _groups(system), [], [], list(FILES)
    folder = _inside(system, "/etc/ssh")
    try:
        for path in sorted(folder.glob("ssh_host_*_key")) if folder.is_dir() else []:
            work.append(("5.1.2", f"/etc/ssh/{path.name}", 0o600, ("root",)))
            work.append(("5.1.3", f"/etc/ssh/{path.name}.pub", 0o644, ("root",)))
        for path in sorted((folder / "sshd_config.d").glob("*.conf")) if (folder / "sshd_config.d").is_dir() else []:
            work.append(("5.1.1", f"/etc/ssh/sshd_config.d/{path.name}", 0o600, ("root",)))
    except PermissionError:
        notes.append("/etc/ssh may not be listed with the rights of this user")
    for number, name, highest, groups in work:
        try:
            info = lstat(_inside(system, name))
        except (FileNotFoundError, NotADirectoryError):
            continue
        except PermissionError:
            rows.append(_row(number, f"{name}: rights {highest:o} or less", None, "may not be looked at with the rights of this user"))
            continue
        group = names.get(info.st_gid, str(info.st_gid))
        link = stat.S_ISLNK(info.st_mode)
        rows.append(_row(number, f"{name}: rights {highest:o} or less, owner root, group {' or '.join(groups)}",
                         None if link else judge_file(info.st_mode, info.st_uid, group, highest, groups),
                         "is a link, the target was not followed" if link else f"rights {stat.S_IMODE(info.st_mode):o}, owner number {info.st_uid}, group {group}"))
    return rows, notes


# ------------------------------------------------------------------------------------------------ accounts and ports
def check_accounts(system) -> tuple:
    rows, notes = [], []
    passwd = _read(_inside(system, "/etc/passwd"))
    if passwd is None:
        return [], ["there is no /etc/passwd: accounts were not checked"]
    users = [line.split(":") for line in passwd.splitlines() if line.count(":") >= 6]
    other = [u[0] for u in users if u[2] == "0" and u[0] != "root"]
    rows.append(_row("5.4.2.1", "only root has the user number 0", not other, f"others with 0: {', '.join(other)}" if other else f"{len(users)} accounts read"))
    try:
        shadow = _read(_inside(system, "/etc/shadow"))
    except PermissionError:
        shadow = None
        notes.append("/etc/shadow may not be read with the rights of this user: empty passwords were not checked")
    if shadow is not None:
        empty = [p[0] for p in (line.split(":") for line in shadow.splitlines()) if len(p) > 1 and p[1] == ""]
        rows.append(_row("7.2.2", "no account without a password", not empty, f"without: {', '.join(empty)}" if empty else "none (only whether the field is empty was looked at)"))
    return rows, notes


def _address(text: str) -> tuple:
    raw, port = text.split(":")
    words = [int(raw[i:i + 8], 16).to_bytes(4, "little") for i in range(0, len(raw), 8)]
    return str(ipaddress.ip_address(b"".join(words))), int(port, 16)


def open_ports(system) -> list | None:
    """[(protocol, address, port, user number)] of the waiting sockets in proc/net; None when that folder is not there (a copy of a disk)."""
    out, seen = [], False
    for name, waiting in (("tcp", "0A"), ("tcp6", "0A"), ("udp", "07"), ("udp6", "07")):
        try:
            text = _read(_inside(system, f"/proc/net/{name}"))
        except OSError:
            text = None
        if text is None:
            continue
        seen = True
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) > 7 and parts[3] == waiting:
                try:
                    out.append((name, *_address(parts[1]), int(parts[7])))
                except ValueError:
                    continue
    return sorted(set(out), key=lambda r: (r[0], r[2], r[1])) if seen else None


def reachable(address: str) -> bool:
    """Does the socket wait on more than this computer itself?"""
    return not ipaddress.ip_address(address).is_loopback
