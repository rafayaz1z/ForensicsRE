"""The rest of CIS Ubuntu 24.04 Level 1 for servers (vx-06, gap G58): mounts, kernel modules, clients, clock, cron, single firewall rules, sudo, password modules,
system accounts, logging, home folders. Only files are read; nothing is started, nothing is changed.

Analogy: the second half of a house inspection: after the front door (settings.py) and the wiring (benchmark.py) now the windows, the cellar and the key box.
A point that does not belong to this system (no desktop, another firewall) is left out; a file that may not be read gives "not known", never "as recommended".
"""
from __future__ import annotations

import os
import re
import stat
import time
from datetime import date

from .benchmark import _listed, _try, written
from .hardening import SERVERS
from .settings import DENIED, _groups, _inside, _row, open_ports, reachable

MODULES = {"cramfs": "1.1.1.1", "freevxfs": "1.1.1.2", "hfs": "1.1.1.3", "hfsplus": "1.1.1.4", "jffs2": "1.1.1.5", "usb-storage": "1.1.1.9"}
PLACES = {"/tmp": ("1.1.2.1", "nodev nosuid noexec", {"nodev": 2, "nosuid": 3, "noexec": 4}), "/dev/shm": ("1.1.2.2", "", {"nodev": 2, "nosuid": 3, "noexec": 4}), "/home": ("1.1.2.3", "", {"nodev": 2, "nosuid": 3}),
          "/var": ("1.1.2.4", "", {"nodev": 2, "nosuid": 3}), "/var/tmp": ("1.1.2.5", "", {"nodev": 2, "nosuid": 3, "noexec": 4}), "/var/log": ("1.1.2.6", "", {"nodev": 2, "nosuid": 3, "noexec": 4}),
          "/var/log/audit": ("1.1.2.7", "", {"nodev": 2, "nosuid": 3, "noexec": 4})}
CLIENTS = [("1.5.4", "prelink"), ("2.2.1", "nis"), ("2.2.2", "rsh-client"), ("2.2.3", "talk"), ("2.2.4", "telnet"), ("2.2.4", "inetutils-telnet"), ("2.2.5", "ldap-utils"), ("2.2.6", "ftp"), ("2.2.6", "tnftp")]
CRON = [("2.4.1.2", "/etc/crontab", 0o600), ("2.4.1.3", "/etc/cron.hourly", 0o700), ("2.4.1.4", "/etc/cron.daily", 0o700), ("2.4.1.5", "/etc/cron.weekly", 0o700), ("2.4.1.6", "/etc/cron.monthly", 0o700),
        ("2.4.1.7", "/etc/cron.d", 0o700)]
SECURE_PATHS = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# log files: (pattern, highest rights, owners, groups); the first one that fits wins, after the CIS text of 6.1.4.1
LOGS = [(r"(?:.*/)?(?:lastlog|wtmp|btmp)(?:[.-].*)?", 0o664, ("root",), ("root", "utmp")), (r"waagent\.log.*|cloud-init\.log.*|localmessages.*", 0o644, ("root", "syslog"), ("root", "adm")),
        (r"(?:.*/)?(?:secure|auth\.log|syslog|messages).*", 0o640, ("root", "syslog"), ("root", "adm")), (r"(?:gdm3?|sssd)/.*", 0o660, ("root", "gdm", "sssd"), ("root", "gdm", "gdm3", "sssd")),
        (r".*\.journal~?", 0o640, ("root",), ("root", "systemd-journal")), (r"apt/.*", 0o644, ("root",), ("root", "adm")), (r"landscape/.*", 0o644, ("root", "landscape"), ("root", "landscape"))]
# what run.py vuln login copies in addition, and whose rights it asks for
COPY = ["/etc/fstab", "/etc/default/apport", "/etc/default/grub", "/etc/security/limits.conf", "/etc/gdm3/custom.conf", "/etc/systemd/timesyncd.conf", "/etc/chrony/chrony.conf", "/etc/ufw/user.rules", "/etc/ufw/user6.rules",
        "/etc/ufw/before.rules", "/etc/nftables.conf", "/etc/iptables/rules.v4", "/etc/iptables/rules.v6", "/etc/sudoers", "/etc/pam.d/su", "/etc/pam.d/common-session", "/etc/pam.d/common-session-noninteractive",
        "/etc/security/pwhistory.conf", "/etc/shells", "/etc/profile", "/etc/bash.bashrc", "/etc/rsyslog.conf", "/etc/systemd/journal-upload.conf",
        "/etc/cron.allow", "/etc/cron.deny", "/etc/at.allow", "/etc/at.deny"]
GLOBS = ["/etc/security/limits.d/*.conf", "/etc/modprobe.d/*.conf", "/usr/lib/modprobe.d/*.conf", "/etc/dconf/db/*.d/*", "/etc/sudoers.d/*", "/etc/profile.d/*.sh", "/etc/rsyslog.d/*.conf", "/etc/chrony/conf.d/*.conf", "/etc/chrony/sources.d/*.sources",
         "/etc/systemd/timesyncd.conf.d/*.conf"]
# of these only the named lines are taken: they may hold the (hashed) password of the boot menu or other secrets
LINES = {**{n: r"s/^([[:space:]]*password_pbkdf2[[:space:]]+[^[:space:]]+[[:space:]]+grub[.]pbkdf2).*/\1/p;/^[[:space:]]*set superusers=/p;/^[[:space:]]*linux/p"
            for n in ("/boot/grub/grub.cfg", "/boot/grub/user.cfg")},                     # vx-18: the kernel lines too (audit=1 of Level 2)
         **{n: r"/^[[:space:]]*umask[[:space:]]+[0-7]+/p" for n in ("/root/.profile", "/root/.bashrc", "/root/.bash_profile")}}
RIGHTS = [name for _, name, _ in CRON] + ["/etc/cron.allow", "/etc/cron.deny", "/etc/at.allow", "/etc/at.deny", "/etc/shells", *SECURE_PATHS.split(":"), "/snap/bin", "/usr/games", "/usr/local/games",
                                          "/var/log/*", "/var/log/*/*", "/home/*", "/home/*/.*"]


class System:
    """One system under a folder, with everything that the points ask for more than once."""

    def __init__(self, base, lstat=os.lstat, services: list | None = None, rules: str | None = None):
        self.base, self.lstat, self.services, self.rules, self.notes = base, lstat, services, rules, []
        self.rights = os.name == "posix" or lstat is not os.lstat
        self.copied = lstat is not os.lstat
        status = self.text("/var/lib/dpkg/status") or ""
        self.packages = {m[1]: m[2] for m in re.finditer(r"(?m)^Package: (\S+)\nStatus: \S+ \S+ installed\n(?:.*\n)*?Version: (\S+)", status.replace("\r\n", "\n"))} if status else {}
        self.users = [p for p in (x.split(":") for x in (self.text("/etc/passwd") or "").splitlines()) if len(p) > 6]
        self.group_names = _groups(base)
        self.user_names = {int(u[2]): u[0] for u in self.users if u[2].isdigit()}

    def text(self, name: str) -> str | None:
        return _try(self.base, name, self.notes)

    def denied(self, name: str) -> bool:
        """There, but not readable for us: the point stays open."""
        path = _inside(self.base, name)
        try:
            if path.with_name(path.name + DENIED).exists():
                return True
            with open(path, "rb"):
                return False
        except (PermissionError, IsADirectoryError):
            return not path.is_dir()
        except OSError:
            return False

    def merged(self, names: list) -> str:
        return "\n".join(t for n in names if (t := self.text(n)))

    def folder(self, name: str, ending: str = ".conf") -> list:
        try:
            return [f"{name}/{p.name}" for p in sorted(_inside(self.base, name).glob(f"*{ending}")) if not p.name.endswith(DENIED)]
        except OSError:
            return []

    def enabled(self, *units: str) -> bool | None:
        """Is one of these units started with the system? Read from the links below /etc/systemd/system, or from the list of the login."""
        if self.services is not None:
            return any(u in self.services for u in units)
        top = _inside(self.base, "/etc/systemd/system")
        try:
            if not top.is_dir():
                return None
            links = {p.name for pattern in ("*.wants/*", "*.requires/*") for p in top.glob(pattern)}
        except OSError:
            return None
        for unit in units:
            here = top / unit
            masked = here.is_symlink() and os.readlink(here) == "/dev/null"
            if unit in links and not masked:
                return True
        return False

    def who(self, name: str) -> tuple | None:
        """(rights, owner, group, kind) or None when it is not there; PermissionError goes up."""
        try:
            info = self.lstat(_inside(self.base, name))
        except (FileNotFoundError, NotADirectoryError):
            return None
        return stat.S_IMODE(info.st_mode), self.user_names.get(info.st_uid, str(info.st_uid)), self.group_names.get(info.st_gid, str(info.st_gid)), info.st_mode

    def judge(self, number: str, name: str, highest: int, groups: tuple = ("root",), owners: tuple = ("root",)) -> dict | None:
        wanted = f"{name}: rights {highest:o} or less, owner {' or '.join(owners)}, group {' or '.join(groups)}"
        if not self.rights:
            return None
        try:
            got = self.who(name)
        except PermissionError:
            return _row(number, wanted, None, "may not be looked at with the rights of this user")
        if got is None:
            return None
        if stat.S_ISLNK(got[3]):
            return _row(number, wanted, None, "is a link, the target was not followed")
        return _row(number, wanted, not got[0] & ~highest and got[1] in owners and got[2] in groups, f"rights {got[0]:o}, owner {got[1]}, group {got[2]}")


def _active_lines(text: str | None, marks: str = "#") -> list:
    return [x.strip() for x in (text or "").splitlines() if x.strip() and x.strip()[0] not in marks]


def _present(s: System, number: str, name: str, wanted: bool) -> dict:
    there = name in s.packages
    return _row(number, f"the package {name} is {'' if wanted else 'not '}installed", there == wanted, f"version {s.packages[name]}" if there else "not installed")


def _started(s: System, number: str, what: str, units: tuple, wanted: bool) -> dict:
    state = s.enabled(*units)
    return _row(number, what, None if state is None else state == wanted, "not known here" if state is None else f"{units[0]} {'is' if state else 'is not'} started with the system")


# ------------------------------------------------------------------------------------------------ 1: mounts, modules, boot, desktop
def mounts(s: System) -> list:
    rows, live = [], s.text("/proc/mounts")
    source = "in use now" if live else "/etc/fstab"
    table = {}
    for line in _active_lines(live or s.text("/etc/fstab")):
        parts = line.split()
        if len(parts) > 3:
            table[parts[1].replace("\\040", " ")] = set(parts[3].split(","))
    if table:
        for place, (number, _, options) in PLACES.items():
            if place in ("/tmp", "/dev/shm"):
                rows.append(_row(f"{number}.1", f"{place} is a file system of its own", place in table, f"found ({source})" if place in table else f"not found ({source})"))
            for option, last in options.items() if place in table else ():
                rows.append(_row(f"{number}.{last}", f"{place} is mounted with {option}", option in table[place], f"options: {','.join(sorted(table[place]))[:150]} ({source})"))
    files = {}
    for folder in ("/usr/lib/modprobe.d", "/usr/local/lib/modprobe.d", "/run/modprobe.d", "/etc/modprobe.d"):
        files.update({n.rsplit("/", 1)[1]: n for n in s.folder(folder)})
    if files:
        lines = [x for n in files.values() for x in _active_lines(s.text(n))]
        for module, number in MODULES.items():
            name = module.replace("-", "[-_]")
            off = any(re.fullmatch(rf"install\s+{name}\s+(?:/usr)?/bin/(?:true|false)\b.*", x) for x in lines)
            listed = any(re.fullmatch(rf"blacklist\s+{name}", x) for x in lines)
            rows.append(_row(number, f"the kernel module {module} cannot be loaded (install ... /bin/false and blacklist)", off and listed, f"install line: {'yes' if off else 'no'}, blacklist line: {'yes' if listed else 'no'}"))
    return rows


def start(s: System) -> list:
    rows = []
    if s.packages:
        rows += [_present(s, "1.3.1.1", "apparmor", True), _present(s, "1.3.1.1", "apparmor-utils", True)]
    text = s.text("/sys/kernel/security/apparmor/profiles") if not s.copied else s.given.get("apparmor")    # over a login: read there with root rights (vx-18)
    if text:
        loose = [x.rsplit(" (", 1)[0] for x in text.splitlines() if x.endswith("(unconfined)")]
        rows.append(_row("1.3.1.3", "every AppArmor profile is in enforce or complain mode", not loose, f"{len(loose)} others: {', '.join(loose[:8])}" if loose else "all are"))
    names = ["/boot/grub/grub.cfg", "/boot/grub/user.cfg"]
    if any(s.text(n) is not None or s.denied(n) for n in names):
        text, closed = s.merged(names), s.denied(names[0])
        good = bool(re.search(r"(?m)^\s*set superusers=", text) and re.search(r"(?m)^\s*password_pbkdf2\s+\S+\s+grub\.pbkdf2", text))
        rows.append(_row("1.4.1", "the boot menu needs a password to be changed", None if closed else good, "grub.cfg may not be read" if closed else "superusers and password_pbkdf2 found" if good else "no superusers or no password_pbkdf2"))
        line = " ".join(re.findall(r"(?m)^\s*GRUB_CMDLINE_LINUX(?:_DEFAULT)?=(.*)$", s.text("/etc/default/grub") or ""))
        found = re.findall(r"\b(?:apparmor|security)=\w+", line)
        if "apparmor" in s.packages and s.text("/etc/default/grub") is not None:
            rows.append(_row("1.3.1.2", "AppArmor is written into the start line of the kernel (apparmor=1 security=apparmor)", set(found) == {"apparmor=1", "security=apparmor"},
                             " ".join(found) or "nothing about it in /etc/default/grub; Ubuntu's kernel switches it on by itself"))
    sysctl = written(s.base, s.notes)
    for number, key, want, what in (("1.5.1", "kernel.randomize_va_space", "2", "programs get changing addresses"), ("1.5.3", "fs.suid_dumpable", "0", "programs with special rights write no memory copies")):
        now, kept = (s.text("/proc/sys/" + key.replace(".", "/")) or "").strip(), sysctl.get(key, ("", ""))[0]
        if now or kept:
            rows.append(_row(number, f"{what} ({key} = {want}, also in a sysctl file)", now in ("", want) and kept == want, f"now {now or 'not known'}, files: {kept or 'not written'}"))
    limits = ["/etc/security/limits.conf", *s.folder("/etc/security/limits.d")]
    if any(s.text(n) is not None for n in limits):
        hard = re.search(r"(?m)^\s*\*\s+(?:hard|-)\s+core\s+0\b", s.merged(limits))
        rows.append(_row("1.5.3", "a crashed program leaves no memory copy (* hard core 0)", bool(hard), "written" if hard else "not written in the limits files"))
    live = s.text("/proc/sys/kernel/yama/ptrace_scope")
    if live is not None:
        value, kept = live.strip(), written(s.base, s.notes).get("kernel.yama.ptrace_scope", ("not written", ""))[0]
        rows.append(_row("1.5.2", "a program may not look into others (kernel.yama.ptrace_scope 1 to 3, now and in the files)", value in "123" and kept in ("1", "2", "3"), f"now {value}, files: {kept}"))
    if "apport" in s.packages:
        off = re.search(r"(?m)^\s*enabled\s*=\s*0", s.text("/etc/default/apport") or "")
        state = s.enabled("apport.service")
        rows.append(_row("1.5.5", "crash reports (apport) are switched off", bool(off) or state is False, f"enabled=0 {'is' if off else 'is not'} written; apport.service {'is not' if state is False else 'is'} started"))
    return rows


def desktop(s: System) -> list:
    """GNOME settings in the dconf folders; only when the GNOME login screen is installed."""
    if "gdm3" not in s.packages:
        return []
    values, locks = {}, set()
    top = _inside(s.base, "/etc/dconf/db")
    try:
        paths = [p for p in sorted(top.glob("*.d/**/*")) if p.is_file()]
    except OSError:
        paths = []
    for path in paths:
        name, section = "/" + path.relative_to(s.base).as_posix(), ""
        for line in _active_lines(s.text(name)):
            if "/locks/" in name:
                locks.add(line.strip("/"))
            elif line.startswith("["):
                section = line.strip("[]")
            elif "=" in line:
                key, _, value = line.partition("=")
                values[f"{section}/{key.strip()}"] = value.strip()
    def number_of(key):
        found = re.search(r"(\d+)$", values.get(key, ""))
        return int(found[1]) if found else None
    rows, saver, media = [], "org/gnome/desktop/screensaver", "org/gnome/desktop/media-handling"
    shown = lambda key: values.get(key, "not written")  # noqa: E731
    def add(number, wanted, good, *keys):
        rows.append(_row(number, wanted, good, "; ".join(f"{k.rsplit('/', 1)[1]}: {shown(k)}" for k in keys)))
    screen = "org/gnome/login-screen"
    add("1.7.2", "the graphical login shows a warning text", values.get(f"{screen}/banner-message-enable") == "true" and bool(values.get(f"{screen}/banner-message-text", "").strip("'\"")), f"{screen}/banner-message-enable", f"{screen}/banner-message-text")
    add("1.7.3", "the graphical login does not list the users", values.get(f"{screen}/disable-user-list") == "true", f"{screen}/disable-user-list")
    idle, wait = number_of("org/gnome/desktop/session/idle-delay"), number_of(f"{saver}/lock-delay")
    add("1.7.4", "the screen locks itself after 1 to 900 seconds, at most 5 seconds later", idle is not None and 0 < idle <= 900 and wait is not None and wait <= 5, "org/gnome/desktop/session/idle-delay", f"{saver}/lock-delay")
    def locked(number, what, *keys):
        free = [k for k in keys if k not in locks]
        rows.append(_row(number, f"users cannot change {what}", not free, f"not locked: {', '.join(k.rsplit('/', 1)[1] for k in free)}" if free else "locked"))
    locked("1.7.5", "the screen lock", "org/gnome/desktop/session/idle-delay", f"{saver}/lock-delay")
    add("1.7.6", "removable media are not opened on their own", values.get(f"{media}/automount") == "false" and values.get(f"{media}/automount-open") == "false", f"{media}/automount", f"{media}/automount-open")
    locked("1.7.7", "the opening of media", f"{media}/automount", f"{media}/automount-open")
    add("1.7.8", "programs on removable media are never started on their own", values.get(f"{media}/autorun-never") == "true", f"{media}/autorun-never")
    locked("1.7.9", "the starting of programs on media", f"{media}/autorun-never")
    part = re.search(r"(?ms)^\[xdmcp\](.*?)(?=^\[|\Z)", s.text("/etc/gdm3/custom.conf") or "")
    on = bool(part and re.search(r"(?mi)^\s*enable\s*=\s*true", part[1]))
    rows.append(_row("1.7.10", "nobody can open a graphical login over the network (XDMCP)", not on, "Enable=true is written" if on else "not switched on"))
    return rows


# ------------------------------------------------------------------------------------------------ 2 and 3: programs, clock, cron
def programs(s: System) -> list:
    rows = [_present(s, number, name, False) for number, name in CLIENTS] if s.packages else []
    if s.enabled("x.service") is None:
        s.notes.append("which servers and programs are started with the system is not known here")
    for number in sorted(set(SERVERS.values()), key=lambda n: int(n.rpartition(".")[2])) if s.enabled("x.service") is not None else ():
        units = [f"{name}.{kind}" for name, n in SERVERS.items() if n == number for kind in ("service", "socket")]
        on = [s.enabled(u) for u in units]
        rows.append(_row(number, f"the server {' / '.join(dict.fromkeys(u.rpartition('.')[0] for u in units))} is not started with the system", None if None in on else not any(on),
                         "not known here" if None in on else f"started: {', '.join(u for u, o in zip(units, on) if o)}" if any(on) else "not started"))
    ports = open_ports(s.base)
    if ports is not None:
        mail = sorted({p[2] for p in ports if p[0].startswith("tcp") and p[2] in (25, 465, 587) and reachable(p[1])})
        rows.append(_row("2.1.21", "mail is only taken from this computer itself", not mail, f"open for others: {', '.join(map(str, mail))}" if mail else "no open mail port for others"))
    if s.packages:
        chrony, simple = "chrony" in s.packages and s.enabled("chrony.service", "chronyd.service"), "systemd-timesyncd" in s.packages and s.enabled("systemd-timesyncd.service")
        rows.append(_row("2.3.1.1", "exactly one program sets the clock", None if None in (chrony, simple) else bool(chrony) != bool(simple), f"chrony: {'on' if chrony else 'off'}, systemd-timesyncd: {'on' if simple else 'off'}"))
        if simple:
            text = s.merged(["/etc/systemd/timesyncd.conf", *s.folder("/etc/systemd/timesyncd.conf.d")])
            found = re.findall(r"(?m)^\s*(?:Fallback)?NTP\s*=\s*(\S.*)$", text)
            rows.append(_row("2.3.2.1", "the time servers of systemd-timesyncd are written down", bool(found), " ".join(found)[:120] or "no NTP= line"))
        if chrony:
            lines = _active_lines(s.merged(["/etc/chrony/chrony.conf", *s.folder("/etc/chrony/conf.d"), *s.folder("/etc/chrony/sources.d", ".sources")]), "#!;%")
            found = [x for x in lines if re.match(r"(?:server|pool)\s+\S", x)]
            rows.append(_row("2.3.3.1", "chrony has time servers", bool(found), f"{len(found)} lines, first: {found[0][:80]}" if found else "no server or pool line"))
            user = next((x.split()[1] for x in lines if re.match(r"user\s+\S", x)), None)
            rows.append(_row("2.3.3.2", "chrony does not run as root (user _chrony)", user in (None, "_chrony"), f"user {user}" if user else "not written; Ubuntu's chrony is built with the user _chrony"))
    if "cron" in s.packages or not s.packages and s.text("/etc/crontab") is not None:
        rows.append(_started(s, "2.4.1.1", "cron is started with the system", ("cron.service",), True))
        rows += [r for number, name, highest in CRON if (r := s.judge(number, name, highest))]
        rows += _allow(s, "2.4.1.8", "cron", ("root", "crontab"))
    if "at" in s.packages:
        rows += _allow(s, "2.4.2.1", "at", ("root", "daemon"))
    air = _inside(s.base, "/sys/class/net")
    try:
        cards = [p.name for p in sorted(air.iterdir()) if (p / "wireless").exists()] if air.is_dir() else None
    except OSError:
        cards = None
    if cards is not None:
        rows.append(_row("3.1.2", "no wireless network card is in use", not cards, ", ".join(cards) or "none found"))
    if "bluez" in s.packages:
        rows.append(_started(s, "3.1.3", "Bluetooth is not started with the system", ("bluetooth.service",), False))
    return rows


def _allow(s: System, number: str, name: str, groups: tuple) -> list:
    """Who may plan jobs: a list of allowed users has to exist."""
    if not s.rights:
        return []
    rows, allow = [], s.judge(number, f"/etc/{name}.allow", 0o640, groups)
    rows.append(allow or _row(number, f"/etc/{name}.allow names who may plan jobs", False, "the file is not there"))
    deny = s.judge(number, f"/etc/{name}.deny", 0o640, groups)
    return rows + ([deny] if deny else [])


# ------------------------------------------------------------------------------------------------ 4: single firewall rules
def _waiting(s: System) -> set | None:
    ports = open_ports(s.base)
    return None if ports is None else {(p[0][:3], p[2], p[0].endswith("6")) for p in ports if reachable(p[1])}


def ufw_rules(text: str) -> list:
    """[{"action", "protocol", "port", "source", "in", "out"}] from the marks that ufw writes above each rule."""
    out = []
    for line in re.findall(r"(?m)^### tuple ### (.*)$", text or ""):
        parts = line.split()
        if len(parts) < 7 or parts[0].startswith("route:"):
            continue
        rest = parts[6:]
        way = next((x for x in reversed(parts) if re.match(r"(?:in|out)(?:_|$)", x)), "in")
        out.append({"action": parts[0].split("_")[0], "protocol": parts[1], "port": parts[2], "to": parts[3], "source": parts[5], "way": way.split("_")[0], "card": way.partition("_")[2], "rest": rest})
    return out


def _covers(port: str, number: int) -> bool:
    for part in port.split(","):
        low, _, high = part.partition(":")
        if part == "any" or low.isdigit() and int(low) <= number <= int(high or low):
            return True
    return False


def _ports_row(number: str, what: str, open_: set | None, covered) -> dict:
    if open_ is None:
        return _row(number, f"every open port has a rule in {what}", None, "the open ports are not known here (a copy of a disk)")
    bare = sorted({f"{p} {n}" for p, n, six in open_ if not covered(p, n, six)})
    return _row(number, f"every open port has a rule in {what}", not bare, f"without a rule: {', '.join(bare[:15])}" if bare else f"{len(open_)} open ports have one")


def chains(rules: str) -> list:
    """[{"family", "table", "name", "hook", "policy", "rules": [...]}] of a list in nft's language."""
    out, family, table, chain = [], "", "", None
    rules = re.sub(r"(?m)^(\s*chain \S+ \{)[ \t]*(\S.*)\}[ \t]*$", r"\1\n\2\n}", rules or "")       # a chain on one line
    for line in (x.strip() for x in rules.splitlines()):
        if found := re.match(r"table (\w+) (\S+) \{", line):
            family, table = found[1], found[2]
        elif found := re.match(r"chain (\S+) \{", line):
            chain = {"family": family, "table": table, "name": found[1], "hook": "", "policy": "accept", "rules": []}
            out.append(chain)
        elif line == "}":
            chain = None
        elif chain is not None and (found := re.match(r"type (\w+) hook (\w+) priority [^;]+;(?: policy (\w+);)?", line)):
            chain.update(hook=found[2] if found[1] == "filter" else "", policy=found[3] or "accept")
        elif chain is not None and line and not line.startswith("#"):
            chain["rules"].append(line)
    return out


def _loopback(lines: list, six: bool) -> tuple:
    """(accepted from lo, the loopback network from elsewhere is dropped) in rules of nft or iptables."""
    net = r"::1(?:/128)?" if six else r"127\.0\.0\.0/8"
    good = any(re.search(r'iif(?:name)? "?lo"? .*accept|-i lo\b.*-j ACCEPT', x) for x in lines)
    return good, any(re.search(rf"(?:saddr|-s) {net}\b.*(?:drop|-j DROP)", x) for x in lines)


def firewall(s: System) -> list:
    rows, waiting = [], _waiting(s)
    ufw, nft = "ufw" in s.packages, "nftables" in s.packages
    conf = re.search(r"(?mi)^\s*ENABLED\s*=\s*\"?(\w+)", s.text("/etc/ufw/ufw.conf") or "")
    ufw_on = bool(conf and conf[1].lower() == "yes")
    nft_on, own = s.enabled("nftables.service"), bool(_active_lines(s.text("/etc/iptables/rules.v4")))
    active = [n for n, on in (("ufw", ufw and ufw_on), ("nftables", nft and nft_on), ("iptables", own)) if on]
    if s.packages:
        rows.append(_row("4.1.1", "exactly one firewall program is in use", len(active) == 1, ", ".join(active) or "none of ufw, nftables and iptables-persistent is switched on"))
    if ufw and (ufw_on or not active):
        rows.append(_row("4.2.1", "the package ufw is installed", True, f"version {s.packages['ufw']}"))
        rows.append(_present(s, "4.2.2", "iptables-persistent", False))
        rows.append(_row("4.2.3", "ufw is switched on and started with the system", ufw_on and s.enabled("ufw.service") is not False, f"ENABLED={conf[1] if conf else 'not written'}"))
        usual = dict(re.findall(r"(?m)^\s*DEFAULT_(INPUT|OUTPUT|FORWARD)_POLICY\s*=\s*\"?(\w+)", s.text("/etc/default/ufw") or ""))
        rows.append(_row("4.2.7", "ufw drops what no rule allows, in all three directions", len(usual) == 3 and set(usual.values()) <= {"DROP", "REJECT"} and ufw_on,
                         (", ".join(f"{k.lower()} {v}" for k, v in usual.items()) or "no /etc/default/ufw") + ("" if ufw_on else "; ufw is switched off")))
        names = ["/etc/ufw/user.rules", "/etc/ufw/user6.rules"]
        if any(s.denied(n) for n in names):
            rows.append(_row("4.2.4", "single rules of ufw", None, "the rule files may not be read with the rights of this user"))
        else:
            rules = [r for n in names for r in ufw_rules(s.text(n))]
            lo = {w: any(r["action"] == "allow" and r["card"] == "lo" and r["way"] == w for r in rules) for w in ("in", "out")}
            off = {n: any(r["action"] in ("deny", "reject") and r["way"] == "in" and r["source"].startswith(n) for r in rules) for n in ("127.0.0.0/8", "::1")}
            short = [f"allow {w} on lo" for w, ok in lo.items() if not ok] + [f"deny in from {n}" for n, ok in off.items() if not ok]
            rows.append(_row("4.2.4", "ufw lets this computer talk to itself and refuses its inner addresses from outside (ufw status shows the rules)", not short, f"not written: {', '.join(short)}" if short else "all four rules found"))
            rows.append(_ports_row("4.2.6", "ufw", waiting, lambda p, n, _six: any(r["way"] == "in" and r["port"] != "any" and r["card"] != "lo" and r["protocol"] in ("any", p) and _covers(r["port"], n) for r in rules)))
    if nft and nft_on:
        kept = chains(s.text("/etc/nftables.conf") or "")
        now = chains(s.rules) if s.rules is not None else kept
        text = "in use now" if s.rules is not None else "from /etc/nftables.conf"
        rows.append(_row("4.3.4", "nftables has a table", bool(now), f"{len({c['table'] for c in now})} tables ({text})"))
        hooks = {c["hook"]: c for c in now if c["hook"]}
        lost = [h for h in ("input", "forward", "output") if h not in hooks]
        rows.append(_row("4.3.5", "there are base chains for input, forward and output", not lost, f"missing: {', '.join(lost)}" if lost else text))
        inputs = [x for c in now if c["hook"] == "input" for x in c["rules"]]
        (good, off), (_, off6) = _loopback(inputs, False), _loopback(inputs, True)
        rows.append(_row("4.3.6", "nftables accepts lo and drops the inner addresses from outside", good and off and off6, f"lo accepted: {good}, 127.0.0.0/8 dropped: {off}, ::1 dropped: {off6}"))
        loose = [h for h in ("input", "forward", "output") if hooks.get(h, {}).get("policy") != "drop"]
        rows.append(_row("4.3.8", "nftables drops what no rule allows", not loose, f"not drop: {', '.join(loose)}" if loose else "policy drop in all three"))
        rows.append(_row("4.3.10", "the rules of nftables come back after a restart", bool(kept), "chains in /etc/nftables.conf" if kept else "no chains in /etc/nftables.conf"))
    if own:
        for name, six, numbers in (("/etc/iptables/rules.v4", False, ("4.4.2.1", "4.4.2.2", "4.4.2.4")), ("/etc/iptables/rules.v6", True, ("4.4.3.1", "4.4.3.2", "4.4.3.4"))):
            lines = _active_lines(s.text(name))
            policy = dict(re.findall(r"(?m)^:(INPUT|FORWARD|OUTPUT) (\w+)", "\n".join(lines)))
            loose = [c for c in ("INPUT", "FORWARD", "OUTPUT") if policy.get(c) not in ("DROP", "REJECT")]
            rows.append(_row(numbers[0], f"iptables drops what no rule allows ({name})", not loose, f"not DROP: {', '.join(loose)}" if loose else "DROP in all three"))
            good, off = _loopback([x for x in lines if x.startswith("-A INPUT")], six)
            rows.append(_row(numbers[1], f"iptables accepts lo and drops the inner addresses from outside ({name})", good and off, f"lo accepted: {good}, inner addresses dropped: {off}"))
            rows.append(_ports_row(numbers[2], name, None if waiting is None else {w for w in waiting if w[2] == six},
                                   lambda p, n, _s, lines=lines: any(f"-p {p}" in x and (f := re.search(r"--dports? (\S+)", x)) and _covers(f[1], n) for x in lines if x.startswith("-A INPUT"))))
    return rows


# ------------------------------------------------------------------------------------------------ 5: sudo, password modules, accounts
def sudo(s: System) -> list:
    rows = [_row("5.2.1", "sudo is installed", any(n in s.packages for n in ("sudo", "sudo-ldap", "sudo-rs")), "found" if "sudo" in s.packages or "sudo-rs" in s.packages else "not installed")] if s.packages else []
    if s.denied("/etc/sudoers"):
        rows.append(_row("5.2.2", "the rules of sudo", None, "/etc/sudoers may not be read with the rights of this user"))
    elif s.text("/etc/sudoers") is not None:
        names = ["/etc/sudoers"] + [n for n in s.folder("/etc/sudoers.d", "") if not re.search(r"\.|~$", n.rsplit("/", 1)[1])]
        text = re.sub(r"\\\r?\n", " ", s.merged(names))
        lines = _active_lines(text)
        defaults = " , ".join(x for x in lines if x.startswith("Defaults"))
        pty = [x for x in re.findall(r"(!?)\buse_pty\b", defaults)]
        rows.append(_row("5.2.2", "sudo gives each command a terminal of its own (use_pty)", bool(pty) and "!" not in pty, "written" if pty else "not written"))
        log = re.search(r"\blogfile\s*=\s*\"?([^\s\",]+)", defaults)
        rows.append(_row("5.2.3", "sudo keeps a log file", bool(log), log[1] if log else "logfile= is not written"))
        free = [x for x in lines if re.search(r"!\s*authenticate\b", x)]
        rows.append(_row("5.2.5", "nobody is freed from typing the password again (!authenticate)", not free, f"{len(free)} lines" if free else "not found"))
        wait = re.findall(r"\btimestamp_timeout\s*=\s*(-?[\d.]+)", defaults)
        rows.append(_row("5.2.6", "sudo asks for the password again after at most 15 minutes", all(0 <= float(w) <= 15 for w in wait), f"timestamp_timeout {', '.join(wait)}" if wait else "not written, 15 minutes is built in"))
    text = s.text("/etc/pam.d/su")
    if text is not None:
        line = next((x for x in _active_lines(text) if re.match(r"auth\s+(?:required|requisite)\s+pam_wheel\.so\b", x)), "")
        group = re.search(r"\bgroup=(\S+)", line)
        members = next((p[3] for p in (g.split(":") for g in (s.text("/etc/group") or "").splitlines()) if len(p) > 3 and group and p[0] == group[1]), None)
        good = bool(line and "use_uid" in line and group and members == "")
        rows.append(_row("5.2.7", "su is only for an empty group (pam_wheel with use_uid and group=)", good, line and f"{line[:80]}; members: {members if members is not None else 'no such group'}" or "no pam_wheel line is switched on"))
    return rows


def passwords(s: System) -> list:
    rows = [_present(s, "5.3.1.1", "libpam-runtime", True), _present(s, "5.3.1.2", "libpam-modules", True), _present(s, "5.3.1.3", "libpam-pwquality", True)] if s.packages else []
    names = ("common-account", "common-auth", "common-password", "common-session", "common-session-noninteractive")
    pam = {n: _active_lines(s.text(f"/etc/pam.d/{n}")) for n in names}
    if not any(pam.values()):
        return rows
    lost = [n for n in names if pam[n] and not any("pam_unix.so" in x for x in pam[n])]
    rows.append(_row("5.3.2.1", "pam_unix is used in all five common files", not lost, f"not in: {', '.join(lost)}" if lost else "found"))
    quality = dict(re.findall(r"(?m)^\s*([a-z_]+)\s*=\s*(-?\d+)", s.merged([*s.folder("/etc/security/pwquality.conf.d"), "/etc/security/pwquality.conf"])))
    credit = {k: int(quality.get(k, 0)) for k in ("dcredit", "ucredit", "lcredit", "ocredit", "minclass")}
    good = credit["minclass"] >= 4 or all(credit[k] < 0 for k in ("dcredit", "ucredit", "lcredit", "ocredit"))
    rows.append(_row("5.3.3.2.3", "new passwords need several kinds of characters (minclass 4, or the four credits below 0)", good, ", ".join(f"{k} {v}" for k, v in credit.items())))
    conf = dict(re.findall(r"(?m)^\s*([a-z_]+)[ \t]*(?:=[ \t]*(\S+))?", re.sub(r"#.*", "", s.text("/etc/security/pwhistory.conf") or "")))
    line = next((x for x in pam["common-password"] if "pam_pwhistory.so" in x), "")
    keep = re.search(r"\bremember=(\d+)", line)
    many = int(keep[1]) if keep else int(conf["remember"]) if conf.get("remember", "").isdigit() else 0
    rows.append(_row("5.3.3.3.1", "the last 24 passwords cannot be used again", bool(line) and many >= 24, f"remember {many}" if line else "pam_pwhistory is not used"))
    for number, word, what in (("5.3.3.3.2", "enforce_for_root", "this also counts for root"), ("5.3.3.3.3", "use_authtok", "the check before it decides about the new password")):
        there = bool(line) and (re.search(rf"\b{word}\b", line) is not None or word in conf)
        rows.append(_row(number, f"pam_pwhistory: {what} ({word})", there, "written" if there else "not written" if line else "pam_pwhistory is not used"))
    unix = [x for part in pam.values() for x in part if "pam_unix.so" in x]
    old = [x for x in unix if re.search(r"\bremember=", x)]
    rows.append(_row("5.3.3.4.2", "pam_unix does not keep old passwords itself (remember)", not old, "written" if old else "not written"))
    own = [x for x in pam["common-password"] if "pam_unix.so" in x]
    rows.append(_row("5.3.3.4.4", "pam_unix takes the password that was already checked (use_authtok)", all("use_authtok" in x for x in own) if own else None, " ".join(own[0].split())[:100] if own else "no such line"))
    return rows


def accounts(s: System, today: date | None = None) -> list:
    rows, users = [], s.users
    if not users:
        return rows
    defs = dict(re.findall(r"(?m)^\s*([A-Z_]+)\s+(\S+)", s.text("/etc/login.defs") or ""))
    lowest = int(defs.get("UID_MIN", "1000")) if defs.get("UID_MIN", "1000").isdigit() else 1000
    closed = s.denied("/etc/shadow")
    shadow = {p[0]: p for p in (x.split(":") for x in ("" if closed else s.text("/etc/shadow") or "").splitlines()) if len(p) > 2}
    days = ((today or date.today()) - date(1970, 1, 1)).days
    if shadow or closed:
        later = [n for n, p in shadow.items() if p[2].isdigit() and int(p[2]) > days]
        rows.append(_row("5.4.1.6", "no password was changed in the future", None if closed else not later, "/etc/shadow may not be read" if closed else ", ".join(later) or "none"))
    zero = [u[0] for u in users if u[3] == "0" and u[0] not in ("root", "sync", "shutdown", "halt", "operator")]
    root = next((u for u in users if u[0] == "root"), None)
    rows.append(_row("5.4.2.2", "only root has the group number 0 as its own group", bool(root) and root[3] == "0" and not zero, f"others: {', '.join(zero)}" if zero else "root only"))
    groups = [g for g in (x.split(":") for x in (s.text("/etc/group") or "").splitlines()) if len(g) > 3]
    if groups:
        zero = [g[0] for g in groups if g[2] == "0" and g[0] != "root"]
        rows.append(_row("5.4.2.3", "only the group root has the number 0", not zero, ", ".join(zero) or "root only"))
    if shadow and "root" in shadow:
        secret = shadow["root"][1]
        rows.append(_row("5.4.2.4", "root has a password or is locked", secret != "", "empty" if not secret else "locked" if secret[:1] in "!*" else "has a password"))
    if s.rights:
        path = next((m[1] for m in [re.search(r"(?m)^ENV_SUPATH\s+PATH=(\S+)", s.text("/etc/login.defs") or "")] if m), SECURE_PATHS)
        bad = []
        for part in path.split(":"):
            got = s.who(part) if part.startswith("/") else None
            if got and stat.S_ISLNK(got[3]) and part.count("/") == 1:
                got = s.who("/usr" + part)
            if got is None or not part.startswith("/") or got[1] != "root" or got[0] & 0o022 or not stat.S_ISDIR(got[3]):
                bad.append(f"{part or 'empty part'} ({'not there' if got is None else f'rights {got[0]:o}, owner {got[1]}'})")
        rows.append(_row("5.4.2.5", "the search path of root holds only folders of root that others cannot change", not bad, "; ".join(bad) or path))
    masks = [m for n in ("/root/.profile", "/root/.bashrc", "/root/.bash_profile") for m in re.findall(r"(?m)^\s*umask\s+([0-7]{3,4})\b", s.text(n) or "")]
    closed = any(s.denied(n) for n in ("/root/.profile", "/root/.bashrc"))
    rows.append(_row("5.4.2.6", "new files of root are closed to others (umask 027 or stricter in root's own files)", None if closed else all(int(m, 8) & 0o027 == 0o027 for m in masks), "root's files may not be read" if closed else f"umask {', '.join(masks)}" if masks else "no umask line in root's files"))
    shells = {x for x in _active_lines(s.text("/etc/shells")) if x.startswith("/") and not x.endswith("nologin")} or {"/bin/sh", "/bin/bash"}
    def system(u):
        return u[2].isdigit() and int(u[2]) < lowest or u[0] == "nobody"
    can = [f"{u[0]} ({u[6]})" for u in users if system(u) and u[0] not in ("root", "halt", "sync", "shutdown") and not re.search(r"/(?:nologin|false)$", u[6])]
    rows.append(_row("5.4.2.7", "accounts of programs have no login shell", not can, ", ".join(can[:15]) or "none has one"))
    if shadow:
        loose = [u[0] for u in users if u[0] != "root" and u[6] not in shells and u[0] in shadow and shadow[u[0]][1][:1] not in ("!", "*")]
        rows.append(_row("5.4.2.8", "accounts without a login shell are locked", not loose, ", ".join(loose[:15]) or "all are"))
    names = ["/etc/profile", "/etc/bash.bashrc", *s.folder("/etc/profile.d", ".sh")]
    waits = [int(v) for v in re.findall(r"(?m)^\s*(?:typeset -xr\s+|declare -xr\s+|readonly\s+|export\s+)*TMOUT=(\d+)", s.merged(names))]
    rows.append(_row("5.4.3.2", "a shell without a key press closes after at most 900 seconds (TMOUT)", bool(waits) and all(0 < w <= 900 for w in waits), f"TMOUT {', '.join(map(str, waits))}" if waits else "not written"))
    return rows


# ------------------------------------------------------------------------------------------------ 6: logging
def logging(s: System) -> list:
    if s.text("/etc/systemd/journald.conf") is None and "systemd" not in s.packages:
        return logs(s) if s.rights else []
    rows, journal = [], s.merged(["/etc/systemd/journald.conf", *[f"/etc/systemd/journald.conf.d/{n}" for n in _listed(s.base, "/etc/systemd/journald.conf.d")]])
    masked = _inside(s.base, "/etc/systemd/system/systemd-journald.service")
    off = masked.is_symlink() and os.readlink(masked) == "/dev/null"
    rows.append(_row("6.1.1.1", "the journal is switched on", not off, "masked" if off else "systemd-journald starts by itself"))
    rsyslog = "rsyslog" in s.packages and s.enabled("rsyslog.service")
    forward = re.findall(r"(?mi)^\s*ForwardToSyslog\s*=\s*(\w+)", journal)
    storage, small = re.findall(r"(?mi)^\s*Storage\s*=\s*(\w+)", journal), re.findall(r"(?mi)^\s*Compress\s*=\s*(\w+)", journal)
    rows.append(_row("6.1.2.3", "the journal packs large entries (Compress=yes is written)", bool(small) and small[-1].lower() == "yes", f"Compress={small[-1]}" if small else "not written; yes is built in"))
    rows.append(_row("6.1.2.4", "the journal is kept after a restart (Storage=persistent is written)", bool(storage) and storage[-1].lower() == "persistent",
                     f"Storage={storage[-1]}" if storage else "not written; auto is built in: kept when the folder /var/log/journal is there"))
    on = bool(forward) and forward[-1].lower() in ("yes", "true", "1")
    if rsyslog is None:
        return rows
    if s.packages:
        rows.append(_row("6.1.1.4", "one logging system is in use", True, "rsyslog" if rsyslog else "the journal alone"))
    if rsyslog:
        rows += [_row("6.1.3.1", "rsyslog is installed", True, f"version {s.packages['rsyslog']}"), _row("6.1.3.2", "rsyslog is started with the system", True, "it is")]
        rows.append(_row("6.1.3.3", "the journal hands its messages to rsyslog (ForwardToSyslog=yes)", on, f"ForwardToSyslog={forward[-1]}" if forward else "not written"))
        text = s.merged(["/etc/rsyslog.conf", *s.folder("/etc/rsyslog.d")])
        mode = re.findall(r"(?m)^\s*\$FileCreateMode\s+([0-7]{3,4})", text)
        rows.append(_row("6.1.3.4", "new log files of rsyslog get the rights 640 or less", bool(mode) and not int(mode[-1], 8) & ~0o640, f"$FileCreateMode {mode[-1]}" if mode else "not written"))
        hears = re.findall(r"(?mi)^\s*(\$(?:Input(?:TCP|RELP)ServerRun|UDPServerRun)\s+\S+|(?:module|input)\([^)]*im(?:tcp|udp|relp)[^)]*\))", text)
        rows.append(_row("6.1.3.7", "rsyslog takes no messages from other computers", not hears, hears[0][:80] if hears else "no such line"))
    else:
        rows.append(_row("6.1.2.2", "the journal does not hand its messages on (ForwardToSyslog=no)", not on, f"ForwardToSyslog={forward[-1]}" if forward else "not written; no is built in"))
        rows.append(_present(s, "6.1.2.1.1", "systemd-journal-remote", True))
        upload = s.text("/etc/systemd/journal-upload.conf") or ""
        keys = {k: bool(re.search(rf"(?m)^\s*{k}\s*=\s*\S", upload)) for k in ("URL", "ServerKeyFile", "ServerCertificateFile", "TrustedCertificateFile")}
        rows.append(_row("6.1.2.1.2", "the journal is sent to another computer, with keys", all(keys.values()), f"not written: {', '.join(k for k, v in keys.items() if not v)}" if not all(keys.values()) else "written"))
        rows.append(_started(s, "6.1.2.1.3", "sending of the journal is started with the system", ("systemd-journal-upload.service",), True))
    rows.append(_started(s, "6.1.2.1.4", "this computer takes no journal from others", ("systemd-journal-remote.socket", "systemd-journal-remote.service"), False))
    if s.packages:
        rows.append(_row("6.3.1", "a program that watches files for changes is installed (aide)", "aide" in s.packages, f"version {s.packages['aide']}" if "aide" in s.packages else "not installed"))
        if "aide" in s.packages:
            rows.append(_started(s, "6.3.2", "the files are compared regularly", ("dailyaidecheck.timer", "aidecheck.timer"), True))
    if s.rights:
        rows += logs(s)
    return rows


def logs(s: System) -> list:
    top, bad, looked = _inside(s.base, "/var/log"), [], 0
    names = []
    if s.copied:
        names = [n for n in getattr(s.lstat, "names", []) if n.startswith("/var/log/")]
    else:
        def stopped(exc):
            if isinstance(exc, PermissionError):
                s.notes.append(f"/{os.path.relpath(exc.filename, s.base)} may not be listed with the rights of this user".replace("\\", "/"))
        for here, _, files in os.walk(top, onerror=stopped):
            names += ["/" + (os.path.join(here, f))[len(str(s.base)):].replace("\\", "/").lstrip("/") for f in files]
    for name in sorted(names)[:20_000]:
        try:
            got = s.who(name)
        except PermissionError:
            continue
        if got is None or not stat.S_ISREG(got[3]):
            continue
        looked += 1
        highest, owners, groups = next(((h, o, g) for rule, h, o, g in LOGS if re.fullmatch(rule, name[9:])), (0o640, ("root", "syslog"), ("root", "adm")))
        if got[0] & ~highest or got[1] not in owners or got[2] not in groups:
            bad.append(f"{name} ({got[0]:o} {got[1]} {got[2]})")
    return [_row("6.1.4.1", "log files can only be read by those who should", not bad, f"{len(bad)} of {looked} files: {', '.join(bad[:12])}{' ...' if len(bad) > 12 else ''}" if bad else f"{looked} files looked at")] if looked else []


# ------------------------------------------------------------------------------------------------ 7: files and home folders
def homes(s: System) -> list:
    rows = [r for r in [s.judge("7.1.9", "/etc/shells", 0o644)] if r]
    if not s.rights:
        return rows
    people = [u for u in s.users if re.search(r"/(?:ba|da|z|k|tc|c|fi)?sh$", u[6]) and u[2].isdigit() and int(u[2]) >= 1000 and u[0] != "nobody"]
    if not people:
        return rows
    problems, dots, looked = [], [], 0
    for u in people:
        if s.copied and not re.fullmatch(r"/home/[^/]+", u[5]):
            s.notes.append(f"{u[5]} of {u[0]} lies outside /home: its rights were not asked for")
            continue
        try:
            got = s.who(u[5])
        except PermissionError:
            got = ()
        if not got:
            problems.append(f"{u[5]} of {u[0]}: {'may not be looked at' if got == () else 'not there'}")
            continue
        if got[0] & ~0o750 or got[1] != u[0]:
            problems.append(f"{u[5]}: rights {got[0]:o}, owner {got[1]}")
        own = s.group_names.get(int(u[3]), u[3]) if u[3].isdigit() else u[3]
        try:
            names = [p.name for p in _inside(s.base, u[5]).iterdir()] if not s.copied else [n.rsplit("/", 1)[1] for n in getattr(s.lstat, "names", []) if n.rpartition("/")[0] == u[5]]
        except OSError:
            s.notes.append(f"{u[5]} may not be listed with the rights of this user")
            continue
        for name in sorted(n for n in names if n.startswith(".")):
            try:
                dot = s.who(f"{u[5]}/{name}")
            except PermissionError:
                continue
            if dot is None or not stat.S_ISREG(dot[3]):
                continue
            looked += 1
            highest = 0o600 if name == ".bash_history" else 0o644
            if name in (".forward", ".rhosts", ".netrc") or dot[0] & ~highest or dot[1] != u[0] or dot[2] != own:
                dots.append(f"{u[5]}/{name} ({'should not be there' if name in ('.forward', '.rhosts', '.netrc') else f'{dot[0]:o} {dot[1]} {dot[2]}'})")
    rows.append(_row("7.2.9", "the home folder of every person exists, is theirs, and is closed to others (750 or less)", not problems, "; ".join(problems[:12]) or f"{len(people)} looked at"))
    rows.append(_row("7.2.10", "the hidden settings files of every person are theirs and only they can change them", not dots, ", ".join(dots[:12]) + (" ..." if len(dots) > 12 else "") if dots else f"{looked} looked at"))
    return rows


def everywhere(s: System, seconds: float = 120.0) -> list:
    """7.1.11 and 7.1.12 need a look at every file; only on the system itself, on its own disk, with a time limit."""
    if not s.rights or s.copied or seconds <= 0:
        return []
    top, end, loose, nobody, looked, complete = str(s.base), time.monotonic() + seconds, [], [], 0, True
    try:
        disk = os.lstat(top).st_dev
    except OSError:
        return []
    work = [top]
    while work:
        here = work.pop()
        if time.monotonic() > end:
            complete = False
            break
        try:
            entries = list(os.scandir(here))
        except OSError:
            complete = False
            continue
        for e in entries:
            try:
                info = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if info.st_dev != disk or stat.S_ISLNK(info.st_mode):
                continue
            looked += 1
            name = e.path[len(top.rstrip("/\\")):]
            if info.st_mode & 0o002 and (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode) and not info.st_mode & stat.S_ISVTX):
                loose.append(name)
            if info.st_uid not in s.user_names or info.st_gid not in s.group_names:
                nobody.append(name)
            if stat.S_ISDIR(info.st_mode):
                work.append(e.path)
    out = []
    for number, wanted, bad in (("7.1.11", "nothing can be changed by everybody (folders only with the sticky bit)", loose), ("7.1.12", "every file belongs to a known user and group", nobody)):
        out.append(_row(number, wanted, False if bad else True if complete else None, f"{len(bad)}: {', '.join(bad[:10])}" if bad else f"{looked} looked at on this disk{'' if complete else ', not all could be read'}"))
    return out


PARTS = [("Mounts, kernel modules and boot", lambda s: mounts(s) + start(s)), ("Desktop", desktop), ("Programs, clock and planned jobs", programs), ("Firewall rules", firewall), ("sudo and su", sudo),
         ("Password modules", passwords), ("System accounts and shells", accounts), ("Logging", logging), ("Home folders and files", homes)]


def check(system, lstat=os.lstat, services: list | None = None, rules: str | None = None, seconds: float = 0.0, given: dict | None = None) -> tuple:
    """([(title, rows)], notes); given: what a login read there besides files (vx-18: "apparmor", the profiles list)"""
    s, out = System(system, lstat, services, rules), []
    s.given = given or {}
    for title, part in PARTS:
        try:
            rows = part(s)
        except (OSError, ValueError, IndexError) as exc:
            s.notes.append(f"{title}: could not be checked ({type(exc).__name__}: {exc})")
            continue
        out.append((title, rows))
    out[-1:] = [(out[-1][0], out[-1][1] + everywhere(s, seconds))] if out else []
    if not s.rights:
        s.notes.append("rights and owners in the further points were not checked: this computer does not keep Linux rights")
    return out, list(dict.fromkeys(s.notes))
