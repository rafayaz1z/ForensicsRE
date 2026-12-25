"""CIS Ubuntu 24.04 Level 2 for servers (vx-13, gap G58): the points that Level 2 adds to Level 1. File systems of their own, more kernel
modules, AppArmor in enforce mode, no desktop, two SSH points, sudo and password points, and the whole audit part (auditd: package,
start, settings, the 20 kinds of audit rules, rights of its files). Only files are read; nothing is started, nothing is changed.

Analogy: Level 1 checks that the doors are locked; Level 2 also asks for a camera at every door and a diary of who came in.
The audit rules are read from the files (rules.d, as augenrules joins them). vx-18: what the running audit system holds now is read
too when its list is given (auditctl -l: over a login with --sudo, or a saved list with --auditctl); the same points are then judged
on it, and the running rules are compared with the files. Over a login the programs with special rights are listed on the computer
itself (find, read only). A point is "as recommended" only when the rule text covers it; a rule that is written differently but has
the same effect may be judged "differs".
"""
from __future__ import annotations

import os
import re
import stat
import time

from .cismore import System, _active_lines, _present, _started
from .settings import _row, sshd

LEVEL = "Level 2"
MODULES = {"overlay": "1.1.1.6", "udf": "1.1.1.8", "dccp": "3.2.1", "tipc": "3.2.2", "rds": "3.2.3", "sctp": "3.2.4"}
PARTITIONS = {"/home": "1.1.2.3.1", "/var": "1.1.2.4.1", "/var/tmp": "1.1.2.5.1", "/var/log": "1.1.2.6.1", "/var/log/audit": "1.1.2.7.1"}
TOOLS = ["auditctl", "aureport", "ausearch", "autrace", "auditd", "augenrules"]
AIDE_OPTIONS = {"p", "i", "n", "u", "g", "s", "b", "acl", "xattrs", "sha512"}
UNSET = {"unset", "-1", "4294967295"}
LOOK = ["/usr", "/bin", "/sbin", "/opt", "/snap", "/etc", "/var", "/home", "/root", "/srv", "/boot"]   # where programs with special rights are looked for
# vx-18: what a login copies for these points (secret files such as /etc/gshadow and /etc/security/opasswd: only their rights)
COPY = ["/etc/audit/auditd.conf", "/etc/audit/audit.rules", "/etc/audit/audisp-remote.conf", "/etc/aide/aide.conf", "/etc/nsswitch.conf", "/etc/pam.conf"]
GLOBS = ["/etc/audit/rules.d/*.rules", "/etc/audit/plugins.d/*.conf", "/etc/aide/aide.conf.d/*"]
RIGHTS = ["/etc/gshadow", "/etc/security/opasswd", "/etc/audit/auditd.conf", "/etc/audit/audit.rules", "/etc/audit/audisp-remote.conf", "/etc/audit/rules.d/*", "/etc/audit/plugins.d/*",
          "/var/log/audit", "/var/log/audit/*", *(f"{d}/{t}" for t in TOOLS for d in ("/sbin", "/usr/sbin"))]

# the audit rules of 6.2.3: (number, what, [watches], [(syscalls, arches, extra fields)], [paths of programs])
AUID = (("auid", ">=", "MIN"), ("auid", "!=", "unset"))
BOTH, B64 = ("b64", "b32"), ("b64",)
RULES = [
    ("6.2.3.1", "changes to the rules of sudo are recorded", ["/etc/sudoers", "/etc/sudoers.d"], [], []),
    ("6.2.3.2", "commands run as another user are recorded", [], [(("execve",), BOTH, (("euid", "!=", "uid"), ("auid", "!=", "unset")))], []),
    ("6.2.3.3", "changes to the log file of sudo are recorded", ["SUDOLOG"], [], []),
    ("6.2.3.4", "changes of the date and time are recorded", ["/etc/localtime"], [(("adjtimex", "settimeofday", "clock_settime"), BOTH, ())], []),
    ("6.2.3.5", "changes of the network setup are recorded", ["/etc/issue", "/etc/issue.net", "/etc/hosts", "/etc/networks", "/etc/network", "/etc/netplan"],
     [(("sethostname", "setdomainname"), BOTH, ())], []),
    ("6.2.3.6", "programs with special rights are recorded when they run", [], [], ["PRIVILEGED"]),
    ("6.2.3.7", "failed tries to open files are recorded", [], [(("creat", "open", "openat", "truncate", "ftruncate"), BOTH, (("exit", "=", "-EACCES"),) + AUID),
                                                              (("creat", "open", "openat", "truncate", "ftruncate"), BOTH, (("exit", "=", "-EPERM"),) + AUID)], []),
    ("6.2.3.8", "changes of users and groups are recorded", ["/etc/group", "/etc/passwd", "/etc/gshadow", "/etc/shadow", "/etc/security/opasswd", "/etc/nsswitch.conf",
                                                             "/etc/pam.conf", "/etc/pam.d"], [], []),
    ("6.2.3.9", "changes of rights and owners are recorded", [], [(("chmod", "fchmod", "fchmodat"), BOTH, AUID), (("chown", "fchown", "lchown", "fchownat"), BOTH, AUID),
                                                               (("setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr", "fremovexattr"), BOTH, AUID)], []),
    ("6.2.3.10", "mounting of file systems is recorded", [], [(("mount",), BOTH, AUID)], []),
    ("6.2.3.11", "starts and ends of sessions are recorded", ["/var/run/utmp", "/var/log/wtmp", "/var/log/btmp"], [], []),
    ("6.2.3.12", "logins and logouts are recorded", ["/var/log/lastlog", "/var/run/faillock"], [], []),
    ("6.2.3.13", "deleting and renaming of files is recorded", [], [(("unlink", "unlinkat", "rename", "renameat"), BOTH, AUID)], []),
    ("6.2.3.14", "changes of AppArmor are recorded", ["/etc/apparmor", "/etc/apparmor.d"], [], []),
    ("6.2.3.15", "use of chcon is recorded", [], [], ["/usr/bin/chcon"]),
    ("6.2.3.16", "use of setfacl is recorded", [], [], ["/usr/bin/setfacl"]),
    ("6.2.3.17", "use of chacl is recorded", [], [], ["/usr/bin/chacl"]),
    ("6.2.3.18", "use of usermod is recorded", [], [], ["/usr/sbin/usermod"]),
    ("6.2.3.19", "loading and unloading of kernel modules is recorded", [], [(("init_module", "finit_module", "delete_module", "create_module", "query_module"), B64, AUID)],
     ["/usr/bin/kmod"]),
]


def _modprobe(s: System) -> list | None:
    files = {}
    for folder in ("/usr/lib/modprobe.d", "/usr/local/lib/modprobe.d", "/run/modprobe.d", "/etc/modprobe.d"):
        files.update({n.rsplit("/", 1)[1]: n for n in s.folder(folder)})
    return [x for n in files.values() for x in _active_lines(s.text(n))] if files else None


def system_parts(s: System) -> list:
    rows, live = [], s.text("/proc/mounts")
    places = {p.split()[1].replace("\\040", " ") for p in _active_lines(live or s.text("/etc/fstab")) if len(p.split()) > 3}
    if places:
        source = "in use now" if live else "/etc/fstab"
        for place, number in PARTITIONS.items():
            rows.append(_row(number, f"({LEVEL}) {place} is a file system of its own", place in places, f"{'found' if place in places else 'not found'} ({source})"))
    lines = _modprobe(s)
    if lines is not None:
        for module, number in MODULES.items():
            off = any(re.fullmatch(rf"install\s+{module}\s+(?:/usr)?/bin/(?:true|false)\b.*", x) for x in lines)
            listed = any(re.fullmatch(rf"blacklist\s+{module}", x) for x in lines)
            rows.append(_row(number, f"({LEVEL}) the kernel module {module} cannot be loaded (install ... /bin/false and blacklist)", off and listed,
                             f"install line: {'yes' if off else 'no'}, blacklist line: {'yes' if listed else 'no'}"))
    text = s.text("/sys/kernel/security/apparmor/profiles") if not s.copied else s.given.get("apparmor")
    if text:
        loose = [x for x in text.splitlines() if x.strip() and not x.endswith("(enforce)")]
        rows.append(_row("1.3.1.4", f"({LEVEL}) every AppArmor profile is in enforce mode", not loose, f"{len(loose)} others: {', '.join(loose[:8])}" if loose else f"all {len(text.splitlines())} are"))
    if s.packages:
        rows += [_tag(_present(s, "1.7.1", "gdm3", False)), _tag(_present(s, "2.1.20", "xserver-common", False))]
    return rows


def _tag(row: dict) -> dict:
    return {**row, "wanted": f"({LEVEL}) {row['wanted']}"}


def access(s: System) -> list:
    rows, conf = [], sshd(s.base)
    if conf is not None:
        values = conf["values"]
        for number, option, want, default in (("5.1.8", "disableforwarding", "yes", "no"), ("5.1.9", "gssapiauthentication", "no", "no")):
            value, where = values.get(option, (default, "not written, default of OpenSSH"))
            rows.append(_row(number, f"({LEVEL}) SSH: {option} {want}", value.lower() == want, f"{option} {value} ({where})"))
    if s.text("/etc/sudoers") is not None:
        names = ["/etc/sudoers"] + [n for n in s.folder("/etc/sudoers.d", "") if not re.search(r"\.|~$", n.rsplit("/", 1)[1])]
        free = [x for x in _active_lines(re.sub(r"\\\r?\n", " ", s.merged(names))) if re.search(r"\bNOPASSWD\s*:", x)]
        rows.append(_row("5.2.4", f"({LEVEL}) sudo always asks for the password (no NOPASSWD)", not free, f"{len(free)} lines: {'; '.join(free[:3])[:150]}" if free else "no NOPASSWD"))
    lock = s.text("/etc/security/faillock.conf")
    if lock is not None:
        values = dict(re.findall(r"(?m)^\s*([a-z_]+)[ \t]*(?:=[ \t]*(\S+))?", re.sub(r"#.*", "", lock)))
        even, wait = "even_deny_root" in values, values.get("root_unlock_time", "")
        good = even or wait.isdigit() and int(wait) >= 60
        rows.append(_row("5.3.3.1.3", f"({LEVEL}) failed logins lock root too (even_deny_root, or root_unlock_time 60 or more)", good,
                         ", ".join([*(["even_deny_root"] if even else []), *([f"root_unlock_time {wait}"] if wait else [])]) or "neither is written"))
    defs = s.text("/etc/login.defs")
    if defs is not None:
        least = re.search(r"(?m)^\s*PASS_MIN_DAYS\s+(\S+)", defs)
        closed = s.denied("/etc/shadow")
        shadow = [p for p in (x.split(":") for x in ("" if closed else s.text("/etc/shadow") or "").splitlines()) if len(p) > 3]
        young = [p[0] for p in shadow if p[1][:1] not in ("!", "*", "") and not (p[3].isdigit() and int(p[3]) >= 1)]
        good = bool(least) and least[1].isdigit() and int(least[1]) >= 1
        rows.append(_row("5.4.1.2", f"({LEVEL}) a password is kept at least one day (PASS_MIN_DAYS 1 or more, also for each account with a password)",
                         None if closed and good else good and not young,
                         f"PASS_MIN_DAYS {least[1] if least else 'not written'}" + ("; /etc/shadow may not be read" if closed else f"; accounts below 1: {', '.join(young[:10])}" if young else "")))
    shells = s.text("/etc/shells")
    if shells is not None:
        bad = [x for x in _active_lines(shells) if x.endswith("/nologin")]
        rows.append(_row("5.4.3.1", f"({LEVEL}) nologin is not listed in /etc/shells", not bad, ", ".join(bad) or "not listed"))
    return rows


def _audit_conf(s: System) -> dict | None:
    text = s.text("/etc/audit/auditd.conf")
    return None if text is None else {k.lower(): v.strip() for k, v in re.findall(r"(?m)^\s*([A-Za-z_]+)\s*=\s*(.*?)\s*$", re.sub(r"#.*", "", text))}


def audit_setup(s: System) -> list:
    rows = []
    if s.packages:
        rows += [_tag(_present(s, "6.2.1.1", "auditd", True)), _tag(_present(s, "6.2.1.1", "audispd-plugins", True))]
    if s.enabled("x.service") is not None or s.services is not None:
        rows.append(_tag(_started(s, "6.2.1.2", "the audit system is started with the computer (auditd.service)", ("auditd.service",), True)))
    grub = s.text("/etc/default/grub")
    if grub is not None:
        line = " ".join(re.findall(r"(?m)^\s*GRUB_CMDLINE_LINUX=(.*)$", grub))
        kernels = re.findall(r"(?m)^\s*linux\S*\s+(.*)$", s.text("/boot/grub/grub.cfg") or "")    # what the boot menu really starts (as the CIS audit reads it)
        lost = [k for k in kernels if not re.search(r"\baudit=1\b", k)]
        menu = f"; boot menu: {len(kernels) - len(lost)} of {len(kernels)} kernel lines have audit=1" if kernels else ""
        rows.append(_row("6.2.1.3", f"({LEVEL}) programs started before auditd are recorded too (audit=1 in GRUB_CMDLINE_LINUX and the boot menu)",
                         re.search(r"\baudit=1\b", line) is not None and not lost, (" ".join(re.findall(r"\baudit\w*=[^\s\"]+", line)) or "audit=1 is not written") + menu))
        limit = re.search(r"\baudit_backlog_limit=(\d+)", line)
        short = [k for k in kernels if not ((m := re.search(r"\baudit_backlog_limit=(\d+)", k)) and int(m[1]) >= 8192)]
        menu = f"; boot menu: {len(kernels) - len(short)} of {len(kernels)} kernel lines have it" if kernels else ""
        rows.append(_row("6.2.1.4", f"({LEVEL}) the audit queue is long enough (audit_backlog_limit 8192 or more)", bool(limit) and int(limit[1]) >= 8192 and not short,
                         (f"audit_backlog_limit={limit[1]}" if limit else "not written") + menu))
    conf = _audit_conf(s)
    if conf is None and not s.packages.get("auditd"):
        why = "there is no /etc/audit/auditd.conf (auditd is not installed)"
        return rows + [_row(n, f"({LEVEL}) {w}", False, why) for n, w in (("6.2.2.1", "the size of an audit log is set"), ("6.2.2.2", "audit logs are kept, not deleted"),
                                                                       ("6.2.2.3", "the computer stops when the audit log disk is full or fails"), ("6.2.2.4", "a full audit disk is reported"))]
    if conf is None:
        return rows
    get = lambda k: conf.get(k, "").lower()  # noqa: E731
    rows.append(_row("6.2.2.1", f"({LEVEL}) the size of an audit log is set (max_log_file)", conf.get("max_log_file", "").isdigit(), f"max_log_file {conf.get('max_log_file') or 'not written'}"))
    rows.append(_row("6.2.2.2", f"({LEVEL}) audit logs are kept, not deleted (max_log_file_action keep_logs)", get("max_log_file_action") == "keep_logs",
                     f"max_log_file_action {conf.get('max_log_file_action') or 'not written'}"))
    good = get("disk_full_action") in ("halt", "single") and get("disk_error_action") in ("syslog", "single", "halt")
    rows.append(_row("6.2.2.3", f"({LEVEL}) a full or failing audit disk stops the computer or is logged (disk_full_action halt or single, disk_error_action syslog, single or halt)",
                     good, f"disk_full_action {conf.get('disk_full_action') or 'not written'}, disk_error_action {conf.get('disk_error_action') or 'not written'}"))
    good = get("space_left_action") in ("email", "exec", "single", "halt") and get("action_mail_acct") == "root" and get("admin_space_left_action") in ("single", "halt")
    rows.append(_row("6.2.2.4", f"({LEVEL}) little space left for the audit log is reported (space_left_action, action_mail_acct root, admin_space_left_action single or halt)", good,
                     ", ".join(f"{k} {conf.get(k) or 'not written'}" for k in ("space_left_action", "action_mail_acct", "admin_space_left_action"))))
    return rows


def read_rules(text: str) -> dict:
    """{"watch": {path: perms}, "calls": [{"arch", "calls", "fields"}], "paths": [{"path", "fields"}], "last": last -e value}"""
    out = {"watch": {}, "calls": [], "paths": [], "last": None}
    for line in _active_lines(text):
        words = line.split()
        if words[:1] == ["-e"] and len(words) > 1:
            out["last"] = words[1]
            continue
        if words[:1] == ["-w"] and len(words) > 1:
            perms = words[words.index("-p") + 1] if "-p" in words[:-1] else "rwxa"
            out["watch"][words[1].rstrip("/") or "/"] = out["watch"].get(words[1].rstrip("/") or "/", "") + perms
            continue
        if words[:1] != ["-a"] or len(words) < 2 or set(words[1].split(",")) != {"always", "exit"}:
            continue
        calls, fields, arch, i = set(), [], None, 2
        while i < len(words) - 1:
            flag, value = words[i], words[i + 1]
            if flag == "-S":
                calls.update(value.split(","))
            elif flag in ("-F", "-C"):
                m = re.fullmatch(r"([a-z0-9_]+)(!=|>=|<=|=|>|<|&=|&)(.*)", value)
                if m:
                    if m[1] == "arch":
                        arch = m[3]
                    else:
                        fields.append((m[1], m[2], m[3]))
            i += 2
        place = next((v for f, o, v in fields if f == "path" and o == "="), None)
        if place and calls <= {"all"}:                                   # auditctl -l writes "-S all" for a rule on one program (vx-18)
            out["paths"].append({"path": place, "fields": fields})
        elif calls:
            out["calls"].append({"arch": arch, "calls": calls, "fields": fields})
    return out


def _has(fields: list, wanted: tuple, lowest: int) -> bool:
    name, op, value = wanted
    for f, o, v in fields:
        if (f, o, v) == ("uid", "!=", "euid"):                          # auditctl -l writes -C uid!=euid for -C euid!=uid (vx-18)
            f, v = "euid", "uid"
        if f != name:
            continue
        if value == "MIN" and o == ">=" and v.isdigit() and int(v) <= lowest:   # auid>=1000 (or lower) is enough
            return True
        if value == "unset" and o == "!=" and v in UNSET:
            return True
        if (o, v) == (op, value) or name == "euid" and o == "!=" and v == "uid":
            return True
    return False


def _covered(rules: dict, wanted: tuple, lowest: int) -> list:
    """The missing parts of one wanted call rule: [(arch, call)]."""
    calls, arches, fields = wanted
    return [(a, c) for a in arches for c in calls
            if not any(r["arch"] == a and c in r["calls"] and all(_has(r["fields"], f, lowest) for f in fields) for r in rules["calls"])]


def _privileged(s: System, seconds: float) -> tuple:
    """(programs with setuid or setgid, complete) on the disk of the system."""
    top, found, end, complete = str(s.base).rstrip("/\\"), [], time.monotonic() + seconds, True
    try:
        disk = os.lstat(s.base).st_dev
    except OSError:
        return [], False
    work = [top + p for p in LOOK if not os.path.islink(top + p)]      # /bin -> usr/bin: find / -xdev of the CIS audit does not follow it (vx-18)
    while work:
        here = work.pop()
        if time.monotonic() > end:
            return sorted(found), False
        try:
            entries = list(os.scandir(here))
        except FileNotFoundError:
            continue
        except OSError:
            complete = False
            continue
        for e in entries:
            try:
                info = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if info.st_dev != disk:
                continue
            if stat.S_ISDIR(info.st_mode):
                work.append(e.path)
            elif stat.S_ISREG(info.st_mode) and info.st_mode & (stat.S_ISUID | stat.S_ISGID):
                found.append(e.path[len(top):].replace("\\", "/"))
    return sorted(found), complete


def privileged_from_login(text: str | None) -> tuple | None:
    """(programs, complete) from the find run over a login ("F path" lines; any other line is an error of find); None when not asked."""
    if text is None:
        return None
    lines = [x for x in text.splitlines() if x.strip()]
    return sorted(x[2:] for x in lines if x.startswith("F /")), all(x.startswith("F /") or re.fullmatch(r"exit 0", x) for x in lines) and "exit 0" in lines


def _file_rules(s: System) -> tuple:
    names = s.folder("/etc/audit/rules.d", ".rules")
    return (s.merged(names) if names else s.text("/etc/audit/audit.rules")), names, ("/etc/audit/rules.d" if names else "/etc/audit/audit.rules")


def audit_rules(s: System, seconds: float = 60.0, given: dict | None = None) -> list:
    text, names, where = _file_rules(s)
    return judge_rules(s, text, names, where, seconds, given or {})


def judge_rules(s: System, text: str | None, names: list, where: str, seconds: float, given: dict) -> list:
    if text is None and not names:
        return [_row(n, f"({LEVEL}) {w}", False, "no audit rules are written (no /etc/audit/rules.d/*.rules, no audit.rules)") for n, w, *_ in RULES] + \
               [_row("6.2.3.20", f"({LEVEL}) the audit rules cannot be changed while the computer runs (-e 2 at the end)", False, "no audit rules are written")]
    rules = read_rules(text or "")
    defs = s.text("/etc/login.defs") or ""
    lowest = int(m[1]) if (m := re.search(r"(?m)^\s*UID_MIN\s+(\d+)", defs)) else 1000
    sudoers = re.sub(r"\\\r?\n", " ", s.merged(["/etc/sudoers"] + [n for n in s.folder("/etc/sudoers.d", "") if not re.search(r"\.|~$", n.rsplit("/", 1)[1])]))
    log = re.search(r"\blogfile\s*=\s*\"?([^\s\",]+)", sudoers)
    rows = []
    for number, what, watches, calls, paths in RULES:
        missing = []
        for w in watches:
            if w == "SUDOLOG":
                if not log:
                    missing.append("sudo has no logfile= to watch")
                    continue
                w = log[1]
            if not set("wa") <= set(rules["watch"].get(w.rstrip("/"), "")):
                missing.append(f"-w {w} -p wa")
        for wanted in calls:
            missing += [f"{a} {c}" + (" with " + " ".join(f"{f}{o}{v}" for f, o, v in wanted[2]) if wanted[2] else "") for a, c in _covered(rules, wanted, lowest)]
        state, extra = True, ""
        for p in paths:
            if p == "PRIVILEGED":
                if s.copied and not given.get("privileged"):
                    state, extra = None, "the programs with special rights cannot be listed from a copy"
                    continue
                programs, complete = given["privileged"] if s.copied else _privileged(s, seconds)
                extra = f"{len(programs)} programs with special rights" + ("" if complete else ", not all folders could be read")
                state = None if not complete else True
                for program in programs:
                    if not _path_rule(rules, program, lowest):
                        missing.append(f"-F path={program}")
                continue
            if not _path_rule(rules, p, lowest):
                missing.append(f"-F path={p} -F perm=x")
        good = False if missing else state
        seen = (f"missing: {', '.join(missing[:6])}" + (f" and {len(missing) - 6} more" if len(missing) > 6 else "") if missing else "written") + (f"; {extra}" if extra else "") + f" ({where})"
        rows.append(_row(number, f"({LEVEL}) {what}", good, seen))
    if where == "auditctl -l":                                           # the running system: its state comes from auditctl -s
        enabled = re.search(r"(?m)^enabled (\d)", given.get("status") or "")
        if enabled:
            rows.append(_row("6.2.3.20", f"({LEVEL}) the audit rules cannot be changed while the computer runs (enabled 2)", enabled[1] == "2", f"enabled {enabled[1]} (auditctl -s)"))
        return rows
    rows.append(_row("6.2.3.20", f"({LEVEL}) the audit rules cannot be changed while the computer runs (-e 2 at the end)", rules["last"] == "2", f"-e {rules['last']}" if rules["last"] else "no -e line"))
    return rows


def _canonical(text: str) -> set:
    """The rules of a file or of auditctl -l in one spelling, without keys (-k / key=), so that the two can be compared."""
    out, rules = set(), read_rules(text)
    for path, perms in rules["watch"].items():
        out.add(("watch", path, "".join(sorted(set(perms) & set("rwxa"), key="rwxa".index))))
    norm = lambda f: tuple(sorted(("uid!=euid" if (n, o, v) in (("euid", "!=", "uid"), ("uid", "!=", "euid")) else  # noqa: E731
                                   f"{n}{o}unset" if n in ("auid", "loginuid") and v in UNSET else f"{n}{o}{v}") for n, o, v in f if n not in ("key", "k")))
    for r in rules["calls"]:
        out.add(("calls", r["arch"], tuple(sorted(r["calls"])), norm(r["fields"])))
    for r in rules["paths"]:
        out.add(("path", norm(r["fields"])))
    return out


def running_rules(s: System, given: dict, seconds: float = 60.0) -> list:
    """vx-18: the points of 6.2.3 judged on the rules the audit system holds now (auditctl -l), and 6.2.3.21: the same as the files?"""
    live = given.get("auditctl")
    if live is None:
        return []
    if live.strip() in ("", "No rules"):
        live = ""
    rows = [{**r, "wanted": r["wanted"] + " (running now)"} for r in judge_rules(s, live, ["auditctl"], "auditctl -l", seconds, given)]
    text, names, where = _file_rules(s)
    disk, now = _canonical(text or ""), _canonical(live)
    only_disk, only_now = sorted(map(_show, disk - now)), sorted(map(_show, now - disk))
    seen = "the same rules (keys left aside)" if disk == now else \
        "; ".join(([f"only in the files ({where}): {len(only_disk)}: " + ", ".join(only_disk[:3])] if only_disk else []) +
                  ([f"only running now: {len(only_now)}: " + ", ".join(only_now[:3])] if only_now else []))
    rows.append(_row("6.2.3.21", f"({LEVEL}) the running audit rules are the same as the rules in the files", disk == now, seen))
    return rows


def _show(rule: tuple) -> str:
    if rule[0] == "watch":
        return f"-w {rule[1]} -p {rule[2]}"
    if rule[0] == "calls":
        return " ".join([f"-a always,exit -F arch={rule[1]} -S {','.join(rule[2])}", *(f"-F {f}" for f in rule[3])])
    return " ".join(["-a always,exit", *(f"-F {f}" for f in rule[1])])


def _path_rule(rules: dict, path: str, lowest: int) -> bool:
    return any(r["path"] == path and any(f == "perm" and "x" in v for f, o, v in r["fields"]) and all(_has(r["fields"], f, lowest) for f in AUID) for r in rules["paths"])


def audit_files(s: System) -> list:
    rows, conf = [], _audit_conf(s) or {}
    if not s.rights:
        return rows
    log = conf.get("log_file", "/var/log/audit/audit.log")
    folder = log.rsplit("/", 1)[0] or "/"
    group = conf.get("log_group", "root")
    logs = [f"{folder}/{p.name}" for p in _list(s, folder)]
    config = ["/etc/audit/auditd.conf", "/etc/audit/audit.rules", "/etc/audit/audisp-remote.conf", *s.folder("/etc/audit/rules.d", ".rules"), *s.folder("/etc/audit/plugins.d")]
    tools = [n for t in TOOLS for n in (f"/sbin/{t}", f"/usr/sbin/{t}")]
    for number, items, highest, owners, groups in (("6.2.4.1", logs, 0o640, None, None), ("6.2.4.2", logs, None, ("root",), None), ("6.2.4.3", logs, None, None, ("root", "adm", group)),
                                                   ("6.2.4.4", [folder], 0o750, None, None), ("6.2.4.5", config, 0o640, None, None), ("6.2.4.6", config, None, ("root",), None),
                                                   ("6.2.4.7", config, None, None, ("root",)), ("6.2.4.8", tools, 0o755, None, None), ("6.2.4.9", tools, None, ("root",), None),
                                                   ("6.2.4.10", tools, None, None, ("root",))):
        seen, bad, closed = 0, [], False
        for name in items:
            try:
                got = s.who(name)
            except PermissionError:
                closed = True
                continue
            if got is None or stat.S_ISLNK(got[3]):
                continue
            seen += 1
            if highest is not None and got[0] & ~highest or owners and got[1] not in owners or groups and got[2] not in groups:
                bad.append(f"{name} ({got[0]:o} {got[1]}:{got[2]})")
        if not seen and not closed:
            continue
        what = {"6.2.4.1": "audit logs: rights 640 or less", "6.2.4.2": "audit logs belong to root", "6.2.4.3": f"audit logs belong to the group root, adm or {group}",
                "6.2.4.4": "the audit log folder: rights 750 or less", "6.2.4.5": "audit settings files: rights 640 or less", "6.2.4.6": "audit settings files belong to root",
                "6.2.4.7": "audit settings files belong to the group root", "6.2.4.8": "audit programs: rights 755 or less", "6.2.4.9": "audit programs belong to root",
                "6.2.4.10": "audit programs belong to the group root"}[number]
        rows.append(_row(number, f"({LEVEL}) {what}", False if bad else None if closed else True, ", ".join(bad[:6]) or f"{seen} looked at" + (", some may not be looked at" if closed else "")))
    return rows


def _list(s: System, folder: str) -> list:
    from .settings import _inside
    names = getattr(s.lstat, "names", None)
    if s.copied and names is not None:                                  # over a login: the files that stat named on the computer (vx-18)
        here = folder.rstrip("/") + "/"
        return [_inside(s.base, n) for n in names if n.startswith(here) and "/" not in n[len(here):] and stat.S_ISREG(s.lstat(_inside(s.base, n)).st_mode)]
    try:
        return sorted(p for p in _inside(s.base, folder).iterdir() if p.is_file())
    except OSError:
        return []


def aide_tools(s: System) -> list:
    if not s.packages:
        return []
    if "aide" not in s.packages:
        return [_row("6.3.3", f"({LEVEL}) AIDE watches the audit programs", False, "aide is not installed")]
    text = s.merged(["/etc/aide/aide.conf", *s.folder("/etc/aide/aide.conf.d", "")])
    lost = []
    for tool in TOOLS:
        m = re.search(rf"(?m)^\s*(?:/usr)?/sbin/{tool}\s+(\S+)", text)
        if not m or not AIDE_OPTIONS <= set(m[1].split("+")):
            lost.append(tool)
    return [_row("6.3.3", f"({LEVEL}) AIDE watches the audit programs (p+i+n+u+g+s+b+acl+xattrs+sha512)", not lost, f"not as wanted: {', '.join(lost)}" if lost else "all six")]


PARTS = [("Level 2: file systems, modules, AppArmor, desktop", system_parts), ("Level 2: SSH, sudo and passwords", access),
         ("Level 2: audit system", lambda s: audit_setup(s) + audit_files(s) + aide_tools(s)), ("Level 2: audit rules", None)]


def check(system, lstat=os.lstat, services: list | None = None, rules: str | None = None, seconds: float = 60.0, given: dict | None = None) -> tuple:
    """([(title, rows)], notes). given (vx-18): {"auditctl": text of auditctl -l, "status": text of auditctl -s, "privileged": (programs,
    complete) found over a login, "apparmor": the profiles list read over a login}; each may be missing."""
    s, out, given = System(system, lstat, services, rules), [], given or {}
    s.given = given
    for title, part in PARTS + [("Level 2: audit rules running now (auditctl -l)", "running")]:
        try:
            rows = running_rules(s, given, seconds) if part == "running" else part(s) if part else audit_rules(s, seconds, given)
        except (OSError, ValueError, IndexError) as exc:
            s.notes.append(f"{title}: could not be checked ({type(exc).__name__}: {exc})")
            continue
        if rows or part != "running":
            out.append((title, rows))
    if given.get("auditctl") is None:
        s.notes.append("Level 2: the audit rules were read from the files; what the running audit system holds now (auditctl -l) was not asked")
    if s.copied and given.get("privileged") and not given["privileged"][1]:
        s.notes.append("Level 2: not every folder could be searched for programs with special rights on the computer")
    return out, list(dict.fromkeys(s.notes))
