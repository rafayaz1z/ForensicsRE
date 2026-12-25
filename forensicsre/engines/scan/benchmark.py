"""More points of the CIS list, only read (va-12, gap G58): kernel network values, password rules, accounts and groups, login texts.

Numbers as in settings.py: CIS Ubuntu Linux 24.04 LTS Benchmark, taken from the references of the SCAP Security Guide 0.1.79 (Level 1 Server).
Every row says what was seen and where. A value that is right only because it is the built-in default is said to be so.
"""
from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from .settings import _inside, _read, _row

# (number, key, wanted value, counts without a line in a file: the Linux default is the wanted value and nothing usually changes it)
KERNEL = [("3.3.1", "net.ipv4.ip_forward", "0", False), ("3.3.1", "net.ipv6.conf.all.forwarding", "0", False),
          *(("3.3.2", f"net.ipv4.conf.{w}.send_redirects", "0", False) for w in ("all", "default")),
          ("3.3.3", "net.ipv4.icmp_ignore_bogus_error_responses", "1", True), ("3.3.4", "net.ipv4.icmp_echo_ignore_broadcasts", "1", True),
          *(("3.3.5", f"net.{v}.conf.{w}.accept_redirects", "0", False) for v in ("ipv4", "ipv6") for w in ("all", "default")),
          *(("3.3.6", f"net.ipv4.conf.{w}.secure_redirects", "0", False) for w in ("all", "default")), *(("3.3.7", f"net.ipv4.conf.{w}.rp_filter", "1", False) for w in ("all", "default")),
          *(("3.3.8", f"net.{v}.conf.{w}.accept_source_route", "0", False) for v in ("ipv4", "ipv6") for w in ("all", "default")),
          *(("3.3.9", f"net.ipv4.conf.{w}.log_martians", "1", False) for w in ("all", "default")), ("3.3.10", "net.ipv4.tcp_syncookies", "1", False),
          *(("3.3.11", f"net.ipv6.conf.{w}.accept_ra", "0", False) for w in ("all", "default"))]
FOLDERS = ("/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d")


def _try(system, name: str, notes: list) -> str | None:
    try:
        return _read(_inside(system, name))
    except PermissionError:
        notes.append(f"{name} may not be read with the rights of this user")
    except (OSError, ValueError) as exc:
        notes.append(f"{name} could not be read ({type(exc).__name__})")
    return None


def _listed(system, folder: str) -> list:
    try:
        return sorted(p.name for p in _inside(system, folder).glob("*.conf"))
    except OSError:
        return []


def written(system, notes: list) -> dict:
    """{key: (value, file)} of the kernel values in the sysctl files; a file in /etc hides one of the same name in /usr/lib, later names win."""
    files = {}
    for folder in reversed(FOLDERS):
        files.update({name: f"{folder}/{name}" for name in _listed(system, folder)})
    out = {}
    for path in [files[n] for n in sorted(files)] + ["/etc/sysctl.conf"]:
        for line in (_try(system, path, notes) or "").splitlines():
            found = re.match(r"\s*-?\s*([A-Za-z0-9_./*-]+)\s*=\s*(.*?)\s*$", line)
            if found and line.strip()[:1] not in "#;":
                key = found[1]
                key = key.replace("/", ".") if "/" in key and "." not in key.split("/")[0] else key
                out[key] = (found[2], path)
    return out


def check_kernel(system) -> tuple:
    notes, rows = [], []
    files = written(system, notes)
    running = _inside(system, "/proc/sys/net").is_dir()
    if not running and not files:
        return [], notes + ["no sysctl files and no proc/sys: kernel network values were not checked"]
    for number, key, want, default in KERNEL:
        now = (_try(system, "/proc/sys/" + key.replace(".", "/"), notes) or "").strip() if running else ""
        value, where = files.get(key, ("", ""))
        said = [f"running value {now}" if now else "running value not known"] + [f"{where} says {value}" if where else "in no file"]
        if now and now != want or where and value != want:
            state = False
        elif where or default and now:
            state = True
        else:
            state = False if now else None
            said.append("right now, but nothing keeps it so" if now else "")
        rows.append(_row(number, f"{key} = {want}, also in a sysctl file", state, ", ".join(x for x in said if x)))
    return rows, notes


def _number(low: int, high: int):
    return lambda v: low <= int(v) <= high if re.fullmatch(r"-?\d{1,9}", v) else None


def _pairs(text: str | None, rule: str) -> dict:
    out = {}
    for line in (text or "").splitlines():
        found = re.match(rule, line)
        if found and not line.lstrip().startswith("#"):
            out[found[1].lower()] = (found[2] or "").strip()
    return out


LOGIN = [("5.4.1.1", "PASS_MAX_DAYS 1 to 365", "pass_max_days", _number(1, 365)), ("5.4.1.3", "PASS_WARN_AGE 7 or more", "pass_warn_age", _number(7, 10 ** 8)),
         ("5.4.1.4", "ENCRYPT_METHOD SHA512 or YESCRYPT", "encrypt_method", lambda v: v.upper() in ("SHA512", "YESCRYPT")),
         ("5.4.3.3", "UMASK 027 or stricter", "umask", lambda v: int(v, 8) & 0o027 == 0o027 if re.fullmatch(r"[0-7]{3,4}", v) else None)]
# (number, wanted, option, test, value without a line)
QUALITY = [("5.3.3.2.1", "difok 2 or more", "difok", _number(2, 99), "1"), ("5.3.3.2.2", "minlen 14 or more", "minlen", _number(14, 999), "8"),
           ("5.3.3.2.4", "maxrepeat 1 to 3", "maxrepeat", _number(1, 3), "0"), ("5.3.3.2.5", "maxsequence 1 to 3", "maxsequence", _number(1, 3), "0"),
           ("5.3.3.2.6", "dictcheck not 0", "dictcheck", lambda v: v != "0", "1"), ("5.3.3.2.7", "enforcing not 0", "enforcing", lambda v: v != "0", "1"),
           ("5.3.3.2.8", "enforce_for_root is written", "enforce_for_root", lambda v: v != "no", "no")]
LOCK = [("5.3.3.1.1", "deny 1 to 5", "deny", _number(1, 5), "3"), ("5.3.3.1.2", "unlock_time 0 or 900 and more", "unlock_time", lambda v: v == "0" or _number(900, 10 ** 8)(v), "600")]


def check_passwords(system) -> tuple:
    rows, notes = [], []
    login = _try(system, "/etc/login.defs", notes)
    if login is not None:
        values = _pairs(login, r"\s*([A-Z_]+)\s+(\S+)")
        for number, wanted, key, good in LOGIN:
            rows.append(_row(number, wanted, good(values[key]) if key in values else False, f"{key.upper()} {values[key]} (/etc/login.defs)" if key in values else "not written in /etc/login.defs"))
    useradd = _try(system, "/etc/default/useradd", notes)
    if useradd is not None:
        value = _pairs(useradd, r"\s*([A-Z_]+)\s*=\s*(\S*)").get("inactive", "")
        rows.append(_row("5.4.1.5", "INACTIVE 0 to 45 days for new accounts", _number(0, 45)(value) if value else False, f"INACTIVE={value} (/etc/default/useradd)" if value else "not written in /etc/default/useradd"))
    rule = r"\s*([a-z_]+)\s*(?:=\s*(\S+))?\s*(?:#.*)?$"
    quality = {}
    for name in [f"/etc/security/pwquality.conf.d/{n}" for n in _listed(system, "/etc/security/pwquality.conf.d")] + ["/etc/security/pwquality.conf"]:
        quality.update(_pairs(_try(system, name, notes), rule))
    pam = {n: _try(system, f"/etc/pam.d/{n}", notes) for n in ("common-auth", "common-account", "common-password")}
    if any(v is not None for v in pam.values()):
        lines = {n: [x for x in (v or "").splitlines() if x.strip() and not x.lstrip().startswith("#")] for n, v in pam.items()}
        uses = lambda module, name: any(re.search(rf"\b{module}\.so\b", x) for x in lines[name])  # noqa: E731
        rows.append(_row("5.3.2.2", "failed logins lock an account (pam_faillock in common-auth and common-account)", uses("pam_faillock", "common-auth") and uses("pam_faillock", "common-account"),
                         "found" if uses("pam_faillock", "common-auth") and uses("pam_faillock", "common-account") else "not in both files"))
        rows.append(_row("5.3.2.3", "new passwords are checked (pam_pwquality in common-password)", uses("pam_pwquality", "common-password"), "found" if uses("pam_pwquality", "common-password") else "not found"))
        rows.append(_row("5.3.2.4", "old passwords are remembered (pam_pwhistory in common-password)", uses("pam_pwhistory", "common-password"), "found" if uses("pam_pwhistory", "common-password") else "not found"))
        unix = [x for part in lines.values() for x in part if "pam_unix.so" in x]
        rows.append(_row("5.3.3.4.1", "pam_unix without nullok (no login with an empty password)", not any(re.search(r"\bnullok", x) for x in unix), "nullok is written" if any(re.search(r"\bnullok", x) for x in unix) else "not written"))
        strong = [x for x in lines["common-password"] if "pam_unix.so" in x]
        rows.append(_row("5.3.3.4.3", "pam_unix keeps passwords with sha512 or yescrypt", all(re.search(r"\b(?:sha512|yescrypt)\b", x) for x in strong) if strong else None,
                         " ".join(strong[0].split())[:120] if strong else "no pam_unix line in common-password"))
    for number, wanted, key, good, default in QUALITY if quality or (pam["common-password"] is not None) else []:
        value = quality.get(key, default)
        value = "yes" if key == "enforce_for_root" and key in quality and not value else value
        rows.append(_row(number, wanted, good(value), f"{key} {value}" + ("" if key in quality else " (not written, built-in default)")))
    lock = _try(system, "/etc/security/faillock.conf", notes)
    if lock is not None:
        values = _pairs(lock, rule)
        for number, wanted, key, good, default in LOCK:
            rows.append(_row(number, wanted, good(values.get(key, default)), f"{key} {values.get(key, default)}" + ("" if key in values else " (not written, built-in default)")))
    return rows, notes


def check_groups(system) -> tuple:
    """Accounts and groups that fit together."""
    rows, notes = [], []
    passwd, group = _try(system, "/etc/passwd", notes), _try(system, "/etc/group", notes)
    users = [p for p in (x.split(":") for x in (passwd or "").splitlines()) if len(p) > 6]
    groups = [p for p in (x.split(":") for x in (group or "").splitlines()) if len(p) > 3]

    def twice(number, wanted, values):
        again = sorted(v for v, n in Counter(values).items() if n > 1)
        rows.append(_row(number, wanted, not again, f"more than once: {', '.join(again[:20])}" if again else f"{len(values)} looked at"))
    if users:
        open_ = [u[0] for u in users if u[1] != "x"]
        rows.append(_row("7.2.1", "every password is kept in /etc/shadow", not open_, f"not: {', '.join(open_[:20])}" if open_ else f"{len(users)} accounts looked at"))
        twice("7.2.5", "every user number is used once", [u[2] for u in users])
        twice("7.2.7", "every user name is used once", [u[0] for u in users])
    if users and groups:
        known = {g[2] for g in groups}
        lost = [f"{u[0]} ({u[3]})" for u in users if u[3] not in known]
        rows.append(_row("7.2.3", "every group of an account exists", not lost, f"missing: {', '.join(lost[:20])}" if lost else "all exist"))
    if groups:
        shadow = next((g for g in groups if g[0] == "shadow"), None)
        inside = [x for x in shadow[3].split(",") if x] + [u[0] for u in users if u[3] == shadow[2]] if shadow else []
        rows.append(_row("7.2.4", "nobody is in the group shadow", not inside, f"in it: {', '.join(inside)}" if inside else "empty" if shadow else "there is no such group"))
        twice("7.2.6", "every group number is used once", [g[2] for g in groups])
        twice("7.2.8", "every group name is used once", [g[0] for g in groups])
    return rows, notes


def check_texts(system) -> tuple:
    """Texts before and after the login that tell the version of the system."""
    rows, notes = [], []
    for number, name in (("1.6.1", "/etc/motd"), ("1.6.2", "/etc/issue"), ("1.6.3", "/etc/issue.net")):
        text = _try(system, name, notes)
        if text is None:
            continue
        marks = sorted(set(re.findall(r"\\[mrsv]", text)))
        rows.append(_row(number, f"{name} shows no kernel or machine details (\\m \\r \\s \\v)", not marks, f"found: {' '.join(marks)}" if marks else f"none of them; text: {' '.join(text.split())[:80]}"))
    return rows, notes
