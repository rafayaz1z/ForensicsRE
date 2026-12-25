"""Read-only look inside a Linux computer over SSH (va-18, gap G58). The SSH program of this computer makes the connection; our part is a fixed list of things to read.

Analogy: a visitor with a guest card and a printed list: copy these pages, write down these numbers, touch nothing. The list is the same for every computer and is kept in the case.
Nothing is written on the target (its own login records show the visit, as for every login). Password hashes are never copied: only whether the field is empty or locked, and the day of the last change.
"""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import tarfile
from pathlib import Path, PurePosixPath
from types import SimpleNamespace

from . import benchmark, cislevel2, cismore, morepackages, services, settings, weaktls

MAX_COPY, MAX_FILE, MAX_FILES = 768 << 20, 256 << 20, 60_000
OPTIONS = ["-T", "-a", "-x", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no", "-o", "ConnectTimeout=10"]
COPY = ["/etc/os-release", "/etc/passwd", "/etc/group", "/etc/login.defs", "/etc/default/useradd", "/etc/security/pwquality.conf", "/etc/security/faillock.conf", "/etc/motd", "/etc/issue", "/etc/issue.net",
        "/etc/sysctl.conf", "/etc/ssh/sshd_config", "/var/lib/dpkg/status", "/etc/ufw/ufw.conf", "/etc/default/ufw", "/etc/apt/apt.conf.d/20auto-upgrades", "/etc/systemd/journald.conf", *(f"/etc/pam.d/{n}" for n in ("common-auth", "common-account", "common-password")),
        *(f"/{d}/{n}" for d in morepackages.RPM for n in ("rpmdb.sqlite", "Packages", "Packages.db")), *cismore.COPY, *cislevel2.COPY]
GLOBS = ["/etc/ssh/sshd_config.d/*.conf", "/etc/dnf/modules.d/*.module", "/etc/security/pwquality.conf.d/*.conf", "/etc/systemd/journald.conf.d/*.conf", *(f"{d}/*.conf" for d in benchmark.FOLDERS), "/snap/*/current/meta/snap.yaml", "/snap/*/current/snap/manifest.yaml", "/snap/*/current/usr/share/snappy/dpkg.list", *cismore.GLOBS, *cislevel2.GLOBS]
RIGHTS = [row[1] for row in settings.FILES] + ["/etc/ssh/ssh_host_*_key", "/etc/ssh/ssh_host_*_key.pub", "/etc/ssh/sshd_config.d/*.conf"] + cismore.RIGHTS + \
    [r for r in cislevel2.RIGHTS if r not in cismore.RIGHTS]
PROC = ["/proc/mounts", "/proc/sys/kernel/randomize_va_space", "/proc/sys/fs/suid_dumpable", "/proc/sys/kernel/yama/ptrace_scope", "/proc/sys/kernel/osrelease", *(f"/proc/net/{n}" for n in ("tcp", "tcp6", "udp", "udp6")), *dict.fromkeys("/proc/sys/" + row[1].replace(".", "/") for row in benchmark.KERNEL)]
COMMANDS = {"reboot": "if [ -e /run/reboot-required ]; then echo yes; cat /run/reboot-required.pkgs; else echo no; fi", "machine": "uname -m", "id": "id -u", "tools": "command -v tar find stat awk",
            "services": "systemctl list-unit-files --type=service,socket,timer --state=enabled --no-legend --no-pager", "journal": "if [ -d /var/log/journal ]; then echo yes; else echo no; fi",
            "apparmor": "cat /sys/module/apparmor/parameters/enabled || echo none",
            # vx-18: programs with special rights on the disk of /, as the check on the computer itself looks for them; F before each name;
            # "exit 1" when find could not read every folder (then the list is not complete)
            "privileged": "d=$(stat -c %d /); r=0; for p in " + " ".join(cislevel2.LOOK) + "; do [ -d \"$p\" ] && [ ! -L \"$p\" ] && [ \"$(stat -c %d \"$p\")\" = \"$d\" ] && "
                          "{ find \"$p\" -xdev -type f -perm /6000 -printf 'F %p\\n' || r=1; }; done; echo \"exit $r\"",
            "tlskeys": weaktls.login_script()}                         # vx-19: certificates, public numbers of private keys, MD5 of OpenVPN static keys
ROOT_COMMANDS = {c: c for c in ("sshd -T", "nft list ruleset", "cat /sys/kernel/security/apparmor/profiles", "auditctl -l", "auditctl -s")}
MARK = "==ForensicsRE=="


class NoLogin(OSError):
    """The login did not work; nothing was read."""


def copy_script() -> str:
    """Names the files one after another and lets tar write them to the connection."""
    python = " ".join("/" + p for p in morepackages.PYTHON)
    return ("LC_ALL=C; export LC_ALL; { for f in " + " ".join(COPY + GLOBS) + "; do [ -f \"$f\" ] && printf '%s\\0' \"$f\"; done; "
            f"for d in {python}; do [ -d \"$d\" ] && find \"$d\" -maxdepth 2 \\( -path '*.dist-info/METADATA' -o -path '*.egg-info/PKG-INFO' -o -name '*.egg-info' -type f \\) -print0; done; "
            f"for d in {' '.join('/' + p for p in morepackages.NPM)}; do [ -d \"$d\" ] && find \"$d\" -name package.json -type f -print0; done; for d in {' '.join('/' + p for p in morepackages.GEMS)}; do [ -d \"$d\" ] && find \"$d\" -name '*.gemspec' -type f -print0; done; }} | tar --null --no-recursion -h -cf - -T -")


def text_script(root: bool) -> str:
    out = ["LC_ALL=C; export LC_ALL; PATH=$PATH:/usr/sbin:/sbin"]
    out += [f"echo '{MARK} file {p}'; cat {p}" for p in PROC]
    out += [f"echo '{MARK} file {p}'; [ -f {p} ] && echo '# chosen lines only'; [ -r {p} ] && sed -nE '{rule}' {p}" for p, rule in cismore.LINES.items()]
    out += [f"echo '{MARK} rights'; for f in {' '.join(RIGHTS)}; do [ -e \"$f\" ] && stat -c '%f %u %g %n' \"$f\"; done"]
    out += [f"echo '{MARK} links'; for f in /snap/*/current; do [ -L \"$f\" ] && echo \"$(readlink \"$f\") $f\"; done"]
    out += [f"echo '{MARK} denied'; for f in {' '.join(COPY + GLOBS + list(cismore.LINES))} /etc/shadow; do [ -f \"$f\" ] && [ ! -r \"$f\" ] && echo \"$f\"; done"]
    out += [f"echo '{MARK} shadow'; [ -r /etc/shadow ] && awk -F: '{{ print $1 \":\" ($2 == \"\" ? \"\" : $2 ~ /^[!*]/ ? \"!\" : \"x\") \":\" $3 \":\" $4 \":\" }}' /etc/shadow"]
    out += [f"echo '{MARK} run {name}'; {command}" for name, command in {**COMMANDS, **(ROOT_COMMANDS if root else {})}.items()]
    return "; ".join(out) + f"; echo '{MARK} end'"


def target(name: str, run=subprocess.run) -> dict:
    """Where the SSH program would go for this name; only this computer and private addresses are accepted."""
    if not re.fullmatch(r"(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9][A-Za-z0-9._:-]*", name):
        raise ValueError(f"{name!r} is not a name for an SSH connection")
    program = shutil.which("ssh")
    if not program:
        raise ValueError("there is no SSH program on this computer")
    got = run([program, "-G", name], capture_output=True, timeout=20, stdin=subprocess.DEVNULL)
    told = dict(line.split(" ", 1) for line in got.stdout.decode("utf-8", "replace").splitlines() if " " in line)
    address = services.allowed(told.get("hostname", ""))
    if told.get("proxycommand", "none") != "none" or told.get("proxyjump", "none") != "none":
        raise ValueError("the SSH settings lead over another computer: refused")
    version = run([program, "-V"], capture_output=True, timeout=20, stdin=subprocess.DEVNULL)
    return {"name": name, "address": address, "port": int(told.get("port", "22")), "program": program, "version": (version.stderr + version.stdout).decode("utf-8", "replace").strip()[:100]}


def call(there: dict, script: str, root: bool, out: Path, seconds: float = 120.0) -> str:
    """Runs one of the two fixed scripts; its output goes to the file, its messages come back."""
    # through the input, not as an argument: the SSH program on Windows cuts a command after about 8,190 characters without a word (vx-06)
    whole = ("{ " + script + "; } < /dev/null\n").encode("utf-8")
    with open(out, "xb") as handle:
        done = subprocess.Popen([there["program"], *OPTIONS, "-o", f"HostName={there['address']}", there["name"], ("sudo -n " if root else "") + "sh -s"], stdin=subprocess.PIPE, stdout=handle, stderr=subprocess.PIPE)
        try:
            _, said = done.communicate(whole, timeout=seconds)
        except subprocess.TimeoutExpired:
            done.kill()
            done.communicate()
            raise NoLogin("the other computer needed too long") from None
    said = said.decode("utf-8", "replace")
    if done.returncode == 255 or root and "sudo:" in said and not out.stat().st_size:
        raise NoLogin((said.strip().splitlines() or ["no reason given"])[-1][:300])
    return said


def sections(text: str) -> dict:
    """{title: text} of the second script's output."""
    parts = re.split(rf"(?m)^{MARK} (.*)\n", text)
    return dict(zip(parts[1::2], parts[2::2]))


def _place(folder: Path, name: str) -> Path | None:
    """A file name from the other computer as a place inside our folder; None when it does not fit there."""
    pure = PurePosixPath("/" + name.lstrip("/"))
    if ".." in pure.parts or any(re.search(r'[<>:"|?*\\\x00-\x1f]|[ .]$', p) for p in pure.parts[1:]):
        return None
    path = folder.joinpath(*pure.parts[1:])
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def unpack(archive: Path, text: dict, folder: Path) -> dict:
    """The copied files as a small system folder, which the local checks read like a copy of a disk."""
    notes, count, total, rights = [], 0, 0, {}
    folder.mkdir()
    try:
        with tarfile.open(archive, "r:") as box:
            for item in box:
                count += 1
                if count > MAX_FILES or total > MAX_COPY:
                    notes.append("too many files: the rest was left out")
                    break
                if not item.isfile() or item.size > MAX_FILE:
                    notes.append(f"{item.name[:200]} was left out (no ordinary file, or too large)")
                    continue
                path = _place(folder, item.name)
                if path is None or path.exists():
                    notes.append(f"{item.name[:200]!r} was left out (its name cannot be kept here)")
                    continue
                total += item.size
                path.write_bytes(box.extractfile(item).read())
    except (tarfile.TarError, EOFError, OSError) as exc:
        notes.append(f"the copy ended early ({exc})")
    with open(archive, "rb") as handle:
        handle.seek(max(0, archive.stat().st_size - 1024))
        if handle.read().strip(b"\0") or not count:
            notes.append("the copy ended early: files may be missing")
    for title, body in text.items():
        if title.startswith("file ") and body:
            _place(folder, title[5:]).write_text(body, encoding="utf-8", newline="\n")
    if text.get("shadow", "").strip():
        _place(folder, "/etc/shadow").write_text(text["shadow"], encoding="utf-8", newline="\n")
    denied = [n for n in text.get("denied", "").splitlines() if n.startswith("/") and _place(folder, n)]
    for name in denied:
        path = _place(folder, name)
        if not path.exists():
            path.write_bytes(b"")
        path.with_name(path.name + settings.DENIED).write_bytes(b"")
    for line in text.get("links", "").splitlines():
        where, _, name = line.partition(" ")
        link = _place(folder, name) if name.startswith("/snap/") else None
        if link is not None and re.fullmatch(r"[\w.-]+", where):
            if link.is_dir():                                              # the copied content of the link stands here; the reader looks under the revision
                link.rename(link.with_name(where))
            link.write_text(where, encoding="utf-8")
    for line in text.get("rights", "").splitlines():
        found = re.fullmatch(r"([0-9a-f]+) (\d+) (\d+) (/.*)", line)
        if found:
            rights[found[4]] = SimpleNamespace(st_mode=int(found[1], 16), st_uid=int(found[2]), st_gid=int(found[3]))
    for name in rights:                                                    # the check of the key files looks for their names
        if name.startswith("/etc/ssh/ssh_host_") and (path := _place(folder, name)) and not path.exists():
            path.write_bytes(b"")

    def lstat(path):
        name = "/" + Path(path).relative_to(folder).as_posix()
        if name not in rights:
            raise FileNotFoundError(name)
        return rights[name]
    lstat.names = sorted(rights)
    return {"lstat": lstat, "notes": notes, "denied": denied, "files": count, "sha256": hashlib.sha256(archive.read_bytes()).hexdigest()}
