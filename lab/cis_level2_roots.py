"""LAB ONLY (vx-13): two small Linux systems in folders for the Level 2 check, one set up as CIS Level 2 asks (good), one with planted
mistakes (bad).   sudo python3 lab/cis_level2_roots.py OUT     -> OUT/good, OUT/bad (owned by root, as on a real system)"""
import os
import sys
from pathlib import Path

ARCH = ("b64", "b32")
AUID = "-F auid>=1000 -F auid!=unset"


def rules(bad: bool) -> str:
    out = ["-D", "-b 8192",
           "-w /etc/sudoers -p wa -k scope", "-w /etc/sudoers.d -p wa -k scope", "-w /var/log/sudo.log -p wa -k sudo_log_file"]
    for a in ARCH:
        out += [f"-a always,exit -F arch={a} -C euid!=uid -F auid!=unset -S execve -k user_emulation",
                f"-a always,exit -F arch={a} -S adjtimex,settimeofday -k time-change", f"-a always,exit -F arch={a} -S clock_settime -F a0=0x0 -k time-change",
                f"-a always,exit -F arch={a} -S sethostname,setdomainname -k system-locale",
                f"-a always,exit -F arch={a} -S creat,open,openat,truncate,ftruncate -F exit=-EACCES {AUID} -k access",
                f"-a always,exit -F arch={a} -S creat,open,openat,truncate,ftruncate -F exit=-EPERM {AUID} -k access",
                f"-a always,exit -F arch={a} -S mount {AUID} -k mounts",
                f"-a always,exit -F arch={a} -S unlink,unlinkat,rename,renameat {AUID} -k delete"]
        if not (bad and a == "b32"):
            out += [f"-a always,exit -F arch={a} -S chmod,fchmod,fchmodat {AUID} -k perm_mod", f"-a always,exit -F arch={a} -S chown,fchown,lchown,fchownat {AUID} -k perm_mod",
                    f"-a always,exit -F arch={a} -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr {AUID} -k perm_mod"]
    out += ["-w /etc/localtime -p wa -k time-change"] + [f"-w {p} -p wa -k system-locale" for p in ("/etc/issue", "/etc/issue.net", "/etc/hosts", "/etc/networks", "/etc/network/", "/etc/netplan/")]
    out += [f"-a always,exit -F path={p} -F perm=x {AUID} -k privileged" for p in ("/usr/bin/passwd", "/usr/bin/su")]
    out += [f"-w {p} -p wa -k identity" for p in ("/etc/group", "/etc/passwd", "/etc/gshadow", "/etc/shadow", "/etc/security/opasswd", "/etc/nsswitch.conf", "/etc/pam.conf", "/etc/pam.d")]
    out += [f"-w {p} -p wa -k session" for p in ("/var/run/utmp", "/var/log/wtmp", "/var/log/btmp")] + ["-w /var/log/lastlog -p wa -k logins", "-w /var/run/faillock -p wa -k logins"]
    out += ["-w /etc/apparmor/ -p wa -k MAC-policy", "-w /etc/apparmor.d/ -p wa -k MAC-policy"]
    out += [f"-a always,exit -F path={p} -F perm=x {AUID} -k perm_chng" for p in ("/usr/bin/chcon", "/usr/bin/setfacl", "/usr/bin/chacl")]
    out += [f"-a always,exit -F path=/usr/sbin/usermod -F perm=x {AUID} -k usermod",
            f"-a always,exit -F arch=b64 -S init_module,finit_module,delete_module,create_module,query_module {AUID} -k kernel_modules",
            f"-a always,exit -F path=/usr/bin/kmod -F perm=x {AUID} -k kernel_modules"]
    return "\n".join(out + ["-e 1" if bad else "-e 2"]) + "\n"


def make(top: Path, bad: bool):
    def put(name, text, mode=0o644):
        p = top / name.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        os.chmod(p, mode)
    put("etc/audit/auditd.conf", "log_file = /var/log/audit/audit.log\nlog_group = adm\nmax_log_file = 8\nmax_log_file_action = " + ("ROTATE" if bad else "keep_logs") +
        "\nspace_left_action = email\naction_mail_acct = root\nadmin_space_left_action = single\ndisk_full_action = halt\ndisk_error_action = syslog\n", 0o640)
    put("etc/audit/rules.d/50-cis.rules", rules(bad), 0o640)
    put("etc/audit/audit.rules", "## made by augenrules\n" + rules(bad), 0o640)
    put("usr/lib/systemd/system/auditd.service", "[Service]\nExecStart=/sbin/auditd\nExecStartPost=-/sbin/augenrules --load\n")
    put("etc/default/grub", 'GRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX_DEFAULT="quiet"\nGRUB_CMDLINE_LINUX="' + ("audit=1" if bad else "audit=1 audit_backlog_limit=8192") + '"\n')
    put("boot/grub/grub.cfg", "menuentry 'Ubuntu' {\n\tlinux /boot/vmlinuz-6.8 root=/dev/sda1 ro audit=1" + ("" if bad else " audit_backlog_limit=8192") + "\n}\n", 0o600)
    put("etc/sudoers", 'Defaults use_pty\nDefaults logfile="/var/log/sudo.log"\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ' + ("NOPASSWD: ALL" if bad else "ALL") + "\n", 0o440)
    put("etc/security/faillock.conf", "deny = 5\nunlock_time = 900\n" + ("" if bad else "even_deny_root\nroot_unlock_time = 60\n"))
    put("etc/login.defs", f"UID_MIN 1000\nPASS_MAX_DAYS 365\nPASS_MIN_DAYS {0 if bad else 1}\nPASS_WARN_AGE 7\n")
    put("etc/passwd", "root:x:0:0:root:/root:/bin/bash\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\n")
    put("etc/group", "root:x:0:\nsys:x:3:\nadm:x:4:\nalice:x:1000:\n")
    put("etc/shadow", f"root:!:20000:1:365:7:::\nsys:*:20000:0:99999:7:::\nalice:$6$xyz$abc:20000:{0 if bad else 1}:365:7:::\n", 0o640)
    put("etc/shells", "/bin/sh\n/bin/bash\n" + ("/usr/sbin/nologin\n" if bad else ""))
    put("etc/modprobe.d/cis.conf", "".join(f"install {m} /bin/false\n" + ("" if bad and m == "overlay" else f"blacklist {m}\n") for m in ("overlay", "udf", "dccp", "tipc", "rds", "sctp")))
    put("etc/ssh/sshd_config", "Port 22\nDisableForwarding " + ("no" if bad else "yes") + "\nGSSAPIAuthentication no\n", 0o600)
    tools = ["auditctl", "aureport", "ausearch", "autrace", "auditd", "augenrules"]
    put("etc/aide/aide.conf", "".join(f"/sbin/{t} p+i+n+u+g+s+b+acl+xattrs" + ("" if bad and t == "autrace" else "+sha512") + "\n" for t in tools))
    pkgs = ["auditd", "audispd-plugins", "aide"] + (["gdm3"] if bad else [])
    put("var/lib/dpkg/status", "".join(f"Package: {p}\nStatus: install ok installed\nVersion: 1.0\n\n" for p in pkgs))
    put("var/log/audit/audit.log", "", 0o644 if bad else 0o600)
    os.chmod(top / "var/log/audit", 0o750)
    for t in tools:
        put(f"usr/sbin/{t}", "", 0o755)
    for p in ("usr/bin/passwd", "usr/bin/su"):
        put(p, "", 0o4755)
    if bad:
        put("usr/bin/newgrp", "", 0o4755)                                # a program with special rights without a rule
    put("etc/fstab", "".join(f"/dev/sda{i} {p} ext4 defaults 0 2\n" for i, p in enumerate(["/", "/home", "/var", "/var/tmp", "/var/log", "/var/log/audit"][: 4 if bad else 6], 1)))
    wants = top / "etc/systemd/system/multi-user.target.wants"
    wants.mkdir(parents=True, exist_ok=True)
    if not bad:
        os.symlink("/usr/lib/systemd/system/auditd.service", wants / "auditd.service")


out = Path(sys.argv[1])
for name in ("good", "bad"):
    make(out / name, name == "bad")
print("made", out / "good", out / "bad")
