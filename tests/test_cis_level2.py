"""vx-13: CIS Ubuntu 24.04 Level 2 for servers from files: file systems, modules, AppArmor, desktop, SSH, sudo, passwords, the audit system,
its rules and the rights of its files. A system set up as Level 2 asks, and the same one with planted mistakes."""
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.scan import cislevel2  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ARCH = ("b64", "b32")
AUID = "-F auid>=1000 -F auid!=unset"
TOOLS = cislevel2.TOOLS


def rules(bad=False):
    out = ["-D", "-b 8192", "-w /etc/sudoers -p wa -k scope", "-w /etc/sudoers.d/ -p wa -k scope", "-w /var/log/sudo.log -p wa -k sudo_log_file"]
    for a in ARCH:
        out += [f"-a always,exit -F arch={a} -S execve -C euid!=uid -F auid!=unset -k user_emulation", f"-a always,exit -F arch={a} -S adjtimex,settimeofday -k time-change",
                f"-a always,exit -F arch={a} -S clock_settime -F a0=0x0 -k time-change", f"-a always,exit -F arch={a} -S sethostname,setdomainname -k system-locale",
                f"-a always,exit -F arch={a} -S creat,open,openat,truncate,ftruncate -F exit=-EACCES {AUID} -k access",
                f"-a always,exit -F arch={a} -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=-1 -k access",
                f"-a always,exit -F arch={a} -S mount {AUID} -k mounts", f"-a always,exit -F arch={a} -S unlink -S unlinkat -S rename -S renameat {AUID} -k delete"]
        if not (bad and a == "b32"):
            out += [f"-a always,exit -F arch={a} -S chmod,fchmod,fchmodat {AUID} -k perm_mod", f"-a always,exit -F arch={a} -S chown,fchown,lchown,fchownat {AUID} -k perm_mod",
                    f"-a always,exit -F arch={a} -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr {AUID} -k perm_mod"]
    out += ["-w /etc/localtime -p wa -k time-change"] + [f"-w {p} -p wa -k system-locale" for p in ("/etc/issue", "/etc/issue.net", "/etc/hosts", "/etc/networks", "/etc/network/", "/etc/netplan/")]
    out += [f"-w {p} -p wa -k identity" for p in ("/etc/group", "/etc/passwd", "/etc/gshadow", "/etc/shadow", "/etc/security/opasswd", "/etc/nsswitch.conf", "/etc/pam.conf", "/etc/pam.d/")]
    out += [f"-w {p} -p wa -k session" for p in ("/var/run/utmp", "/var/log/wtmp", "/var/log/btmp")] + ["-w /var/log/lastlog -p wa -k logins", "-w /var/run/faillock -p wa -k logins"]
    out += ["-w /etc/apparmor/ -p wa -k MAC", "-w /etc/apparmor.d -p wa -k MAC"]
    out += [f"-a always,exit -F path={p} -F perm=x {AUID} -k perm_chng" for p in ("/usr/bin/chcon", "/usr/bin/setfacl", "/usr/bin/chacl")]
    out += [f"-a always,exit -F path=/usr/sbin/usermod -F perm=x {AUID} -k usermod",
            f"-a always,exit -F arch=b64 -S init_module,finit_module,delete_module,create_module,query_module {AUID} -k kernel_modules",
            f"-a always,exit -F path=/usr/bin/kmod -F perm=x {AUID} -k kernel_modules"]
    return "\n".join(out + ["-e 1" if bad else "-e 2"]) + "\n"


def system(bad=False):
    files = {
        "etc/audit/auditd.conf": "log_file = /var/log/audit/audit.log\nmax_log_file = 8\nmax_log_file_action = " + ("ROTATE" if bad else "keep_logs") +
                                 "\nspace_left_action = email\naction_mail_acct = root\nadmin_space_left_action = halt\ndisk_full_action = single\ndisk_error_action = syslog\n",
        "etc/audit/rules.d/50-cis.rules": rules(bad),
        "etc/default/grub": 'GRUB_CMDLINE_LINUX="audit=1' + ("" if bad else " audit_backlog_limit=8192") + '"\n',
        "boot/grub/grub.cfg": "menuentry 'Ubuntu' {\n\tlinux /boot/vmlinuz root=/dev/sda1 ro audit=1 audit_backlog_limit=" + ("64" if bad else "8192") + "\n}\n",
        "etc/sudoers": 'Defaults use_pty\nDefaults logfile="/var/log/sudo.log"\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ' + ("NOPASSWD: ALL" if bad else "ALL") + "\n",
        "etc/security/faillock.conf": "deny = 5\n" + ("root_unlock_time = 30\n" if bad else "even_deny_root\n"),
        "etc/login.defs": f"UID_MIN 1000\nPASS_MIN_DAYS {7 if bad else 1}\n",
        "etc/passwd": "root:x:0:0::/root:/bin/bash\nann:x:1000:1000::/home/ann:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n",
        "etc/group": "root:x:0:\nadm:x:4:\nann:x:1000:\n",
        "etc/shadow": f"root:!:20000:1:::::\nann:$y$x:20000:1:::::\nbob:$y$x:20000:{0 if bad else 2}:::::\n",
        "etc/shells": "/bin/sh\n/bin/bash\n" + ("/usr/sbin/nologin\n" if bad else ""),
        "etc/modprobe.d/cis.conf": "".join(f"install {m} /bin/false\n" + ("" if bad and m == "sctp" else f"blacklist {m}\n") for m in cislevel2.MODULES),
        "etc/ssh/sshd_config": "Port 22\n" + ("GSSAPIAuthentication yes\n" if bad else "DisableForwarding yes\n"),
        "etc/aide/aide.conf": "".join(f"/sbin/{t} p+i+n+u+g+s+b+acl+xattrs" + ("" if bad and t == "ausearch" else "+sha512") + "\n" for t in TOOLS),
        "var/lib/dpkg/status": "".join(f"Package: {p}\nStatus: install ok installed\nVersion: 1\n\n" for p in ["auditd", "audispd-plugins", "aide"] + (["xserver-common"] if bad else [])),
        "etc/fstab": "".join(f"/dev/sda{i} {p} ext4 defaults 0 2\n" for i, p in enumerate(["/", "/home", "/var", "/var/tmp", "/var/log", "/var/log/audit"][: 3 if bad else 6], 1)),
    }
    return files


def build(top: Path, files: dict):
    for name, text in files.items():
        p = top / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    return top


def states(parts):
    out = {}
    for _, rows in parts:
        for r in rows:
            n = r["source"].split()[-1]
            out[n] = "differs" if "differs" in (out.get(n), r["state"]) else r["state"]
    return out


class Level2Tests(unittest.TestCase):
    def run_on(self, bad, services=None):
        with tempfile.TemporaryDirectory() as tmp:
            base = build(Path(tmp), system(bad))
            parts, notes = cislevel2.check(base, services=["auditd.service"] if services is None and not bad else services or [], seconds=10)
            return states(parts), parts, notes

    def test_good_system_as_recommended(self):
        got, _, notes = self.run_on(False)
        wrong = {n: s for n, s in got.items() if s != "as recommended" and not n.startswith("6.2.4")}
        self.assertEqual(wrong, {})
        for n in ("1.1.1.6", "1.1.1.8", "1.1.2.3.1", "1.1.2.7.1", "1.7.1", "2.1.20", "3.2.4", "5.1.8", "5.1.9", "5.2.4", "5.3.3.1.3", "5.4.1.2", "5.4.3.1",
                  "6.2.1.1", "6.2.1.2", "6.2.1.3", "6.2.1.4", "6.2.2.1", "6.2.2.4", "6.2.3.1", "6.2.3.6", "6.2.3.13", "6.2.3.19", "6.2.3.20", "6.3.3"):
            self.assertIn(n, got)
        self.assertTrue(any("auditctl -l" in n for n in notes))

    def test_planted_mistakes_differ(self):
        got, parts, _ = self.run_on(True)
        for n in ("1.1.2.5.1", "1.1.2.7.1", "3.2.4", "2.1.20", "5.1.8", "5.2.4", "5.3.3.1.3", "5.4.1.2", "5.4.3.1", "6.2.1.2", "6.2.1.4", "6.2.2.2", "6.2.3.9",
                  "6.2.3.20", "6.3.3"):
            self.assertEqual(got[n], "differs", n)
        for n in ("1.1.2.3.1", "1.1.2.4.1", "1.1.1.6", "1.7.1", "6.2.1.1", "6.2.1.3", "6.2.3.1", "6.2.3.8", "6.2.3.19", "5.1.9"):
            self.assertEqual(got[n], "as recommended" if n != "5.1.9" else "differs", n)
        seen = {r["source"].split()[-1]: r["seen"] for _, rows in parts for r in rows}
        self.assertIn("b32 chmod", seen["6.2.3.9"])
        self.assertIn("ausearch", seen["6.3.3"])
        self.assertIn("PASS_MIN_DAYS 7", seen["5.4.1.2"])
        self.assertIn("bob", seen["5.4.1.2"])
        self.assertIn("0 of 1 kernel lines have it", seen["6.2.1.4"])

    def test_no_audit_system(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = build(Path(tmp), {"etc/passwd": "root:x:0:0::/root:/bin/bash\n", "var/lib/dpkg/status": "Package: bash\nStatus: install ok installed\nVersion: 5\n\n"})
            got = states(cislevel2.check(base, services=[], seconds=5)[0])
        for n in ("6.2.1.1", "6.2.1.2", "6.2.2.1", "6.2.2.4", "6.2.3.1", "6.2.3.19", "6.2.3.20", "6.3.3"):
            self.assertEqual(got[n], "differs", n)

    def test_rule_reading(self):
        r = cislevel2.read_rules("-a exit,always -F arch=b64 -S chmod -S fchmod -F auid>=500 -F auid!=4294967295 -k x\n-w /etc/pam.d/ -p wa\n# -e 2\n-e 2\n")
        self.assertEqual(r["calls"][0]["calls"], {"chmod", "fchmod"})
        self.assertEqual(r["watch"], {"/etc/pam.d": "wa"})
        self.assertEqual(r["last"], "2")
        self.assertEqual(cislevel2._covered(r, (("chmod", "fchmod"), ("b64",), cislevel2.AUID), 1000), [])
        self.assertEqual(cislevel2._covered(r, (("chmod",), ("b64",), cislevel2.AUID), 400), [("b64", "chmod")])   # auid>=500 does not cover UID_MIN 400
        self.assertEqual(cislevel2._covered(r, (("chmod",), ("b32",), ()), 1000), [("b32", "chmod")])

    def test_programs_with_special_rights_need_a_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = build(Path(tmp), system())
            if os.name != "posix":
                self.skipTest("set-user-id rights exist only on Linux")
            program = base / "usr/bin/newgrp"
            program.parent.mkdir(parents=True, exist_ok=True)
            program.write_text("")
            os.chmod(program, 0o4755)
            seen = {r["source"].split()[-1]: r for _, rows in cislevel2.check(base, services=["auditd.service"], seconds=10)[0] for r in rows}
        self.assertEqual(seen["6.2.3.6"]["state"], "differs")
        self.assertIn("/usr/bin/newgrp", seen["6.2.3.6"]["seen"])

    def test_rights_of_audit_files(self):
        def fake(path):
            name = str(path).replace("\\", "/")
            if name.endswith("audit.log"):
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_gid=0)
            if name.endswith("/var/log/audit"):
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_gid=0)
            if "/usr/sbin/" in name:
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0, st_gid=0)
            if "/etc/audit/" in name:
                return SimpleNamespace(st_mode=stat.S_IFREG | 0o640, st_uid=0, st_gid=0)
            raise FileNotFoundError(name)
        with tempfile.TemporaryDirectory() as tmp:
            files = system()
            files["var/log/audit/audit.log"] = ""
            base = build(Path(tmp), files)
            got = states(cislevel2.check(base, lstat=fake, services=["auditd.service"], seconds=5)[0])
        self.assertEqual(got["6.2.4.1"], "differs")
        self.assertEqual(got["6.2.4.4"], "differs")
        for n in ("6.2.4.2", "6.2.4.3", "6.2.4.5", "6.2.4.6", "6.2.4.7", "6.2.4.8", "6.2.4.9", "6.2.4.10"):
            self.assertEqual(got[n], "as recommended", n)

    def test_settings_check_level_option(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = build(Path(tmp) / "sys", system(True))
            case = cases.new_case(Path(tmp) / "case", "L2")
            one = vulncheck.check_settings(case, ROOT, str(base))
            two = vulncheck.check_settings(case, ROOT, str(base), level=2)
            titles = [case.findings.get(i).title for i in two["findings"]]
        self.assertFalse(any("Level 2" in line for line in one["lines"]))
        self.assertTrue(any(t.startswith("Level 2: audit rules") for t in titles))
        self.assertTrue(any("(Level 2)" in line for line in two["lines"]))


if __name__ == "__main__":
    unittest.main()
