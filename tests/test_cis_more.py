"""vx-06: the rest of CIS Ubuntu Level 1 from files: mounts, modules, clients, firewall rules, sudo, password modules, accounts, logging, home folders."""
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.scan import cismore, remote  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def package(name, version="1"):
    return f"Package: {name}\nStatus: install ok installed\nArchitecture: amd64\nVersion: {version}\n\n"


PASSWD = "root:x:0:0::/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nsyslog:x:104:104::/x:/usr/sbin/nologin\n_chrony:x:107:107::/x:/usr/sbin/nologin\nann:x:1000:1000::/home/ann:/bin/bash\n"
GROUP = "root:x:0:\ndaemon:x:1:\nadm:x:4:\nsyslog:x:104:\nsugroup:x:1500:\nann:x:1000:\n"
# as the list recommends
GOOD = {
    "etc/passwd": PASSWD, "etc/group": GROUP, "etc/shadow": "root:!:20000::\nann:$y$x:20000::\ndaemon:*:1::\n", "etc/login.defs": "UID_MIN 1000\n", "etc/shells": "# x\n/bin/sh\n/bin/bash\n",
    "var/lib/dpkg/status": "".join(map(package, ("apparmor", "apparmor-utils", "chrony", "cron", "ufw", "sudo", "libpam-runtime", "libpam-modules", "libpam-pwquality", "rsyslog", "aide"))),
    "proc/mounts": "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n/dev/sda1 / ext4 rw 0 0\n",
    "etc/modprobe.d/cis.conf": "".join(f"install {m} /bin/false\nblacklist {m}\n" for m in cismore.MODULES),
    "boot/grub/grub.cfg": "set superusers=\"admin\"\npassword_pbkdf2 admin grub.pbkdf2.sha512.10000.AA\n",
    "etc/chrony/chrony.conf": "pool time.example iburst\nuser _chrony\n",
    "etc/ufw/ufw.conf": "ENABLED=yes\n", "etc/default/ufw": "DEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_OUTPUT_POLICY=\"DROP\"\nDEFAULT_FORWARD_POLICY=\"REJECT\"\n",
    "etc/default/grub": "GRUB_CMDLINE_LINUX=\"apparmor=1 security=apparmor\"\n", "etc/security/limits.conf": "* hard core 0\n", "etc/sysctl.d/60-x.conf": "kernel.randomize_va_space = 2\nfs.suid_dumpable=0\n",
    "etc/ufw/user.rules": "### tuple ### allow any any 0.0.0.0/0 any 0.0.0.0/0 in_lo\n### tuple ### allow any any 0.0.0.0/0 any 0.0.0.0/0 out_lo\n### tuple ### deny any any 0.0.0.0/0 any 127.0.0.0/8 in\n"
                          "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in\n### tuple ### limit tcp 5900:5905 0.0.0.0/0 any 0.0.0.0/0 in\n### tuple ### route:allow tcp 23 0.0.0.0/0 any 0.0.0.0/0 in\n",
    "etc/ufw/user6.rules": "### tuple ### deny any any ::/0 any ::1 in\n",
    "proc/net/tcp": "  sl  local_address rem_address   st\n   0: 00000000:0016 00000000:0000 0A 0:0 0:0 0 0 1\n   1: 00000000:170D 00000000:0000 0A 0:0 0:0 0 0 1\n   2: 0100007F:0277 00000000:0000 0A 0:0 0:0 0 0 1\n",
    "etc/sudoers": "Defaults use_pty\nDefaults logfile=\"/var/log/sudo.log\"\nDefaults env_reset, timestamp_timeout=15\n%sudo ALL=(ALL:ALL) ALL\n",
    "etc/pam.d/su": "auth required pam_wheel.so use_uid group=sugroup\n",
    "etc/pam.d/common-account": "account required pam_unix.so\n", "etc/pam.d/common-auth": "auth required pam_unix.so\n", "etc/pam.d/common-session": "session required pam_unix.so\n",
    "etc/pam.d/common-session-noninteractive": "session required pam_unix.so\n",
    "etc/pam.d/common-password": "password requisite pam_pwhistory.so remember=24 enforce_for_root use_authtok\npassword [success=1] pam_unix.so obscure use_authtok yescrypt\n",
    "etc/security/pwquality.conf": "minclass = 4\n", "etc/profile.d/wait.sh": "readonly TMOUT=900 ; export TMOUT\n", "root/.bashrc": "umask 027\n",
    "etc/systemd/journald.conf": "[Journal]\nForwardToSyslog=yes\nCompress=yes\nStorage=persistent\n", "etc/rsyslog.conf": "$FileCreateMode 0640\n#module(load=\"imtcp\")\n",
}
SERVICES = ["ufw.service", "chrony.service", "cron.service", "rsyslog.service", "dailyaidecheck.timer"]


def rights(**extra):
    table = {n: (0o40700, 0, 0) for _, n, _ in cismore.CRON if n != "/etc/crontab"}
    table |= {"/etc/crontab": (0o100600, 0, 0), "/etc/cron.allow": (0o100640, 0, 0), "/etc/shells": (0o100644, 0, 0), **{p: (0o40755, 0, 0) for p in cismore.SECURE_PATHS.split(":")},
              "/sbin": (0o120777, 0, 0), "/bin": (0o120777, 0, 0), "/var/log/syslog": (0o100640, 104, 4), "/var/log/apt/history.log": (0o100644, 0, 0), "/home/ann": (0o40750, 1000, 1000),
              "/home/ann/.bashrc": (0o100644, 1000, 1000), "/home/ann/.bash_history": (0o100600, 1000, 1000), **extra}

    def lstat(path):
        name = "/" + Path(path).relative_to(lstat.top).as_posix()
        if name not in table:
            raise FileNotFoundError(name)
        mode, uid, gid = table[name]
        return SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)
    lstat.names = sorted(table)
    return lstat


class More(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.top = Path(tmp.name) / "system"

    def look(self, files=None, services=SERVICES, rules=None, lstat=None, without=()):
        for name, text in {**GOOD, **(files or {})}.items():
            if name not in without:
                path = self.top / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(text.encode())
        lstat = lstat or rights()
        lstat.top = self.top
        parts, self.notes = cismore.check(self.top, lstat, services, rules)
        rows = [r for _, part in parts for r in part]
        self.assertTrue(all(set(r) == {"source", "wanted", "state", "seen"} for r in rows))
        return {n: [r for r in rows if r["source"].split()[-1] == n] for n in {r["source"].split()[-1] for r in rows}}

    def state(self, rows, number):
        states = {r["state"] for r in rows[number]}
        return "differs" if "differs" in states else "not known" if "not known" in states else "as recommended"

    def test_a_system_as_recommended(self):
        rows = self.look()
        bad = [(n, r["wanted"], r["seen"]) for n, part in rows.items() for r in part if r["state"] != "as recommended"]
        self.assertEqual(bad, [])
        self.assertGreater(len(rows), 90)
        self.assertNotIn("1.7.2", rows)                                     # no desktop, no desktop points
        self.assertNotIn("4.3.4", rows)                                     # ufw is in use, nftables is not judged

    def test_every_point_can_differ(self):
        rows = self.look({
            "etc/passwd": PASSWD.replace("daemon:x:1:1::/usr/sbin:/usr/sbin/nologin", "daemon:x:1:0::/usr/sbin:/bin/sh"), "etc/group": GROUP + "other:x:0:\n", "etc/shadow": "root::99999999::\ndaemon:$y$:1::\n",
            "var/lib/dpkg/status": "".join(map(package, ("telnet", "ftp", "cron", "ufw", "sudo", "rsyslog", "apport", "apparmor"))), "proc/mounts": "tmpfs /dev/shm tmpfs rw 0 0\n", "etc/modprobe.d/cis.conf": "blacklist hfs\n",
            "boot/grub/grub.cfg": "menuentry x\n", "etc/ufw/user.rules": "", "etc/ufw/user6.rules": "", "etc/sudoers": "Defaults !use_pty, timestamp_timeout=-1\nann ALL=(ALL) ALL\nDefaults:ann !authenticate\n",
            "etc/pam.d/su": "# auth required pam_wheel.so use_uid group=sugroup\n", "etc/pam.d/common-password": "password [success=1] pam_unix.so remember=5\n", "etc/pam.d/common-auth": "auth required pam_deny.so\n",
            "etc/security/pwquality.conf": "minclass = 2\ndcredit = -1\n", "etc/profile.d/wait.sh": "TMOUT=0\n", "root/.bashrc": "umask 022\n", "etc/default/ufw": "DEFAULT_INPUT_POLICY=\"ACCEPT\"\n", "etc/default/grub": "GRUB_CMDLINE_LINUX=\"apparmor=0\"\n", "etc/security/limits.conf": "# *\n",
            "etc/sysctl.d/60-x.conf": "kernel.randomize_va_space = 0\n", "proc/sys/fs/suid_dumpable": "2\n", "etc/systemd/journald.conf": "ForwardToSyslog=no\n",
            "etc/rsyslog.conf": "$FileCreateMode 0644\nmodule(load=\"imtcp\")\n", "etc/shells": "/bin/bash\n"},
            services=["cron.socket", "rsyslog.service", "apport.service", "systemd-journal-remote.socket", "cups.socket"],
            lstat=rights(**{"/etc/crontab": (0o100644, 0, 0), "/etc/cron.allow": (0o100644, 0, 0), "/etc/shells": (0o100666, 0, 0), "/usr/local/bin": (0o40777, 0, 0), "/var/log/syslog": (0o100644, 104, 4),
                            "/home/ann": (0o40755, 1000, 1000), "/home/ann/.rhosts": (0o100600, 1000, 1000)}))
        for number in ("1.3.1.2", "1.5.1", "1.5.3", "2.1.11", "4.2.7", "6.1.2.3", "6.1.2.4", "1.1.1.1", "1.1.1.9", "1.1.2.1.1", "1.1.2.2.4", "1.3.1.1", "1.4.1", "1.5.5", "2.2.4", "2.2.6", "2.3.1.1", "2.4.1.1", "2.4.1.2", "2.4.1.8", "4.2.4", "4.2.6", "5.2.2", "5.2.3", "5.2.5", "5.2.6", "5.2.7",
                       "5.3.1.3", "5.3.2.1", "5.3.3.2.3", "5.3.3.3.1", "5.3.3.4.2", "5.3.3.4.4", "5.4.1.6", "5.4.2.2", "5.4.2.3", "5.4.2.4", "5.4.2.5", "5.4.2.6", "5.4.2.7", "5.4.2.8", "5.4.3.2", "6.1.2.1.4", "6.1.3.3", "6.1.3.4",
                       "6.1.3.7", "6.1.4.1", "6.3.1", "7.1.9", "7.2.9", "7.2.10"):
            self.assertEqual(self.state(rows, number), "differs", (number, rows.get(number)))

    def test_single_rules_of_ufw(self):
        rows = self.look({"etc/ufw/user.rules": GOOD["etc/ufw/user.rules"].replace("limit tcp 5900:5905", "limit udp 5900:5905")})
        self.assertIn("tcp 5901", rows["4.2.6"][0]["seen"])
        self.assertNotIn("631", rows["4.2.6"][0]["seen"])                   # only waits for this computer itself
        self.top = self.top / "copy"                                        # a copy of a disk knows no open ports
        self.assertEqual(self.state(self.look(without=("proc/net/tcp",)), "4.2.6"), "not known")
        self.assertFalse([r for r in cismore.ufw_rules(GOOD["etc/ufw/user.rules"]) if r["port"] == "23"])        # passing on is another matter

    def test_rules_of_nft(self):
        # written by `nft list ruleset` 1.1 itself
        real = """table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		ip saddr 127.0.0.0/8 counter packets 0 bytes 0 drop
		ip6 saddr ::1 counter packets 0 bytes 0 drop
		tcp dport { 22, 80 } ct state new accept
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
	}

	chain output {
		type filter hook output priority filter; policy drop;
		oif "lo" accept
	}
}
"""
        files = {"var/lib/dpkg/status": package("nftables"), "etc/ufw/ufw.conf": "ENABLED=no\n", "etc/nftables.conf": "table inet filter {\n chain input { type filter hook input priority 0; policy accept; }\n}\n"}
        rows = self.look(files, services=["nftables.service"], rules=real)
        self.assertEqual({n: self.state(rows, n) for n in rows if n.startswith("4.")}, dict.fromkeys(("4.1.1", "4.3.4", "4.3.5", "4.3.6", "4.3.8", "4.3.10"), "as recommended"))
        rows = self.look(files, services=["nftables.service"])              # without the kernel's list: the file
        self.assertEqual([self.state(rows, n) for n in ("4.3.4", "4.3.5", "4.3.6", "4.3.8")], ["as recommended", "differs", "differs", "differs"])

    def test_rules_of_iptables(self):
        real = ":INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]\n-A INPUT -i lo -j ACCEPT\n-A INPUT -s 127.0.0.0/8 -j DROP\n-A INPUT -p tcp -m tcp --dport 22 -m state --state NEW -j ACCEPT\n"
        files = {"var/lib/dpkg/status": package("iptables-persistent"), "etc/ufw/ufw.conf": "", "etc/iptables/rules.v4": "*filter\n" + real + "COMMIT\n"}
        rows = self.look(files, services=[])
        self.assertEqual([self.state(rows, n) for n in ("4.4.2.1", "4.4.2.2", "4.4.2.4")], ["as recommended", "as recommended", "differs"])
        self.assertIn("tcp 5901", rows["4.4.2.4"][0]["seen"])
        self.assertEqual(self.state(rows, "4.4.3.1"), "differs")

    def test_desktop(self):
        good = {"var/lib/dpkg/status": GOOD["var/lib/dpkg/status"] + package("gdm3"), "etc/gdm3/custom.conf": "[daemon]\n[xdmcp]\n[debug]\nEnable=true\n",
                "etc/dconf/db/local.d/00-x": "[org/gnome/desktop/session]\nidle-delay=uint32 900\n[org/gnome/desktop/screensaver]\nlock-delay=uint32 5\n[org/gnome/desktop/media-handling]\nautomount=false\nautomount-open=false\nautorun-never=true\n",
                "etc/dconf/db/gdm.d/01-x": "[org/gnome/login-screen]\nbanner-message-enable=true\nbanner-message-text='Only for staff'\ndisable-user-list=true\n",
                "etc/dconf/db/local.d/locks/all": "".join(f"/org/gnome/desktop/{k}\n" for k in ("session/idle-delay", "screensaver/lock-delay", "media-handling/automount", "media-handling/automount-open", "media-handling/autorun-never"))}
        rows = self.look(good)
        self.assertEqual({n: self.state(rows, n) for n in rows if n.startswith("1.7.")}, {f"1.7.{i}": "as recommended" for i in range(2, 11)})
        rows = self.look({**good, "etc/gdm3/custom.conf": "[xdmcp]\nEnable=true\n", "etc/dconf/db/local.d/00-x": "", "etc/dconf/db/gdm.d/01-x": "", "etc/dconf/db/local.d/locks/all": ""})
        self.assertEqual({self.state(rows, f"1.7.{i}") for i in range(2, 11)}, {"differs"})

    def test_not_readable_is_not_known(self):
        closed = {f"{n}{remote.settings.DENIED}": "" for n in ("etc/shadow", "etc/sudoers", "boot/grub/grub.cfg", "etc/ufw/user.rules", "root/.bashrc")}
        rows = self.look({**closed, **dict.fromkeys(("etc/shadow", "etc/sudoers", "boot/grub/grub.cfg", "etc/ufw/user.rules", "root/.bashrc"), "")})
        for number in ("5.4.1.6", "5.2.2", "1.4.1", "4.2.4", "5.4.2.6"):
            self.assertEqual(self.state(rows, number), "not known", (number, rows.get(number)))
        self.assertNotIn("5.4.2.4", rows)
        self.assertNotIn("5.4.2.8", rows)

    def test_nothing_is_said_about_an_empty_system(self):
        self.top.mkdir()
        (self.top / "etc").mkdir()
        parts, notes = cismore.check(self.top)
        self.assertEqual([r for _, part in parts for r in part], [])
        self.assertFalse([n for n in notes if str(self.top) in n or "may not be listed" in n], notes)
        self.assertIn("which servers and programs are started with the system is not known here", notes)

    def test_the_day_of_a_password(self):
        self.look({"etc/shadow": "ann:x:20100::\n"})
        for today, state in ((date(2024, 1, 1), "differs"), (date(2026, 1, 1), "as recommended")):
            rows = cismore.accounts(self._system(), today)
            self.assertEqual(next(r["state"] for r in rows if r["source"].endswith("5.4.1.6")), state)

    def _system(self):
        lstat = rights()
        lstat.top = self.top
        return cismore.System(self.top, lstat)

    def test_secrets_stay_on_the_other_computer(self):
        script = remote.text_script(True)
        self.assertFalse({n for n in cismore.LINES} & set(remote.COPY))
        self.assertIn("password_pbkdf2", script)
        self.assertIn(r"grub[.]pbkdf2).*/\1/p", script)

    def test_command_and_wording(self):
        self.look()
        case = cases.new_case(self.top.parent, "CIS")
        lstat = rights()
        lstat.top = self.top
        got = vulncheck.check_settings(case, ROOT, str(self.top), None, lstat, SERVICES)
        found = {f["title"].split(":")[0]: f for f in (vars(x) if not isinstance(x, dict) else x for x in case.findings.all())}
        self.assertIn("Firewall rules", found)
        self.assertIn("sudo and su", found)
        self.assertTrue(any("--every-file" in n for n in got["lines"]))
        text = " ".join(str(f) for f in found.values()).lower()
        for word in (" is secure", " is safe", "proof"):
            self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main()
