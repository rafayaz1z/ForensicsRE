"""va-05 (gap G58): settings of a Linux system, only read. Compared with sshd -T and OpenSCAP in lab/oracle_settings.py."""
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from test_service_check import run  # noqa: E402

from forensicsre.engines.scan import settings  # noqa: E402

CONF = """# comment
Include /etc/ssh/sshd_config.d/*.conf
PermitRootLogin yes
PasswordAuthentication = no
MaxAuthTries 4 # note
LoginGraceTime 1m
Ciphers aes256-ctr,3des-cbc,aes128-cbc
MACs hmac-sha1,hmac-sha2-256,umac-64-etm@openssh.com
Match User bob
    PermitEmptyPasswords yes
Match all
UsePAM yes
"""
TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0
   1: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000   989        0 2 1 0 100 0 0 10 5
   2: 0100007F:0277 0100007F:9999 01 00000000:00000000 00:00000000 00000000   989        0 3 1 0 100 0 0 10 5
"""
TCP6 = TCP.splitlines()[0] + "\n   0: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A 0:0 00:0 0     0        0 4\n"


class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.box = tempfile.TemporaryDirectory()
        self.addCleanup(self.box.cleanup)
        self.system = Path(self.box.name) / "system"
        self.put("etc/ssh/sshd_config", CONF)
        self.put("etc/ssh/sshd_config.d/10-a.conf", "PermitRootLogin no\n")
        self.put("etc/ssh/sshd_config.d/20-b.conf", "PermitRootLogin yes\n")
        self.put("etc/passwd", "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/:/bin/sh\nann:x:1000:1000::/home/ann:/bin/bash\n")
        self.put("etc/shadow", "root:!:1::::::\nann::1::::::\n")
        self.put("etc/group", "root:x:0:\nshadow:x:42:\n")

    def put(self, name, text):
        path = self.system / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")

    def row(self, number, word=""):
        return next(r for r in settings.check_ssh(self.system)[0] if r["source"].endswith(" " + number) and word in r["wanted"])

    def test_first_value_wins_and_match_is_apart(self):
        conf = settings.sshd(self.system)
        self.assertEqual(conf["values"]["permitrootlogin"], ("no", "/etc/ssh/sshd_config.d/10-a.conf:1"))
        self.assertEqual(conf["values"]["passwordauthentication"][0], "no")
        self.assertEqual(conf["values"]["maxauthtries"][0], "4")
        self.assertEqual(conf["values"]["usepam"][0], "yes")
        self.assertEqual([m[:2] for m in conf["match"]], [("permitemptypasswords", "yes")])
        self.assertTrue(any("bob" in n or "permitemptypasswords yes" in n for n in settings.check_ssh(self.system)[2]))

    def test_rows(self):
        for number, state in (("5.1.20", "as recommended"), ("5.1.16", "as recommended"), ("5.1.13", "as recommended"), ("5.1.5", "differs"), ("5.1.4", "differs"),
                              ("5.1.18", "differs"), ("5.1.19", "as recommended"), ("5.1.12", "not known"), ("5.1.6", "differs"), ("5.1.15", "differs")):
            self.assertEqual(self.row(number)["state"], state, number)
        self.assertEqual(self.row("5.1.6")["seen"], "weak: 3des-cbc, aes128-cbc")
        self.assertEqual(self.row("5.1.15")["seen"], "weak: hmac-sha1, umac-64-etm@openssh.com")
        self.assertIn("default of OpenSSH", self.row("5.1.18")["seen"])

    def test_odd_values_are_not_known(self):
        self.put("etc/ssh/sshd_config", "MaxAuthTries many\nLoginGraceTime soon\nMaxStartups 1:2\nClientAliveCountMax \u00b2\n")
        for number, word in (("5.1.16", ""), ("5.1.13", ""), ("5.1.18", ""), ("5.1.7", "CountMax")):
            self.assertEqual(self.row(number, word)["state"], "not known", number)

    @unittest.skipUnless(os.name == "posix" and Path("/etc/ssh/sshd_config").is_file(), "needs a Linux system with an SSH server")
    def test_this_system(self):
        rows, _facts, _notes = settings.check_ssh("/")           # "/" itself as the top folder was a fault once
        self.assertGreater(len(rows), 15)

    def test_include_loop_ends(self):
        self.put("etc/ssh/sshd_config", "Include /etc/ssh/sshd_config\nPort 2222\n")
        conf = settings.sshd(self.system)
        self.assertEqual(conf["values"]["port"][0], "2222")
        self.assertTrue(conf["notes"])

    def test_files(self):
        def lstat(path):
            mode, gid = {"passwd": (0o644, 0), "shadow": (0o644, 42), "group": (0o664, 0), "sshd_config": (0o600, 0)}.get(Path(path).name, (None, 0))
            if mode is None:
                raise FileNotFoundError(path)
            return SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=0, st_gid=gid)
        rows, _ = settings.check_files(self.system, lstat)
        self.assertEqual({r["source"].split()[-1]: r["state"] for r in rows if "sshd_config.d" not in r["wanted"]},
                         {"5.1.1": "as recommended", "7.1.1": "as recommended", "7.1.5": "differs", "7.1.3": "differs"})
        self.assertFalse(settings.judge_file(0o4600, 0, "root", 0o600, ("root",)))
        self.assertFalse(settings.judge_file(0o600, 1000, "root", 0o600, ("root",)))
        self.assertFalse(settings.judge_file(0o600, 0, "staff", 0o600, ("root",)))

    def test_accounts(self):
        rows, _ = settings.check_accounts(self.system)
        self.assertEqual([r["state"] for r in rows], ["differs", "differs"])
        self.assertIn("toor", rows[0]["seen"])
        self.assertIn("ann", rows[1]["seen"])

    def test_ports(self):
        self.assertIsNone(settings.open_ports(self.system))
        self.put("proc/net/tcp", TCP)
        self.put("proc/net/tcp6", TCP6)
        self.assertEqual(settings.open_ports(self.system), [("tcp", "0.0.0.0", 22, 0), ("tcp", "127.0.0.1", 631, 989), ("tcp6", "::1", 22, 0)])
        self.assertEqual([settings.reachable(a) for a in ("0.0.0.0", "127.0.0.53", "::1", "::")], [True, False, False, True])

    def test_command(self):
        self.put("proc/net/tcp", TCP)
        before = {p: p.read_bytes() for p in self.system.rglob("*") if p.is_file()}
        case = cases.new_case(Path(self.box.name) / "lab")
        args = ["--root", str(case.root), "vuln", "settings", "--case", case.case_id, "--system"]
        code, text = run([*args, str(self.system)])
        self.assertEqual(code, 0, text)
        self.assertEqual({p: p.read_bytes() for p in self.system.rglob("*") if p.is_file()}, before)
        self.assertEqual(run([*args, str(Path(self.box.name) / "nowhere")])[0], 1)
        found = case.findings.all()
        self.assertTrue(any(f.title.startswith("SSH server settings") for f in found))
        self.assertIn("Open ports: 2 waiting sockets, 1 of them on addresses that other computers may reach", [f.title for f in found])
        if os.name != "posix":
            self.assertIn("rights and owners of files were not checked", text)
        for f in found:
            self.assertTrue(f.not_checked)
            self.assertNotIn("vulnerable", (f.title + f.detail).lower())
            self.assertNotIn("ann::", f.detail)


if __name__ == "__main__":
    unittest.main()
