"""va-12 (gap G58): more points of the CIS list, on made-up systems in a temporary folder. A real system against OpenSCAP: docs/oracle/benchmark-more-2026-12-19.txt."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.scan import benchmark  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        box = tempfile.TemporaryDirectory()
        self.addCleanup(box.cleanup)
        self.box, self.base = Path(box.name), Path(box.name) / "system"
        self.put("etc/passwd", "root:x:0:0::/root:/bin/sh\nann:x:1000:1000::/h:/bin/sh\nbob:y:1000:77::/h:/bin/sh\nann:x:3:3::/:/bin/sh\n")
        self.put("etc/group", "root:x:0:\nann:x:1000:\nshadow:x:42:ann\nother:x:1000:\nthree:x:3:\n")

    def put(self, name, text):
        path = self.base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")

    def states(self, rows):
        return {(r["source"].split()[-1], r["wanted"].split(" ")[0]): r["state"] for r in rows}

    def test_accounts_and_groups(self):
        rows = {r["source"].split()[-1]: r for r in benchmark.check_groups(self.base)[0]}
        for number, word in (("7.2.1", "bob"), ("7.2.3", "bob (77)"), ("7.2.4", "ann"), ("7.2.5", "1000"), ("7.2.6", "1000"), ("7.2.7", "ann")):
            self.assertEqual(rows[number]["state"], "differs", number)
            self.assertIn(word, rows[number]["seen"])
        self.assertEqual(rows["7.2.8"]["state"], "as recommended")

    def test_kernel_values(self):
        self.put("usr/lib/sysctl.d/50-a.conf", "net.ipv4.ip_forward=1\nnet.ipv4.tcp_syncookies = 1\n# net.ipv4.conf.all.rp_filter = 1\n")
        self.put("usr/lib/sysctl.d/60-b.conf", "net.ipv4.conf.all.log_martians=1\n")
        self.put("etc/sysctl.d/60-b.conf", "net/ipv4/ip_forward = 0\n")                 # hides the file of the same name, and comes later than 50-a
        rows = self.states(benchmark.check_kernel(self.base)[0])                         # a copy of a disk: no proc/sys
        self.assertEqual([rows["3.3.1", "net.ipv4.ip_forward"], rows["3.3.10", "net.ipv4.tcp_syncookies"], rows["3.3.9", "net.ipv4.conf.all.log_martians"]], ["as recommended", "as recommended", "not known"])
        self.put("proc/sys/net/ipv4/ip_forward", "1\n")
        self.put("proc/sys/net/ipv4/tcp_syncookies", "1\n")
        self.put("proc/sys/net/ipv4/conf/all/log_martians", "1\n")
        self.put("proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", "1\n")
        found = benchmark.check_kernel(self.base)[0]
        rows = self.states(found)
        self.assertEqual([rows["3.3.1", "net.ipv4.ip_forward"], rows["3.3.10", "net.ipv4.tcp_syncookies"], rows["3.3.9", "net.ipv4.conf.all.log_martians"],
                          rows["3.3.4", "net.ipv4.icmp_echo_ignore_broadcasts"]], ["differs", "as recommended", "differs", "as recommended"])
        self.assertTrue(any("nothing keeps it so" in r["seen"] for r in found))

    def test_password_rules(self):
        self.put("etc/login.defs", "PASS_MAX_DAYS\t99999\nPASS_WARN_AGE 7\nENCRYPT_METHOD YESCRYPT\n#UMASK 027\n")
        self.put("etc/default/useradd", "# INACTIVE=30\n")
        self.put("etc/security/pwquality.conf", "minlen = 14\n# difok = 5\nenforce_for_root\nmaxrepeat = many\n")
        self.put("etc/security/faillock.conf", "deny = 5\n")
        self.put("etc/pam.d/common-auth", "auth [success=1] pam_unix.so nullok\n")
        self.put("etc/pam.d/common-password", "password requisite pam_pwquality.so retry=3\npassword [success=1] pam_unix.so obscure yescrypt\n")
        rows = {r["source"].split()[-1]: r["state"] for r in benchmark.check_passwords(self.base)[0]}
        good = {"5.4.1.3", "5.4.1.4", "5.3.3.2.2", "5.3.3.2.6", "5.3.3.2.7", "5.3.3.2.8", "5.3.3.1.1", "5.3.2.3", "5.3.3.4.3"}
        self.assertEqual({k for k, v in rows.items() if v == "as recommended"}, good)
        self.assertEqual({k for k, v in rows.items() if v == "not known"}, {"5.3.3.2.4"})
        self.assertEqual({k for k, v in rows.items() if v == "differs"}, {"5.4.1.1", "5.4.3.3", "5.4.1.5", "5.3.3.2.1", "5.3.3.2.5", "5.3.3.1.2", "5.3.2.2", "5.3.2.4", "5.3.3.4.1"})

    def test_login_texts(self):
        self.put("etc/issue", "Welcome \\r on \\m\n")
        self.put("etc/issue.net", "Authorized use only\n")
        rows = {r["source"].split()[-1]: r["state"] for r in benchmark.check_texts(self.base)[0]}
        self.assertEqual(rows, {"1.6.2": "differs", "1.6.3": "as recommended"})

    def test_empty_system_and_findings(self):
        (self.box / "empty").mkdir()
        for f in (benchmark.check_kernel, benchmark.check_passwords, benchmark.check_groups, benchmark.check_texts):
            self.assertEqual(f(self.box / "empty")[0], [])
        self.put("etc/login.defs", "UMASK 077\n")
        case = cases.new_case(self.box / "c", "BENCH")
        vulncheck.check_settings(case, ROOT, str(self.base))
        titles = " | ".join(f.title for f in case.findings.all())
        self.assertIn("Accounts and groups: ", titles)
        self.assertIn("Password rules: 3 of 4 points differ", titles)
        self.assertFalse(any("safe" in f.title.lower() for f in case.findings.all()))


if __name__ == "__main__":
    unittest.main()
