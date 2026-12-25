"""vx-18 (gap G58): CIS Level 2 over a login, and the audit rules running now (auditctl -l, only read). The auditctl texts in
tests/data/vx18 were printed by Ubuntu's auditctl 4.1.2 for the rules of 50-cis.rules ("same") and for the same rules without the three
time rules and with one more watch ("other"), loaded into the kernel of the lab VM for a moment (lab/vx18/running.sh)."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from test_login_check import FILES, THERE, archive, fake, read_answer  # noqa: E402

from forensicsre import hostlogin  # noqa: E402
from forensicsre.engines.scan import cislevel2, remote  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "tests" / "data" / "vx18"
SAME, OTHER, STATUS = ((DATA / n).read_text(encoding="utf-8") for n in ("auditctl-l-same.txt", "auditctl-l-other.txt", "auditctl-s-same.txt"))


def system(box):
    base = Path(box)
    for name, text in {"etc/audit/rules.d/50-cis.rules": (DATA / "50-cis.rules").read_text(encoding="utf-8"), "etc/login.defs": "UID_MIN 1000\n",
                       "etc/sudoers": "Defaults logfile=\"/var/log/sudo.log\"\n", "etc/audit/auditd.conf": "max_log_file = 8\n"}.items():
        (base / name).parent.mkdir(parents=True, exist_ok=True)
        (base / name).write_text(text, encoding="utf-8")
    return base


def rows(parts, title):
    return {r["source"].split()[-1]: r for t, part in parts if t == title for r in part}


class RunningRules(unittest.TestCase):
    def test_the_same_rules_running(self):
        with tempfile.TemporaryDirectory() as box:
            parts, notes = cislevel2.check(system(box), given={"auditctl": SAME, "status": STATUS})
        files, now = rows(parts, "Level 2: audit rules"), rows(parts, "Level 2: audit rules running now (auditctl -l)")
        for n in [f"6.2.3.{i}" for i in range(1, 20) if i != 6]:                    # 6.2.3.6: programs of this folder system, not of the kernel
            self.assertEqual(now[n]["state"], files[n]["state"], (n, now[n]["seen"], files[n]["seen"]))
            self.assertEqual(files[n]["state"], "as recommended", (n, files[n]["seen"]))
        self.assertEqual(now["6.2.3.21"]["state"], "as recommended", now["6.2.3.21"]["seen"])
        self.assertEqual(now["6.2.3.20"]["state"], "differs")                         # enabled 0: nothing loaded at boot
        self.assertIn("enabled 0 (auditctl -s)", now["6.2.3.20"]["seen"])
        self.assertEqual(files["6.2.3.20"]["state"], "as recommended")                # the file ends with -e 2
        self.assertFalse(any("auditctl -l) was not asked" in n for n in notes))

    def test_other_rules_running(self):
        with tempfile.TemporaryDirectory() as box:
            parts, _ = cislevel2.check(system(box), given={"auditctl": OTHER})
        files, now = rows(parts, "Level 2: audit rules"), rows(parts, "Level 2: audit rules running now (auditctl -l)")
        self.assertEqual((files["6.2.3.4"]["state"], now["6.2.3.4"]["state"]), ("as recommended", "differs"))
        seen = now["6.2.3.21"]["seen"]
        self.assertEqual(now["6.2.3.21"]["state"], "differs")
        self.assertIn("only in the files (/etc/audit/rules.d): 3", seen)
        self.assertIn("only running now: 1: -w /etc/motd -p wa", seen)
        self.assertNotIn("6.2.3.20", now)                                             # no auditctl -s given

    def test_no_rules_running(self):
        with tempfile.TemporaryDirectory() as box:
            parts, _ = cislevel2.check(system(box), given={"auditctl": "No rules\n"})
        now = rows(parts, "Level 2: audit rules running now (auditctl -l)")
        self.assertEqual(now["6.2.3.1"]["state"], "differs")
        self.assertIn("only in the files (/etc/audit/rules.d): 53", now["6.2.3.21"]["seen"])

    def test_not_asked_stays_as_before(self):
        with tempfile.TemporaryDirectory() as box:
            parts, notes = cislevel2.check(system(box))
        self.assertFalse(any(t.endswith("(auditctl -l)") for t, _ in parts))
        self.assertTrue(any("auditctl -l) was not asked" in n for n in notes))

    def test_one_spelling(self):
        a = cislevel2._canonical("-a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k x\n-w /etc/network/ -p wa -k y")
        b = cislevel2._canonical("-a always,exit -F arch=b64 -S execve -C uid!=euid -F auid!=-1 -F key=user_emulation\n-w /etc/network -p wa -k z")
        self.assertEqual(a, b)


class OverALogin(unittest.TestCase):
    def test_programs_with_special_rights_from_find(self):
        self.assertEqual(cislevel2.privileged_from_login("F /usr/bin/sudo\nF /usr/bin/su\nexit 0\n"), (["/usr/bin/su", "/usr/bin/sudo"], True))
        self.assertEqual(cislevel2.privileged_from_login("F /usr/bin/sudo\nexit 1\n"), (["/usr/bin/sudo"], False))
        self.assertIsNone(cislevel2.privileged_from_login(None))

    def test_the_scripts(self):
        self.assertIn("auditctl -l", remote.text_script(True))
        self.assertNotIn("auditctl -l", remote.text_script(False))
        self.assertIn("-perm /6000", remote.text_script(False))
        self.assertIn('$4 \\":\\"', remote.text_script(False).replace('"', '\\"').replace('\\\\"', '\\"'))
        for name in ("/etc/audit/rules.d/*.rules", "/etc/audit/auditd.conf", "/etc/aide/aide.conf"):
            self.assertIn(name, remote.copy_script())
        self.assertNotIn("/etc/gshadow", remote.copy_script())                     # only its rights
        self.assertIn("/etc/gshadow", remote.text_script(False))

    def test_level_2_over_a_login(self):
        files = {**FILES, "etc/audit/rules.d/50-cis.rules": (DATA / "50-cis.rules").read_text(encoding="utf-8"), "etc/login.defs": "UID_MIN 1000\nPASS_MIN_DAYS 1\n",
                 "etc/sudoers": "Defaults logfile=\"/var/log/sudo.log\"\n", "etc/audit/auditd.conf": "log_file = /var/log/audit/audit.log\nmax_log_file = 8\n"}
        answer = read_answer(**{"rights": "81a4 0 0 /etc/passwd\n8180 0 0 /var/log/audit/audit.log\n81a4 0 4 /var/log/audit/audit.log.1\n41e8 0 0 /var/log/audit\n",
                                "shadow": "root:x:19000:1:\nlab:x:19000:0:\n", "run privileged": "F /usr/bin/sudo\nF /usr/bin/passwd\nexit 0\n",
                                "run auditctl -l": OTHER, "run auditctl -s": STATUS, "denied": ""})
        with tempfile.TemporaryDirectory() as box:
            case = cases.new_case(Path(box), "LOGIN2")
            hostlogin.login(case, ROOT, "lab", sudo=True, there=THERE, call=fake(archive(files), answer), level=2)
            text = "\n".join(f.title + "\n" + f.detail for f in case.findings.all())
        self.assertIn("audit rules running now", text)
        self.assertIn("-F path=/usr/bin/passwd", text)                                # the program found by find has no rule
        self.assertIn("only running now: 1: -w /etc/motd -p wa", text)
        self.assertIn("/var/log/audit/audit.log.1 (644 root:4)", text)                # logs listed from the rights read there
        self.assertIn("accounts below 1: lab", text)                                  # PASS_MIN_DAYS of each account (shadow field 4)
        self.assertNotIn("cannot be listed from a copy", text)

    def test_without_root_rights_it_says_so(self):
        with tempfile.TemporaryDirectory() as box:
            case = cases.new_case(Path(box), "LOGIN3")
            hostlogin.login(case, ROOT, "lab", there=THERE, call=fake(archive(FILES), read_answer()), level=2)
            first = next(f for f in case.findings.all() if f.title.startswith("Check with a login"))
        self.assertIn("the running audit rules (auditctl -l needs root rights", first.detail)


@unittest.skipUnless(os.name == "posix", "links between folders")
class LinkedFolders(unittest.TestCase):
    def test_a_top_folder_that_is_a_link_is_not_followed(self):
        with tempfile.TemporaryDirectory() as box:
            base = Path(box)
            (base / "usr/bin").mkdir(parents=True)
            (base / "usr/bin/tool").write_bytes(b"x")
            os.chmod(base / "usr/bin/tool", 0o4755)
            os.symlink("usr/bin", base / "bin")
            s = SimpleNamespace(base=base)
            self.assertEqual(cislevel2._privileged(s, 10), (["/usr/bin/tool"], True))


if __name__ == "__main__":
    unittest.main()
