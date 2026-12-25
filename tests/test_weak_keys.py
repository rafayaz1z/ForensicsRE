"""vx-15: weak Debian keys of 2008 (CVE-2008-0166). tests/data/vx15/keys.txt: three public keys of our own (lab/make_weak_samples.sh); the
first two stand in the small test list of tests/weaklists.py. The real list does not come with the tool (release 1.0)."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import weaklists  # noqa: E402

from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.scan import weakkeys  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
KEYS = (Path(__file__).resolve().parent / "data" / "vx15" / "keys.txt").read_text(encoding="ascii").splitlines()


class WeakKeyTests(unittest.TestCase):
    def setUp(self):
        here = weaklists.installed()
        here.__enter__()
        self.addCleanup(here.__exit__, None, None, None)

    def test_the_list(self):
        got = {name: len(values) for name, values in weakkeys.lists().items()}
        self.assertEqual(got, {"DSA-1024": 7, "RSA-1024": 6, "RSA-2048": 7, "RSA-4096": 6})
        for values in weakkeys.lists().values():
            self.assertEqual(values, sorted(values))

    def test_weak_and_good_keys(self):
        (rsa, _), (dsa, _), (good, comment) = (weakkeys.keys_in_text(line)[0] for line in KEYS)
        self.assertEqual(weakkeys.judge(rsa), {"group": "RSA-2048", "md5": "cd38574a2adb4a0ca8ff282a2a33a69a", "state": "weak"})
        self.assertEqual(weakkeys.judge(dsa)["state"], "weak")
        self.assertEqual(weakkeys.judge(dsa)["group"], "DSA-1024")
        self.assertEqual(weakkeys.judge(good)["state"], "not in the list")
        self.assertEqual(comment, "good1")
        ed = weakkeys.keys_in_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x")
        self.assertEqual(ed, [])                                         # not a type the list knows
        self.assertEqual(weakkeys.judge(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(32))["state"], "not covered")
        self.assertEqual(weakkeys.judge(b"\xff" * 30)["state"], "not covered")
        self.assertEqual(weakkeys.md5_text("cd38574a2adb4a0ca8ff282a2a33a69a"), "MD5:cd:38:57:4a:2a:db:4a:0c:a8:ff:28:2a:2a:33:a6:9a")

    def test_authorized_keys_with_options_and_damaged_lines(self):
        text = f'from="10.0.0.1",no-pty {KEYS[0]}\n# {KEYS[1]}\nssh-rsa AAAA!!!notbase64 x\nssh-dss {KEYS[0].split()[1]} wrong type\n'
        got = weakkeys.keys_in_text(text)
        self.assertEqual(len(got), 1)
        self.assertEqual(weakkeys.judge(got[0][0])["state"], "weak")

    def test_settings_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "sys"
            (base / "etc/ssh").mkdir(parents=True)
            (base / "etc/ssh/ssh_host_rsa_key.pub").write_text(KEYS[0] + "\n", encoding="ascii")
            (base / "home/ann/.ssh").mkdir(parents=True)
            (base / "home/ann/.ssh/authorized_keys").write_text(KEYS[2] + "\n" + KEYS[1] + "\n", encoding="ascii")
            rows, notes = weakkeys.scan(base)
            self.assertEqual(sorted((r["file"], r["state"]) for r in rows), [("etc/ssh/ssh_host_rsa_key.pub", "weak"), ("home/ann/.ssh/authorized_keys", "not in the list"),
                                                                              ("home/ann/.ssh/authorized_keys", "weak")])
            case = cases.new_case(Path(tmp) / "case", "WEAK")
            vulncheck.check_settings(case, ROOT, str(base))
            found = {f.title: f for f in case.findings.all()}
        weak = found["Weak Debian keys of 2008: 2 of 3 SSH keys found are in the list"]
        self.assertEqual(weak.severity, "high")
        self.assertIn("etc/ssh/ssh_host_rsa_key.pub: RSA-2048 MD5:cd:38:57", weak.detail)


    def test_host_key_over_the_wire(self):
        import test_ssh_keys as fake
        weak = weakkeys.keys_in_text(KEYS[0])[0][0]
        with tempfile.TemporaryDirectory() as box, fake.server({"ssh-rsa": weak, "ssh-ed25519": fake.ED}) as (port, _):
            case = cases.new_case(Path(box), "SSHWEAK")
            result = vulncheck.check_ssh_lists(case, ROOT, "127.0.0.1", port, 2)
            text, found = "\n".join(result["lines"]), case.findings.all()[0]
        self.assertIn("one of the weak keys of Debian from 2008", text)
        self.assertEqual(text.count("one of the weak keys of Debian from 2008"), 1)
        self.assertEqual(found.severity, "high")


class NoList(unittest.TestCase):
    """The state a new user has: no list. Nothing may read as if the keys had been compared."""

    def test_judge(self):
        with weaklists.missing():
            self.assertIsNone(weakkeys.lists())
            self.assertEqual([weakkeys.judge(weakkeys.keys_in_text(line)[0][0])["state"] for line in KEYS], ["not checked"] * 3)
            self.assertEqual(weakkeys.judge(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(32))["state"], "not covered")

    def test_settings_finding(self):
        with tempfile.TemporaryDirectory() as tmp, weaklists.missing():
            base = Path(tmp) / "sys"
            (base / "etc/ssh").mkdir(parents=True)
            (base / "etc/ssh/ssh_host_rsa_key.pub").write_text(KEYS[0] + "\n", encoding="ascii")
            case = cases.new_case(Path(tmp) / "case", "NOLIST")
            result = vulncheck.check_settings(case, ROOT, str(base))
            f = next(f for f in case.findings.all() if f.title.startswith("Weak Debian keys"))
        self.assertEqual((f.title, f.severity), ("Weak Debian keys of 2008: not checked, 1 SSH key found but the list is not installed", "info"))
        self.assertIn("docs/USER_GUIDE.md", f.detail)
        self.assertNotIn("in the list", f.detail)
        self.assertIn("whether any of these keys is one of the weak keys: the list is not installed", f.not_checked)
        self.assertIn("  Weak Debian keys of 2008: not checked (1 SSH key found, the list is not installed).", result["lines"])

    def test_host_key_over_the_wire(self):
        import test_ssh_keys as fake
        weak = weakkeys.keys_in_text(KEYS[0])[0][0]
        with tempfile.TemporaryDirectory() as box, weaklists.missing(), fake.server({"ssh-rsa": weak, "ssh-ed25519": fake.ED}) as (port, _):
            case = cases.new_case(Path(box), "SSHNOLIST")
            text, found = "\n".join(vulncheck.check_ssh_lists(case, ROOT, "127.0.0.1", port, 2)["lines"]), case.findings.all()[0]
        self.assertEqual(text.count("Not compared with the weak Debian keys of 2008: the list is not installed"), 1)
        self.assertNotIn("Not in the list", text)
        self.assertTrue(any("weak Debian keys of 2008: the list is not installed" in n for n in found.not_checked))

    def test_the_lists_are_not_part_of_the_tool(self):
        listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "forensicsre/data"], capture_output=True, text=True).stdout if (ROOT / ".git").exists() else ""
        self.assertNotIn("debian_weak", listed)


if __name__ == "__main__":
    unittest.main()
