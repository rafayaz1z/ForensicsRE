"""Automatic login of the live system on tty1 (branch fix-autologin, 2026-12-16).

Found by the owner on a real PC (HP EliteBook 840r G4, ISO 665cb4b): tty1 said "Authentication failure" and the user
examiner with password "live" got "Login incorrect". Cause: live-config's 0030-user-setup makes the account only when
the package user-setup is installed ("exit 0" without a message otherwise); user-setup is only a Recommends of
live-config and the image is built with --apt-recommends false. The earlier boot tests looked only at the serial
console, where the self-test runs as root and a login prompt appears with or without the account.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIVE = ROOT / "liveusb"
sys.path.insert(0, str(LIVE))


def text(p):
    return p.read_text(encoding="utf-8")


class AccountTests(unittest.TestCase):
    def test_the_package_that_makes_the_account_is_installed(self):
        pkgs = {ln.strip() for ln in text(LIVE / "packages.list").splitlines() if ln.strip() and not ln.startswith("#")}
        for must in ("user-setup", "sudo", "live-config"):
            self.assertIn(must, pkgs)
        self.assertIn("username=examiner", text(LIVE / "bootappend.txt").split())

    def test_the_build_stops_when_the_account_cannot_be_made(self):
        hook = text(LIVE / "config/hooks/normal/9000-forensicsre.hook.chroot")
        self.assertRegex(hook, r"(?m)^set -e$")
        self.assertRegex(hook, r"(?m)^test -x /usr/lib/user-setup/user-setup-apply$")


class BuildTests(unittest.TestCase):
    def test_the_file_indexer_is_kept_out_of_the_build_folder(self):
        self.assertIn('touch "$WORK/.trackerignore"', text(LIVE / "build.sh"))


class BootTestModeTests(unittest.TestCase):
    def test_tty1_modes(self):
        q = text(LIVE / "qemu_boot_test.sh")
        for must in ("tty1-password", "live-config.noautologin", "/dev/vcs1", "/dev/ttyS0", "screendump",
                     "parse_selftest.py\" --tty1", "HOST-CHECK menu-poweroff"):
            self.assertIn(must, q)

    def test_keys_for_the_screen_dump_command(self):
        import qemu_keys
        self.assertEqual(qemu_keys.key_names("a|b>"), ["a", "shift-backslash", "b", "shift-dot"])


class ScreenTests(unittest.TestCase):
    """The text of tty1 (/dev/vcs1), sent to the serial console by the logged-in examiner."""
    GOOD = "\n".join([
        "forensicsre login: ",
        "ForensicsRE live system  (commit=abc1234)                                       ",
        "All disks are read-only. Nothing is mounted. This is a software guard, not a har",
        "1) List disks   2) Choose output drive   3) Look at a suspect partition (read-on",
        "Choice: 5                                                                       ",
        "examiner@forensicsre:~$ sudo fold -w $COLUMNS /dev/vcs1 | sudo tee /dev/ttyS0 >/",
    ])

    def check(self, log):
        import parse_selftest
        return parse_selftest.tty1_screen(log)

    def test_menu_reached(self):
        r = self.check(self.GOOD)
        self.assertTrue(r["ok"], r)
        self.assertTrue(self.check(self.GOOD.replace("\n", "\r\n"))["ok"])

    def test_serial_login_prompt_alone_is_not_enough(self):
        # what the ISO 665cb4b gives: a login prompt on the serial console and nothing from tty1
        r = self.check("Reached target getty.target - Login Prompts.\nforensicsre login: \n")
        self.assertFalse(r["ok"])
        self.assertEqual(r["missing"], ["menu banner", "menu choices", "examiner shell"])

    def test_each_part_is_needed(self):
        for part, name in (("ForensicsRE live system", "menu banner"), ("1) List disks", "menu choices"),
                           ("examiner@forensicsre:", "examiner shell")):
            r = self.check(self.GOOD.replace(part, "x"))
            self.assertEqual((r["ok"], r["missing"]), (False, [name]))

    def test_login_errors_fail(self):
        for err in ("Authentication failure", "Login incorrect"):
            r = self.check(err + "\n" + self.GOOD)
            self.assertEqual((r["ok"], r["errors"]), (False, [err]))


if __name__ == "__main__":
    unittest.main()
