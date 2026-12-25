"""Live USB build files (branch live-usb, 2026-12-14; docs/LIVE_USB_PLAN.md).

Static checks that run on Windows and Linux: the read-only rules are in place, nothing mounts or writes a suspect
disk, the boot options keep live-boot away from internal disks, no desktop or automounter is installed, the files
have Unix line endings, and the serial self-test log parser gives PASS only when every required check passed.
The ISO itself is built and boot-tested in the Ubuntu VM (liveusb/build.sh, liveusb/qemu_boot_test.sh).
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIVE = ROOT / "liveusb"
INC = LIVE / "config" / "includes.chroot"
sys.path.insert(0, str(LIVE))

SCRIPTS = [LIVE / "build.sh", LIVE / "release_file.sh", LIVE / "medium_label.sh", LIVE / "qemu_boot_test.sh", LIVE / "make_test_disk.sh", LIVE / "make_menu_disks.sh", LIVE / "unmount.sh", LIVE / "qemu_uefi_test.sh",
           INC / "usr" / "local" / "sbin" / "forensicsre-selftest", INC / "usr" / "local" / "bin" / "forensicsre-menu",
           LIVE / "config" / "hooks" / "normal" / "9000-forensicsre.hook.chroot"]


def text(p):
    return p.read_text(encoding="utf-8")


def code_lines(p):
    """Lines that are not comments (for checks on what a script does)."""
    return [ln for ln in text(p).splitlines() if not ln.lstrip().startswith("#")]


class FilesTests(unittest.TestCase):
    def test_files_exist_with_unix_line_endings_and_strict_shell(self):
        for p in SCRIPTS + [LIVE / "bootappend.txt", LIVE / "packages.list", LIVE / "parse_selftest.py",
                            INC / "etc" / "udev" / "rules.d" / "90-forensicsre-readonly.rules",
                            INC / "etc" / "systemd" / "system" / "forensicsre-selftest.service",
                            INC / "etc" / "profile.d" / "forensicsre.sh"]:
            with self.subTest(p.name):
                self.assertTrue(p.is_file(), p)
                self.assertNotIn(b"\r", p.read_bytes(), "CR bytes break shell scripts in the live system")
        for p in SCRIPTS:
            with self.subTest(p.name):
                first = text(p).splitlines()[0]
                self.assertTrue(first.startswith("#!"), first)
                self.assertRegex(text(p), r"(?m)^set -e")

    def test_gitattributes_keeps_lf(self):
        self.assertIn("liveusb/** text eol=lf", text(ROOT / ".gitattributes"))


class ReadOnlyTests(unittest.TestCase):
    def test_udev_rule_sets_every_new_disk_read_only(self):
        rule = "\n".join(ln for ln in text(INC / "etc/udev/rules.d/90-forensicsre-readonly.rules").splitlines()
                         if ln.strip() and not ln.startswith("#"))
        self.assertIn('SUBSYSTEM=="block"', rule)
        self.assertIn('ACTION=="add|change"', rule)
        for skip in ("loop*", "ram*", "zram*", "sr*"):
            self.assertIn(skip, rule)
        self.assertIn("RUN+=\"/usr/sbin/forensicsre-setro %k\"", rule)   # blockdev --setro plus a FRE-GUARD log line
        self.assertNotIn("setrw", rule)

    def test_legacy_floppy_driver_is_blacklisted(self):
        # Boot test 2 (2026-12-14): an empty PC floppy drive (fd0) could not be set read-only (no medium to open),
        # and the PC floppy driver sends no event when a disk is inserted, so the udev rule can never catch it.
        conf = text(INC / "etc/modprobe.d/forensicsre-floppy.conf")
        self.assertRegex(conf, r"(?m)^blacklist floppy$")
        self.assertRegex(conf, r"(?m)^install floppy /bin/false$")
        self.assertIn("update-initramfs -u", text(LIVE / "config/hooks/normal/9000-forensicsre.hook.chroot"))

    def test_boot_options(self):
        opts = text(LIVE / "bootappend.txt").split()
        for must in ("boot=live", "live-media=/dev/disk/by-label/@LABEL@", "nopersistence",
                     "console=ttyS0,115200n8", "printk.devkmsg=on"):
            self.assertIn(must, opts)
        self.assertNotIn("persistence", opts)
        self.assertNotIn("swap=true", opts)    # live-boot(7): "swap=true ... enables usage of local swap partitions"
        self.assertIn('"$HERE/bootappend.txt")"', text(LIVE / "build.sh"))   # read (label filled in by sed)
        self.assertIn("bootappend.txt", text(LIVE / "build.sh"))

    def test_initramfs_guard_runs_before_live_boot_probes(self):
        # G50 (2026-12-14): live-boot probes removable devices with "mount -o ro,noatime" inside the initramfs,
        # before the root system's udev rule exists; a read-only mount of ext3/ext4 still replays the journal.
        setro = text(INC / "usr/sbin/forensicsre-setro")
        self.assertIn("blockdev --setro", setro)
        self.assertIn("FRE-GUARD", setro)
        self.assertIn("/dev/kmsg", setro)
        for skip in ("loop*", "ram*", "zram*", "sr*"):
            self.assertIn(skip, setro)
        top = text(INC / "etc/initramfs-tools/scripts/init-top/forensicsre-guard")
        self.assertRegex(top, r'(?m)^PREREQ="udev"$')
        self.assertIn("/sys/class/block", top)
        self.assertIn("forensicsre-setro", top)
        hook = text(INC / "etc/initramfs-tools/hooks/forensicsre")
        self.assertIn("copy_exec /usr/sbin/blockdev", hook)
        self.assertIn("forensicsre-setro", hook)
        self.assertIn("90-forensicsre-readonly.rules", hook)
        self.assertIn("rules.d", hook)

    def test_failsafe_entry_keeps_our_boot_options(self):
        # Found 2026-12-14 in the ISO of 65d7e4c: GRUB's "fail-safe mode" entry had only live-build's default
        # options (no nopersistence, no live-media), so live-boot would scan every disk and look for persistence.
        build = text(LIVE / "build.sh")
        self.assertIn("--bootappend-live-failsafe", build)
        self.assertRegex(build, r"--bootappend-live-failsafe '\$APPEND [^']*'")

    def test_live_medium_found_by_label_only(self):
        # live-boot(7): for live-media=DEVICE "If it did not find something usable, the normal scan for block devices
        # is performed"; live-media=removable mounts every removable disk. Our component replaces find_livefs.
        self.assertNotIn("live-media=removable", text(LIVE / "bootappend.txt"))
        build = text(LIVE / "build.sh")
        self.assertIn('LABEL=$(bash "$HERE/medium_label.sh" "$COMMIT")', build)
        self.assertIn("--iso-volume $LABEL", build)
        self.assertIn("@LABEL@", build)                     # the boot line placeholder is filled in
        self.assertIn("etc/live/boot/forensicsre-label.conf", build)
        self.assertIn("FRE_MEDIUM_LABEL=", build)
        lab = text(INC / "usr/lib/live/boot/9999-forensicsre-label")
        self.assertIn("find_livefs ()", lab)
        self.assertIn('/dev/disk/by-label/${FRE_MEDIUM_LABEL}', lab)
        self.assertNotIn("FORENSICSRE", lab)                # no fixed label any more (one per build)
        self.assertRegex(lab, r'\[ -n "\$\{FRE_MEDIUM_LABEL:-\}" \] \|\| return 1')
        for scan in ("removable_dev", "non_removable_dev", "subdevices", "devices_to_scan"):
            self.assertNotIn(scan, lab)
        self.assertEqual(lab.count("check_dev"), 1)
        self.assertIn("9999-forensicsre-label", text(LIVE / "config/hooks/normal/9000-forensicsre.hook.chroot"))

    @unittest.skipUnless(shutil.which("bash"), "bash not found")
    def test_medium_label_is_unique_per_build(self):
        def label(commit):
            # the value goes through the environment: on Windows a newline inside an argument is cut by MSYS
            r = subprocess.run([shutil.which("bash"), "-c", 'bash "$0" "$FRE_C"', (LIVE / "medium_label.sh").as_posix()],
                               capture_output=True, timeout=30, env=dict(os.environ, FRE_C=commit))
            return r.returncode, r.stdout.decode().strip()
        self.assertEqual(label("69976db"), (0, "FRE-69976DB"))
        self.assertEqual(label("tree-2a3f87a"), (0, "FRE-TREE-2A3F87A"))
        self.assertNotEqual(label("69976db")[1], label("e72981b")[1])
        for bad in ("", "a b", "x/y", "a" * 29, "abc$(id)", "ab\ncd", "ÄÖ"):
            code, out = label(bad)
            self.assertNotEqual(code, 0, bad)
            self.assertEqual(out, "", bad)
        self.assertNotIn("FORENSICSRE", text(LIVE / "bootappend.txt"))

    def test_boot_test_attaches_suspects_as_removable_usb(self):
        q = text(LIVE / "qemu_boot_test.sh")
        self.assertIn("usb-storage", q)
        self.assertIn("removable=on", q)
        self.assertIn("HOST-CHECK suspects-unchanged", q)
        d = text(LIVE / "make_test_disk.sh")
        self.assertIn("needs_recovery", d)       # the ext4 suspect must really need journal recovery
        self.assertIn("mkfs.vfat", d)
        self.assertIn("mkntfs", d)

    def test_no_desktop_no_automounter(self):
        pkgs = {ln.strip() for ln in text(LIVE / "packages.list").splitlines()
                if ln.strip() and not ln.startswith("#")}
        for must in ("live-boot", "live-config", "live-config-systemd", "python3", "util-linux", "e2fsprogs",
                     "systemd-sysv"):
            self.assertIn(must, pkgs)
        for never in ("udisks2", "gvfs", "ntfs-3g", "task-desktop", "xorg", "gnome-core", "kde-standard",
                      "network-manager"):
            self.assertNotIn(never, pkgs)
        self.assertIn("--apt-recommends false", text(LIVE / "build.sh"))

    def test_selftest_and_menu_never_write_a_suspect_disk(self):
        for p in (INC / "usr/local/sbin/forensicsre-selftest", INC / "usr/local/bin/forensicsre-menu"):
            body = "\n".join(code_lines(p))
            with self.subTest(p.name):
                self.assertNotRegex(body, r"\bmkfs|\bmke2fs|\bfsck\b(?!.*-n)|\bwipefs|\bparted|\bsfdisk|\bfdisk")
                for m in re.finditer(r"\bmount\b[^\n]*", body):
                    line = m.group(0)
                    if " -o " in line and "/dev/" in line or "$dev" in line or "${dev" in line:
                        self.assertRegex(line, r"ro,noload|-o ro\b|remount", line)
                self.assertNotIn("swapon -a", body)
        selftest = "\n".join(code_lines(INC / "usr/local/sbin/forensicsre-selftest"))
        self.assertNotIn("setrw", selftest)
        self.assertIn("ro,noload", selftest)
        self.assertIn("forensicsre.selftest=1", selftest)
        menu = text(INC / "usr/local/bin/forensicsre-menu")
        # --setrw only in set_output_rw, called only by open_output, called only after the typed YES
        functions = dict(re.findall(r"(?ms)^(\w+)\(\) \{(?: *#[^\n]*)?\n(.*?)^\}", menu))
        self.assertEqual([n for n, b in functions.items() if "blockdev --setrw" in b], ["set_output_rw"])
        self.assertEqual([n for n, b in functions.items() if re.search(r"\bset_output_rw \"", b)], ["open_output"])
        self.assertEqual([n for n, b in functions.items() if re.search(r"\bopen_output \"", b)], ["choose_output_drive"])
        choose = functions["choose_output_drive"]
        self.assertLess(choose.index("if confirm "), choose.index("open_output"))

    def test_menu_calls_the_writable_drive_output_drive(self):
        menu = text(INC / "usr/local/bin/forensicsre-menu")
        self.assertNotRegex(menu.lower(), r"evidence[ -]drive")
        self.assertIn("Choose output drive", menu)
        self.assertIn("/mnt/output-drive", menu)

    def test_selftest_service_runs_only_when_asked(self):
        unit = text(INC / "etc/systemd/system/forensicsre-selftest.service")
        self.assertIn("ConditionKernelCommandLine=forensicsre.selftest=1", unit)
        self.assertIn("ExecStart=/usr/local/sbin/forensicsre-selftest", unit)
        self.assertIn("console", unit)
        self.assertIn("systemctl enable forensicsre-selftest.service",
                      text(LIVE / "config/hooks/normal/9000-forensicsre.hook.chroot"))

    def test_cdrom_mode_presses_enter_and_checks_the_boot(self):
        # isolinux in the ISO waits for a key (timeout 0); the cdrom mode presses Enter through the QEMU monitor and
        # then needs the ISO's boot options on the kernel command line and a login prompt on the serial console.
        body = text(LIVE / "qemu_boot_test.sh")
        self.assertIn("sendkey ret", body)
        self.assertIn("HOST-CHECK cdrom-boot", body)
        self.assertIn("live-media=/dev/disk/by-label/FRE-", body)
        self.assertIn("login:", body)

    def test_build_script_has_no_delete_of_outside_paths(self):
        body = "\n".join(code_lines(LIVE / "build.sh") + code_lines(LIVE / "qemu_boot_test.sh"))
        self.assertNotRegex(body, r"rm -rf /(\s|$)|rm -rf \"?\$\{?HOME|rm -rf \.\.")
        self.assertNotIn("/mnt/d/Backups", body)


class ParserTests(unittest.TestCase):
    def parse(self, log):
        import parse_selftest
        return parse_selftest.parse(log)

    GOOD = "\n".join([
        "[    1.0] Linux version 6.12",
        "FRE-SELFTEST BEGIN",
        "FRE-CHECK release ok commit=abc1234 sha256=" + "a" * 64,
        "FRE-CHECK start ok ForensicsRE 1.2.0",
        "FRE-CHECK ro ok vdb ro=1",
        "FRE-CHECK ro ok vdc ro=1",
        "FRE-CHECK write-refused ok vdb",
        "FRE-CHECK mount-ro ok vdb options=ro,noload",
        "FRE-CHECK touch-refused ok vdb",
        "FRE-CHECK no-mount ok 2 evidence disk(s), none mounted",
        "FRE-CHECK no-swap ok",
        "FRE-CHECK image-copy ok vdb sha256=" + "b" * 64,
        "FRE-CHECK analyze ok findings=4",
        "FRE-CHECK report ok R0001",
        "FRE-CHECK custody ok intact",
        "FRE-SELFTEST RESULT PASS",
        "reboot: Power down",
    ])

    def test_good_log_passes(self):
        r = self.parse(self.GOOD)
        self.assertEqual(r["result"], "PASS", r)
        self.assertEqual(r["missing"], [])
        self.assertEqual(r["failed"], [])
        self.assertEqual(r["ro_disks"], ["vdb", "vdc"])

    def test_any_failed_or_missing_check_fails(self):
        bad = self.GOOD.replace("FRE-CHECK write-refused ok vdb", "FRE-CHECK write-refused FAIL vdb wrote 512 bytes")
        r = self.parse(bad)
        self.assertEqual(r["result"], "FAIL")
        self.assertEqual(r["failed"], ["write-refused"])
        r = self.parse(self.GOOD.replace("FRE-CHECK no-swap ok\n", ""))
        self.assertEqual(r["result"], "FAIL")
        self.assertEqual(r["missing"], ["no-swap"])

    def test_script_claim_alone_is_not_enough(self):
        r = self.parse("FRE-SELFTEST BEGIN\nFRE-SELFTEST RESULT PASS\n")
        self.assertEqual(r["result"], "FAIL")
        r = self.parse(self.GOOD.replace("FRE-SELFTEST RESULT PASS", "FRE-SELFTEST RESULT FAIL"))
        self.assertEqual(r["result"], "FAIL")
        r = self.parse(self.GOOD.replace("FRE-SELFTEST BEGIN\n", ""))
        self.assertEqual(r["result"], "FAIL")
        self.assertEqual(self.parse("")["result"], "FAIL")

    GUARD_LOG = "\n".join([
        "[    2.100000] FRE-GUARD initramfs init-top begin",
        "[    2.110000] FRE-GUARD initramfs ro sda ok",
        "[    2.120000] FRE-GUARD initramfs ro vda ok",
        "[    2.130000] FRE-GUARD initramfs init-top end",
        "[    3.500000] EXT4-fs (sda): INFO: recovery required on readonly filesystem",
        "[    3.500100] EXT4-fs (sda): write access unavailable, cannot proceed (try mounting with noload)",
        "[    9.000000] FRE-GUARD system ro sda ok",
    ])

    def test_guard_order(self):
        import parse_selftest
        r = parse_selftest.guard_order(self.GUARD_LOG)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["probed"], ["sda"])
        self.assertLess(r["first_guard"], r["first_probe"])
        late = self.GUARD_LOG.replace("[    2.110000] FRE-GUARD initramfs ro sda ok",
                                      "[    4.000000] FRE-GUARD initramfs ro sda ok")
        r = parse_selftest.guard_order(late)
        self.assertFalse(r["ok"])
        self.assertEqual(r["unguarded"], ["sda"])
        self.assertFalse(parse_selftest.guard_order("[ 1.0] EXT4-fs (sdb): mounted filesystem")["ok"])
        self.assertFalse(parse_selftest.guard_order("nothing")["ok"])     # no guard line at all

    def test_noise_and_carriage_returns(self):
        noisy = "\r\n".join("\x1b[0m" + ln if ln.startswith("FRE") else ln for ln in self.GOOD.splitlines())
        self.assertEqual(self.parse(noisy)["result"], "PASS")


class UefiTests(unittest.TestCase):
    def test_uefi_test_uses_ovmf_and_secure_boot_firmware(self):
        q = text(LIVE / "qemu_uefi_test.sh")
        for must in ("OVMF_CODE_4M.fd", "OVMF_VARS_4M.fd", "OVMF_CODE_4M.secboot.fd", "OVMF_VARS_4M.ms.fd",
                     "smm=on", "property=secure,value=on", "if=pflash", "forensicsre.selftest=1",
                     "/boot/grub/grub.cfg", "HOST-CHECK uefi-boot", "secure-boot-state", "parse_selftest.py",
                     "--guard", "suspects-unchanged", "removable=on", "-nic none"):
            self.assertIn(must, q)
        self.assertIn('cp "$VARS"', q)                  # the firmware never writes the system's VARS file
        self.assertNotIn("-kernel", q)                  # the ISO's own EFI loader and GRUB must run

    def test_key_names(self):
        import qemu_keys
        self.assertEqual(qemu_keys.key_names("linux /live/A-1.x=${p_q},y\n"),
                         ["l", "i", "n", "u", "x", "spc", "slash", "l", "i", "v", "e", "slash", "shift-a", "minus",
                          "1", "dot", "x", "equal", "shift-4", "shift-bracket_left", "p", "shift-minus", "q",
                          "shift-bracket_right", "comma", "y", "ret"])
        for bad in ("\t", "é", "\x1b"):
            with self.assertRaises(SystemExit):
                qemu_keys.key_names(bad)


MENU_STUBS = {
    # lsblk -ndo PKNAME /dev/X prints the parent disk (nothing for a whole disk); other calls print a short table.
    "lsblk": '#!/bin/bash\nif [ "$1" = "-ndo" ]; then case "$3" in /dev/sd?[0-9]*) d=${3#/dev/}; '
             'echo "${d%%[0-9]*}";; *) echo;; esac; else echo "NAME SIZE RO"; fi\n',
    "sudo": '#!/bin/bash\necho "$*" >> "$FRE_SUDO_LOG"\n',      # records, never runs anything
    "findmnt": '#!/bin/bash\necho "findmnt $*"\n',
}


@unittest.skipUnless(shutil.which("bash"), "bash not found")
class MenuSessionTests(unittest.TestCase):
    """The real menu functions in bash, with stub lsblk/sudo/findmnt: nothing is mounted or made writable."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="fre-menu-"))
        self.stubs = self.tmp / "bin"
        self.stubs.mkdir()
        for name, body in MENU_STUBS.items():
            (self.stubs / name).write_bytes(body.encode())
            (self.stubs / name).chmod(0o755)
        self.state = self.tmp / "state"
        self.sudo_log = self.tmp / "sudo.log"
        self.sudo_log.write_text("")
        for d in ("sdb", "sdb1", "sdb2", "sdc", "sdc1"):         # flags as after a working --setrw
            (self.tmp / "sys/class/block" / d).mkdir(parents=True)
            (self.tmp / "sys/class/block" / d / "ro").write_text("0\n")

    def run_menu(self, script, stdin=""):
        menu = (INC / "usr/local/bin/forensicsre-menu").as_posix()
        env = dict(os.environ, FRE_STATE=self.state.as_posix(), FRE_SUDO_LOG=self.sudo_log.as_posix(),
                   FRE_SYS=(self.tmp / "sys").as_posix())
        prog = (f'export PATH="$(cd "{self.stubs.as_posix()}" && pwd):$PATH"; source "{menu}"; '
                f'dev_exists() {{ return 0; }}; {script}')
        r = subprocess.run([shutil.which("bash"), "-c", prog], input=stdin.encode(), capture_output=True,
                           env=env, timeout=30)          # bytes: text mode would send CR LF on Windows
        return (r.stdout + r.stderr).decode(errors="replace"), self.sudo_log.read_text()

    def test_suspect_disk_is_refused_as_output_drive(self):
        out, log = self.run_menu("mount_suspect_ro; choose_output_drive; choose_output_drive",
                                 "sdb1\nsdb2\nsdb\n")       # a refused disk gets no YES prompt
        self.assertIn("mount -o ro,noload /dev/sdb1", log)
        self.assertEqual(out.count("REFUSED"), 2, out)       # another partition of the same disk, and the disk
        self.assertNotIn("setrw", log)
        self.assertNotIn("/mnt/output-drive", log)

    def test_other_disk_can_be_output_drive_after_yes(self):
        out, log = self.run_menu("mount_suspect_ro; choose_output_drive", "sdb1\nsdc1\nYES\n")
        self.assertNotIn("REFUSED", out)
        self.assertIn("blockdev --setrw /dev/sdc\n", log)          # the whole disk too (real PC, 2026-12-16)
        self.assertIn("blockdev --setrw /dev/sdc1", log)
        self.assertIn("mount -w /dev/sdc1 /mnt/output-drive", log)

    def test_without_yes_nothing_changes_and_the_list_is_per_session(self):
        out, log = self.run_menu("choose_output_drive", "sdc1\nyes\n")
        self.assertNotIn("setrw", log)
        self.assertIn("Nothing changed", out)
        self.run_menu("mount_suspect_ro", "sdb1\n")
        self.state = self.tmp / "state-next-boot"           # a new boot starts with an empty list (RAM folder)
        out, log = self.run_menu("choose_output_drive", "sdb2\nYES\n")
        self.assertNotIn("REFUSED", out)
        self.assertIn("blockdev --setrw /dev/sdb2", log)

    def test_menu_loop_does_not_start_when_sourced(self):
        out, _ = self.run_menu("echo sourced-ok", "")
        self.assertIn("sourced-ok", out)
        self.assertNotIn("Choice:", out)


if __name__ == "__main__":
    unittest.main()
