"""Live self-test on real hardware (branch selftest-realhw, owner request 2026-12-15).

The self-test (/usr/local/sbin/forensicsre-selftest) tells QEMU from real hardware (DMI vendor or product "QEMU", or
virtio disks; the kernel option forensicsre.selftest.mode=real|qemu wins). On real hardware the QEMU-only checks
print "skipped (QEMU-only check, real hardware)", the machine is never powered off by the test, and a PASS/FAIL summary is printed for
the checks that apply: every disk read-only, no suspect mounted, swap off, ForensicsRE starts (and the release
file). The result is kept in RAM (/run/forensicsre) and copied to the output drive when one is mounted; the menu
copies it there when the examiner chooses an output drive later, and can run the test again (option 7).
Here the real script runs in bash with stub commands (lsblk, blockdev, findmnt, swapon, systemctl, dd, mount...):
nothing is mounted, written or powered off; every stub call is recorded.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIVE = ROOT / "liveusb"
INC = LIVE / "config" / "includes.chroot"
SELFTEST = INC / "usr" / "local" / "sbin" / "forensicsre-selftest"
MENU = INC / "usr" / "local" / "bin" / "forensicsre-menu"
sys.path.insert(0, str(LIVE))

QEMU_ONLY = ["write-refused", "mount-ro", "touch-refused", "image-copy", "analyze", "report", "custody"]

LOGGED = ["udevadm", "systemctl", "dd", "mount", "umount", "sync", "blkid", "sudo", "mkfs", "wipefs"]
STUBS = {
    "lsblk": r'''#!/bin/bash
echo "lsblk $*" >> "$FRE_T/calls.log"
case "$*" in
  "-dno NAME,TYPE") for d in $FRE_T_DISKS; do echo "$d disk"; done; echo "loop0 loop" ;;
  -no\ PKNAME*|-ndo\ PKNAME*) dev=${*: -1}; d=${dev#/dev/}; case "$d" in sd?[0-9]*|vd?[0-9]*) echo "${d%%[0-9]*}";; nvme*p[0-9]*) echo "${d%p*}";; *) echo;; esac ;;
  -nro\ MOUNTPOINTS*) d=${*: -1}; d=${d#/dev/}; [ -f "$FRE_T/mounts-$d" ] && cat "$FRE_T/mounts-$d"; true ;;
  *) echo "NAME SIZE RO TYPE" ;;
esac
''',
    "blockdev": '#!/bin/bash\necho "blockdev $*" >> "$FRE_T/calls.log"\n'
                'd=${*: -1}; cat "$FRE_SYS/block/${d#/dev/}/ro"\n',
    "findmnt": r'''#!/bin/bash
echo "findmnt $*" >> "$FRE_T/calls.log"
case "$*" in
  *"/run/live/medium"*) echo "/dev/sdz1" ;;
  *"$FRE_OUTPUT_MNT"*) [ -n "${FRE_T_OUTPUT_SRC:-}" ] || exit 1; echo "$FRE_T_OUTPUT_SRC" ;;
  *) exit 1 ;;
esac
''',
    "swapon": '#!/bin/bash\necho "swapon $*" >> "$FRE_T/calls.log"\necho -n "${FRE_T_SWAP:-}"\n',
    "python3": '#!/bin/bash\necho "python3 $*" >> "$FRE_T/calls.log"\n'
               'case "$*" in *--help*) echo "usage: run.py ... ForensicsRE 1.2.0";; *-c*) echo 3.13.5;; esac\n',
}
for _n in LOGGED:
    STUBS[_n] = f'#!/bin/bash\necho "{_n} $*" >> "$FRE_T/calls.log"\n'


@unittest.skipUnless(shutil.which("bash"), "bash not found")
class SelfTestRealHardwareTests(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="fre-st-"))
        self.bin = self.t / "bin"
        self.bin.mkdir()
        for name, body in STUBS.items():
            (self.bin / name).write_bytes(body.encode())
            (self.bin / name).chmod(0o755)
        self.sys = self.t / "sys"
        self.tool = self.t / "tool"
        self.tool.mkdir()
        (self.tool / "RELEASE").write_bytes(b"commit=abc1234\nsha256=" + b"a" * 64 + b"\nbuilt=20261215\n")
        (self.tool / "run.py").write_bytes(b"# stub\n")
        self.results = self.t / "run-forensicsre"
        self.out = self.t / "output-drive"
        self.cmdline = self.t / "cmdline"
        self.machine("LENOVO", "20XW", {"sda": 1, "nvme0n1": 1, "sdz": 0})
        self.boot("boot=live forensicsre.selftest=1")
        (self.t / "calls.log").write_text("")

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def machine(self, vendor, product, disks):
        dmi = self.sys / "class" / "dmi" / "id"
        dmi.mkdir(parents=True, exist_ok=True)
        (dmi / "sys_vendor").write_bytes(vendor.encode() + b"\n")
        (dmi / "product_name").write_bytes(product.encode() + b"\n")
        for d, ro in disks.items():
            (self.sys / "block" / d).mkdir(parents=True, exist_ok=True)
            (self.sys / "block" / d / "ro").write_bytes(f"{ro}\n".encode())
        self.disks = " ".join(disks)

    def boot(self, cmdline):
        self.cmdline.write_bytes(cmdline.encode() + b"\n")

    def env(self, **extra):
        p = lambda x: x.as_posix()
        return dict(os.environ, FRE_T=p(self.t), FRE_SYS=p(self.sys), FRE_CMDLINE=p(self.cmdline),
                    FRE_TOOL=p(self.tool), FRE_WORK=p(self.t / "work"), FRE_RESULT_DIR=p(self.results),
                    FRE_OUTPUT_MNT=p(self.out), FRE_T_DISKS=self.disks, **extra)

    def bash(self, script, **extra):
        prog = f'export PATH="$(cd "{self.bin.as_posix()}" && pwd):$PATH"; {script}'
        r = subprocess.run([shutil.which("bash"), "-c", prog], capture_output=True, env=self.env(**extra), timeout=60)
        return (r.stdout + r.stderr).decode(errors="replace"), (self.t / "calls.log").read_text()

    def run_selftest(self, *args, **extra):
        return self.bash(f'bash "{SELFTEST.as_posix()}" {" ".join(args)}', **extra)

    def mode(self, **extra):
        out, _ = self.bash(f'source "{SELFTEST.as_posix()}"; platform_mode', **extra)
        return out.strip()

    def test_mode_detection(self):
        self.assertTrue(self.mode().startswith("real"), self.mode())
        self.machine("QEMU", "Standard PC (Q35 + ICH9, 2009)", {"sda": 1})
        self.assertTrue(self.mode().startswith("qemu"), self.mode())
        self.machine("Dell Inc.", "XPS 13", {})
        (self.sys / "class" / "dmi" / "id" / "sys_vendor").write_bytes(b"Dell Inc.\n")
        (self.sys / "block" / "vda").mkdir(parents=True)          # virtio disk: QEMU even with another vendor
        (self.sys / "block" / "vda" / "ro").write_bytes(b"1\n")
        self.assertTrue(self.mode().startswith("qemu"), self.mode())
        self.boot("boot=live forensicsre.selftest=1 forensicsre.selftest.mode=real")
        self.assertTrue(self.mode().startswith("real"), self.mode())

    def test_not_run_without_the_switch(self):
        self.boot("boot=live quiet")
        out, calls = self.run_selftest()
        self.assertNotIn("FRE-SELFTEST", out)
        self.assertNotIn("systemctl", calls)

    def test_real_hardware_passes_skips_qemu_checks_and_never_powers_off(self):
        out, calls = self.run_selftest()
        self.assertIn("FRE-SELFTEST MODE real", out)
        for name in QEMU_ONLY:
            self.assertIn(f"FRE-CHECK {name} skipped (QEMU-only check, real hardware)", out)
        for line in ("PASS  Every disk read-only", "PASS  No suspect disk mounted", "PASS  Swap off",
                     "PASS  ForensicsRE starts", "FRE-SELFTEST RESULT PASS"):
            self.assertIn(line, out)
        self.assertIn("FRE-CHECK ro ok sda ro=1", out)
        self.assertIn("FRE-CHECK ro ok nvme0n1 ro=1", out)
        self.assertNotIn("sdz ro", out)                        # the live stick itself is not an evidence disk
        self.assertIn("not powering off", out.lower())
        self.assertNotIn("poweroff", calls)
        for never in ("\ndd ", "\nmount ", "\numount ", "mkfs", "wipefs"):
            self.assertNotIn(never, "\n" + calls)
        logs = list(self.results.glob("selftest-*.log"))
        self.assertEqual(len(logs), 1)
        self.assertIn("FRE-SELFTEST RESULT PASS", logs[0].read_text())
        self.assertIn("No output drive chosen", out)
        import parse_selftest
        r = parse_selftest.parse(out)
        self.assertEqual((r["result"], r["mode"]), ("PASS", "real"), r)
        self.assertEqual(sorted(r["skipped"]), sorted(QEMU_ONLY))

    def test_real_hardware_failures_are_reported(self):
        self.machine("LENOVO", "20XW", {"sda": 0, "nvme0n1": 1, "sdz": 0})
        (self.t / "mounts-nvme0n1").write_bytes(b"/media/win\n")
        out, calls = self.run_selftest(FRE_T_SWAP="/dev/nvme0n1p3 partition 8G")
        self.assertIn("FRE-CHECK ro FAIL sda ro=0", out)
        self.assertIn("FRE-CHECK no-mount FAIL nvme0n1", out)
        self.assertIn("FRE-CHECK no-swap FAIL", out)
        for line in ("FAIL  Every disk read-only", "FAIL  No suspect disk mounted", "FAIL  Swap off",
                     "PASS  ForensicsRE starts", "FRE-SELFTEST RESULT FAIL"):
            self.assertIn(line, out)
        self.assertNotIn("poweroff", calls)
        import parse_selftest
        self.assertEqual(parse_selftest.parse(out)["result"], "FAIL")

    def test_result_saved_to_the_output_drive_when_one_is_mounted(self):
        (self.out / "forensicsre").mkdir(parents=True)
        self.machine("LENOVO", "20XW", {"sda": 1, "sdc": 0, "sdz": 0})
        (self.t / "mounts-sdc").write_bytes(b"/mnt/output-drive\n")
        out, _ = self.run_selftest("--run", FRE_T_OUTPUT_SRC="/dev/sdc1")
        self.assertIn("output drive: sdc", out)
        self.assertNotIn("FRE-CHECK ro FAIL", out)              # the chosen output drive is writable on purpose
        self.assertIn("FRE-SELFTEST RESULT PASS", out)
        saved = list((self.out / "forensicsre" / "selftest").glob("selftest-*.log"))
        self.assertEqual(len(saved), 1, out)
        self.assertIn("FRE-SELFTEST RESULT PASS", saved[0].read_text())
        self.assertIn("Saved to", out)

    def test_qemu_mode_keeps_its_checks_and_powers_off_only_at_boot(self):
        self.machine("QEMU", "Standard PC (i440FX + PIIX, 1996)", {"vda": 1, "sdz": 0})
        out, calls = self.run_selftest()
        self.assertIn("FRE-SELFTEST MODE qemu", out)
        self.assertNotIn("skipped (QEMU-only check, real hardware)", out)
        self.assertIn("FRE-CHECK write-refused FAIL", out)      # no FRE-TESTDISK in this stub machine
        self.assertIn("systemctl poweroff", calls)
        (self.t / "calls.log").write_text("")
        out, calls = self.run_selftest("--run")                  # from the menu: never powers off
        self.assertNotIn("poweroff", calls)


class BootTestScriptTests(unittest.TestCase):
    def test_real_mode_boot_test_checks_that_the_machine_stays_on(self):
        body = (LIVE / "qemu_boot_test.sh").read_text(encoding="utf-8")
        self.assertIn("forensicsre.selftest.mode=real", body)
        self.assertIn("HOST-CHECK no-poweroff", body)
        self.assertIn('send "quit"', body)


class ParserModeTests(unittest.TestCase):
    BASE = ["FRE-SELFTEST BEGIN", "FRE-CHECK release ok commit=abc1234", "FRE-CHECK start ok ForensicsRE 1.2.0",
            "FRE-CHECK ro ok sda ro=1", "FRE-CHECK no-mount ok", "FRE-CHECK no-swap ok"]

    def parse(self, lines):
        import parse_selftest
        return parse_selftest.parse("\n".join(lines))

    def test_real_mode_needs_the_real_checks_only(self):
        real = ["FRE-SELFTEST MODE real (LENOVO 20XW)"] + self.BASE + \
               [f"FRE-CHECK {n} skipped (QEMU-only check, real hardware)" for n in QEMU_ONLY] + ["FRE-SELFTEST RESULT PASS"]
        r = self.parse(real)
        self.assertEqual((r["result"], r["mode"]), ("PASS", "real"), r)
        r = self.parse([ln for ln in real if "no-mount" not in ln])
        self.assertEqual((r["result"], r["missing"]), ("FAIL", ["no-mount"]))
        r = self.parse([ln.replace("FRE-CHECK no-swap ok", "FRE-CHECK no-swap skipped (QEMU-only check, real hardware)") for ln in real])
        self.assertEqual(r["result"], "FAIL")                     # a check that applies may not be skipped

    def test_qemu_mode_needs_every_check(self):
        qemu = ["FRE-SELFTEST MODE qemu (QEMU)"] + self.BASE + [f"FRE-CHECK {n} ok" for n in QEMU_ONLY] + \
               ["FRE-SELFTEST RESULT PASS"]
        self.assertEqual(self.parse(qemu)["result"], "PASS")
        r = self.parse([ln.replace("FRE-CHECK analyze ok", "FRE-CHECK analyze skipped (QEMU-only check, real hardware)") for ln in qemu])
        self.assertEqual(r["result"], "FAIL")
        r = self.parse([ln for ln in qemu if "MODE" not in ln])   # old logs without a MODE line: QEMU rules
        self.assertEqual(r["mode"], "qemu")


@unittest.skipUnless(shutil.which("bash"), "bash not found")
class MenuSelfTestTests(unittest.TestCase):
    def setUp(self):
        self.t = Path(tempfile.mkdtemp(prefix="fre-mst-"))
        self.results = self.t / "results"
        self.results.mkdir()
        (self.results / "selftest-20261215-101010.log").write_bytes(
            b"FRE-SELFTEST BEGIN\n==== ForensicsRE self-test summary ====\nPASS  Swap off\nFRE-SELFTEST RESULT PASS\n")
        self.cmdline = self.t / "cmdline"
        self.cmdline.write_bytes(b"boot=live forensicsre.selftest=1\n")

    def tearDown(self):
        shutil.rmtree(self.t, ignore_errors=True)

    def menu(self, script):
        env = dict(os.environ, FRE_RESULT_DIR=self.results.as_posix(), FRE_CMDLINE=self.cmdline.as_posix(),
                   FRE_STATE=(self.t / "state").as_posix())
        r = subprocess.run([shutil.which("bash"), "-c", f'source "{MENU.as_posix()}"; {script}'],
                           capture_output=True, env=env, timeout=30)
        return (r.stdout + r.stderr).decode(errors="replace")

    def test_menu_offers_the_self_test_without_power_off(self):
        body = MENU.read_text(encoding="utf-8")
        self.assertIn("7) Self-test", body)
        self.assertIn("forensicsre-selftest --run", body)

    def test_boot_result_is_shown_and_saved_when_an_output_drive_is_chosen(self):
        out = self.menu("show_boot_selftest")
        self.assertIn("FRE-SELFTEST RESULT PASS", out)
        self.assertIn("PASS  Swap off", out)
        root = self.t / "case-root"
        root.mkdir()
        out = self.menu(f'ROOT="{root.as_posix()}"; save_selftest_results')
        saved = list((root / "selftest").glob("selftest-*.log"))
        self.assertEqual([p.name for p in saved], ["selftest-20261215-101010.log"], out)

    def test_nothing_shown_without_the_switch(self):
        self.cmdline.write_bytes(b"boot=live\n")
        self.assertNotIn("RESULT", self.menu("show_boot_selftest"))


if __name__ == "__main__":
    unittest.main()
