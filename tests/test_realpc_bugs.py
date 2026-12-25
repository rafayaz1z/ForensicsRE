"""Three bugs found on the first complete real-PC run (HP EliteBook 820 G3, ISO 066132b, 2026-12-16; branch
fix-realpc-bugs; docs/REAL_BOOT_TEST.md section 9), also seen in QEMU with the same ISO (liveusb/qemu_menu_test.py).

1. Option 2 ran "blockdev --setrw" on the partition only. The kernel treats a partition as read-only while its whole
   disk is read-only (bdev_read_only = partition flag OR disk flag), so the drive was mounted read-only.
2. After the failure the drive stayed mounted, and the banner always said "Nothing is mounted".
3. Option 3 let mount use the name "ntfs" that blkid reports; kernel 6.12 knows only "ntfs3".

The real menu runs in bash against a small imitation of the kernel: flags, mount table and messages are files in a
temporary folder; the stub commands follow the rules measured in QEMU. Nothing is mounted or made writable.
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
MENU = INC / "usr" / "local" / "bin" / "forensicsre-menu"
sys.path.insert(0, str(LIVE))

# $K/own/<dev>: the device's own flag; $K/sys/class/block/<dev>/ro: what the kernel shows (own flag OR disk flag);
# $K/fs/<dev>: file system type; $K/mounts: "SOURCE TARGET OPTIONS"; $K/dirty: devices with the dirty flag.
LIB = r'''
disk_name() { case "$1" in nvme*p[0-9]*) echo "${1%p*}";; sd?[0-9]*) echo "${1%%[0-9]*}";; *) echo "$1";; esac; }
refresh() { local f n; for f in "$K"/own/*; do n=${f##*/}; mkdir -p "$K/sys/class/block/$n"
    if [ "$(cat "$f")" = 1 ] || [ "$(cat "$K/own/$(disk_name "$n")")" = 1 ]; then echo 1; else echo 0; fi > "$K/sys/class/block/$n/ro"; done; }
'''
STUBS = {
    "sudo": 'echo "$*" >> "$K/sudo.log"\ncase "$1" in mkdir) case "${*: -1}" in "$K"/*) ;; *) exit 0;; esac;; chown) exit "${K_CHOWN:-0}";; esac\nexec "$@"\n',
    "blockdev": 'd=${2#/dev/}\ncase "$1" in --setrw) [ "${K_STUCK:-}" = "$d" ] || echo 0 > "$K/own/$d";; --setro) echo 1 > "$K/own/$d";; --getro) cat "$K/sys/class/block/$d/ro";; esac\nrefresh\n',
    "forensicsre-setro": 'echo 1 > "$K/own/$1"; refresh\n',
    "udevadm": 'true\n',
    "lsblk": r'''case "$*" in
  *PKNAME*) d=${*: -1}; d=${d#/dev/}; p=$(disk_name "$d"); [ "$p" = "$d" ] && echo || echo "$p" ;;
  *-ndo\ FSTYPE*) d=${*: -1}; cat "$K/fs/${d#/dev/}" 2>/dev/null; true ;;
  *) echo "NAME RO"; for f in "$K"/own/*; do n=${f##*/}; echo "TABLE $n $(cat "$K/sys/class/block/$n/ro")"; done ;;
esac
''',
    "blkid": 'd=${*: -1}; cat "$K/fs/${d#/dev/}" 2>/dev/null\n',
    "findmnt": 'case "$*" in "-rn -o SOURCE,TARGET,OPTIONS") cat "$K/mounts";; *) grep " ${*: -1} " "$K/mounts";; esac\n',
    "dmesg": 'cat "$K/dmesg"\n',
    "umount": '[ "${K_BUSY:-}" = 1 ] && { echo "umount: target is busy."; exit 32; }\n'
              'grep -v " $1 " "$K/mounts" > "$K/mounts.new"; cat "$K/mounts.new" > "$K/mounts"\n',
    "mount": r'''w=""; t=""; o=""
while [ $# -gt 2 ]; do case "$1" in -w) w=1;; -t) t=$2; shift;; -o) o=$2; shift;; esac; shift; done
d=${1#/dev/}; fs=$(cat "$K/fs/$d" 2>/dev/null)
if [ "${t:-$fs}" = ntfs ]; then echo "mount: $2: unknown filesystem type 'ntfs'."; exit 32; fi
if [ -z "$fs" ]; then echo "mount: $2: wrong fs type, bad option, bad superblock on $1"; exit 32; fi
if [ "$fs" != ext4 ]; then case "$o" in *noload*) exit 32;; esac; fi
m=rw; case ",$o," in *,ro,*) m=ro;; esac
if [ $m = rw ] && [ "$(cat "$K/sys/class/block/$d/ro")" = 1 ]; then
    [ -n "$w" ] && { echo "mount: $2: cannot mount $1 read-write, is write-protected."; exit 32; }
    echo "mount: $2: WARNING: source write-protected, mounted read-only."; m=ro
fi
if grep -qx "$d" "$K/dirty"; then echo "[ 9.9] exFAT-fs ($d): Volume was not properly unmounted. Some data may be corrupt. Please run fsck." >> "$K/dmesg"; fi
echo "$1 $2 $m,relatime${o:+,$o}" >> "$K/mounts"
''',
}


@unittest.skipUnless(shutil.which("bash"), "bash not found")
class MenuKernelTests(unittest.TestCase):
    def setUp(self):
        self.k = Path(tempfile.mkdtemp(prefix="fre-rp-"))
        for d in ("bin", "own", "fs", "tool", "out", "state", "results"):
            (self.k / d).mkdir()
        for name, body in STUBS.items():
            p = self.k / "bin" / name
            p.write_bytes(("#!/bin/bash\n" + LIB + body).encode())
            p.chmod(0o755)
        (self.k / "tool" / "run.py").write_bytes(b"# tool\n")
        for d in ("nvme0n1", "nvme0n1p1", "nvme0n1p4", "sda", "sda1", "sdb", "sdb1", "sdb2", "sdc", "sdc1"):
            (self.k / "own" / d).write_bytes(b"1\n")
        for d, fs in {"nvme0n1p1": "vfat", "nvme0n1p4": "ntfs", "sda1": "iso9660", "sdb1": "exfat", "sdb2": "vfat",
                      "sdc1": "ext4"}.items():
            (self.k / "fs" / d).write_bytes(fs.encode() + b"\n")
        (self.k / "mounts").write_bytes(b"overlay / rw\n/dev/sda1 /run/live/medium ro,noatime\n/dev/loop0 /run/live/rootfs/filesystem.squashfs ro\n")
        (self.k / "dirty").write_bytes(b"sdb1\n")
        (self.k / "dmesg").write_bytes(b"[ 1.0] exFAT-fs (sdb1): Volume was not properly unmounted. old line\n")
        (self.k / "sudo.log").write_bytes(b"")

    def menu(self, script, stdin="", **extra):
        p = lambda x: x.as_posix()
        env = dict(os.environ, FRE_STATE=p(self.k / "state"), FRE_TOOL=p(self.k / "tool"), FRE_RESULT_DIR=p(self.k / "results"),
                   FRE_OUTPUT_MNT="", **extra)
        prog = (f'K="$(cd "{p(self.k)}" && pwd)"; export K FRE_SYS="$K/sys" FRE_OUTPUT_MNT="$K/out"; export PATH="$K/bin:$PATH"; '
                f'blockdev --refresh; '
                f'source "{p(MENU)}"; dev_exists() {{ return 0; }}; {script}')
        r = subprocess.run([shutil.which("bash"), "-c", prog], input=stdin.encode(), capture_output=True, env=env, timeout=120)
        return (r.stdout + r.stderr).decode(errors="replace")

    def writable(self):
        return sorted(d.name for d in (self.k / "sys/class/block").iterdir() if (d / "ro").read_text().strip() == "0")

    def mounts(self):
        return (self.k / "mounts").read_text()

    def sudo_log(self):
        return (self.k / "sudo.log").read_text()

    def test_output_drive_becomes_writable_and_nothing_else(self):
        out = self.menu('choose_output_drive; echo "ROOT=$ROOT"', "sdb1\nYES\n")
        self.assertEqual(self.writable(), ["sdb", "sdb1"], out)        # not the neighbour sdb2, no other disk
        self.assertRegex(self.mounts(), r"/dev/sdb1 \S+/out rw")
        self.assertRegex(out, r"ROOT=\S+/out/forensicsre")
        self.assertTrue((self.k / "out/forensicsre/run.py").is_file(), out)

    def test_exfat_gets_the_examiner_as_owner(self):
        # exFAT, FAT and NTFS have no Unix owners: chown is refused there (seen in QEMU), so mount must set the owner
        out = self.menu('choose_output_drive; echo "ROOT=$ROOT"', "sdb1\nYES\n", K_CHOWN="1")
        self.assertRegex(self.sudo_log(), r"mount [^\n]*uid=\d+,gid=\d+")
        self.assertRegex(out, r"ROOT=\S+/out/forensicsre")

    def test_dirty_drive_gives_a_warning_and_no_repair(self):
        out = self.menu("choose_output_drive", "sdb1\nYES\n")
        self.assertRegex(out, r"WARNING: [^\n]*sdb1[^\n]*not properly unmounted")
        self.assertNotRegex(self.sudo_log(), r"fsck|mkfs|chkdsk|ntfsfix|wipefs")
        (self.k / "dirty").write_bytes(b"")                            # an old kernel line alone gives no warning
        self.assertNotRegex(self.menu("release_output sdb1; choose_output_drive", "sdb1\nYES\n"), r"WARNING: [^\n]*not properly")

    def test_table_after_mounting(self):
        out = self.menu("choose_output_drive", "sdb1\nYES\n")
        after = out.split("Case folder", 1)[0].rsplit("NAME RO", 1)[-1]
        self.assertIn("TABLE sdb1 0", after)
        self.assertIn("TABLE nvme0n1 1", after)

    def test_flag_that_stays_read_only_is_an_error(self):
        for stuck in ("sdb", "sdb1"):
            out = self.menu('choose_output_drive; echo "ROOT=[$ROOT]"', "sdb1\nYES\n", K_STUCK=stuck)
            self.assertRegex(out, rf"ERROR: [^\n]*/dev/{stuck}\b[^\n]*read-only")
            self.assertIn("ROOT=[]", out)
            self.assertNotIn("mount -", self.sudo_log())
            self.assertEqual(self.writable(), [], out)

    def test_failure_leaves_nothing_mounted_or_writable(self):
        (self.k / "fs" / "sdb1").write_bytes(b"")                      # no file system: mount fails
        out = self.menu('choose_output_drive; echo "ROOT=[$ROOT]"; banner', "sdb1\nYES\n")
        self.assertIn("ROOT=[]", out)
        self.assertEqual(self.writable(), [], out)
        self.assertNotIn("/out ", self.mounts())
        (self.k / "fs" / "sdb1").write_bytes(b"exfat\n")               # mount works, the copy fails
        out = self.menu('cp() { echo "cp: No space left on device"; return 1; }; choose_output_drive; echo "ROOT=[$ROOT]"; banner', "sdb1\nYES\n")
        self.assertIn("ROOT=[]", out)
        self.assertNotIn("/out ", self.mounts())
        self.assertEqual(self.writable(), [], out)
        self.assertRegex(out, r"(?m)^Mounted: nothing")

    def test_drive_that_cannot_be_unmounted_is_reported(self):
        out = self.menu('cp() { return 1; }; choose_output_drive; banner', "sdb1\nYES\n", K_BUSY="1")
        self.assertRegex(out, r"ERROR: [^\n]*still mounted")
        self.assertRegex(out, r"(?m)^Mounted: sdb1 \(output, rw\)")

    def test_second_choice_releases_the_first_drive(self):
        out = self.menu("choose_output_drive; choose_output_drive", "sdb1\nYES\nsdc1\nYES\n")
        self.assertEqual(self.writable(), ["sdc", "sdc1"], out)
        self.assertEqual(self.mounts().count("/out "), 1, self.mounts())

    def test_live_stick_is_refused(self):
        out = self.menu("choose_output_drive", "sda1\nYES\n")
        self.assertIn("REFUSED", out)
        self.assertEqual(self.writable(), [])

    def test_banner_shows_what_is_mounted(self):
        out = self.menu("banner")
        self.assertRegex(out, r"(?m)^Mounted: nothing")
        self.assertIn("All disks are read-only", out)
        out = self.menu("choose_output_drive; mount_suspect_ro; banner", "sdb1\nYES\nnvme0n1p1\n")
        self.assertRegex(out, r"(?m)^Mounted: sdb1 \(output, rw\), nvme0n1p1 \(suspect, ro\)$")
        self.assertNotIn("Nothing is mounted", out)
        self.assertRegex(out, r"Writable: sdb sdb1 \(output drive\)")
        self.assertNotIn("All disks are read-only", out.rsplit("ForensicsRE live system", 1)[-1])

    def test_banner_warns_about_an_unexpected_writable_disk(self):
        (self.k / "own" / "sdc").write_bytes(b"0\n")
        self.assertRegex(self.menu("banner"), r"WARNING: [^\n]*writable[^\n]*sdc\b")

    def test_ntfs_is_opened_with_the_kernel_driver_read_only(self):
        out = self.menu("mount_suspect_ro", "nvme0n1p4\n")
        self.assertNotIn("unknown filesystem type", out)
        self.assertRegex(self.sudo_log(), r"mount -t ntfs3 -o ro /dev/nvme0n1p4 /mnt/ro-nvme0n1p4")
        self.assertRegex(self.mounts(), r"/dev/nvme0n1p4 /mnt/ro-nvme0n1p4 ro")

    def test_output_drive_is_refused_as_a_suspect(self):
        out = self.menu("choose_output_drive; mount_suspect_ro", "sdb1\nYES\nsdb2\n")
        self.assertIn("REFUSED", out)
        self.assertNotIn("/mnt/ro-sdb2", self.mounts())


class FilesTests(unittest.TestCase):
    def read(self, p):
        return p.read_text(encoding="utf-8")

    @unittest.skipUnless(shutil.which("bash"), "bash not found")
    def test_examiner_path_has_sbin(self):
        f = (INC / "etc/profile.d/forensicsre.sh").as_posix()
        r = subprocess.run([shutil.which("bash"), "-c", f'PATH=/usr/local/bin:/usr/bin:/bin; . "{f}"; . "{f}"; echo "$PATH"'],
                           capture_output=True, timeout=30)
        self.assertEqual(r.stdout.decode().strip(), "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")

    def test_skipped_text(self):
        body = self.read(INC / "usr/local/sbin/forensicsre-selftest")
        self.assertIn("skipped (QEMU-only check, real hardware)", body)
        for p in (INC / "usr/local/sbin/forensicsre-selftest", LIVE / "parse_selftest.py", LIVE / "qemu_boot_test.sh"):
            self.assertNotIn("(not in QEMU)", self.read(p))

    def test_build_stops_without_the_file_system_drivers(self):
        hook = self.read(LIVE / "config/hooks/normal/9000-forensicsre.hook.chroot")
        for driver in ("ntfs3", "exfat"):
            self.assertRegex(hook, rf"(?m)^ls /lib/modules/\*/kernel/fs/{driver}/{driver}\.ko")

    def test_new_files_have_unix_line_endings(self):
        for n in ("make_menu_disks.sh", "qemu_menu_test.py", "ntfs_test_state.py"):
            self.assertNotIn(b"\r", (LIVE / n).read_bytes(), n)


class JudgeTests(unittest.TestCase):
    """The rules of the QEMU menu test, on made-up screens: each single fault must give a failed check."""
    DEV = {"win": "nvme0n1", "ntfs": "nvme0n1p2", "pending": "nvme0n1p3", "bad": "sdd", "badpart": "sdd1", "out": "sdf",
           "outpart": "sdf1", "neighbour": "sdf2"}
    ALL = ["nvme0n1", "nvme0n1p2", "nvme0n1p3", "sdd", "sdd1", "sde", "sdf", "sdf1", "sdf2"]

    def state(self, name, writable=(), mounts=()):
        lines = [f"===STATE {name}"] + [f"RO {d} {0 if d in writable else 1}" for d in self.ALL]
        return "\r\n".join(lines + [f"MNT {m}" for m in mounts] + [f"===END {name}", ""])

    def good(self):
        n2, n3 = "/dev/nvme0n1p2 /mnt/ro-nvme0n1p2 ntfs3 ro,relatime", "/dev/nvme0n1p3 /mnt/ro-nvme0n1p3 ntfs3 ro,relatime"
        o = "/dev/sdf1 /mnt/output-drive exfat rw,relatime"
        text = (self.state("start") + self.state("after-ntfs", mounts=[n2]) + self.state("after-pending", mounts=[n2, n3]) +
                self.state("after-bad", mounts=[n2, n3]) + self.state("after-out", ["sdf", "sdf1"], [n2, n3, o]))
        sus = "nvme0n1p2 (suspect, ro)"
        steps = {"path": "command -v blockdev\n/usr/sbin/blockdev\n", "ntfs": f"Mounted: {sus}\n", "ntfs-read": "ntfs suspect file\n",
                 "pending-read": "ntfs suspect file\n", "bad": f"Mounted: {sus}\n",
                 "out": "YES\nWARNING: /dev/sdf1 was not properly unmounted\nsdf 400M 0 disk\n└─sdf1 OUTDRIVE 400M 0 part exfat /mnt/output-drive\n"
                        f"Case folder: /mnt/output-drive/forensicsre\nMounted: {sus}, sdf1 (output, rw)\n",
                 "out-write": "===WROTE 0\n", "selftest": "Saved to /mnt/output-drive/forensicsre/selftest/selftest-20261216-1.log\n", "dmesg": "FRE-GUARD system ro sdf ok\n"}
        return steps, text

    def failed(self, steps, text):
        import qemu_menu_test as q
        return [n for n, ok, _ in q.judge(steps, q.parse_states(text), self.DEV) if not ok]

    def test_good_run_has_no_failed_check(self):
        self.assertEqual(self.failed(*self.good()), [])

    def test_nothing_seen_is_not_a_pass(self):
        import qemu_menu_test as q
        self.assertTrue(all(not ok for _, ok, _ in q.judge({}, {}, self.DEV)))

    def test_single_faults(self):
        steps, text = self.good()
        head, tail = text.split("===STATE after-out")
        for name, old, new in (("output-only-writable", "RO sde 1", "RO sde 0"), ("neighbour-ro", "RO sdf2 1", "RO sdf2 0"),
                               ("output-mounted-rw", "exfat rw", "exfat ro")):
            self.assertIn(name, self.failed(steps, head + "===STATE after-out" + tail.replace(old, new)))
        for key, old, new, name in (("out-write", "WROTE 0", "WROTE 1", "output-write"),
                                    ("dmesg", "FRE-GUARD", "Trying to write to read-only block-device nvme0n1p2\nFRE-GUARD", "no-write-to-ro-disk"),
                                    ("ntfs", "Mounted: nvme0n1p2 (suspect, ro)", "Nothing is mounted.", "ntfs-banner")):
            self.assertEqual(self.failed(dict(steps, **{key: steps[key].replace(old, new)}), text), [name])


if __name__ == "__main__":
    unittest.main()
