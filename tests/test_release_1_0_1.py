"""Release 1.0.1: the contact address, the author, the tag in the live system's RELEASE file, and the list of Debian sources for the ISO."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def text(name):
    return (ROOT / name).read_text(encoding="utf-8")


class Contact(unittest.TestCase):
    def test_security_has_a_real_address(self):
        page = text("SECURITY.md")
        self.assertNotIn("TO-BE-FILLED-IN", page)
        self.assertRegex(page, r"Write to:\s+\*\*[a-z0-9.]+@[a-z0-9.]+\.[a-z]+\*\*\s")


class Author(unittest.TestCase):
    def test_one_author_in_notice_and_readme(self):
        first = text("NOTICE").splitlines()[0]
        name = re.fullmatch(r"ForensicsRE, Copyright 2026 ([^,]+)", first)
        self.assertIsNotNone(name, first)
        part = re.search(r"(?m)^## Author\n+(.+)\n", text("README.md"))
        self.assertIsNotNone(part)
        self.assertEqual(part[1].strip(), name[1])


@unittest.skipUnless(shutil.which("bash"), "bash not found")
class ReleaseFile(unittest.TestCase):
    """RELEASE of the live system: tag (when one was given), commit, SHA-256 of the zip, build time."""
    SCRIPT = ROOT / "liveusb" / "release_file.sh"

    def make(self, *args):
        r = subprocess.run([shutil.which("bash"), self.SCRIPT.as_posix(), *args], capture_output=True, timeout=30)
        return r.returncode, r.stdout.decode()

    def test_tag_commit_hash_and_time(self):
        rest = "commit=6d9da35\nsha256=" + "a" * 64 + "\nbuilt=20261224-164326\n"
        args = ("6d9da35", "a" * 64, "20261224-164326")
        self.assertEqual(self.make(*args, "v1.0.1"), (0, "tag=v1.0.1\n" + rest))
        self.assertEqual(self.make(*args), (0, rest))
        self.assertEqual(self.make(*args, ""), (0, rest))

    def test_strange_tags_are_refused(self):
        for bad in ("v1 0", "v1/0", "$(id)", "v" * 41, "-n", "v1=2"):
            code, out = self.make("6d9da35", "a" * 64, "20261224-164326", bad)
            self.assertNotEqual(code, 0, bad)
            self.assertEqual(out, "", bad)

    def test_build_uses_it_and_keeps_the_label_rule(self):
        build = text("liveusb/build.sh")
        self.assertIn("TAG=${4:-}", build)
        self.assertIn('"$HERE/release_file.sh" "$COMMIT"', build)
        self.assertIn('LABEL=$(bash "$HERE/medium_label.sh" "$COMMIT")', build)         # the label comes from the commit; a tag has dots
        label = subprocess.run([shutil.which("bash"), (ROOT / "liveusb/medium_label.sh").as_posix(), "v1.0.1"], capture_output=True, timeout=30)
        self.assertEqual((label.returncode, label.stdout), (2, b""))

    def test_a_zip_with_an_extra_top_folder_is_refused_before_anything_is_built(self):
        # seen on 2026-12-25: such a zip gave an ISO whose tool stood in /opt/forensicsre/<folder> and could not start
        with tempfile.TemporaryDirectory() as box:
            box = Path(box)
            (box / "sudo").write_bytes(b"#!/bin/bash\nexit 1\n")            # nothing can be built in this test
            (box / "sudo").chmod(0o755)
            with zipfile.ZipFile(box / "a.zip", "w") as z:
                z.writestr("ForensicsRE-1.0.1/run.py", "x")
            env = {**os.environ, "PATH": str(box) + os.pathsep + os.environ["PATH"], "FRE_LIVE_WORK": (box / "work").as_posix()}
            r = subprocess.run([shutil.which("bash"), (ROOT / "liveusb/build.sh").as_posix(), (box / "a.zip").as_posix(), "abc1234", (box / "out").as_posix(), "v1.0.1"],
                               capture_output=True, timeout=60, env=env)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(b"run.py is not at the top of", r.stderr)
            self.assertEqual([p.name for p in box.iterdir() if p.is_dir()], [])

    def test_menu_shows_commit_and_tag(self):
        with tempfile.TemporaryDirectory() as box:
            menu = (ROOT / "liveusb/config/includes.chroot/usr/local/bin/forensicsre-menu").as_posix()
            for lines, want in (("tag=v1.0.1\ncommit=abc1234\nsha256=00\nbuilt=1\n", "(commit=abc1234 tag=v1.0.1)"), ("commit=abc1234\nsha256=00\nbuilt=1\n", "(commit=abc1234)")):
                (Path(box) / "RELEASE").write_bytes(lines.encode())
                r = subprocess.run([shutil.which("bash"), "-c", f'export FRE_TOOL="{Path(box).as_posix()}"; source "{menu}"; release_text'], capture_output=True, timeout=30)
                self.assertEqual(r.stdout.decode().strip(), want, r.stderr)


class Sources(unittest.TestCase):
    """The build writes the exact Debian packages, their sources and the source offer next to the ISO."""
    QUERY = ("adduser\t3.152\tadduser\t3.152\t\t\n"
             "apt-utils\t3.0.4\tapt\t3.0.4\t\t\n"
             "apt\t3.0.4\tapt\t3.0.4\t\t\n"
             "linux-image-6.12.122+deb13-amd64\t6.12.122-1\tlinux-signed-amd64\t6.12.122+1\tlinux (= 6.12.122-1)\t\n"
             "sqv\t1.3.0-3+b2\trust-sequoia-sqv\t1.3.0-3\trustc (= 1.85.0+dfsg3-1)\trust-libc (= 0.2.169-1), rustc (= 1.85.0+dfsg3-1)\n")
    LOG = ("Setting up isolinux (3:6.04~git1+dfsg1-3.1) ...\nSetting up shim-signed:amd64 (1.51~1+deb13u1+16.1-2~deb13u1) ...\n"
           "Setting up librsvg2-bin (2.60.0) ...\nSetting up isolinux (3:6.04~git1+dfsg1-3.1) ...\n")
    SHOW = ("Package: isolinux\nSource: syslinux\nVersion: 3:6.04~git1+dfsg1-3.1\nDescription: x\n more\n\n"
            "Package: shim-signed\nVersion: 1.51~1+deb13u1+16.1-2~deb13u1\nSource: shim-signed (1.51~1+deb13u1)\nBuilt-Using: shim (= 16.1-2~deb13u1)\n")

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(ROOT / "liveusb"))
        import source_list
        cls.m = source_list

    def test_rows_sources_and_links(self):
        rows = self.m.parse_query(self.QUERY)
        boot = self.m.parse_show(self.SHOW)
        self.assertEqual([r[:4] for r in boot], [("isolinux", "3:6.04~git1+dfsg1-3.1", "syslinux", "3:6.04~git1+dfsg1-3.1"),
                                                 ("shim-signed", "1.51~1+deb13u1+16.1-2~deb13u1", "shim-signed", "1.51~1+deb13u1")])
        got = self.m.sources(rows + boot)
        self.assertEqual(got[("apt", "3.0.4")], ["apt", "apt-utils"])
        self.assertIn(("linux", "6.12.122-1"), got)                     # the signed kernel is made from this source
        self.assertIn(("shim", "16.1-2~deb13u1"), got)
        self.assertEqual(got[("rustc", "1.85.0+dfsg3-1")], ["sqv (built with it)"])
        self.assertEqual(self.m.link("syslinux", "3:6.04~git1+dfsg1-3.1"), "https://snapshot.debian.org/package/syslinux/3%3A6.04~git1%2Bdfsg1-3.1/")

    def test_boot_packages_come_from_the_build_log(self):
        self.assertEqual(self.m.boot_packages(self.LOG), ["isolinux=3:6.04~git1+dfsg1-3.1", "shim-signed=1.51~1+deb13u1+16.1-2~deb13u1"])

    def test_page_holds_the_offer_and_every_package(self):
        page = self.m.page(self.m.parse_query(self.QUERY), self.m.parse_show(self.SHOW), "x.iso", "tag=v1.0.1\ncommit=abc\n")
        for part in ("x.iso", "tag=v1.0.1", "three years", "GNU General Public License", "apt-utils\t3.0.4\tapt\t3.0.4", "https://snapshot.debian.org/package/linux/6.12.122-1/", "SECURITY.md"):
            self.assertIn(part, page)

    def test_bad_rows_stop_it(self):
        for bad in ("", "apt\t3.0.4\n", "apt\t\tapt\t3.0.4\t\t\n"):
            with self.assertRaises(ValueError, msg=bad):
                self.m.parse_query(bad)
        with self.assertRaises(ValueError):
            self.m.boot_packages("no line of this kind")

    def test_only_packages_of_the_iso(self):
        # live-build leaves helpers (seen: libfribidi0) in its folder after the file system was packed; live/filesystem.packages names what is in it
        rows = self.m.parse_query("apt\t3.0.4\tapt\t3.0.4\t\t\nhelper\t1\thelper\t1\t\t\nlibx\t2\tx\t2\t\t\n")
        self.assertEqual([r[0] for r in self.m.only(rows, "apt\t3.0.4\nlibx:amd64\t2\n")], ["apt", "libx"])
        for bad in ("apt\t3.0.4\nother\t1\n", "apt\t3.0.5\n", ""):
            with self.assertRaises(ValueError, msg=bad):
                self.m.only(rows, bad)

    def test_build_writes_it(self):
        build = text("liveusb/build.sh")
        self.assertIn("source_list.py", build)
        self.assertIn("$NAME.packages.txt", build)

    def test_document(self):
        page = text("docs/LIVEUSB_SOURCES.md")
        self.assertIn(self.m.OFFER, page)
        for source in ("linux", "linux-signed-amd64", "grub2", "shim", "syslinux", "sudo", "systemd", "python3.13", "live-build"):
            self.assertRegex(page, rf"(?m)^\| {re.escape(source)} \| \S+ \| .*\| \[link\]\(https://snapshot\.debian\.org/package/{re.escape(source)}/")
        binaries = re.findall(r"(?m)^\| (\S+) \| (\S+) \| (\S+) \| ([^\s\[]+) \|$", page)
        listed = set(re.findall(r"(?m)^\| (\S+) \| (\S+) \| .*\| \[link\]", page))
        self.assertGreater(len(binaries), 150)
        for name, _, source, version in binaries:
            self.assertIn((source, version), listed, name)


class Unmount(unittest.TestCase):
    """The test disks: another program can look at a new disk for a moment, then umount says "target is busy" (seen twice; 5 of 60 tries)."""

    def run_it(self, busy, tries):
        bash = shutil.which("bash")
        if sys.platform == "win32" or not bash:
            self.skipTest("needs a Linux bash")
        with tempfile.TemporaryDirectory() as d:
            fake = Path(d, "sudo")
            fake.write_text(f'#!/bin/bash\necho "$*" >> "{d}/calls"\n[ $(wc -l < "{d}/calls") -gt {busy} ] || {{ echo "target is busy." >&2; exit 32; }}\n', encoding="utf-8")
            fake.chmod(0o755)
            r = subprocess.run([bash, str(ROOT / "liveusb/unmount.sh"), "/x y"], capture_output=True, text=True, timeout=60,
                               env={"PATH": f"{d}:/usr/bin:/bin", "UNMOUNT_TRIES": str(tries), "UNMOUNT_WAIT": "0"})
            return r, Path(d, "calls").read_text(encoding="utf-8").splitlines()

    def test_free_at_once(self):
        r, calls = self.run_it(0, 5)
        self.assertEqual((r.returncode, calls), (0, ["umount /x y"]))

    def test_busy_for_a_moment(self):
        r, calls = self.run_it(3, 5)
        self.assertEqual((r.returncode, len(calls)), (0, 4), r.stderr)

    def test_always_busy_ends_with_the_error(self):
        r, calls = self.run_it(99, 5)
        self.assertEqual((r.returncode, len(calls)), (32, 5))
        self.assertIn("target is busy", r.stderr)

    def test_every_test_disk_uses_it_and_nothing_is_forced(self):
        for name in ("make_test_disk.sh", "make_menu_disks.sh", "qemu_menu_test.py"):
            page = text("liveusb/" + name)
            self.assertNotIn("sudo umount", page, name)
            self.assertIn("unmount.sh", page, name)
        self.assertNotRegex(text("liveusb/unmount.sh"), r"umount\s+-")


if __name__ == "__main__":
    unittest.main()
