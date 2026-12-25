"""va-04 (gap G58): installed packages against the distribution's list. The list here is written by hand in Canonical's form; real ones are compared
with OpenSCAP, and the version order with dpkg, in lab/oracle_installed.py."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from test_service_check import run  # noqa: E402

from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.scan import installed  # noqa: E402

NS = 'xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:oval="o" xmlns:linux-def="l" xmlns:unix-def="u" xmlns:ind-def="i"'
STATUS = """Package: libtool1
Status: install ok installed
Architecture: amd64
Source: tool (1.2)
Version: 1.2-3ubuntu1

Package: other
Status: install ok installed
Version: 2:4.0~rc1-1
Provides: absent (= 8), more
Description: a text
 Version: 9 is not the version

Package: dpkg
Status: install ok installed
Architecture: amd64
Version: 1.23

Package: gone
Status: deinstall ok config-files
Version: 1.0
"""
RELEASE = 'PRETTY_NAME="Ubuntu 26.04.1 LTS"\nVERSION_CODENAME=resolute\n'


def oval(rows, codename="resolute"):
    """rows: [(title, text, criteria, priority)]; tests 1 to 5 are the same for all."""
    defs = "".join(f'<definition class="vulnerability" id="d{i}"><metadata><title>{t}</title><description>{d} Update Instructions: none</description><advisory>'
                   f'<cve priority="{p}" cvss_score="7.5">{t.split()[0]}</cve></advisory></metadata><criteria>{c}</criteria></definition>' for i, (t, d, c, p) in enumerate(rows))
    names = {1: "libtool1", 2: "other", 3: "gone", 4: "absent"}
    return (f'<oval_definitions {NS}><generator><oval:timestamp>2026-12-18T00:00:00</oval:timestamp></generator><definitions><definition class="inventory" id="d">'
            f'<metadata><title>Check that Ubuntu 26.04 LTS ({codename}) is installed.</title></metadata></definition>{defs}</definitions><tests>'
            + "".join(f'<linux-def:dpkginfo_test id="t{n}"><linux-def:object object_ref="o{n}"/><linux-def:state state_ref="s{n}"/></linux-def:dpkginfo_test>' for n in names)
            + '<linux-def:dpkginfo_test id="t5"><linux-def:object object_ref="o1"/></linux-def:dpkginfo_test>'
            '<unix-def:uname_test id="k1"><unix-def:state state_ref="ks1"/></unix-def:uname_test><ind-def:variable_test id="k2"><ind-def:state state_ref="ks2"/></ind-def:variable_test>'
            '<unix-def:uname_test id="k3"><unix-def:state state_ref="ks3"/></unix-def:uname_test></tests><objects>' + "".join(f'<linux-def:dpkginfo_object id="o{n}"><linux-def:name var_ref="v{n}"/></linux-def:dpkginfo_object>' for n in names)
            + "</objects><states>" + "".join(f'<linux-def:dpkginfo_state id="s{n}"><linux-def:evr operation="less than">{v}</linux-def:evr></linux-def:dpkginfo_state>'
                                             for n, v in ((1, "1.2-3ubuntu1.1"), (2, "2:4.0-1"), (3, "2.0"), (4, "9")))
            + r'<unix-def:uname_state id="ks1"><unix-def:os_release operation="pattern match">7\.0\.0\-\d+(\-generic)</unix-def:os_release></unix-def:uname_state>'
            '<unix-def:uname_state id="ks3"><unix-def:machine_class operation="equals">riscv64</unix-def:machine_class></unix-def:uname_state>'
            '<ind-def:variable_state id="ks2"><ind-def:value operation="less than">0:7.0.0-50</ind-def:value></ind-def:variable_state></states><variables>'
            + "".join(f'<constant_variable id="v{n}"><value>{v}</value></constant_variable>' for n, v in names.items()) + "</variables></oval_definitions>")


def one(n):
    return f'<criterion test_ref="t{n}"/>'


RISC = '<criteria operator="OR"><criterion test_ref="k3"/></criteria>'
KERNEL = '<criteria operator="OR"><criteria operator="AND"><criterion test_ref="k1"/><criterion test_ref="k2"/></criteria></criteria>'
ROWS = [("CVE-2026-1 on Ubuntu", "old libtool1", one(1), "high"), ("CVE-2026-2 on Ubuntu", "test version", one(2), "low"), ("CVE-2026-3 on Ubuntu", "not installed", one(3), "low"),
        ("CVE-2026-4 on Ubuntu", "absent", one(4), "low"), ("CVE-2026-5 on Ubuntu", "no repaired version", one(5), "medium"), ("CVE-2026-6 on Ubuntu", "kernel", KERNEL, "high"), ("CVE-2026-7 on Ubuntu", "other processor", RISC, "high")]


class OrderTests(unittest.TestCase):
    def test_order(self):
        row = ["1.0~~", "1.0~~a", "1.0~", "1.0", "1.0-0ubuntu1~", "1.0-0ubuntu1", "1.0-1", "1.0a", "1.0+b", "1.0.1", "1.10", "2", "1:0.1", "2:0"]
        for i, a in enumerate(row):
            for j, b in enumerate(row):
                self.assertEqual(installed.compare(a, b), (i > j) - (i < j), (a, b))
        self.assertEqual(installed.compare("1.0", "0:1.0-0"), 0)


class SystemFileTests(unittest.TestCase):
    @unittest.skipUnless(Path("/proc/sys/kernel/osrelease").is_file(), "needs a running Linux system")
    def test_kernel_release_of_this_system(self):
        self.assertTrue(vulncheck.read_text(Path("/"), "proc/sys/kernel/osrelease").strip())      # "Cannot allocate memory" once

    def test_size_limit(self):
        with tempfile.TemporaryDirectory() as box, mock.patch.object(vulncheck, "MAX_SYSTEM_FILE", 100000):
            (Path(box) / "a").write_bytes(b"x" * 100000)
            (Path(box) / "b").write_bytes(b"x" * 100001)
            self.assertEqual(len(vulncheck.read_text(Path(box), "a")), 100000)
            with self.assertRaisesRegex(ValueError, "larger"):
                vulncheck.read_text(Path(box), "b")


class ListTests(unittest.TestCase):
    def setUp(self):
        self.box = tempfile.TemporaryDirectory()
        self.addCleanup(self.box.cleanup)
        self.list = Path(self.box.name) / "list.xml"
        self.list.write_text(oval(ROWS), encoding="utf-8")

    def ids(self, kernel=""):
        res = installed.check(installed.read_list(self.list), installed.read_status(STATUS), "resolute", kernel)
        return [e["id"][-1] for e in res["open"]], res["unknown"]

    def test_entries(self):
        self.assertEqual(self.ids(), (["1", "2", "5"], 1))
        self.assertEqual(self.ids("7.0.0-48-generic"), (["1", "2", "5", "6"], 0))
        self.assertEqual(self.ids("7.0.0-50-generic"), (["1", "2", "5"], 0))
        self.assertEqual(self.ids("7.0.0-48-other"), (["1", "2", "5"], 0))

    def test_status(self):
        self.assertEqual(installed.read_status(STATUS), {"libtool1": [("1.2-3ubuntu1", "amd64", "tool")], "other": [("2:4.0~rc1-1", "", "other")], "dpkg": [("1.23", "amd64", "dpkg")]})

    def test_provided_names(self):
        self.assertEqual(sorted(installed.read_provided(STATUS)), ["absent", "more"])
        Path(self.list).write_text(oval(ROWS).replace('<linux-def:object object_ref="o1"/></linux-def:dpkginfo_test>', '<linux-def:object object_ref="o4"/></linux-def:dpkginfo_test>'), encoding="utf-8")
        res = installed.check(installed.read_list(self.list), installed.read_status(STATUS), "resolute", "", installed.read_provided(STATUS))
        self.assertIn(("absent (inside other)", "2:4.0~rc1-1", None, "other"), next(e for e in res["open"] if e["id"] == "CVE-2026-5")["packages"])

    def test_wrong_release_and_damaged_list(self):
        listed = installed.read_list(self.list)
        with self.assertRaisesRegex(ValueError, "nothing was compared"):
            installed.check(listed, {}, "noble")
        self.list.write_text(oval(ROWS)[:-40], encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "not complete"):
            installed.read_list(self.list)
        self.list.write_text("<a/>", encoding="utf-8")
        with self.assertRaises(ValueError):
            installed.read_list(self.list)

    def test_command(self):
        system = Path(self.box.name) / "system"
        for name, text in (("var/lib/dpkg/status", STATUS), ("etc/os-release", RELEASE), ("proc/sys/kernel/osrelease", "7.0.0-48-generic\n")):
            (system / name).parent.mkdir(parents=True, exist_ok=True)
            (system / name).write_text(text, encoding="utf-8")
        before = {p: p.read_bytes() for p in system.rglob("*") if p.is_file()}
        case = cases.new_case(Path(self.box.name) / "lab")
        args = ["--root", str(case.root), "vuln", "packages", "--case", case.case_id, "--list", str(self.list)]
        code, text = run([*args, "--system", str(system)])
        found = case.findings.all()
        self.assertEqual(code, 0, text)
        self.assertEqual(run([*args, "--system", str(Path(self.box.name) / "nowhere")])[0], 1)
        self.assertEqual({p: p.read_bytes() for p in system.rglob("*") if p.is_file()}, before)
        titles = [f.title for f in found]
        self.assertEqual(titles[0], "Installed packages of Ubuntu 26.04.1 LTS: 3 source packages have a newer, repaired version")
        self.assertIn("tool: 1 known weakness entry, repaired in a newer package than the installed one", titles)
        self.assertIn("1 entries name installed packages, and the list gives no repaired version", titles)
        self.assertIn("libtool1: installed 1.2-3ubuntu1, repaired in 1.2-3ubuntu1.1", next(f.detail for f in found if f.title.startswith("tool:")))
        self.assertIn("sudo apt upgrade", next(f.detail for f in found if f.title.startswith("tool:")))
        self.list.write_text(oval(ROWS).replace("1.2-3ubuntu1.1", "1.2-3ubuntu1+esm1"), encoding="utf-8")
        run([*args, "--system", str(system)])
        self.assertIn("only with an Ubuntu Pro subscription", next(f.detail for f in reversed(case.findings.all()) if f.title.startswith("tool:")))
        for f in found:
            self.assertNotIn("vulnerable", (f.title + f.detail).lower())


if __name__ == "__main__":
    unittest.main()
