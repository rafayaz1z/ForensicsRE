"""va-06 (gap G58): what the vulnerability commands save reaches the report, each finding with its "not checked" list; also when nothing could be checked."""
import html
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import test_cve_match  # noqa: E402
import test_installed_packages as packages  # noqa: E402
import test_settings_check as settings  # noqa: E402
from test_service_check import run, server  # noqa: E402


class ReportTests(unittest.TestCase):
    def test_commands_named_in_texts_exist(self):
        text = (Path(__file__).resolve().parent.parent / "forensicsre" / "vulncheck.py").read_text(encoding="utf-8")
        for name in set(re.findall(r"run\.py vuln (\w+)", text)):
            self.assertEqual(run(["vuln", name, "--help"])[0], 0, name)

    def setUp(self):
        self.box = tempfile.TemporaryDirectory()
        self.addCleanup(self.box.cleanup)
        self.base = Path(self.box.name)
        self.case = cases.new_case(self.base / "lab")

    def vuln(self, name, *args):
        code, text = run(["--root", str(self.case.root), "vuln", name, "--case", self.case.case_id, *args])
        self.assertEqual(code, 0, text)
        return text

    def system(self, files):
        for name, text in files.items():
            path = self.base / "system" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return str(self.base / "system")

    def test_all_four_commands(self):
        system = self.system({"var/lib/dpkg/status": packages.STATUS, "etc/os-release": packages.RELEASE, "etc/ssh/sshd_config": settings.CONF, "proc/net/tcp": settings.TCP,
                              "etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"})
        listed = self.base / "list.xml"
        listed.write_text(packages.oval(packages.ROWS), encoding="utf-8")
        with server(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n") as port:
            self.vuln("services", "--target", "127.0.0.1", "--ports", str(port), "--timeout", "0.5", "--authorized")
        self.vuln("match", "--data", str(test_cve_match.index(self.base)), "--cpe", "cpe:/a:maker:toold:2.4.1p1")
        self.vuln("packages", "--system", system, "--list", str(listed))
        self.vuln("settings", "--system", system)
        found = self.case.findings.all()
        self.assertGreaterEqual(len(found), 8)
        for share in ([], ["--share"]):
            code, text = run(["--root", str(self.case.root), "report", "--case", self.case.case_id, "--format", "both", *share])
            self.assertEqual(code, 0, text)
            folder = sorted((self.case.root / "cases" / self.case.case_id / "reports").iterdir())[-1]
            page = html.unescape((folder / "report.html").read_text(encoding="utf-8"))
            self.assertGreater((folder / "report.pdf").stat().st_size, 1000)
            for f in found:
                self.assertTrue(f.not_checked, f.title)
                for text in (f.title, *f.not_checked):
                    self.assertIn(text, page)
            if share:
                self.assertNotIn(str(self.base), page)

    def test_nothing_could_be_checked_is_a_finding_too(self):
        text = self.vuln("settings", "--system", self.system({"etc/hostname": "x\n"}))
        found, = self.case.findings.all()                                   # vx-06 broke this once: points about a system of which nothing was read
        self.assertIn(found.id, text)
        self.assertEqual(found.title, "Settings check: 0 points could be compared")
        self.assertTrue(any("the SSH server was not checked" in n for n in found.not_checked))
        self.assertTrue(any("accounts were not checked" in n for n in found.not_checked))


if __name__ == "__main__":
    unittest.main()
