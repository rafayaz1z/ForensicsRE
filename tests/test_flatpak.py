"""vx-14: flatpak apps and runtimes from their deploy files. The deploy files in tests/data/vx14 were written by flatpak 1.16.6 itself
when it installed apps of our own repository (lab/flatpak_make.sh); `flatpak list` showed the same values (docs/oracle/flatpak-vx14-2026-12-22.txt)."""
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.scan import cvedata, flatpaks  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(__file__).resolve().parent / "data" / "vx14"
CONFIG = '[core]\nrepo_version=1\nmode=bare-user-only\n\n[remote "test"]\ngpg-verify=false\nurl=file:///tmp/vx14/w5/repo\n'


def deployment(top: Path, kind: str, ident: str, branch: str, fixture: str, commit: str, link=True):
    folder = top / kind / ident / "x86_64" / branch
    place = folder / commit
    place.mkdir(parents=True)
    shutil.copy(DATA / fixture, place / "deploy")
    (place / "metadata").write_text(f"[Application]\nname={ident}\n", encoding="utf-8")
    if link:
        (folder / "active").write_text(commit + "\n", encoding="utf-8")       # a copy that turned the link into a text file
    return place


class DeployTests(unittest.TestCase):
    def test_deploy_files_written_by_flatpak(self):
        got = flatpaks.deploy((DATA / "hello-stable.deploy").read_bytes())
        self.assertEqual(got["origin"], "test")
        self.assertTrue(got["commit"].startswith("01ee0ad9575e"))
        self.assertEqual(got["subpaths"], [])
        self.assertEqual({k: got["metadata"][k] for k in ("appdata-name", "appdata-version", "appdata-license", "runtime")},
                         {"appdata-name": "Hello Test", "appdata-version": "1.2.3", "appdata-license": "MIT", "runtime": "org.test.Platform/x86_64/stable"})
        self.assertEqual(got["metadata"]["deploy-version"], 4)
        old = flatpaks.deploy((DATA / "old-eol.deploy").read_bytes())["metadata"]
        self.assertEqual(old["eol"], "no longer kept up; use org.test.Hello")
        self.assertEqual(flatpaks.deploy((DATA / "viewer.deploy").read_bytes())["metadata"]["appdata-license"], "GPL-3.0-or-later")
        plain = flatpaks.deploy((DATA / "plain.deploy").read_bytes())["metadata"]
        self.assertNotIn("appdata-version", plain)
        runtime = flatpaks.deploy((DATA / "platform.deploy").read_bytes())
        self.assertTrue(runtime["commit"].startswith("ba0c8b35aa00"))

    def test_damaged_deploy_files_fail_safely(self):
        data = (DATA / "hello-stable.deploy").read_bytes()
        for broken in (b"", data[:40], data[:-3], data[:-1] + b"\xff", bytes(len(data)), b"\xff" * 300, data[:100] + data[120:]):
            try:
                flatpaks.deploy(broken)
            except flatpaks.Bad:
                pass


class ReadTests(unittest.TestCase):
    def test_system_and_user_installations(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            system = base / "var/lib/flatpak"
            user = base / "home/ann/.local/share/flatpak"
            deployment(system, "app", "com.example.Viewer", "stable", "viewer.deploy", "c" * 64)
            deployment(system, "runtime", "org.test.Platform", "stable", "platform.deploy", "b" * 64)
            deployment(user, "app", "org.test.Hello", "stable", "hello-stable.deploy", "1" * 64)
            deployment(user, "app", "org.test.Old", "stable", "old-eol.deploy", "2" * 64, link=False)     # no link: the only deployment
            two = deployment(user, "app", "org.test.Plain", "stable", "plain.deploy", "3" * 64, link=False)
            (two.parent / ("4" * 64)).mkdir()
            shutil.copy(DATA / "plain.deploy", two.parent / ("4" * 64) / "deploy")    # two deployments and no link: not guessed
            (user / "repo").mkdir()
            (user / "repo/config").write_text(CONFIG, encoding="utf-8")
            if os.name == "posix":
                os.symlink("x86_64/stable", user / "app/org.test.Hello/current")
            rows, notes = flatpaks.read(base)
        got = sorted((r["installation"], r["kind"], r["id"], r["version"], r["eol"][:8]) for r in rows)
        self.assertEqual(got, [("system", "app", "com.example.Viewer", "3.4.5", ""), ("system", "runtime", "org.test.Platform", "", ""),
                               ("user ann", "app", "org.test.Hello", "1.2.3", ""), ("user ann", "app", "org.test.Old", "0.1", "no longe")])
        self.assertEqual(next(r["url"] for r in rows if r["id"] == "org.test.Hello"), "file:///tmp/vx14/w5/repo")
        self.assertTrue(any("org.test.Plain" in n and "no active deployment" in n for n in notes))

    def test_findings_in_more_packages(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "sys"
            deployment(base / "var/lib/flatpak", "app", "org.test.Old", "stable", "old-eol.deploy", "2" * 64)
            deployment(base / "var/lib/flatpak", "app", "org.test.Hello", "stable", "hello-stable.deploy", "1" * 64)
            (base / "etc").mkdir()
            (base / "etc/os-release").write_text("ID=ubuntu\n", encoding="utf-8")
            with zipfile.ZipFile(Path(tmp) / "osv.zip", "w") as z:
                z.writestr("GHSA-1.json", json.dumps({"id": "GHSA-1", "summary": "x", "affected": [{"package": {"ecosystem": "PyPI", "name": "nothere"},
                                                                                                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9"}]}]}]}))
            cvedata.build([], Path(tmp) / "index", osv=Path(tmp) / "osv.zip")
            case = cases.new_case(Path(tmp) / "case", "FLAT")
            res = vulncheck.check_more_packages(case, ROOT, str(base), str(Path(tmp) / "index"))
            found = {f.title: f for f in case.findings.all()}
        self.assertIn("Flatpak: 2 apps and 0 runtimes installed", found)
        self.assertIn("org.test.Hello (Hello Test) 1.2.3", found["Flatpak: 2 apps and 0 runtimes installed"].detail)
        old = found["Flatpak: 1 installed apps or runtimes are marked end of life by their maker"]
        self.assertEqual(old.severity, "low")
        self.assertIn("use org.test.Hello", old.detail)
        self.assertNotIn("No Debian, Python, snap or RPM packages were found under this folder.", res["lines"])


if __name__ == "__main__":
    unittest.main()
