"""va-18 (gap G58): the check with a login. No connection is made here: a fake answer like the one of the two fixed scripts."""
import io
import json
import re
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre import hostlogin  # noqa: E402
from forensicsre.engines.scan import morepackages, remote, settings, snapparts  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
THERE = {"name": "lab", "address": "127.0.0.1", "port": 22, "program": "ssh", "version": "test"}
FILES = {"etc/os-release": "PRETTY_NAME=\"Test 1\"\nID=ubuntu\n", "etc/passwd": "root:x:0:0::/root:/bin/sh\n", "etc/group": "root:x:0:\n", "etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nMaxAuthTries 3\n",
         "var/lib/dpkg/status": "Package: nginx\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.2-3\n\n", "snap/core/current/meta/snap.yaml": "version: '9'\n",
         "usr/lib/python3/dist-packages/demo-1.0.dist-info/METADATA": "Name: demo\nVersion: 1.0\n\n"}


def archive(files, extra=()):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as box:
        for name, text in files.items():
            item = tarfile.TarInfo(name)
            item.size = len(text)
            box.addfile(item, io.BytesIO(text.encode()))
        for item in extra:
            box.addfile(item)
    return out.getvalue()


def read_answer(**more):
    rows = {"file /proc/sys/kernel/osrelease": "7.0-test\n", "rights": "8180 0 0 /etc/ssh/ssh_host_rsa_key\n81a4 0 0 /etc/passwd\n81b6 5 0 /etc/group\n", "links": "77 /snap/core/current\n",
            "denied": "/etc/shadow\n/etc/ssh/sshd_config.d/50-x.conf\n", "shadow": "", "run reboot": "yes\nlinux-base\n", **more, "end": ""}
    return "".join(f"{remote.MARK} {k}\n{v}" for k, v in rows.items()).encode()


def fake(tar, text):
    def call(there, script, root, out, seconds=0):
        out.write_bytes(tar if "tar --null" in script else text)
        return ""
    return call


class Scripts(unittest.TestCase):
    def test_nothing_in_them_writes(self):
        for script in (remote.copy_script(), remote.text_script(True)):
            self.assertIsNone(re.search(r">(?!/dev/null)|\b(?:rm|mv|cp|tee|dd|touch|chmod|chown|mkdir|kill|apt|dpkg|sysctl|service|curl|wget)\b", re.sub(r"/[\w./*-]+|-delete|--type=service,socket,timer|run services", "", script)), script)
            self.assertNotIn("-delete", script)
            self.assertNotIn("-exec", script)

    def test_password_hashes_stay_there(self):
        self.assertNotIn("/etc/shadow", remote.COPY)
        self.assertIn('($2 == "" ? "" : $2 ~ /^[!*]/ ? "!" : "x")', remote.text_script(True))

    def test_only_private_targets(self):
        def run(host, **more):
            lines = {"hostname": host, "port": "22", **more}
            return lambda *a, **k: SimpleNamespace(stdout="\n".join(f"{k} {v}" for k, v in lines.items()).encode(), stderr=b"")
        self.assertEqual(remote.target("lab", run("192.168.10.137"))["address"], "192.168.10.137")
        for name, answer in (("lab", run("8.8.8.8")), ("lab", run("example.com")), ("lab", run("10.0.0.1", proxyjump="other")), ("lab", run("10.0.0.1", proxycommand="nc x")), ("-oProxyCommand=x", run("10.0.0.1")), ("a b", run("10.0.0.1"))):
            with self.assertRaises(ValueError):
                remote.target(name, answer)


class Copies(unittest.TestCase):
    def unpack(self, tar, text):
        box = tempfile.TemporaryDirectory()
        self.addCleanup(box.cleanup)
        path = Path(box.name) / "a.tar"
        path.write_bytes(tar)
        return Path(box.name), remote.unpack(path, remote.sections(text.decode()), Path(box.name) / "system")

    def test_reads_like_a_copied_disk(self):
        base, got = self.unpack(archive(FILES), read_answer())
        system = base / "system"
        self.assertEqual([(s["name"], s["version"], s["revision"], s["from"]) for s in snapparts.read(system)[0]], [("core", "9", "77", "mounted snap")])
        self.assertEqual([p["name"] for p in morepackages.python(system)[0]], ["demo"])
        rows = {r["wanted"].split(":")[0]: r["state"] for r in settings.check_files(system, got["lstat"])[0]}
        self.assertEqual(rows, {"/etc/ssh/ssh_host_rsa_key": "as recommended", "/etc/passwd": "as recommended", "/etc/group": "differs"})

    def test_unreadable_is_not_missing(self):
        base, _ = self.unpack(archive(FILES), read_answer())
        self.assertTrue(any("50-x.conf may not be read" in n for n in settings.sshd(base / "system")["notes"]))
        self.assertTrue(any("/etc/shadow may not be read" in n for n in settings.check_accounts(base / "system")[1]))

    def test_names_cannot_leave_the_folder(self):
        link = tarfile.TarInfo("etc/link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        base, got = self.unpack(archive({"../../evil.txt": "x", "etc/a:b": "x", "/etc/ok": "x"}, [link]), read_answer(links="../../x /snap/core/current\n"))
        self.assertEqual([p.name for p in base.parent.glob("evil.txt")] + [p.name for p in base.glob("evil.txt")], [])
        self.assertTrue((base / "system/etc/ok").is_file())
        self.assertEqual(len([n for n in got["notes"] if "left out" in n]), 3)

    def test_cut_archive(self):
        _, got = self.unpack(archive(FILES)[:1500], read_answer())
        self.assertTrue(any("ended early" in n for n in got["notes"]), got["notes"])


class InACase(unittest.TestCase):
    def test_login(self):
        with tempfile.TemporaryDirectory() as box:
            case = cases.new_case(Path(box), "LOGIN")
            said = []
            r = hostlogin.login(case, ROOT, "lab", there=THERE, call=fake(archive(FILES), read_answer()), tell=said.append)
            self.assertIn("uses the SSH program of this computer (ssh, test)", said[0])          # the documented exception to "own code only" is said every time
            got = {f.title: f for f in case.findings.all()}
            self.assertIn("linux-base", got["Repaired packages wait for a restart"].detail)
            self.assertIn("check with a login", got["Repaired packages wait for a restart"].detail)
            first = next(f for t, f in got.items() if t.startswith("Check with a login on 127.0.0.1"))
            for must in ("uses the SSH program of this computer (ssh, test)", "/etc/shadow", "sshd -T", "no list was given"):
                self.assertIn(must, first.detail)
            self.assertEqual(json.loads(Path(r["report_path"]).read_text(encoding="utf-8"))["packages"], 1)
            self.assertEqual([e["action"] for e in case.custody.entries()][2:4], ["login_check_started", "login_check_copied"])

    def test_half_an_answer_is_refused(self):
        with tempfile.TemporaryDirectory() as box, self.assertRaises(remote.NoLogin):
            hostlogin.login(cases.new_case(Path(box), "LOGIN"), ROOT, "lab", there=THERE, call=fake(archive(FILES), read_answer()[:-30]))


if __name__ == "__main__":
    unittest.main()
