"""GUI step 4 (branch gui-04): Vulnerability Assessment. Scope lock and authorization before anything is contacted;
results the same as run.py vuln; CVE ids worded as possible matches."""
import json
import socket
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guitest import GuiCase, run_cli  # noqa: E402
from test_other_scans import NESSUS  # noqa: E402


class Greeter:
    """A local TCP service that says an FTP-like hello (our own test service on 127.0.0.1)."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.hits = 0
        self.stop = False
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.hits += 1
            try:
                c.sendall(b"220 (vsFTPd 2.3.4)\r\n")
                c.settimeout(1)
                try:
                    c.recv(100)
                except OSError:
                    pass
            finally:
                c.close()

    def close(self):
        self.stop = True
        self.sock.close()


class ScopeTests(GuiCase):
    def setUp(self):
        super().setUp()
        self.make_case("GUI-V")
        self.g = Greeter()

    def tearDown(self):
        self.g.close()
        super().tearDown()

    def test_no_scope_outside_scope_and_no_tick_are_refused_before_anything_starts(self):
        form = {"target": "127.0.0.1", "ports": str(self.g.port), "authorized": "on"}
        status, text = self.c.post("c/GUI-V/do/vuln_services", form)
        self.assertEqual(status, 400)
        self.assertIn("Set the scope", text)
        self.assertEqual(self.c.post("c/GUI-V/do/vuln_scope", {"scope": "10.0.0.0/24"})[0], 303)
        status, text = self.c.post("c/GUI-V/do/vuln_services", form)
        self.assertEqual(status, 400)
        self.assertIn("outside the scope", text)
        self.c.post("c/GUI-V/do/vuln_scope", {"scope": "127.0.0.1"})
        status, text = self.c.post("c/GUI-V/do/vuln_services", {k: v for k, v in form.items() if k != "authorized"})
        self.assertEqual(status, 400)
        self.assertIn("Authorization first", text)
        for bad in ({"target": "127.0.0.1;rm"}, {"target": "127.0.0.1", "ports": "1;2"}, {"target": "a b c d e f g"}):
            self.assertEqual(self.c.post("c/GUI-V/do/vuln_services", {**form, **bad})[0], 400, bad)
        self.assertEqual(self.c.post("c/GUI-V/do/vuln_run", {"target": "127.0.0.0/8", "authorized": "on"})[0], 400)
        self.assertEqual(self.g.hits, 0)                          # nothing was contacted
        self.assertEqual(list(self.c.gui.jobs.items.values())[1:], [])

    def test_scope_is_per_case_and_per_session(self):
        self.c.post("c/GUI-V/do/vuln_scope", {"scope": "127.0.0.1"})
        self.make_case("GUI-W")
        self.assertIn("No scope set", self.c.get("c/GUI-W/vuln")[1])
        self.assertIn("127.0.0.1", self.c.get("c/GUI-V/vuln")[1])
        self.assertEqual(self.c.post("c/GUI-V/do/vuln_scope", {"scope": "not-an-address"})[0], 400)

    def test_services_same_as_run_py(self):
        self.c.post("c/GUI-V/do/vuln_scope", {"scope": "127.0.0.1"})
        job, page = self.c.job("c/GUI-V/do/vuln_services", {"target": "127.0.0.1", "ports": str(self.g.port),
                                                             "authorized": "on"})
        self.assertEqual(job.status, "done", job.output())
        self.assertGreater(self.g.hits, 0)
        self.assertIn(f"run.py vuln services --case GUI-V --target 127.0.0.1 --ports {self.g.port} --authorized", page)
        run_cli(self.root, "init", "--case-id", "CLI-V", "--examiner", "Tester", "--authorized")
        code, out = run_cli(self.root, "vuln", "services", "--case", "CLI-V", "--target", "127.0.0.1", "--ports",
                            str(self.g.port), "--authorized")
        self.assertEqual(code, 0, out)

        def rows(cid):
            return [(d["severity"], d["title"]) for d in map(json.loads, (self.root / "cases" / cid / "findings.jsonl")
                                                             .read_text(encoding="utf-8").splitlines())]
        self.assertEqual(rows("GUI-V"), rows("CLI-V"))
        page = self.c.get("c/GUI-V/vuln")[1]
        self.assertIn("vuln-services-001.json", page)
        self.assertIn("possible matches based on the version", page)

    def test_import_and_compare_same_as_run_py(self):
        rep = self.tmp / "a.nessus"
        rep.write_bytes(NESSUS)
        self.add_evidence("GUI-V", rep)
        job, _ = self.c.job("c/GUI-V/do/vuln_import", {"evidence": "E001"})
        self.assertEqual(job.status, "done", job.output())
        (self.root / "cases" / "GUI-V" / "work" / "vuln-login-001.json").write_text(
            json.dumps({"checks": [{"id": "x", "state": "seen", "cve": ["CVE-2026-0002", "CVE-2026-0007"]}]}), encoding="utf-8")
        self.assertEqual(self.c.post("c/GUI-V/do/vuln_compare", {"evidence": "E001", "ours": "../case.json", "host": "web"})[0], 400)
        job, page = self.c.job("c/GUI-V/do/vuln_compare", {"evidence": "E001", "ours": "vuln-login-001.json", "host": "web"})
        self.assertEqual(job.status, "done", job.output())
        self.assertIn("Same: 1. Only ours: 1. Only Nessus: 1.", page)
        page = self.c.get("c/GUI-V/vuln")[1]
        self.assertIn("CVE-2026-0002", page)
        self.assertIn("By CVE id (possible, based on the version", page)

    def test_snmp_takes_variable_names_only_and_paths_are_checked(self):
        self.c.post("c/GUI-V/do/vuln_scope", {"scope": "127.0.0.1"})
        base = {"target": "127.0.0.1", "user": "u", "authorized": "on"}
        self.assertEqual(self.c.post("c/GUI-V/do/vuln_snmp", {**base, "password_env": "my secret!"})[0], 400)
        self.assertEqual(self.c.post("c/GUI-V/do/vuln_snmp", {**base, "privacy": "ROT13"})[0], 400)
        self.assertEqual(self.c.post("c/GUI-V/do/vuln_match", {"data": "relative.sqlite", "cpe": "cpe:/a:x:y:1"})[0], 400)
        self.assertEqual(self.c.post("c/GUI-V/do/vuln_packages", {"system": "relative/folder"})[0], 400)
        self.assertEqual(self.c.post("c/GUI-V/do/vuln_web", {"target": "127.0.0.1", "start": "no-slash", "authorized": "on"})[0], 400)


if __name__ == "__main__":
    unittest.main()
