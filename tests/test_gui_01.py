"""GUI step 1 (branch gui-01): the shell (security, CSRF, jobs, layout), Home/Cases and Evidence.

Every action must run the same function as run.py (cli.run_args) and give the same result; every POST needs the same
Origin, the session cookie and the session's CSRF token; paths outside the allowed places are refused."""
import json
import os
import re
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guitest import ROOT, Client, GuiCase, raw_request, run_cli  # noqa: E402

from forensicsre import cli  # noqa: E402
from forensicsre.web import gui, gui_jobs  # noqa: E402

HOSTILE = '<script>alert(1)</script>" onmouseover="x" \u202e'


class ShellTests(GuiCase):
    def test_binds_to_loopback_only(self):
        self.assertEqual(self.c.httpd.server_address[0], "127.0.0.1")
        self.assertGreaterEqual(len(self.c.token), 43)

    def test_wrong_key_unknown_route_and_traversal_give_404(self):
        port, tok = self.c.port, self.c.token
        for target in (f"/{'A' * 43}/", f"/{tok}/nothing", f"/{tok}/c/../x/", f"/{tok}/c/%2e%2e/",
                       f"/{tok}/c/GUI-A/file/work/..%2fcase.json", f"/{tok}/c/GUI-A/file/work/../case.json",
                       f"/{tok}/c/GUI-A/file/other/x.json", f"/{tok}\\c", "/", f"//{tok}/"):
            self.assertEqual(raw_request(port, "GET", target), 404, target)

    def test_wrong_host_gives_421(self):
        import socket
        with socket.create_connection(("127.0.0.1", self.c.port), timeout=10) as s:
            s.sendall(f"GET /{self.c.token}/ HTTP/1.1\r\nHost: evil.example:{self.c.port}\r\nConnection: close\r\n\r\n".encode())
            self.assertIn(b" 421 ", s.recv(200))

    def test_post_needs_origin_cookie_and_csrf(self):
        fields = {"case_id": "GUI-X", "examiner": "a", "authorized": "on"}
        self.assertEqual(self.c.post("cases/new", fields, origin="http://evil.example")[0], 403)
        self.assertEqual(self.c.post("cases/new", fields, origin=None)[0], 403)
        self.assertEqual(self.c.post("cases/new", fields, csrf="0" * 64)[0], 403)
        self.assertEqual(self.c.post("cases/new", fields, csrf=None)[0], 403)
        other = Client(self.root)                  # another session's token is not accepted
        try:
            other.get()
            self.assertEqual(self.c.post("cases/new", fields, csrf=other.csrf)[0], 403)
        finally:
            other.close()
        self.c.jar.clear()                         # no session cookie
        self.assertEqual(self.c.post("cases/new", fields)[0], 403)
        self.assertFalse((self.root / "cases" / "GUI-X").exists())

    def test_get_never_changes_anything(self):
        self.assertEqual(raw_request(self.c.port, "GET", f"/{self.c.token}/cases/new"), 404)
        self.assertEqual(raw_request(self.c.port, "PUT", f"/{self.c.token}/"), 405)

    def test_security_headers_and_cookie_flags(self):
        status, headers, body = self.c.get_bytes("")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertEqual(headers["Cache-Control"], "no-store")
        c = Client(self.root)
        try:
            _, h, _ = c.get_bytes("")
            self.assertIn("HttpOnly", h["Set-Cookie"])
            self.assertIn("SameSite=Strict", h["Set-Cookie"])
        finally:
            c.close()

    def test_no_script_on_any_page_and_honesty_shown(self):
        self.make_case()
        for rest in ("", "board", "jobs", "c/GUI-A/", "c/GUI-A/evidence", "c/GUI-A/custody"):
            status, text = self.c.get(rest)
            self.assertEqual(status, 200, rest)
            self.assertNotIn("<script", text.lower(), rest)
            self.assertIn("Honesty rules", text, rest)
            self.assertIn("Limits of this page", text, rest)
            self.assertIn('href="#main"', text, rest)             # keyboard: skip link

    def test_theme_switch(self):
        self.assertIn('<body class="auto">', self.c.get()[1])
        self.assertEqual(self.c.post("theme", {"theme": "dark"})[0], 303)
        self.assertIn('<body class="dark">', self.c.get()[1])
        self.c.post("theme", {"theme": "<x>"})
        self.assertIn('<body class="auto">', self.c.get()[1])

    def test_home_lists_what_is_not_in_the_gui(self):
        text = self.c.get()[1]
        self.assertIn("Not in the GUI (command line only)", text)
        self.assertIn("AI wording and AI chat", text)


class CaseTests(GuiCase):
    def test_create_case_same_as_run_py(self):
        job, page = self.c.job("cases/new", {"case_id": "GUI-A", "examiner": "Tester", "title": HOSTILE,
                                             "authorized": "on"})
        self.assertEqual(job.status, "done")
        self.assertEqual(job.argv[:3], ["init", "--case-id", "GUI-A"])
        self.assertIn("py -3.14 run.py init --case-id GUI-A --examiner=Tester", page)
        meta = json.loads((self.root / "cases" / "GUI-A" / "case.json").read_text(encoding="utf-8"))
        self.assertTrue(meta["authorization"]["confirmed"])
        code, out = run_cli(self.root, "init", "--case-id", "CLI-A", "--examiner", "Tester", "--title", HOSTILE, "--authorized")
        self.assertEqual(code, 0)
        cli_meta = json.loads((self.root / "cases" / "CLI-A" / "case.json").read_text(encoding="utf-8"))
        self.assertEqual({k: v for k, v in meta.items() if k not in ("case_id", "created", "authorization")},
                         {k: v for k, v in cli_meta.items() if k not in ("case_id", "created", "authorization")})
        home = self.c.get()[1]
        self.assertNotIn("<script>alert", home)                # the hostile title is escaped
        self.assertIn("&lt;script&gt;", home)

    def test_create_needs_the_authorization_tick(self):
        status, text = self.c.post("cases/new", {"case_id": "GUI-B", "examiner": "x"})
        self.assertEqual(status, 400)
        self.assertIn("Authorization first", text)
        self.assertFalse((self.root / "cases" / "GUI-B").exists())

    def test_bad_case_ids_refused(self):
        for bad in ("../x", "a", "a/b", "x" * 80, ""):
            self.assertEqual(self.c.post("cases/new", {"case_id": bad, "examiner": "x", "authorized": "on"})[0], 400)
        self.assertFalse((self.root / "cases").exists() and any((self.root / "cases").iterdir()))

    def test_used_name_refused(self):
        self.make_case()
        self.assertEqual(self.c.post("cases/new", {"case_id": "GUI-A", "examiner": "x", "authorized": "on"})[0], 400)

    def test_unknown_case_is_404(self):
        self.assertEqual(self.c.get("c/NOPE-1/")[0], 404)
        self.assertEqual(self.c.post("c/NOPE-1/do/custody_verify")[0], 404)

    def test_custody_verify_same_as_run_py(self):
        self.make_case()
        job, page = self.c.job("c/GUI-A/do/custody_verify")
        code, out = run_cli(self.root, "custody", "verify", "--case", "GUI-A")
        self.assertEqual(job.exit_code, code)
        self.assertEqual(job.output(), out)
        self.assertIn("OK: chain intact", page)


class EvidenceTests(GuiCase):
    def test_add_and_verify_same_as_run_py(self):
        self.make_case()
        f = self.tmp / "ev.bin"
        f.write_bytes(b"evidence bytes")
        job = self.add_evidence("GUI-A", f)
        self.assertEqual(job.argv[:3], ["evidence", "add", str(f)])
        page = self.c.get("c/GUI-A/evidence")[1]
        import hashlib
        self.assertIn(hashlib.sha256(b"evidence bytes").hexdigest(), page)
        job, _ = self.c.job("c/GUI-A/do/evidence_verify")
        code, out = run_cli(self.root, "evidence", "verify", "--case", "GUI-A")
        self.assertEqual((job.exit_code, job.output()), (code, out))
        self.assertEqual(f.read_bytes(), b"evidence bytes")          # never changed

    def test_paths_refused(self):
        self.make_case()
        self.make_case("GUI-B")
        other = self.root / "cases" / "GUI-B" / "case.json"
        for bad in ("run.py", str(self.tmp), str(self.tmp / "missing.bin"), "", "C:" if os.name == "nt" else "/",
                    str(other), "\\\\.\\PhysicalDrive0", "/dev/sda", "x\x01y", "a" * 2000):
            status, text = self.c.post("c/GUI-A/do/evidence_add", {"path": bad})
            self.assertEqual(status, 400, bad)
        self.assertEqual(json.loads((self.root / "cases" / "GUI-A" / "evidence.json").read_text(encoding="utf-8")
                                    if (self.root / "cases" / "GUI-A" / "evidence.json").exists() else "[]"), [])

    def test_link_refused(self):
        self.make_case()
        target = self.tmp / "real.bin"
        target.write_bytes(b"x")
        link = self.tmp / "link.bin"
        try:
            link.symlink_to(target)
        except OSError:
            self.skipTest("this account may not make links")
        self.assertEqual(self.c.post("c/GUI-A/do/evidence_add", {"path": str(link)})[0], 400)

    def test_work_file_names_checked(self):
        self.make_case()
        work = self.root / "cases" / "GUI-A" / "work" / "E001-disk-001-files"
        work.mkdir(parents=True)
        (work / "V1-0001.bin").write_bytes(b"photo")
        for bad in ("../case.json", "E001-disk-001-files/../../case.json", "/etc/passwd", "a/b/c", "..", "x\\y"):
            self.assertEqual(self.c.post("c/GUI-A/do/evidence_add", {"work": bad})[0], 400, bad)
        job, _ = self.c.job("c/GUI-A/do/evidence_add", {"work": "E001-disk-001-files/V1-0001.bin"})
        self.assertEqual(job.status, "done", job.output())

    def test_download_only_case_files(self):
        self.make_case()
        (self.root / "cases" / "GUI-A" / "work").mkdir(exist_ok=True)
        (self.root / "cases" / "GUI-A" / "work" / "a.json").write_text("{}", encoding="utf-8")
        status, headers, body = self.c.get_bytes("c/GUI-A/file/work/a.json")
        self.assertEqual((status, body), (200, b"{}"))
        self.assertIn("attachment", headers["Content-Disposition"])
        self.assertIn("sandbox", headers["Content-Security-Policy"])
        self.assertEqual(self.c.get_bytes("c/GUI-A/file/work/case.json")[0], 404)
        self.assertEqual(self.c.get_bytes("c/GUI-A/file/work/missing.json")[0], 404)


class JobTests(GuiCase):
    def test_one_job_at_a_time_and_cancel(self):
        self.make_case()
        gate = threading.Event()

        def slow(argv, password_text=None):
            from forensicsre.core.terminal import say
            for i in range(400):
                say(f"line {i}")
                if gate.wait(0.02):
                    break
            return 0

        with mock.patch.object(cli, "run_args", slow):
            status, where = self.c.post("c/GUI-A/do/custody_verify")
            self.assertEqual(status, 303)
            jid = where.rsplit("/", 1)[-1]
            status, text = self.c.post("c/GUI-A/do/custody_verify")
            self.assertEqual(status, 400)
            self.assertIn("still running", text)
            page = self.c.get(f"jobs/{jid}")[1]
            self.assertIn('http-equiv="refresh"', page)
            self.assertEqual(self.c.post(f"jobs/{jid}/cancel")[0], 303)
            job = self.c.gui.jobs.get(jid)
            self.assertTrue(self.c.gui.jobs.wait(job, 10))
            self.assertEqual(job.status, "cancelled")
            gate.set()

    def test_output_of_other_threads_is_not_taken(self):
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            gui_jobs.install()
            try:
                sys.stdout.write("outside\n")
            finally:
                gui_jobs.uninstall()
        self.assertIn("outside", buf.getvalue())

    def test_missing_work_file_refused_with_its_message(self):
        self.make_case()
        st, text = self.c.post("c/GUI-A/do/evidence_add", {"work": "x.bin"})
        self.assertEqual(st, 400)
        self.assertIn("No such file", text)


class CliTests(unittest.TestCase):
    def test_serve_needs_case_or_gui(self):
        self.assertEqual(run_cli(ROOT, "serve")[0], 2)

    def test_serve_gui_option_exists_and_no_host_option(self):
        args = cli.build_parser().parse_args(["serve", "--gui"])
        self.assertTrue(args.gui)
        self.assertIsNone(args.case)
        with self.assertRaises(SystemExit):
            import contextlib, io
            with contextlib.redirect_stderr(io.StringIO()):
                cli.build_parser().parse_args(["serve", "--gui", "--host", "0.0.0.0"])

    def test_scope_lock_helpers(self):
        scope = gui.parse_scope("192.168.20.128, 10.0.0.0/24")
        self.assertTrue(gui.in_scope(scope, "192.168.20.128"))
        self.assertTrue(gui.in_scope(scope, "10.0.0.0/28"))
        self.assertFalse(gui.in_scope(scope, "192.168.20.129"))
        self.assertFalse(gui.in_scope(scope, "10.0.0.0/16"))
        self.assertFalse(gui.in_scope(scope, "example.com"))
        for bad in ("", "x", ",".join(["10.0.0.1"] * 17)):
            with self.assertRaises(gui.Refused):
                gui.parse_scope(bad)


if __name__ == "__main__":
    unittest.main()
