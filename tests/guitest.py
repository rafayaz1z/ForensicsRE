"""Helpers for the GUI tests (web/gui.py): a real GUI server on port 0 in a thread, a client with cookies, the CSRF
token taken from the page, and waiting for jobs. Used by test_gui_*.py and lab/demo_run.py gui-N."""
import contextlib
import http.cookiejar
import io
import re
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre import cli  # noqa: E402
from forensicsre.web import gui, gui_jobs  # noqa: E402


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Client:
    """Drives the GUI like a browser: cookies, the CSRF field of the page, the same Origin."""

    def __init__(self, root, case_id=None):
        self.httpd, self.token, self.gui = gui.make_gui_server(root, case_id=case_id, quiet=True)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}/{self.token}/"
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.raw_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect)
        self.csrf = None

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        gui_jobs.uninstall()

    def get(self, rest=""):
        """(status, text) of a GET; errors give their status too."""
        try:
            with self.opener.open(self.base + rest, timeout=60) as r:
                text = r.read().decode("utf-8", "replace")
                m = re.search(r'name="csrf" value="([0-9a-f]{64})"', text)
                if m:
                    self.csrf = m.group(1)
                return r.status, text
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read().decode("utf-8", "replace")

    def get_bytes(self, rest):
        try:
            with self.opener.open(self.base + rest, timeout=60) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, dict(e.headers), e.read()

    def post(self, rest, fields=None, csrf=True, origin=True, follow=False):
        """(status, location or text). The CSRF token comes from the last page read (read the home page first)."""
        if self.csrf is None:
            self.get()
        data = dict(fields or {})
        if csrf is True:
            data["csrf"] = self.csrf
        elif csrf:
            data["csrf"] = csrf
        headers = {"Origin": f"http://127.0.0.1:{self.port}"} if origin is True else ({"Origin": origin} if origin else {})
        req = urllib.request.Request(self.base + rest, data=urllib.parse.urlencode(data, doseq=True).encode(),
                                     headers=headers)
        try:
            with (self.opener if follow else self.raw_opener).open(req, timeout=60) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            with e:
                if e.code == 303:
                    return 303, e.headers.get("Location")
                return e.code, e.read().decode("utf-8", "replace")

    def job(self, rest, fields=None, timeout=1800):
        """POST an action, wait for its job, return (job, job page text)."""
        status, where = self.post(rest, fields)
        if status != 303:
            raise AssertionError(f"POST {rest} gave {status}: {re.sub(r'<[^>]+>', ' ', where or '')[-600:]}")
        job_id = where.rsplit("/", 1)[-1]
        job = self.gui.jobs.get(job_id)
        if not self.gui.jobs.wait(job, timeout):
            raise AssertionError(f"job {job_id} did not finish in {timeout} s")
        return job, self.get(f"jobs/{job_id}")[1]


def run_cli(root, *argv):
    """(exit code, stdout) of run.py's own function, for comparisons with the GUI."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.run_args(["--root", str(root), *argv])
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue() + err.getvalue()


class GuiCase(unittest.TestCase):
    """A fresh project root (with the real add-ons and packs copied) and a GUI on it."""
    COPY = ("addons", "packs", "plugins", "connectors", "workers", "validators")

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp / "root"
        self.root.mkdir()
        for name in self.COPY:
            if (ROOT / name).is_dir():
                shutil.copytree(ROOT / name, self.root / name, ignore=shutil.ignore_patterns("__pycache__"))
        self.c = Client(self.root)
        self.c.get()

    def tearDown(self):
        self.c.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def make_case(self, case_id="GUI-A"):
        job, _ = self.c.job("cases/new", {"case_id": case_id, "examiner": "Tester", "title": "t", "authorized": "on"})
        self.assertEqual(job.status, "done", job.output())
        return case_id

    def add_evidence(self, case_id, path):
        job, _ = self.c.job(f"c/{case_id}/do/evidence_add", {"path": str(path)})
        self.assertEqual(job.status, "done", job.output())
        return job


def raw_request(port, method, target, headers=(), body=b""):
    """Status of one raw request (for paths urllib would clean up)."""
    lines = [f"{method} {target} HTTP/1.1", f"Host: 127.0.0.1:{port}", *[f"{k}: {v}" for k, v in headers]]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
        data = b""
        while True:
            try:
                chunk = s.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            data += chunk
    first = data.split(b"\r\n", 1)[0].decode("latin-1")
    return int(first.split()[1]) if first else 0


def wait_until(fn, timeout=10):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if fn():
            return True
        time.sleep(0.05)
    return False
