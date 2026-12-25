"""vx-09 (gap G58): a walk through a web site with GET only, signs in its pages and harmless markers. A test site of our own on 127.0.0.1."""
import contextlib
import http.server
import io
import random
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import cases  # noqa: E402

from forensicsre import cli, vulncheck  # noqa: E402
from forensicsre.engines.scan import webcrawl  # noqa: E402

FIRST = """<html><head><title>Shop</title><script src="/js/jquery-1.3.2.min.js"></script><script src="http://cdn.example.com/x.js"></script></head><body>
<!-- TODO: the admin password is still the old one -->
<a href="/item.php?id=1">one</a> <a href="/item.php?id=2">two</a> <a href="/logout.php">log out</a> <a href="/delete.php?id=1">delete</a> <a href="http://other.example/">other</a>
<a href="/list/">files</a> <a href="/img/logo.png">logo</a> <a href="/go.php?url=/item.php">go</a> <a href="/broken.php">broken</a>
Database at 10.1.2.3.
<form method="post" action="/login.php"><input name="user"><input type="password" name="pass"></form>
<form method="get" action="/search.php"><input name="q" value="shoes"></form>
<form method="get" action="/account.php"><input name="user"><input type="password" name="pw"></form> <a href="/show.php?page=home">show</a>
<form method="post" enctype="multipart/form-data" action="/send.php"><input type="hidden" name="csrf_token" value="abc"><input type="file" name="f"></form>
</body></html>"""


def site():
    asked = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version, sys_version = "Apache/2.2.8 (Ubuntu) PHP/5.2.4", ""

        def answer(self, status, body, extra=()):
            raw = body.encode()
            self.send_response(status)
            for k, v in extra:
                self.send_header(k, v)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            asked.append((self.command, self.path))
            parts, values = urlsplit(self.path), parse_qs(urlsplit(self.path).query)
            if parts.path == "/":
                return self.answer(200, FIRST, [("Set-Cookie", "PHPSESSID=abc; path=/")])
            if parts.path == "/item.php":
                given = values.get("id", [""])[0]
                return self.answer(200, "You have an error in your SQL syntax near '" + given if "'" in given else f"Item {given}")
            if parts.path == "/search.php":
                return self.answer(200, "Results for " + values.get("q", [""])[0])
            if parts.path == "/go.php":
                return self.answer(302, "", [("Location", values.get("url", ["/"])[0])])
            if parts.path == "/broken.php":
                return self.answer(200, "<b>Warning</b>:  mysql_fetch_array(): supplied argument is not a valid MySQL result in <b>/var/www/broken.php</b> on line <b>7</b>")
            if parts.path == "/show.php":
                given = values.get("page", [""])[0]
                return self.answer(200, "home" if given == "home" else f"<b>Warning</b>:  include({given}) [<a href='function.include'>function.include</a>]: failed to open stream: No such file in <b>/var/www/show.php</b> on line <b>3</b>")
            if parts.path == "/list/":
                return self.answer(200, "<title>Index of /list</title><h1>Index of /list</h1>")
            if parts.path == "/robots.txt":
                return self.answer(200, "User-agent: *\nDisallow: /hidden/\n")
            if parts.path == "/hidden/":
                return self.answer(200, "hidden page")
            if parts.path == "/phpinfo.php":
                return self.answer(200, "<title>phpinfo()</title><h1>PHP Version 5.2.4</h1>")
            return self.answer(404, "not here")

        def do_TRACE(self):
            asked.append((self.command, self.path))
            self.answer(200, f"TRACE {self.path} HTTP/1.1\r\nHost: x")

        def do_POST(self):
            asked.append((self.command, self.path))
            self.answer(200, "posted")

        do_OPTIONS = do_GET

        def log_message(self, *a):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, asked


class Crawl(unittest.TestCase):
    def run_check(self, probe, **more):
        server, asked = site()
        try:
            with tempfile.TemporaryDirectory() as box:
                case = cases.new_case(Path(box), "WEBWALK")
                result = vulncheck.check_web(case, ROOT, "127.0.0.1", server.server_port, probe=probe, per_second=50, **more)
                found = case.findings.all()
                return result, found, asked
        finally:
            server.shutdown()
            server.server_close()

    def test_walk_and_signs(self):
        result, found, asked = self.run_check(False)
        titles = "\n".join(f.title for f in found)
        paths = [p for _, p in asked]
        self.assertNotIn("POST", {m for m, _ in asked})                       # no form is ever sent
        self.assertNotIn("/logout.php", paths)                                 # doors that may change something stay closed
        self.assertFalse(any(p.startswith("/delete.php") for p in paths))
        self.assertFalse(any("fre" in p and "'" in p for p in paths))          # no marker without --probe
        self.assertIn("/hidden/", paths)                                       # robots.txt is read and followed
        for words in ("error messages of the program", "lists of files are shown", "password fields on pages without encryption", "without a visible token", "forms that take files",
                      "remarks in the source", "addresses of an inner network", "cookies without protecting flags", "programs from other sites", "well-known places answer", "what the site says about itself"):
            self.assertIn(words, titles)
        for f in found:
            self.assertIn("sign, not confirmed", f.title)
            self.assertTrue(f.not_checked)
        about = next(f for f in found if "says about itself" in f.title).detail
        self.assertIn("jQuery 1.3.2", about)
        self.assertIn("Apache httpd 2.2.8", about)
        self.assertIn("TRACE is switched on", about)
        csrf = next(f for f in found if "without a visible token" in f.title).detail
        self.assertIn("/login.php", csrf)
        self.assertNotIn("/send.php", csrf)                                    # that form carries a token
        self.assertIn("Web site http://127.0.0.1:", result["lines"][0])

    def test_probe_markers(self):
        result, found, asked = self.run_check(True)
        titles = "\n".join(f.title for f in found)
        self.assertIn("comes back unchanged in the page", titles)
        self.assertIn("database error", titles)
        self.assertIn("open redirect", titles)
        self.assertNotIn("POST", {m for m, _ in asked})
        self.assertNotIn("/logout.php", [p for _, p in asked])
        text = next(f for f in found if "comes back unchanged" in f.title).detail
        self.assertIn("/search.php (q)", text)
        self.assertIn("/item.php (id)", next(f for f in found if "database error" in f.title).detail)
        self.assertIn("/show.php (page)", next(f for f in found if "file inclusion" in f.title).detail)
        self.assertFalse([p for _, p in asked if p.startswith("/account.php")])  # a form with a password field gets no marker
        self.assertIn("sign, not confirmed", text)

    def test_limits(self):
        result, found, asked = self.run_check(False, most=3)
        self.assertIn("stopped at the limit", result["lines"][0])
        self.assertLessEqual(len([1 for m, p in asked if m == "GET" and not p.startswith(tuple(webcrawl.PLACES)) and p != webcrawl.NOWHERE]), 3 + 9)

    def test_pace(self):
        walk = webcrawl.Walk({"address": "127.0.0.1", "port": 80, "tls": ""}, per_second=4, ask=lambda *a: {"status": 404, "headers": [], "body": ""})
        start = webcrawl.time.monotonic()
        for _ in range(5):
            walk.ask("/")
        self.assertGreaterEqual(webcrawl.time.monotonic() - start, 0.9)

    def test_scope(self):
        walk = webcrawl.Walk({"address": "127.0.0.1", "port": 8080, "tls": ""})
        self.assertEqual(walk.inside("/a?b=1", "/x/"), "/a?b=1")
        self.assertEqual(walk.inside("c.php", "/x/"), "/x/c.php")
        for link in ("http://127.0.0.1:8081/", "https://127.0.0.1:8080/", "http://other.example/", "//other.example/a", "http://127.0.0.1.example/"):
            self.assertIsNone(walk.inside(link, "/"))

    def test_odd_pages(self):
        rng = random.Random(9)
        for _ in range(300):
            page = webcrawl.look_at("".join(rng.choice(["<a href='", "<form", "<input name=x type=password>", "<!--", "-->", "<script src=", ">", "'", '"', "x", "</", "&#", "<![CDATA["]) for _ in range(rng.randint(0, 60))))
            self.assertIsInstance(page.links, list)

    def test_refused_without_permission_or_outside(self):
        with tempfile.TemporaryDirectory() as box:
            cases.new_case(Path(box), "WEBNO")
            for extra in ([], ["--authorized", "--target", "8.8.8.8"], ["--authorized", "--rate", "100"]):
                argv = ["--root", str(ROOT), "vuln", "web", "--case", "WEBNO", "--target", "127.0.0.1", "--port", "1", *extra]
                err = io.StringIO()
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()), unittest.mock.patch.object(cli, "_case", lambda a: None):
                    code = cli.main(argv)
                self.assertEqual(code, 2)
                self.assertIn("nothing was contacted", err.getvalue())


import unittest.mock  # noqa: E402

if __name__ == "__main__":
    unittest.main()
