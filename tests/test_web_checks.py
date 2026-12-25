"""va-19 (gap G58): what a web server shows. Test servers of our own on 127.0.0.1."""
import http.server
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.scan import checks, collect, weblook  # noqa: E402


def serve(pages, headers=(), other=(404, "no"), allow=None):
    asked = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version, sys_version = "test", ""

        def do_GET(self):
            asked.append((self.command, self.path))
            status, body = pages.get(self.path, other)
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            raw = body.encode()
            self.wfile.write(b"%x\r\n%s\r\n0\r\n\r\n" % (len(raw), raw) if raw else b"0\r\n\r\n")

        def do_OPTIONS(self):
            asked.append((self.command, self.path))
            self.send_response(200)
            if allow:
                self.send_header("Allow", allow)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return {"address": "127.0.0.1", "port": server.server_port, "tls": "", "service": "http"}, asked


def seen(web):
    return {r["id"] for r in checks.run(checks.load(ROOT)[0], "service", {"service": "http", "version": "", "tls": "", "web": web}) if r["state"] == "seen"}


class Web(unittest.TestCase):
    def test_everything_open(self):
        row, asked = serve({"/": (200, "<html><title>Welcome to nginx!</title>"), "/icons/": (200, "<title>Index of /icons/</title>"), "/.git/HEAD": (200, "ref: refs/heads/main\n"), "/server-status": (200, "<title>Apache Status</title>")},
                           [("X-Powered-By", "PHP/7.4"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2; HttpOnly; Secure")], allow="GET, PUT, trace")
        web = weblook.read(row)
        self.assertEqual((web["listing"], web["open_places"], web["default_page"], web["methods"], web["cookies_script"], web["title"]), (["/icons/"], ["/.git/HEAD", "/server-status"], "nginx", ["GET", "PUT", "TRACE"], ["a"], "Welcome to nginx!"))
        self.assertEqual(seen(web), {"web.no-https", "web.listing", "web.git", "web.status-page", "web.default-page", "web.version", "web.headers", "web.cookie-script", "web.methods"})
        self.assertLessEqual({m for m, _ in asked}, {"GET", "OPTIONS"})
        self.assertLessEqual(len(asked), 9)

    def test_a_careful_server(self):
        row, _ = serve({"/": (200, "<title>Mine</title>")}, [("Content-Security-Policy", "frame-ancestors 'none'"), ("X-Content-Type-Options", "NoSniff"), ("Referrer-Policy", "no-referrer"), ("Server", "x")])
        self.assertEqual(seen(weblook.read(row)), {"web.no-https"})

    def test_a_page_for_everything_is_not_a_discovery(self):
        row, _ = serve({}, other=(200, "ref: refs/heads/main <title>Index of /</title> Apache Status"))
        web = weblook.read(row)
        self.assertEqual((web["listing"], web["open_places"]), (["/"], []))

    def test_redirect_to_https(self):
        row, asked = serve({"/": (301, "")}, [("Location", "https://example.invalid/")])
        web = weblook.read(row)
        self.assertEqual((web["to_https"], web["missing"], seen(web)), (True, [], set()))
        self.assertNotIn("example", str(asked))

    def test_hsts(self):
        base = {"https": True, "to_https": False, "listing": [], "open_places": [], "default_page": "", "product_version": "", "missing": [], "cookies_open": ["a"], "cookies_script": []}
        self.assertEqual([seen({**base, "hsts_days": d}) for d in (0, 365)], [{"web.hsts", "web.cookie-open"}, {"web.cookie-open"}])

    def test_one_page_without_an_answer_does_not_lose_the_rest(self):
        """Seen on Metasploitable 2: /server-status answered after ten seconds, and every other result was thrown away."""
        ask = weblook._ask
        def slow(row, method, path, name, seconds):
            if path == "/server-status" or method == "OPTIONS":
                raise ValueError("the answer is not HTTP")
            return ask(row, method, path, name, seconds)
        row, _ = serve({"/": (200, "<title>Index of /</title>")})
        port = row["port"]
        with mock.patch.object(weblook, "_ask", slow):
            got, problems = collect.facts({**row, "protocol": "tcp", "product": "", "version": "", "extra": "", "greeting": ""})
        self.assertEqual(got["web"]["listing"], ["/"])
        self.assertTrue(got["web"]["missing"])
        self.assertNotIn("methods", got["web"])
        self.assertEqual(problems, [f"127.0.0.1 port {port}: no answer in time for /server-status, OPTIONS /"])

    def test_not_http(self):
        with self.assertRaises(ValueError):
            row, _ = serve({})
            weblook._ask({**row, "port": __import__("test_scan").Greeter(b"220 ftp\r\n").port}, "GET", "/", "", 1.0)


if __name__ == "__main__":
    unittest.main()
