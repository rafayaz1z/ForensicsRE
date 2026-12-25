"""run.py serve in a real browser (branch fix-serve-links, 2026-12-17): the report file buttons gave 404 in Chrome.

Every button is a GET form without fields. A browser submits it as the action plus a bare "?": Chrome, captured with
lab/out/chrome-serve/capture.py: "GET /<key>/reports/R0001/report.html? HTTP/1.1". The crawl test follows every form
and link of every page the way a browser does, so a button that leads nowhere fails here and not in front of people.
"""
import contextlib
import io
import ssl
import sys
import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_stage3i_serve import ServerCase, raw  # noqa: E402

FILES = ("report.html", "report.pdf", "honesty-notes.json")
NAV = ("", "findings", "reports", "board", "ask")
BROWSER = [("Upgrade-Insecure-Requests", "1"), ("User-Agent", "Mozilla/5.0 Chrome/143.0.0.0"),
           ("Accept", "text/html,application/xhtml+xml,*/*;q=0.8"), ("Sec-Fetch-Site", "same-origin"),
           ("Sec-Fetch-Mode", "navigate"), ("Sec-Fetch-Dest", "document"), ("Accept-Encoding", "gzip, deflate, br")]


class Links(HTMLParser):
    """Forms (method, action, field names) and the targets of href/src attributes of one page."""

    def __init__(self, text):
        super().__init__()
        self.forms, self.targets, self._open = [], [], None
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._open = {"method": a.get("method", "get").lower(), "action": a.get("action", ""), "fields": [],
                          "buttons": 0}
            self.forms.append(self._open)
        elif self._open is not None and tag in ("input", "textarea", "select") and a.get("name"):
            self._open["fields"].append(a["name"])
        elif self._open is not None and tag == "button":
            self._open["buttons"] += 1
        self.targets += [a[k] for k in ("href", "src") if a.get(k) and not a[k].startswith(("#", "data:"))]

    def handle_endtag(self, tag):
        if tag == "form":
            self._open = None


def submit_target(form):
    """The request target of a GET form as a browser builds it: the action, "?", the encoded fields (maybe none)."""
    return form["action"].split("?")[0] + "?" + urlencode({name: "x" for name in form["fields"]})


class QueryTests(ServerCase):
    def test_report_file_buttons_as_chrome_sends_them(self):
        for name in FILES:
            with self.subTest(name=name):
                status, _, body = self.get(f"reports/R0001/{name}?", headers=BROWSER)
                self.assertEqual(status, 200)
                self.assertEqual(body, (self.case.dir / "reports" / "R0001" / name).read_bytes())

    def test_any_query_is_the_same_page(self):
        for rest in NAV + ("findings/F0001",) + tuple(f"reports/R0001/{n}" for n in FILES):
            want = self.get(rest)
            for query in ("?", "?x=1", "?a=1&b=2", "??", "?/../x", "?x=%2e%2e%2f"):
                with self.subTest(rest=rest, query=query):
                    got = self.get(rest + query)
                    self.assertEqual((got[0], got[2]), (200, want[2]))

    def test_a_query_never_opens_anything_new(self):
        t = self.token
        wrong = t[:-1] + ("B" if t.endswith("A") else "A")
        bodies = set()
        for target in (f"/{wrong}/reports/R0001/report.html?", f"/{wrong}/?{t}", f"/?/{t}/findings", f"/{t}?",
                       f"/{t}/nope?", f"/{t}/reports/R0001/case.json?/report.html", f"/{t}/reports/R0002/report.html?",
                       f"/{t}/reports/R0001/report.html%3F", f"/{t}/reports/../custody.jsonl?x=1",
                       f"/{t}/findings/F9999?", f"/{t}/findings?" + "a" * 2000):
            with self.subTest(target=target[:70].replace(t, "KEY")):
                status, _, body = raw(self.port, "GET", target)
                self.assertEqual(status, 404)
                bodies.add(body)
        self.assertEqual(len(bodies), 1)

    def test_changed_file_is_still_refused_with_a_query(self):
        path = self.case.dir / "reports" / "R0001" / "report.html"
        path.write_bytes(path.read_bytes() + b"<!-- changed -->")
        for query in ("", "?", "?x=1"):
            with self.subTest(query=query):
                status, _, body = self.get(f"reports/R0001/report.html{query}")
                self.assertEqual(status, 409)
                self.assertNotIn(b"<!-- changed -->", body)


class CrawlTests(ServerCase):
    def crawl(self):
        """Follow every form and link from the start page. Returns {(method, target without key): (status, via)}."""
        base = f"http://127.0.0.1:{self.port}"
        seen, queue = {}, [("GET", self.url(), b"", "(address from the terminal)")]
        while queue:
            method, target, body, via = queue.pop(0)
            key = (method, target.replace(self.token, "KEY"))
            if key in seen:
                continue
            headers = list(BROWSER)
            if method == "POST":
                headers += [("Origin", base), ("Content-Type", "application/x-www-form-urlencoded")]
            status, head, blob = raw(self.port, method, target, headers=headers, body=body)
            seen[key] = (status, via)
            if not head.get("content-type", "").startswith("text/html"):
                continue
            page = Links(blob.decode("utf-8"))
            for f in page.forms:
                self.assertEqual(f["buttons"], 1, f"{key}: a form without exactly one button")
                if f["method"] == "post":
                    queue.append(("POST", f["action"], urlencode({n: "What should I do next?" for n in f["fields"]})
                                  .encode("ascii"), key[1]))
                else:
                    queue.append(("GET", submit_target(f), b"", key[1]))
            queue += [("GET", t, b"", key[1]) for t in page.targets]
        return seen

    def test_every_link_and_button_works(self):
        seen = self.crawl()
        broken = {k: v for k, v in seen.items() if v[0] != 200}
        self.assertEqual(broken, {}, "broken links or buttons (status, page they are on)")
        ids = [f.id for f in self.case.findings.read()[0]]
        self.assertGreater(len(ids), 2)
        want = {("GET", f"/KEY/{r}?") for r in NAV}
        want |= {("GET", f"/KEY/findings/{i}?") for i in ids}
        want |= {("GET", f"/KEY/reports/R0001/{n}?") for n in FILES} | {("POST", "/KEY/ask")}
        self.assertEqual(want - set(seen), set(), "pages the crawl never reached")


class HttpsFirstTests(ServerCase):
    def test_tls_hello_gets_400_and_the_server_goes_on(self):
        """A browser that tries https:// first sends a TLS hello to this plain HTTP port: refused, nothing leaks."""
        out = ssl.MemoryBIO()
        tls = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), out, server_hostname="localhost")
        with self.assertRaises(ssl.SSLWantReadError):
            tls.do_handshake()
        hello = out.read()
        self.assertEqual(hello[:1], b"\x16")
        hello = hello.replace(b"\n", b"\x0b")[:60].replace(b" ", b"_") + b"\n" + hello[60:]   # always one full "line"
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            import socket
            with socket.create_connection(("127.0.0.1", self.port), timeout=10) as s:
                s.sendall(hello)
                answer = b""
                while chunk := s.recv(65536):
                    answer += chunk
            status = self.get("findings")[0]
        self.assertIn(b"<h1>Bad request.</h1>", answer)       # no status line: the "request" is not HTTP/1.x
        self.assertNotIn(self.token.encode(), answer)
        self.assertIn("other error 400", log.getvalue())
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
