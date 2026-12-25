"""va-20 (gap G58): SNMP and logins from manuals. Fake services of our own on 127.0.0.1."""
import contextlib
import io
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre import cli, vulncheck  # noqa: E402
from forensicsre.engines.scan import checks, collect, defaults, snmpask  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ROW = {"address": "127.0.0.1", "product": "", "version": "", "extra": "", "greeting": "", "tls": "", "protocol": "tcp"}


class Agent:
    """Answers SNMP version 2c (and 1) with one community name; silent otherwise."""

    def __init__(self, name=b"labname", error=0, keep=None):
        self.link = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.link.bind(("127.0.0.1", 0))
        self.port, self.name, self.error, self.asked = self.link.getsockname()[1], name, error, []
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            raw, who = self.link.recvfrom(4096)
            parts = snmpask._items(snmpask._items(raw)[0][1])
            if len(parts) != 3:                                          # version 3: this agent does not know it
                continue
            (_, version), (_, name), (kind, pdu) = parts
            self.asked.append((kind, name))
            if name != self.name:
                continue
            number = snmpask._items(pdu)[0][1]
            rows = [snmpask._tlv(0x30, snmpask._oid(snmpask.SYSTEM["name"]), snmpask._tlv(4, b"box")), snmpask._tlv(0x30, snmpask._oid(snmpask.SYSTEM["object"]), snmpask._oid((1, 3, 6, 1, 4, 1, 8072, 3)))]
            body = snmpask._tlv(0xA2, snmpask._tlv(2, number), snmpask._int(self.error), snmpask._int(0), snmpask._tlv(0x30, *rows))
            self.link.sendto(snmpask._tlv(0x30, snmpask._tlv(2, version), snmpask._tlv(4, name), body), who)


def lines(rule):
    """A small text server; rule(line) gives the answer."""
    link, got = socket.create_server(("127.0.0.1", 0)), []

    def run():
        while True:
            one, _ = link.accept()
            with one, one.makefile("rb") as f:
                if hello := rule(None):
                    one.sendall(hello)
                for line in f:
                    got.append(line)
                    one.sendall(rule(line))
    threading.Thread(target=run, daemon=True).start()
    return link.getsockname()[1], got


class Snmp(unittest.TestCase):
    def test_key_of_the_rfc(self):
        engine = bytes.fromhex("000000000000000000000002")                  # RFC 3414 appendix A.3
        self.assertEqual(snmpask.key("maplesyrup", "MD5", engine).hex(), "526f5eed9fcce26f8964c2930787d82b")
        self.assertEqual(snmpask.key("maplesyrup", "SHA", engine).hex(), "6695febc9288e36282235fc7151f128497b38f3f")

    def test_community(self):
        agent = Agent()
        for version in (1, 2):
            self.assertEqual(snmpask.community("127.0.0.1", agent.port, "labname", version, 1.0), {"object": "1.3.6.1.4.1.8072.3", "name": "box"})
        self.assertIsNone(snmpask.community("127.0.0.1", agent.port, "other", 2, 0.3))
        self.assertEqual({kind for kind, _ in agent.asked}, {0xA0})          # only questions that read
        with self.assertRaises(ValueError):
            snmpask.community("127.0.0.1", Agent(error=5).port, "labname", 2, 1.0)

    def test_numbers(self):
        for n in (0, 127, 128, 255, 65535, 1 << 31):
            self.assertEqual(int.from_bytes(snmpask._items(snmpask._int(n))[0][1], "big", signed=True), n)
        self.assertEqual(snmpask._oid_text(snmpask._items(snmpask._oid((1, 3, 6, 1, 4, 1, 8072, 200000)))[0][1]), "1.3.6.1.4.1.8072.200000")

    def test_in_a_case(self):
        with tempfile.TemporaryDirectory() as box:
            case = cases.new_case(Path(box), "SNMP")
            vulncheck.check_snmp(case, ROOT, "127.0.0.1", Agent().port, "labname", None, seconds=1.0)
            f = case.findings.all()[0]
            self.assertEqual(f.severity, "low")
            self.assertIn("name: box", f.detail)

    def test_a_password_is_never_kept(self):
        with tempfile.TemporaryDirectory() as box:
            case = cases.new_case(Path(box), "SNMP")
            vulncheck.check_snmp(case, ROOT, "127.0.0.1", Agent().port, None, "bob", "verysecret1", seconds=0.2)
            for path in Path(box).rglob("*"):
                if path.is_file():
                    self.assertNotIn(b"verysecret1", path.read_bytes(), path)


class Logins(unittest.TestCase):
    def test_off_unless_asked_for(self):
        port, got = lines(lambda line: None if line is None else b"+PONG\r\n")
        self.assertNotIn("logins", collect.facts({**ROW, "port": port, "service": "redis"}, 1.0)[0])
        self.assertEqual(got, [])
        facts = collect.facts({**ROW, "port": port, "service": "redis", "default_logins": True}, 1.0)[0]
        self.assertEqual(facts["logins"], {"accepted": ["no login needed"], "tried": 1})
        seen = {r["id"] for r in checks.run(checks.load(ROOT)[0], "service", facts) if r["state"] == "seen"}
        self.assertIn("login.manual", seen)

    def test_ftp(self):
        for word, accepted in ((b"230 in\r\n", ["anonymous"]), (b"530 no\r\n", [])):
            port, got = lines(lambda line, word=word: b"220 hi\r\n" if line is None else b"331 word\r\n" if line.startswith(b"USER") else word if line.startswith(b"PASS") else b"221 bye\r\n")
            self.assertEqual(defaults.read({**ROW, "port": port, "service": "ftp"}, 2.0)["accepted"], accepted)
            end = time.monotonic() + 5
            while len(got) < 3 and time.monotonic() < end:                # the test server writes the last line down in its own thread
                time.sleep(0.01)
            self.assertEqual([x.split()[0] for x in got], [b"USER", b"PASS", b"QUIT"])     # nothing else after the login

    def test_few_and_slow(self):
        self.assertTrue(all(len(p) <= 3 for p in defaults.PAIRS.values()))
        slept = []
        agent = Agent(b"private")
        got = defaults.read({**ROW, "port": agent.port, "service": "snmp"}, 0.2, sleep=slept.append)
        self.assertEqual((got["accepted"], slept), (["community name 'private'"], [2.0]))

    def test_web(self):
        import base64
        import http.server
        tried = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                tried.append(self.headers.get("Authorization"))
                fits = self.headers.get("Authorization") == "Basic " + base64.b64encode(b"tomcat:tomcat").decode()
                self.send_response(200 if fits or self.server.free else 401)
                self.send_header("WWW-Authenticate", "Basic realm=x")
                self.end_headers()

            def log_message(self, *a):
                pass
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.free = False
        threading.Thread(target=server.serve_forever, daemon=True).start()
        row = {**ROW, "port": server.server_port, "service": "http"}
        self.assertEqual(defaults.read(row, 1.0, sleep=lambda s: None), {"accepted": ["tomcat with the password from the manual"], "tried": 2})
        server.free = True
        tried.clear()
        self.assertIsNone(defaults.read(row, 1.0))
        self.assertEqual(tried, [None])

    def test_command_needs_one_way(self):
        with tempfile.TemporaryDirectory() as box:
            cases.new_case(Path(box), "SNMP")
            for more in ([], ["--community", "a", "--user", "b"], ["--user", "b", "--password-env", "FORENSICSRE_NOT_SET"], ["--community", "a"]):
                with contextlib.redirect_stderr(io.StringIO()) as said, contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.main(["--root", box, "vuln", "snmp", "--case", "SNMP", "--target", "127.0.0.1", *more]), 2)
                self.assertIn("nothing was contacted", said.getvalue())


if __name__ == "__main__":
    unittest.main()
