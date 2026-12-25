"""va-16 (gap G58): scope, pace, port search and the scan command. Only 127.0.0.1 is contacted, test servers of our own."""
import json
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre import scanner  # noqa: E402
from forensicsre.engines.scan import collect, discover  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class Greeter:
    """A server that says one thing to everybody."""

    def __init__(self, hello: bytes):
        self.link = socket.create_server(("127.0.0.1", 0))
        self.port, self.hello, self.calls = self.link.getsockname()[1], hello, 0
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                one, _ = self.link.accept()
            except OSError:
                return
            with one:
                self.calls += 1
                try:
                    one.sendall(self.hello)
                    one.settimeout(1)
                    one.recv(100)
                except OSError:
                    pass


class ScopeTests(unittest.TestCase):
    def test_only_private_addresses(self):
        for bad in ("8.8.8.8", "example.com", "0.0.0.0", "224.0.0.1", "8.8.8.0/30", "10.0.0.0/8", "192.168.0.0/22", "", "169.254.1.1/8"):
            with self.assertRaises(ValueError, msg=bad):
                discover.Scope([bad])
        self.assertEqual(discover.Scope(["192.168.10.0/30", "127.0.0.1", "127.0.0.1"]).addresses, ["192.168.10.1", "192.168.10.2", "127.0.0.1"])

    def test_nothing_outside_is_contacted(self):
        scope = discover.Scope(["127.0.0.1"])
        with self.assertRaises(PermissionError):
            scope.check("127.0.0.2")
        with self.assertRaises(PermissionError):
            discover.names(scope, {"127.0.0.2": {"open": [22], "state": "answers"}}, discover.Pace(100))

    def test_too_many_questions(self):
        with self.assertRaises(ValueError):
            discover.ports(discover.Scope(["10.0.0.0/24"]), list(range(1, 6000)), discover.Pace(1000))

    def test_pace(self):
        now, slept = [0.0], []

        def sleep(s):
            slept.append(s)
            now[0] += s
        pace = discover.Pace(10, lambda: now[0], sleep)
        for _ in range(11):
            pace.wait()
        self.assertAlmostEqual(now[0], 1.0)
        for bad in (0, -1, 5000):
            with self.assertRaises(ValueError):
                discover.Pace(bad)


class Search(unittest.TestCase):
    def test_open_and_closed(self):
        server = Greeter(b"220 ProFTPD 1.3.5 Server\r\n")
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))                                     # bound but not listening: refused
            closed = free.getsockname()[1]
            got = discover.ports(discover.Scope(["127.0.0.1"]), [server.port, closed], discover.Pace(500), 4.0)["127.0.0.1"]
        self.assertEqual((got["state"], got["open"], got["closed"]), ("answers", [server.port], 1))

    def test_a_whole_scan(self):
        ftp, telnet = Greeter(b"220 ProFTPD 1.3.5 Server\r\n"), Greeter(b"\xff\xfd\x18\xff\xfd\x20")
        with tempfile.TemporaryDirectory() as box:
            case = cases.new_case(Path(box), "SCAN")
            r = scanner.scan(case, ROOT, ["127.0.0.1"], sorted([ftp.port, telnet.port]), per_second=500, seconds=1.0)
            self.assertEqual({s["service"] for s in r["services"]}, {"ftp", "telnet"})
            got = {f.title: f for f in case.findings.all()}
            self.assertEqual(got["Telnet answers without encryption"].severity, "high")
            self.assertIn(f"127.0.0.1:{ftp.port}/tcp", got["FTP answers without encryption"].detail)
            self.assertIn("How it was found: what the service says about itself", got["FTP answers without encryption"].detail)
            self.assertTrue(all(f.not_checked for f in got.values()))
            self.assertEqual(next(e for e in case.custody.entries() if e["action"] == "scan_started")["detail"]["scope"], ["127.0.0.1"])
            body = json.loads(Path(r["report_path"]).read_text(encoding="utf-8"))
            self.assertEqual({c["state"] for c in body["checks"]}, {"seen", "not seen"})
        self.assertLessEqual(ftp.calls, 4)

    def test_a_reader_that_fails_is_reported(self):
        def broken(row, seconds):
            raise ValueError("cut short")
        row = {"address": "127.0.0.1", "port": 1, "protocol": "tcp", "service": "ssh", "product": "", "version": "", "extra": "", "greeting": "", "tls": ""}
        facts, problems = collect.facts(row, readers=[("ssh", lambda r: True, broken, "")])
        self.assertNotIn("ssh", facts)
        self.assertEqual(problems, ["127.0.0.1 port 1: ssh could not be read (cut short)"])


if __name__ == "__main__":
    unittest.main()
