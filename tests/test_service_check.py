"""va-02 (gap G58): own service check. Everything here talks to small servers of this test on 127.0.0.1; real services: lab/oracle_services.py."""
import contextlib
import io
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre import cli  # noqa: E402
from forensicsre.engines.scan import services  # noqa: E402


@contextlib.contextmanager
def server(greeting=b"", answer=b"", seen=None):
    """One port that sends a greeting, or an answer to what it is asked."""
    with socket.create_server(("127.0.0.1", 0)) as door:
        def work():
            while True:
                try:
                    link, _ = door.accept()
                except OSError:
                    return
                with link:
                    try:
                        if greeting:
                            link.sendall(greeting)
                        link.settimeout(3)
                        asked = link.recv(1000)
                        if seen is not None:
                            seen.append(asked)
                        if asked and answer:
                            link.sendall(answer)
                    except OSError:
                        pass
        threading.Thread(target=work, daemon=True).start()
        yield door.getsockname()[1]
        with contextlib.suppress(OSError):
            door.shutdown(socket.SHUT_RDWR)                               # Linux: otherwise the waiting thread keeps the port open


class IdentifyTests(unittest.TestCase):
    def test_greetings(self):
        for text, want in ((b"SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.8\r\n", ("ssh", "OpenSSH", "10.2p1")), (b"SSH-2.0-dropbear_2025.88\r\n", ("ssh", "Dropbear sshd", "2025.88")),
                           (b"220 (vsFTPd 3.0.5)\r\n", ("ftp", "vsftpd", "3.0.5")), (b"220 host.example ESMTP Postfix (Ubuntu)\r\n", ("smtp", "Postfix smtpd", "")),
                           (b"220 mx.example ESMTP Exim 4.98 Sat\r\n", ("smtp", "Exim smtpd", "4.98")), (b"+OK Dovecot ready.\r\n", ("pop3", "Dovecot pop3d", "")),
                           (b"RFB 003.008\n", ("vnc", "VNC", "003.008")), (b"J\0\0\0\x0a8.4.3\0abc", ("mysql", "MySQL", "8.4.3")),
                           (b"Y\0\0\0\x0a5.5.5-11.8.2-MariaDB-1\0", ("mysql", "MariaDB", "11.8.2")), (b"HTTP/1.1 200 OK\r\nServer: nginx/1.28.3\r\n\r\n", ("http", "nginx", "1.28.3")),
                           (b"HTTP/1.1 200 OK\r\n\r\n", ("http", "", "")), (b"hello", ("", "", ""))):
            got = services.identify(text)
            self.assertEqual((got["service"], got["product"], got["version"]), want, text)

    def test_only_near_addresses(self):
        for good in ("127.0.0.1", "192.168.10.137", "10.0.0.1", "::1"):
            self.assertEqual(services.allowed(good), good)
        for bad in ("8.8.8.8", "example.com", "localhost", "224.0.0.1", "0.0.0.0", "", "127.0.0.1/8"):
            with self.assertRaises(ValueError, msg=bad):
                services.allowed(bad)

    def test_ports(self):
        self.assertEqual(services.ports("80,22,100-102"), [22, 80, 100, 101, 102])
        for bad in ("0", "70000", "5-1", "a", "1-2000", "22,,80"):
            with self.assertRaises(ValueError, msg=bad):
                services.ports(bad)


class ConnectionTests(unittest.TestCase):
    def test_greeting_first_sends_nothing(self):
        seen = []
        with server(b"SSH-2.0-OpenSSH_9.6p1\r\n", seen=seen) as port:
            row = services.look("127.0.0.1", port, 0.5)
        self.assertEqual((row["state"], row["product"], row["asked"]), ("open", "OpenSSH", "nothing sent"))
        self.assertIn(seen, ([], [b""]))

    def test_silent_service_gets_one_http_request(self):
        seen = []
        with server(answer=b"HTTP/1.0 200 OK\r\nServer: Apache/2.4.58 (Ubuntu)\r\n\r\n", seen=seen) as port:
            row = services.look("127.0.0.1", port, 0.5)
        self.assertEqual((row["product"], row["version"], row["extra"]), ("Apache httpd", "2.4.58", "(Ubuntu)"))
        self.assertEqual(seen, [services.HTTP])

    def test_endless_answer_and_closed_port(self):
        with server(b"x" * 100000) as port:
            self.assertEqual(services.look("127.0.0.1", port, 0.5)["service"], "")
        self.assertIn(services.look("127.0.0.1", port, 0.5)["state"], ("closed", "no answer"))

    def test_command(self):
        with tempfile.TemporaryDirectory() as box, server(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n") as port:
            case = cases.new_case(Path(box))
            base = ["--root", str(case.root)] if "--root" in io_help() else []
            args = [*base, "vuln", "services", "--case", case.case_id, "--ports", str(port), "--timeout", "0.5"]
            out = run([*args, "--target", "127.0.0.1"])
            self.assertEqual(out[0], 2)
            self.assertIn("nothing was contacted", out[1])
            self.assertEqual(run([*args, "--target", "8.8.8.8", "--authorized"])[0], 2)
            self.assertEqual(case.findings.all(), [])
            code, text = run([*args, "--target", "127.0.0.1", "--authorized"])
            found, = case.findings.all()
            actions = [e["action"] for e in case.custody.entries()]
        self.assertEqual(code, 0, text)
        self.assertIn(f"{port}/tcp open: ssh, OpenSSH 9.6p1 Ubuntu-3ubuntu13 [nothing sent]", found.detail)
        self.assertEqual(actions[-2:], ["service_check_started", "vulnerability_check"])


def io_help():
    return run(["--help"])[1]


def run(argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            code = cli.main(argv)
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue()


if __name__ == "__main__":
    unittest.main()
