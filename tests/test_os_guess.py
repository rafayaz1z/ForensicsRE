"""vx-03 (gap G58): guess of the operating system. The packets below were answers of our lab computers on 2026-12-20 or are built here field by field;
the comparison with nmap -O is in docs/oracle/os-guess-2026-12-20.txt. Only 127.0.0.1 is contacted."""
import contextlib
import io
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre import cli, platform, scanner  # noqa: E402
from forensicsre.engines.scan import osguess  # noqa: E402

OLD = [{"port": 22, "state": "open", "service": "ssh", "product": "OpenSSH", "version": "4.7p1", "extra": "Debian-8ubuntu1", "greeting": "SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1\n"},
       {"port": 111, "state": "open", "service": "rpcbind", "product": "", "version": "", "extra": "", "greeting": ""}]


def answer(ttl=64, window=5792, options=bytes.fromhex("020405b40402080a000000010000000101030305"), flags=0x12, keep=True):
    tcp = struct.pack("!HHIIBBHHH", 22, 50000, 1, 2, (20 + len(options)) // 4 << 4, flags, window, 0, 0) + options
    return struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0x4000 if keep else 0, ttl, 6, 0) + bytes(8) + tcp


class PacketTests(unittest.TestCase):
    def test_fields(self):
        self.assertEqual(osguess.packet(answer()), {"ttl": 64, "keep_whole": True, "window": 5792, "order": "MSTNW", "kind": "open", "scale": 5})
        self.assertEqual(osguess.packet(answer(128, 65535, bytes.fromhex("020405b4010303080101 0402".replace(" ", ""))))["order"], "MNWNNS")
        self.assertEqual(osguess.packet(answer(options=b"", flags=0x14, window=0))["kind"], "closed")

    def test_damaged(self):
        for bad in (b"", b"\x45", answer()[:30], b"\x60" + answer()[1:]):
            with self.assertRaises((ValueError, IndexError)):
                osguess.packet(bad)
        for options in (b"\2\0\0\0", b"\2\1\0\0", b"\x08\xff\0\0", b"\x03\x03\0\0", b"\x03"+b"\x03"):
            osguess.packet(answer(options=options.ljust(4, b"\0")))

    def test_hops(self):
        self.assertEqual([osguess.hops(n) for n in (64, 57, 128, 113, 255)], [(64, 0), (64, 7), (128, 0), (128, 15), (255, 0)])


class GuessTests(unittest.TestCase):
    def test_old_ubuntu(self):
        got = osguess.guess(osguess.signs(OLD, {"ttl": 64, "ms": 1}, {"window": 5792, "timestamps": True}, osguess.packet(answer())))
        family, points, names = got["order"][0]
        self.assertEqual((family, got["confidence"]), ("Linux", "medium"))
        self.assertEqual(names, ["Ubuntu 8.04", "Linux 2.6 (4 segments)"])
        self.assertGreater(len(got["order"]), 1)                          # the runner-up stays in the list
        self.assertIn("a guess", got["lines"][0])

    def test_windows_signs(self):
        rows = [{"port": p, "state": "open", "product": ""} for p in (135, 139, 445, 3389)]
        got = osguess.guess(osguess.signs(rows, {"ttl": 127, "ms": 3}, {"window": 65535}))
        self.assertEqual((got["order"][0][0], got["confidence"]), ("Windows", "low" if got["order"][0][1] < 60 else "medium"))
        self.assertIn("1 computers in between", "\n".join(got["lines"]).replace("1 computer ", "1 computers "))

    def test_only_a_ping_is_low(self):
        got = osguess.guess(osguess.signs([], {"ttl": 64, "ms": 1}, None))
        self.assertEqual(got["confidence"], "low")
        self.assertEqual({f for f, *_ in got["order"]}, {"Linux", "BSD", "Apple macOS"})

    def test_signs_that_disagree_are_low(self):
        rows = [{"port": 80, "state": "open", "product": "Microsoft IIS httpd"}, {"port": 22, "state": "open", "product": "OpenSSH", "extra": "Ubuntu-3", "version": "9.6p1"}]
        self.assertEqual(osguess.guess(osguess.signs(rows, None, None))["confidence"], "low")

    def test_a_name_we_gave_is_not_called_a_greeting(self):
        self.assertEqual(osguess.signs([{"port": 23, "product": "Linux telnetd", "greeting": "\xff\xfd"}], None, None), [("Linux", 30, "", "port 23 answers like Linux telnetd")])

    def test_nothing_seen(self):
        got = osguess.guess(osguess.signs([], None, None))
        self.assertEqual((got["order"], got["lines"]), ([], ["Operating system: no signs, no guess"]))

    def test_one_word_on_many_ports_counts_once(self):
        rows = [{"port": p, "state": "open", "product": "", "extra": "Ubuntu"} for p in range(1, 4)]
        self.assertEqual(osguess.guess(osguess.signs(rows, None, None))["order"][0][1], 50)


class AdapterTests(unittest.TestCase):
    def test_this_computer(self):
        from test_slow_greetings import server
        ping = platform.echo("127.0.0.1", 2)
        self.assertIn(ping and ping["ttl"], (64, 128, None))               # None: pings without root are switched off on some Linux systems
        with server(lambda d: b"") as (port, _):
            link = platform.connection("127.0.0.1", port, 2)
        if link is not None:
            self.assertGreater(link["window"], 1000)
        self.assertIsNone(platform.connection("127.0.0.1", port, 0.2))

    def test_command(self):
        from test_slow_greetings import server
        with tempfile.TemporaryDirectory() as box, server(lambda d: b"", 0.0, b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n") as (port, _):
            case = cases.new_case(Path(box))
            args = ["--root", str(case.root), "vuln", "os", "--case", case.case_id, "--ports", str(port), "--timeout", "0.5"]
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                self.assertEqual(cli.main([*args, "--target", "127.0.0.1"]), 2)
                self.assertEqual(cli.main([*args, "--target", "8.8.8.8", "--authorized"]), 2)
                self.assertEqual(case.findings.all(), [])
                self.assertEqual(cli.main([*args, "--target", "127.0.0.1", "--authorized"]), 0)
            found, = case.findings.all()
        self.assertRegex(found.title, r"^Operating system of 127.0.0.1: probably Linux, Ubuntu 24.04 \(guess\)$")
        self.assertIn("points are a ranking, not a probability", " ".join(found.not_checked))

    def test_raw_asks_one_open_and_one_closed_port(self):
        asked = []

        def raw(address, port, seconds):
            asked.append(port)
            return answer() if port == 22 else answer(options=b"", flags=0x14, window=0)
        with mock.patch.object(scanner, "echo", lambda a, s: None), mock.patch.object(scanner, "connection", lambda a, p, s: None):
            got = scanner.os_signs("127.0.0.1", OLD, 0.1, raw)
        self.assertEqual(asked, [22, 1])
        self.assertEqual(got["packets"]["closed"]["kind"], "closed")
        self.assertIn("order of options: Linux", "\n".join(got["lines"]))


if __name__ == "__main__":
    unittest.main()
