"""A service that turns the scan away because too many connections came at once (found on join-03: the IRC server of the
practice VM, gui-7live). Small servers of this test on 127.0.0.1; the refusals are copies of what the practice VM said."""
import contextlib
import socket
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402,F401

from forensicsre.engines.scan import discover, services  # noqa: E402

IRC = b":irc.example NOTICE AUTH :*** Looking up your hostname...\r\n"
MANY = b"ERROR :Closing Link: [192.0.2.1] (Too many unknown connections from your IP)\r\n"
FAST = b"ERROR :Closing Link: [192.0.2.1] (Throttled: Reconnecting too fast) -Email admin@example for more information.\r\n"


@contextlib.contextmanager
def door(*answers):
    """One answer per connection, in this order; the last one stays. calls counts the connections."""
    calls = []
    with socket.create_server(("127.0.0.1", 0)) as s:
        def work():
            while True:
                try:
                    link, _ = s.accept()
                except OSError:
                    return
                answer = answers[min(len(calls), len(answers) - 1)]
                calls.append(1)                                          # before the answer: the test may look right after it
                with link, contextlib.suppress(OSError):
                    link.sendall(answer)
        threading.Thread(target=work, daemon=True).start()
        yield s.getsockname()[1], calls
        with contextlib.suppress(OSError):
            s.shutdown(socket.SHUT_RDWR)


class BusyTests(unittest.TestCase):
    def scan(self, *answers):
        with door(*answers) as (port, calls), mock.patch.object(services.time, "sleep") as pause:
            row = services.scan("127.0.0.1", [port], 0.5)[0]
        return row, len(calls), [c.args[0] for c in pause.call_args_list]

    def test_asked_again_after_a_pause(self):
        for first in (MANY, FAST):
            row, calls, pauses = self.scan(first, IRC)
            self.assertEqual((row["service"], row["product"], calls), ("irc", "UnrealIRCd", 2), row)
            self.assertEqual(pauses, [services.BUSY_PAUSES[0]])
            self.assertIn("asked again", row["asked"])                       # the second question is not hidden

    def test_the_route_of_vuln_run(self):
        """vuln run asks through discover.names: the scope and the pace hold for the second question too."""
        scope, pace = discover.Scope(["127.0.0.1"]), mock.Mock()
        with door(MANY, IRC) as (port, calls), mock.patch.object(services.time, "sleep"), mock.patch.object(scope, "check", wraps=scope.check) as asked:
            row = discover.names(scope, {"127.0.0.1": {"open": [port], "state": "answers"}}, pace, 0.5)[0]
        self.assertEqual((row["address"], row["protocol"], row["product"], len(calls)), ("127.0.0.1", "tcp", "UnrealIRCd", 2), row)
        self.assertEqual((asked.call_count, pace.wait.call_count), (2, 2))

    def test_udp_answers_are_left_alone(self):
        self.assertFalse(services.busy({"state": "open", "protocol": "udp", "service": "", "greeting": MANY.decode()}))

    def test_still_refused_is_said(self):
        row, calls, pauses = self.scan(MANY)
        self.assertEqual((row["service"], row["product"], row["state"]), ("", "", "open"))
        self.assertEqual((calls, tuple(pauses)), (1 + len(services.BUSY_PAUSES), services.BUSY_PAUSES))   # it ends
        self.assertIn("too many connections", row["extra"])
        self.assertIn("not identified", row["extra"])

    def test_gone_at_the_second_question_keeps_the_first_answer(self):
        with mock.patch.object(services, "look", side_effect=[
                {"port": 1, "state": "open", "service": "", "extra": "", "asked": "nothing sent", "greeting": MANY.decode()},
                *[{"port": 1, "state": "closed", "service": "", "extra": "", "asked": "", "greeting": ""}] * 9]), mock.patch.object(services.time, "sleep"):
            row = services.scan("127.0.0.1", [1])[0]
        self.assertEqual((row["state"], row["greeting"]), ("open", MANY.decode()))

    def test_other_services_are_asked_once(self):
        for greeting in (IRC, b"220 (vsFTPd 2.3.4)\r\n", b"ERROR :something else\r\n"):
            row, calls, pauses = self.scan(greeting)
            self.assertEqual((calls, pauses), (1, []), row)

    def test_refusals_of_mail_and_file_servers(self):
        for text in (b"421 Too many connections from your IP\r\n", b"421 4.7.0 mail.example Error: too many connections from 192.0.2.1\r\n"):
            self.assertTrue(services.busy({"state": "open", "service": "", "greeting": text.decode()}), text)
        self.assertFalse(services.busy({"state": "open", "service": "http", "greeting": "HTTP/1.0 200 OK\r\n\r\ntoo many"}))


if __name__ == "__main__":
    unittest.main()
