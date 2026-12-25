"""vx-01 (gap G58): services that greet late, and services that only answer to their own language. Small servers of this test on 127.0.0.1;
the answers are shortened copies of what our practice VM said (lab/oracle_services.py compares with nmap -sV)."""
import contextlib
import json
import socket
import struct
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402,F401

from forensicsre.engines.scan import checks, services  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


@contextlib.contextmanager
def server(reply, late=0.0, greeting=b""):
    """Every connection: a greeting after some time, then what reply() gives for each thing it is sent."""
    with socket.create_server(("127.0.0.1", 0)) as door:
        seen = []

        def talk(link):
            with link, contextlib.suppress(OSError):
                if greeting:
                    time.sleep(late)
                    link.sendall(greeting)
                link.settimeout(3)
                while data := link.recv(2000):
                    seen.append(data)
                    answer = reply(data)
                    if answer:
                        link.sendall(answer)

        def work():
            while True:
                try:
                    link, _ = door.accept()
                except OSError:
                    return
                threading.Thread(target=talk, args=(link,), daemon=True).start()
        threading.Thread(target=work, daemon=True).start()
        yield door.getsockname()[1], seen
        with contextlib.suppress(OSError):
            door.shutdown(socket.SHUT_RDWR)


def rpc_list(*rows) -> bytes:
    body = b"FRE1\0\0\0\1" + bytes(16) + b"".join(struct.pack("!5I", 1, *r) for r in rows) + bytes(4)
    return struct.pack("!I", 0x80000000 | len(body)) + body


class SlowTests(unittest.TestCase):
    def test_known_slow_port_gets_time_and_nothing_is_sent(self):
        with server(lambda d: b"", 1.0, b"220 mail.example ESMTP Postfix (Ubuntu)\r\n") as (port, seen), mock.patch.object(services, "SLOW", {port}):
            row = services.look("127.0.0.1", port, 0.2, 5.0)
        self.assertEqual((row["service"], row["product"], row["asked"]), ("smtp", "Postfix smtpd", "nothing sent"))
        self.assertEqual(seen, [])

    def test_slow_service_on_another_port_is_heard_at_the_end(self):
        with server(lambda d: b"", 2.0, b"220 ProFTPD 1.3.1 Server (Debian)\r\n") as (port, _):
            row = services.look("127.0.0.1", port, 0.1, 6.0)
        self.assertEqual((row["product"], row["version"]), ("ProFTPD", "1.3.1"))

    def test_slow_web_server(self):
        def reply(data):
            time.sleep(1)
            return b"HTTP/1.1 200 OK\r\nServer: Apache-Coyote/1.1\r\n\r\n" if data == services.HTTP else b""
        with server(reply) as (port, _):
            row = services.look("127.0.0.1", port, 0.1, 5.0)
        self.assertEqual((row["service"], row["product"]), ("http", "Apache Tomcat/Coyote JSP engine"))

    def test_silence_ends(self):
        start = time.monotonic()
        with server(lambda d: b"") as (port, _), mock.patch.dict(services.USUALLY, {port: "something"}):
            row = services.look("127.0.0.1", port, 0.1, 1.0)
        self.assertLess(time.monotonic() - start, 10)
        self.assertEqual((row["state"], row["service"]), ("open", ""))
        self.assertIn("not recognised; this port is usually something", row["extra"])


class LanguageTests(unittest.TestCase):
    def ask(self, name, answer):
        what, _, question, _ = next(p for p in services.PROBES if name in p[0])
        with server(lambda d: answer if d == question() else b"") as (port, _):
            row = services.look("127.0.0.1", port, 0.15, 0.2)
        self.assertEqual(row["asked"], what, row)
        return row

    def test_each_language(self):
        for name, answer, want in (
                ("PostgreSQL", b"EFATAL:  unsupported frontend protocol 0.0: server supports 1.0 to 3.0\n\0", ("postgresql", "PostgreSQL DB", "")),
                ("AJP", b"AB\0\1\t", ("ajp13", "Apache Jserv", "")), ("Java RMI", b"N\0\tlocalhost\0\0\x04K", ("java-rmi", "Java RMI registry or object", "")),
                ("X11", b"\0-\x0b\0\0\0\x0c\0Client is not", ("X11", "", "access denied")), ("X11", b"\1\0\x0b\0\0\0\x0c\0" + bytes(40), ("X11", "", "lets callers in without a key")),
                ("SMB", b"\0\0\0\x83\xffSMBr" + bytes(130), ("smb", "", "SMB 1")), ("SMB", b"\0\0\0\xc0\xfeSMB" + bytes(64) + b"\x10\2" + bytes(60), ("smb", "", "SMB 2 or later")),
                ("NFS", b"\x80\0\0\x20FRE1\0\0\0\1" + bytes(12) + b"\0\0\0\2\0\0\0\2\0\0\0\4", ("nfs", "", "versions 2 to 4"))):
            with self.subTest(name=name):
                row = self.ask(name, answer)
                self.assertEqual((row["service"], row["product"]), want[:2])
                self.assertIn(want[2], row["extra"])

    def test_damaged_answers_name_nothing(self):
        for name, answer in (("PostgreSQL", b"EFATAL"), ("SMB", b"\0\0\0\x83\xfeSMB"), ("NFS", b"\x80\0\0\x20FRE1"), ("port mapper", b"\x80\0\0\x20FRE1\0\0\0\1" + bytes(12)), ("X11", b"\0"),
                             ("DNS", b"\0\5abc")):
            question = next(p[2]() for p in services.PROBES if name in p[0])
            with self.subTest(name=name), server(lambda d: answer if d == question else b"") as (port, _):
                self.assertEqual(services.look("127.0.0.1", port, 0.1, 0.2)["service"], "")

    def test_port_mapper_names_other_ports(self):
        mapper = self.ask("port mapper", rpc_list((100000, 2, 6, 111), (100005, 1, 6, 40001), (100005, 3, 6, 40001), (100021, 1, 17, 40002)))
        silent = {"state": "open", "service": "", "extra": "", "asked": "x"}
        rows = services.known_by_mapper([{**mapper, "address": "a"}, {**silent, "port": 40001, "address": "a"}, {**silent, "port": 40002, "address": "a"}, {**silent, "port": 40001, "address": "b"}])
        self.assertEqual((rows[1]["service"], rows[1]["extra"]), ("mountd", "version 1, 3"))
        self.assertIn("named by the port mapper", rows[1]["asked"])
        self.assertEqual([r["service"] for r in rows[2:]], ["", ""])

    def test_another_rpc_program_is_not_called_port_mapper(self):
        row = self.ask("port mapper", b"\x80\0\0\x18FRE1\0\0\0\1" + bytes(12) + b"\0\0\0\1")
        self.assertEqual(row["service"], "RPC program")
        named = services.known_by_mapper([{"port": 111, "state": "open", "service": "rpcbind", "address": "a", "programs": [["mountd", 1, "tcp", row["port"]]]}, {**row, "address": "a"}])
        self.assertEqual(named[1]["service"], "mountd")

    def test_no_question_carries_a_name_or_password(self):
        for name, _, question, _ in services.PROBES:
            self.assertLess(len(question()), 120, name)
            # "admin.$cmd" is MongoDB's command namespace (where every command goes), not a login name (reva-more-10)
            self.assertNotRegex(question().lower().replace(b"admin.$cmd\0", b""), rb"root|admin|guest|anonymous|user|pass")


class SignTests(unittest.TestCase):
    def test_greetings(self):
        for text, want in ((b">\0\0\0\x0a5.0.51a-3ubuntu5\0\7\0", ("mysql", "MySQL", "5.0.51a", "-3ubuntu5")), (b"\xff\xfd\x18\xff\xfd \xff\xfd#\xff\xfd'", ("telnet", "Linux telnetd", "", "")),
                           (b":irc.example NOTICE AUTH :*** Looking up\r\n", ("irc", "", "", "")), (b"\1Where are you?\n", ("exec", "netkit-rsh rexecd", "", "")), (b"root@box:/# ", ("command prompt", "", "", "")),
                           (b"\0\0\0\3\4\x08F\0\0\3\xa1\4\x08o:\x16DRb::DRbConnError\7", ("drb", "Ruby DRb", "", "")),
                           (b"HTTP/1.1 200 OK\r\nServer: Apache-Coyote/1.1\r\n\r\n", ("http", "Apache Tomcat/Coyote JSP engine", "1.1", "")), (b"mail me: root@box\r\n", ("", "", "", ""))):
            got = services.identify(text)
            self.assertEqual((got["service"], got["product"], got["version"], got["extra"]), want, text)

    def test_more_products_from_greetings(self):                                                 # vx-12, greetings of Metasploitable 2
        unreal = services.identify(b":irc.Metasploitable.LAN NOTICE AUTH :*** Looking up your hostname...\r\n")
        self.assertEqual((unreal["service"], unreal["product"]), ("irc", "UnrealIRCd"))
        self.assertIn("greeting", unreal["extra"])                                               # how weak the sign is, said
        self.assertEqual(services.identify(b":irc.example NOTICE AUTH :*** Looking up\r\n")["product"], "")
        rshd = services.identify(b"\x01getnameinfo: Temporary failure in name resolution\n")
        self.assertEqual((rshd["service"], rshd["product"]), ("shell", "Netkit rshd"))
        self.assertEqual(services.identify(b"\x01getnameinfo: other words\n")["product"], "")
        self.assertEqual(services.identify(b"220 mx ESMTP Postfix (Ubuntu)\r\n")["product"], "Postfix smtpd")

    def test_java_rmi_answer(self):
        ack = services.rmi_ack(b"N\x00\tlocalhost\x00\x00\x04K")
        self.assertEqual(ack, ("localhost", 1099))
        self.assertEqual(services.rmi_product(ack, 1099, 52915)["product"], "GNU Classpath grmiregistry")
        jdk = services.rmi_product(("192.168.10.1", 52914), 41099, 52914)                         # OpenJDK echoes the caller
        self.assertEqual(jdk["product"], "Java RMI registry or object")
        self.assertIn("192.168.10.1", jdk["extra"])
        self.assertIsNone(services.rmi_ack(b"N\x00\xffab"))

    def test_open_prompt_is_a_check(self):
        known, problems = checks.load(ROOT)
        self.assertEqual(problems, [])
        rows = {r["id"]: r for r in checks.run(known, "service", {"service": "command prompt", "port": 1524, "tls": "", "greeting": "root@box:/# "})}
        row = rows["plain.command-prompt"]
        self.assertEqual((row["state"], row["severity"]), ("seen", "high"))
        self.assertIn("no command was sent", row["not_checked"])
        json.dumps(rows)


if __name__ == "__main__":
    unittest.main()
