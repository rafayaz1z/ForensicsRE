"""vx-16: safe questions for LDAP (TCP), SQL Server, LLMNR and DHCP. tests/data/vx16: the answers of a real slapd 2.6.13 without and with
StartTLS to our question for the root entry. The other answers are built here after MS-TDS, RFC 4795 and RFC 2131, or (LLMNR) copied
from systemd-resolved's answer in the lab (docs/oracle/safe-checks-vx16-2026-12-22.txt)."""
import contextlib
import socket
import struct
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from forensicsre.engines.scan import checks, collect, moreask, services  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(__file__).resolve().parent / "data" / "vx16"
PLAIN, WITH_TLS = (DATA / "slapd-rootdse.bin").read_bytes(), (DATA / "slapd-tls-rootdse.bin").read_bytes()
LLMNR = (b"FR\x80\x00\x00\x01\x00\x01\x00\x00\x00\x00\x03129\x0220\x03168\x03192\x07in-addr\x04arpa\x00\x00\x0c\x00\x01\xc0\x0c\x00\x0c\x00\x01\x00\x00\x00\x1e"
         b"\x00\x07\x05labvm\x00")                                       # systemd-resolved 260, lab VM, over TCP (without the two length bytes)


def tds_answer(encryption: int, version=(15, 0, 2000, 5)) -> bytes:
    options = [(0, struct.pack(">BBHH", *version)), (1, bytes([encryption])), (2, b"\0"), (3, b""), (4, b"\0")]
    at, table, body = 5 * len(options) + 1, b"", b""
    for kind, value in options:
        table, body, at = table + struct.pack(">BHH", kind, at, len(value)), body + value, at + len(value)
    payload = table + b"\xff" + body
    return struct.pack(">BBHHBB", 4, 1, 8 + len(payload), 0, 1, 0) + payload


@contextlib.contextmanager
def tcp_server(answer, first: bytes):
    """Answers `answer(question)` when the question starts with `first`; hangs up on anything else (as the real servers do)."""
    door = socket.create_server(("127.0.0.1", 0))
    stop = threading.Event()

    def work():
        door.settimeout(0.2)
        while not stop.is_set():
            try:
                link, _ = door.accept()
            except OSError:
                continue
            with link:
                link.settimeout(2)
                try:
                    got = link.recv(4096)
                    if got.startswith(first):
                        link.sendall(answer(got))
                except OSError:
                    pass
    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    try:
        yield door.getsockname()[1]
    finally:
        stop.set()
        thread.join(2)
        door.close()


def seen(row: dict) -> set:
    facts, _ = collect.facts({"address": "127.0.0.1", "protocol": "tcp", "greeting": "", "tls": "", "product": "", "version": "", "extra": "", **row}, 1, readers=[])
    known, problems = checks.load(ROOT)
    assert problems == []
    return {r["id"] for r in checks.run(known, "service", facts) if r["state"] == "seen"}


class Ldap(unittest.TestCase):
    def test_real_slapd_answers(self):
        plain, tls = moreask.read_ldap(PLAIN), moreask.read_ldap(WITH_TLS)
        self.assertEqual(plain["ldap"]["naming"], ["dc=lab,dc=test"])
        self.assertEqual(plain["ldap"]["versions"], ["3"])
        self.assertEqual(len(plain["ldap"]["sasl"]), 12)
        self.assertEqual(plain["ldap"]["weak_sasl"], ["DIGEST-MD5", "NTLM", "CRAM-MD5"])
        self.assertEqual((plain["ldap"]["starttls"], tls["ldap"]["starttls"]), (False, True))
        self.assertEqual(len(plain["ldap"]["controls"]), 9)
        self.assertTrue(plain["product"].startswith("OpenLDAP"))
        self.assertEqual(plain["ldap"]["result"], "success")
        self.assertIn("StartTLS not offered", plain["extra"])

    def test_over_the_wire_and_checks(self):
        with tcp_server(lambda q: PLAIN, b"\x30") as port:
            row = services.look("127.0.0.1", port, 1, 1)
        self.assertEqual((row["service"], row["asked"]), ("ldap", "LDAP question for the server's own entry (no login)"))
        self.assertLessEqual({"ldap.no-starttls", "ldap.weak-sasl"}, seen(row))
        with tcp_server(lambda q: WITH_TLS, b"\x30") as port:
            row = services.look("127.0.0.1", port, 1, 1)
        self.assertNotIn("ldap.no-starttls", seen(row))

    def test_refusal_and_damage(self):
        refusal = moreask._tlv(0x30, b"\2\1\1", moreask._tlv(0x65, b"\x0a\1\x32", moreask._tlv(4), moreask._tlv(4)))
        got = moreask.read_ldap(refusal)
        self.assertEqual((got["ldap"]["result"], got["ldap"]["told"]), ("insufficient access rights", False))
        for broken in (b"", PLAIN[:10], PLAIN[:200], b"\x30\x84\xff\xff\xff\xff", b"HTTP/1.1 400 Bad Request\r\n\r\n", bytes(50)):
            with self.assertRaises((ValueError, IndexError, struct.error)):
                moreask.read_ldap(broken)


class SqlServer(unittest.TestCase):
    def test_question(self):
        q = moreask.tds_question()
        self.assertEqual((q[0], struct.unpack_from(">H", q, 2)[0]), (0x12, len(q)))

    def test_answers(self):
        got = moreask.read_tds(tds_answer(2))
        self.assertEqual((got["product"], got["version"], got["mssql"]["encryption"]), ("Microsoft SQL Server 2019", "15.00.2000.05", "not supported"))
        self.assertEqual(moreask.read_tds(tds_answer(0, (10, 50, 6000, 34)))["product"], "Microsoft SQL Server 2008 R2")
        self.assertEqual(moreask.read_tds(tds_answer(3))["mssql"]["encryption"], "required")

    def test_over_the_wire_and_checks(self):
        for code, wanted, other in ((2, "mssql.no-encryption", "mssql.encryption-off"), (0, "mssql.encryption-off", "mssql.no-encryption")):
            with tcp_server(lambda q, c=code: tds_answer(c), b"\x12") as port:
                row = services.look("127.0.0.1", port, 1, 1)
            self.assertEqual(row["service"], "ms-sql-s")
            got = seen(row)
            self.assertIn(wanted, got)
            self.assertNotIn(other, got)
        with tcp_server(lambda q: tds_answer(3), b"\x12") as port:
            self.assertFalse({"mssql.no-encryption", "mssql.encryption-off"} & seen(services.look("127.0.0.1", port, 1, 1)))

    def test_damage(self):
        good = tds_answer(1)
        for broken in (b"", good[:8], good[:12], b"\x04\x01\xff\xff" + good[4:], good[:8] + b"\xff", bytes(40)):
            with self.assertRaises((ValueError, IndexError, struct.error)):
                moreask.read_tds(broken)


class Llmnr(unittest.TestCase):
    def test_question_and_answer(self):
        q = moreask.llmnr_question("192.168.20.129")
        self.assertIn(b"\x03129\x0220\x03168\x03192\x07in-addr\x04arpa\x00\x00\x0c\x00\x01", q)
        self.assertEqual(q[:2], b"FR")
        got = moreask.read_llmnr(LLMNR)
        self.assertEqual((got["service"], got["llmnr"]["names"]), ("llmnr", ["labvm"]))
        self.assertIn("llmnr.answers", seen({**got, "protocol": "udp", "port": 5355}))
        with self.assertRaises(ValueError):
            moreask.read_llmnr(b"\xed\xf2" + LLMNR[2:])                  # an answer to somebody else's question
        for broken in (LLMNR[:11], LLMNR[:30], LLMNR[:-3]):
            with self.assertRaises((ValueError, IndexError, struct.error)):
                moreask.read_llmnr(broken)

    def test_over_tcp(self):
        with tcp_server(lambda q: struct.pack(">H", len(LLMNR)) + LLMNR, b"\x00") as port:
            got = moreask.ask_llmnr_tcp("127.0.0.1", 1, port)
        self.assertEqual(got["llmnr"]["names"], ["labvm"])
        with tcp_server(lambda q: b"\x00\x05hello", b"\x00") as port:
            self.assertIsNone(moreask.ask_llmnr_tcp("127.0.0.1", 1, port))


class Dhcp(unittest.TestCase):
    def test_question_takes_no_address(self):
        q = moreask.dhcp_question("10.99.0.7", 0x01020304)
        self.assertEqual((q[0], q[12:16], q[16:20], q[236:240]), (1, socket.inet_aton("10.99.0.7"), bytes(4), b"\x63\x82\x53\x63"))
        self.assertEqual(q[240:243], bytes((53, 1, 8)))                  # DHCPINFORM

    def test_answer(self):
        options = bytes((53, 1, 5, 54, 4, 10, 99, 0, 1, 1, 4, 255, 255, 255, 0, 3, 4, 10, 99, 0, 1, 6, 8, 10, 99, 0, 53, 10, 99, 0, 54, 15, 8)) + b"lab.test" + bytes((252, 4)) + b"wpad" + b"\xff"
        answer = struct.pack(">BBBBI", 2, 1, 6, 0, 7) + bytes(228) + b"\x63\x82\x53\x63" + options
        got = moreask.read_dhcp(answer, 7)
        self.assertEqual(got["dhcp"], {"reply": "DHCPACK", "server": "10.99.0.1", "subnet mask": "255.255.255.0", "router": "10.99.0.1", "name servers": "10.99.0.53, 10.99.0.54",
                                       "domain": "lab.test", "proxy settings (WPAD)": "wpad"})
        with self.assertRaises(ValueError):
            moreask.read_dhcp(answer, 8)                                 # another question's number
        for broken in (answer[:239], answer[:250], answer[:-1].replace(b"\x35\x01\x05", b"\x35\x01\x02")):
            with self.assertRaises((ValueError, IndexError, struct.error)):
                moreask.read_dhcp(broken, 7)

    def test_ipv6_is_not_asked(self):
        self.assertEqual(moreask.ask_dhcp("::1", 0.2)["state"], "not asked")


if __name__ == "__main__":
    unittest.main()
