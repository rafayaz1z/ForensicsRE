"""va-08 (gap G58): UDP service questions, against small answering sockets of this test on 127.0.0.1. Real servers: lab/udp_services.sh."""
import contextlib
import random
import socket
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre import cli, vulncheck  # noqa: E402
from forensicsre.engines.scan import services  # noqa: E402


@contextlib.contextmanager
def answering(reply):
    """A UDP port that gives every question to reply(question) and sends back what it returns."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as door:
        door.bind(("127.0.0.1", 0))
        door.settimeout(0.1)
        stop, asked = threading.Event(), []

        def work():
            while not stop.is_set():
                try:
                    data, who = door.recvfrom(4096)
                except (TimeoutError, ConnectionResetError):
                    continue
                asked.append(data)
                if out := reply(data):
                    door.sendto(out, who)
        worker = threading.Thread(target=work)
        worker.start()
        try:
            yield door.getsockname()[1], asked
        finally:
            stop.set()
            worker.join()


def dns(rows, number=0x4652, code=0):
    out = struct.pack(">6H", number, 0x8180 | code, 0, len(rows), 0, 0)
    for kind, data in rows:
        out += b"\0" + struct.pack(">HHIH", kind, 1, 10, len(data)) + data
    return out


def txt(text):
    return dns([(16, bytes([len(text)]) + text.encode())])


def ntp(question, mode=4, stratum=2, leap=0):
    return bytes([leap << 6 | 4 << 3 | mode, stratum]) + bytes(22) + question[40:48] + bytes(16)


def tlv(tag, *parts):
    body = b"".join(parts)
    return bytes([tag, len(body)]) + body


def snmp(engine):
    security = tlv(0x30, tlv(4, engine), tlv(2, b"\1"), tlv(2, b"\1"), tlv(4), tlv(4), tlv(4))
    return tlv(0x30, tlv(2, b"\3"), tlv(0x30, tlv(2, b"\1"), tlv(2, b"\4\0"), tlv(4, b"\0"), tlv(2, b"\3")), tlv(4, security), tlv(0x30))


class UdpTests(unittest.TestCase):
    def ask(self, reply, seconds=0.3):
        with answering(reply) as (port, asked):
            return services.look_udp("127.0.0.1", port, seconds), asked

    def test_dns(self):
        for text, want in (("dnsmasq-2.92", ("dnsmasq", "2.92")), ("9.20.4-3ubuntu1", ("ISC BIND", "9.20.4-3ubuntu1")), ("unbound 1.22.0", ("Unbound", "1.22.0")), ("none of your business", ("", ""))):
            got, _ = self.ask(lambda q: txt(text))
            self.assertEqual((got["state"], got["service"], got["product"], got["version"]), ("open", "domain", *want))
        got, _ = self.ask(lambda q: dns([], code=5))
        self.assertEqual((got["service"], got["extra"]), ("domain", "gives no version (answer code 5)"))

    def test_ntp_snmp_mdns(self):
        got, asked = self.ask(lambda q: ntp(q) if q == services.NTP else None)
        self.assertEqual((got["service"], got["product"], got["extra"]), ("ntp", "NTP v4", "stratum 2"))
        self.assertEqual(len(asked), 2)                                    # DNS first, then NTP: no more than needed
        got, _ = self.ask(lambda q: snmp(bytes.fromhex("80001f8804") + b"abc") if q == services.SNMP else None)
        self.assertEqual((got["service"], got["product"]), ("snmp", "net-snmp"))
        self.assertIn("maker number 8072", got["extra"])
        name = b"\x04_ssh\x04_tcp\x05local\0"
        got, _ = self.ask(lambda q: dns([(12, name)], 0) if q[:2] == b"\0\0" else None)
        self.assertEqual((got["service"], got["extra"]), ("mdns", "offers _ssh._tcp.local"))

    def test_no_password_is_sent(self):
        for question, _read in services.UDP.values():
            for word in (b"public", b"private", b"admin"):
                self.assertNotIn(word, question)

    def test_silence_and_refusal_are_different(self):
        got, asked = self.ask(lambda q: None, 0.15)
        self.assertEqual((got["state"], len(asked)), ("no answer", 4))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.assertEqual(services.look_udp("127.0.0.1", port, 1.0)["state"], "closed")

    def test_unknown_and_damaged_answers(self):
        got, _ = self.ask(lambda q: b"hello")
        self.assertEqual((got["state"], got["service"]), ("open", ""))
        rng, good = random.Random(8), (txt("dnsmasq-2.92"), ntp(services.NTP), snmp(b"\x80\0\x1f\x88\4abc"), dns([(12, b"\xc0\x0c")], 0))
        readers = [read for _q, read in services.UDP.values()]
        for _ in range(4000):
            bad = bytearray(rng.choice(good))
            for _ in range(rng.randint(1, 4)):
                bad[rng.randrange(len(bad))] = rng.randrange(256)
            bad = bytes(bad[:rng.randint(0, len(bad))])
            for read in readers:
                try:
                    read(bad)
                except (ValueError, IndexError, struct.error):
                    pass

    def test_command_finding_and_custody(self):
        with tempfile.TemporaryDirectory() as box, answering(lambda q: txt("dnsmasq-2.92")) as (port, _):
            case = cases.new_case(Path(box), "UDP")
            result = vulncheck.check_services(case, Path(cli.__file__).resolve().parent.parent, "127.0.0.1", [], 0.3, [port])
            text = "\n".join(result["lines"])
            self.assertIn(f"{port}/udp open: domain, dnsmasq 2.92", text)
            self.assertIn("UDP ports without an answer", " ".join(case.findings.all()[0].not_checked))
            entry = next(e for e in case.custody.entries() if e["action"] == "service_check_started")
            self.assertEqual(entry["detail"]["udp_ports"], [port])
            self.assertEqual(vulncheck.programs_from_services(case)[0][0], f"127.0.0.1 port {port}/udp") if "dnsmasq" in vulncheck.cvedata.PRODUCTS else None


if __name__ == "__main__":
    unittest.main()
