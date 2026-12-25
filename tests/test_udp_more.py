"""vx-07: more questions over UDP. tests/data/udp-answers.json holds answers that real servers gave in the lab (lab/oracle_udp_more.sh); the others are built after their documents."""
import json
import random
import socket
import struct
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent)]

from forensicsre.engines.scan import checks, collect, services, udpask  # noqa: E402
from forensicsre.engines.scan.udpask import _tlv  # noqa: E402
from test_udp_services import answering, dns  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REAL = {k: bytes.fromhex(v) for k, v in json.loads((ROOT / "tests" / "data" / "udp-answers.json").read_text()).items()}
READERS = {title: row[2] for title, row in udpask.MORE.items()}


def words(*parts):
    return b"".join(struct.pack(">H", len(p)) + p for p in parts)


LDAP = _tlv(0x30, b"\2\1\1", _tlv(0x64, _tlv(4), _tlv(0x30, _tlv(0x30, _tlv(4, b"dnsHostName"), _tlv(0x31, _tlv(4, b"dc1.lab.test"))), _tlv(0x30, _tlv(4, b"supportedLDAPVersion"), _tlv(0x31, _tlv(4, b"3"), _tlv(4, b"2"))))))
SQL = b"ServerName;DB1;InstanceName;MSSQLSERVER;IsClustered;No;Version;15.0.2000.5;tcp;1433;;ServerName;DB1;InstanceName;SMALL;IsClustered;No;Version;14.0.1000.169;;"
BUILT = {
    "a short line (quote of the day)": b"A wise word.\r\n", "question for a graphical login (XDMCP)": b"\0\1\0\5" + struct.pack(">H", 22) + words(b"", b"labhost", b"Linux 2.6"),
    "LDAP question for the server's own entry": LDAP, "SQL Server question for the instances": b"\5" + struct.pack("<H", len(SQL)) + SQL,
    "WS-Discovery question": b'<?xml version="1.0"?><s:Envelope><s:Body><d:ProbeMatches><d:ProbeMatch><d:Types>wsdp:Device pub:Computer</d:Types><d:XAddrs>http://10.0.0.5:5357/x</d:XAddrs></d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>',
    "QUIC greeting in an unknown version": b"\xc0\0\0\0\0\x08ForensRE\x08ForensRE" + struct.pack(">3I", 0x0A0A0A0A, 1, 0x6B3343CF),
}
WANT = {   # title: (service, product, version, words in the extra)
    "L2TP question whether a tunnel may begin": ("l2tp", "xl2tpd", "", "names itself labvm"), "BitTorrent ping (DHT)": ("bittorrent-dht", "", "", "a node of the BitTorrent network"),   # reva-final-11
    "a short line (echo)": ("echo", "", "", "everything"), "a short line (daytime)": ("daytime", "", "", "DEC 2026"), "a short line (time)": ("time", "", "", "says 2026-12-20"),
    "TFTP question for a file that does not exist": ("tftp", "", "", "File not found"), "Kerberos question for a realm that does not exist": ("kerberos", "", "", "its clock says 20261220"),
    "NetBIOS question for the names": ("netbios-ns", "", "", "computer LABHOST, workgroup LABGROUP"), "IKE offer (VPN)": ("isakmp", "", "", "takes one of our offers"),
    "RIP question for the routes": ("route", "", "", "10.77.0.0"), "IPMI question for the ways to log in": ("ipmi", "", "", "login without a name and a password"), "OpenVPN greeting": ("openvpn", "OpenVPN", "", "everybody"),
    "UPnP search": ("upnp", "MiniUPnPd", "2.3.9", "description at http://10.9.9.1:"), "STUN question": ("stun", "Coturn", "4.6.1", "Gorst"), "SIP question for the abilities (OPTIONS)": ("sip", "kamailio", "6.0.5", "answer 200 OK"),
    "NAT-PMP question for the outside address": ("nat-pmp", "", "", "0.0.0.0"), "CoAP question for the resources": ("coap", "", "", "code 2.05; offers </>"), "memcached question for the version": ("memcache", "Memcached", "1.6.40", "without a login"),
    "a short line (quote of the day)": ("qotd", "", "", "wise"), "question for a graphical login (XDMCP)": ("xdmcp", "", "", "labhost; Linux 2.6"), "LDAP question for the server's own entry": ("cldap", "", "", "dnsHostName dc1.lab.test"),
    "SQL Server question for the instances": ("ms-sql-m", "Microsoft SQL Server", "15.0.2000.5", "DB1\\SMALL 14.0.1000.169 tcp not named"), "WS-Discovery question": ("ws-discovery", "", "", "http://10.0.0.5:5357/x"),
    "QUIC greeting in an unknown version": ("quic", "", "", "version 1, version 2"), "a short line (character generator)": ("chargen", "", "", "300 bytes"),
}


class MoreUdp(unittest.TestCase):
    def test_answers_are_read(self):
        for title, (service, product, version, part) in WANT.items():
            got = READERS[title](REAL.get(title) or BUILT[title])
            self.assertEqual((got["service"], got["product"], got["version"]), (service, product, version), title)
            self.assertIn(part, got["extra"], title)
        self.assertEqual(set(udpask.MORE) - set(WANT), {"list of the RPC programs", "NFS question without content"})       # read by the same code as over TCP

    def test_rpc(self):
        answer = b"FRE1" + struct.pack(">6I", 1, 0, 0, 0, 0, 1) + struct.pack(">4I", 100003, 3, 17, 2049) + bytes(4)
        got = READERS["list of the RPC programs"](answer)
        self.assertEqual((got["service"], got["programs"]), ("rpcbind", [["nfs", 3, "udp", 2049]]))

    def test_no_reader_takes_another_language(self):
        answers = {**REAL, **BUILT}
        for title, read in READERS.items():
            for other, data in answers.items():
                if other != title and not (title == "a short line (quote of the day)"):           # a quote is any text; it is only asked on port 17
                    with self.assertRaises((ValueError, IndexError, struct.error), msg=(title, other)):
                        read(data)

    def test_damaged_answers(self):
        rng, good = random.Random(17), [*REAL.values(), *BUILT.values()]
        for _ in range(6000):
            bad = bytearray(rng.choice(good))
            for _ in range(rng.randint(1, 4)):
                bad[rng.randrange(len(bad))] = rng.randrange(256)
            bad = bytes(bad[:rng.randint(0, len(bad))])
            for read in READERS.values():
                try:
                    read(bad)
                except (ValueError, IndexError, struct.error):
                    pass

    def test_questions_only_ask(self):
        for title, (_port, question, _read) in udpask.MORE.items():
            question = question("10.0.0.1") if callable(question) else question
            for word in (b"public", b"private", b"admin", b"\nset ", b"REGISTER", b"INVITE", b"delete", b"flush"):
                self.assertNotIn(word, question, title)
            self.assertLess(len(question), 1300)
        self.assertEqual(udpask.MORE["TFTP question for a file that does not exist"][1][:2], b"\0\1")                      # read, never write
        self.assertEqual(udpask.MORE["NAT-PMP question for the outside address"][1], b"\0\0")                           # 0: only the address; 1 and 2 would open a port
        self.assertEqual(len(udpask.COMMON), 31)

    def test_the_usual_question_comes_first_and_twice(self):
        with answering(lambda q: None) as (port, asked), mock.patch.dict(udpask.USUAL, {port: "STUN question"}):
            got = services.look_udp("127.0.0.1", port, 0.15)
        self.assertEqual((got["state"], len(asked)), ("no answer", 3))
        self.assertEqual(asked[:2], [udpask.MORE["STUN question"][1]] * 2)
        with answering(lambda q: REAL["STUN question"] if q[4:8] == b"\x21\x12\xa4\x42" else None) as (port, asked), mock.patch.dict(udpask.USUAL, {port: "STUN question"}):
            got = services.look_udp("127.0.0.1", port, 1.0)
        self.assertEqual((got["product"], len(asked)), ("Coturn", 1))

    def test_answer_from_another_port(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as door, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            door.bind(("127.0.0.1", 0)), other.bind(("127.0.0.1", 0))
            door.settimeout(3)

            def work():
                _, who = door.recvfrom(100)
                other.sendto(b"\0\5\0\1File not found\0", who)
            worker = threading.Thread(target=work)
            worker.start()
            got = services._from_another_port("127.0.0.1", door.getsockname()[1], b"\0\1x\0octet\0", 3.0)
            worker.join()
        self.assertEqual(udpask.tftp(got)["service"], "tftp")

    def test_closed_after_the_slow_second_look(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s, answering(lambda q: None) as (quiet, _):
            s.bind(("127.0.0.1", 0))
            gone = s.getsockname()[1]
            s.close()
            self.assertEqual(services.closed_after_all("127.0.0.1", [gone, quiet], 0.3), {gone})
            rows = [{"protocol": "udp", "port": 1, "state": "closed"}, {"protocol": "udp", "port": gone, "state": "no answer"}, {"protocol": "udp", "port": quiet, "state": "no answer"}]
            self.assertEqual([r["state"] for r in services.settle(rows, "127.0.0.1")], ["closed", "closed", "no answer"])
        with mock.patch.object(services, "closed_after_all", side_effect=AssertionError("asked again")):
            services.settle([{"protocol": "udp", "port": 1, "state": "no answer"}], "127.0.0.1")                          # it never says "closed": a second look would show nothing

    def test_its_own_name(self):
        def reply(q):
            return dns([(12, b"\x07labhost\x05local\0")], 0) if b"in-addr" in q else None
        with answering(reply) as (port, asked):
            link = services._mdns_name("127.0.0.1")
            self.assertIn(b"\x011\x010\x010\x03127\x07in-addr\x04arpa", link)
            self.assertEqual(services._read_mdns(reply(link))["extra"], "calls itself labhost.local")

    def test_checks(self):
        known, problems = checks.load(ROOT)
        self.assertEqual(problems, [])

        def seen(title, port=1):
            row = {"address": "127.0.0.1", "port": port, "protocol": "udp", "state": "open", "greeting": "", "tls": "", **READERS[title](REAL.get(title) or BUILT[title])}
            return {r["id"] for r in checks.run(known, "service", collect.facts(row, 0.1, [])[0]) if r["state"] == "seen" and r["id"] != "banner.version"}
        self.assertEqual(seen("IPMI question for the ways to log in"), {"udp.ipmi", "udp.ipmi-open"})
        self.assertEqual(seen("TFTP question for a file that does not exist"), {"udp.tftp"})
        self.assertEqual(seen("memcached question for the version"), {"udp.memcached"})
        self.assertEqual(seen("a short line (character generator)"), {"udp.small-services"})
        self.assertEqual(seen("question for a graphical login (XDMCP)"), {"udp.xdmcp"})
        self.assertEqual(seen("STUN question"), set())
        closed = bytearray(REAL["IPMI question for the ways to log in"])
        closed[22], closed[23] = 4, 4                                        # only MD5, only accounts with a name
        self.assertFalse(udpask.ipmi(bytes(closed))["ipmi"]["no_password"])


if __name__ == "__main__":
    unittest.main()
