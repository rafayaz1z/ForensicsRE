"""More services over TCP that name themselves (reva-final-11, gap G58). tests/data/tcp-answers.json: answers of 17 real servers (lab/oracle_tcp_versions.sh)."""
import json
import random
import socket
import struct
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from forensicsre.engines.scan import cvedata, services, tcpask, versions  # noqa: E402

REAL = {int(k): (*v[:3], bytes.fromhex(v[3])) for k, v in json.loads((ROOT / "tests/data/tcp-answers.json").read_text()).items()}
READ = {port: row[3] for row in tcpask.PROBES for port in row[1]}
WANT = {873: ("rsync", "rsync", ""), 1883: ("mqtt", "", ""), 2121: ("ftp", "Pure-FTPd", ""), 2181: ("zookeeper", "Apache ZooKeeper", "3.9.5"), 2947: ("gpsd", "gpsd", "3.27.5"),
        3128: ("http", "Squid", "7.7"), 3690: ("svn", "Subversion", ""), 4222: ("nats", "NATS server", "2.10.27"), 4730: ("gearman", "Gearman job server", "1.1.21+ds"),
        4949: ("munin", "Munin node", "2.0.76"), 5038: ("asterisk-manager", "Asterisk", ""), 5672: ("amqp", "RabbitMQ", "4.0.5"), 6600: ("mpd", "Music Player Daemon", ""),
        8000: ("http", "Icecast", "2.5.0"), 8888: ("http", "Tinyproxy", ""), 11211: ("memcached", "Memcached", "1.6.40"), 11300: ("beanstalkd", "beanstalkd", "1.13")}


class RealAnswers(unittest.TestCase):
    def test_named(self):
        self.assertEqual(set(WANT), set(REAL))
        for port, want in WANT.items():
            got = READ[port](REAL[port][3]) if port in READ else services.identify(REAL[port][3])
            self.assertEqual((got["service"], got["product"], got["version"]), want, port)

    def test_a_language_version_is_not_a_program_version(self):
        for port, number in ((873, "33.0"), (5038, "11.0.0"), (6600, "0.24.0")):
            got = services.identify(REAL[port][3])
            self.assertEqual(got["version"], "")
            self.assertIn(f"{number}; the program does not say its own", got["extra"])
            self.assertEqual(versions.programs(got)[0][2], "")

    def test_names_for_the_list(self):
        self.assertEqual(versions.programs(services.identify(REAL[3128][3])), [("squid-cache", "squid", "7.7", "")])
        self.assertIn(("squid", "squid"), cvedata.names("squid-cache", "squid"))
        told = {p for _s, p, _r in tcpask.SIGNS if p} | {p for p, _r in tcpask.SERVERS} | {w[1] for w in WANT.values() if w[1]}
        self.assertEqual(told - set(cvedata.PRODUCTS), {"Gearman job server", "Kestrel", "Cowboy (Erlang)"})      # not in the CVE list under a name of their own

    def test_damaged_answers(self):
        rng = random.Random(5)
        for _ in range(3000):
            raw = bytearray(rng.choice(list(REAL.values()))[3])
            for _ in range(rng.randrange(1, 6)):
                raw[rng.randrange(len(raw))] = rng.randrange(256)
            raw = bytes(raw[:rng.randrange(len(raw) + 1)])
            services.identify(raw)
            for read in READ.values():
                try:
                    read(raw)
                except (ValueError, IndexError, struct.error):
                    pass

    def test_questions_carry_no_name(self):
        for what, _ports, question, _read in tcpask.PROBES:
            self.assertLess(len(question()), 20, what)
        self.assertEqual(tcpask.MQTT[8], 127)                                 # a language version that does not exist, so no session begins
        self.assertEqual(tcpask.MQTT[9] & 0xC0, 0)                            # no name, no password


class Live(unittest.TestCase):
    def serve(self, answer):
        door = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(door.close)

        def run():
            while True:
                try:
                    link, _ = door.accept()
                except OSError:
                    return
                with link:
                    link.settimeout(3)
                    try:
                        answer(link)
                    except OSError:
                        pass
        threading.Thread(target=run, daemon=True).start()
        return door.getsockname()[1]

    def test_memcached_is_asked(self):
        port = self.serve(lambda link: link.sendall(b"VERSION 1.6.40\r\n" if link.recv(100) == b"version\r\n" else b"ERROR\r\n"))
        got = services.look("127.0.0.1", port, 0.5, 0.5)
        self.assertEqual((got["product"], got["version"], got["asked"]), ("Memcached", "1.6.40", "memcached question for its version"))

    def test_munin_is_asked_after_its_greeting(self):
        def munin(link):
            link.sendall(b"# munin node at labvm\n")
            if link.recv(100).startswith(b"version"):
                link.sendall(b"munins node on labvm version: 2.0.76\n")
        got = services.look("127.0.0.1", self.serve(munin), 0.5, 0.5)
        self.assertEqual((got["product"], got["version"]), ("Munin node", "2.0.76"))


if __name__ == "__main__":
    unittest.main()
