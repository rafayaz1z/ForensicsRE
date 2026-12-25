"""vx-20 (gap G58): DHCP for IPv6, one Information-request (RFC 8415 section 18.2.6: settings only, no address) to port 547 of the
target. The answer in tests/data/vx20/reply.bin is what our own dnsmasq 2.92 test service answered in the lab VM (inside its own
network namespace; lab/vx20/dhcp6_lab.sh); docs/oracle/dhcp6-vx20-2026-12-22.txt compares it with nmap's broadcast-dhcp6-discover."""
import socket
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from forensicsre.engines.scan import moreask, services  # noqa: E402

DATA = Path(__file__).resolve().parent / "data" / "vx20"


class Question(unittest.TestCase):
    def test_settings_only(self):
        q = moreask.dhcp6_question(0x0A0B0C)
        self.assertEqual((q[0], q[1:4]), (11, b"\x0a\x0b\x0c"))               # Information-request
        options, at = {}, 4
        while at < len(q):
            code, size = struct.unpack_from(">HH", q, at)
            options[code], at = q[at + 4:at + 4 + size], at + 4 + size
        self.assertEqual(sorted(options), [1, 6, 8])                         # client id, wanted options, elapsed time
        self.assertNotIn(3, options)                                         # no IA_NA: no address asked for
        self.assertNotIn(25, options)                                        # no IA_PD


class Reply(unittest.TestCase):
    def test_own_service(self):
        answer = (DATA / "reply.bin").read_bytes()
        got = moreask.read_dhcp6(answer, int.from_bytes(answer[1:4], "big"))
        d = got["dhcp6"]
        self.assertEqual(d["reply"], "Reply")
        self.assertEqual(d["name servers"], "fd00:6:20::53")
        self.assertEqual(d["search domains"], "lab6.test")
        self.assertIn("server id", d)
        self.assertEqual(got["service"], "dhcpv6-server")

    def test_wrong_answers(self):
        answer = (DATA / "reply.bin").read_bytes()
        n = int.from_bytes(answer[1:4], "big")
        with self.assertRaises(ValueError):
            moreask.read_dhcp6(answer, n ^ 1)                                # another question's number
        for broken in (answer[:3], bytes((2,)) + answer[1:], answer[:-1]):
            with self.assertRaises((ValueError, IndexError, struct.error)):
                moreask.read_dhcp6(broken, n)

    def test_status_code(self):
        reply = bytes((7, 0, 0, 9)) + struct.pack(">HHH", 13, 2 + 6, 2) + b"NoAddr"
        self.assertEqual(moreask.read_dhcp6(reply, 9)["dhcp6"]["status"], "2 NoAddr")


class Asking(unittest.TestCase):
    def test_ipv4_target(self):
        self.assertEqual(moreask.ask_dhcp6("127.0.0.1", 0.2)["state"], "not asked")

    def test_port_547_is_dhcp6(self):
        got = services.look_udp("::1", 547, 0.2)
        self.assertEqual((got["port"], got["asked"][:19]), (547, "Information-request"))
        self.assertIn(got["state"], ("not asked", "no answer"))

    def test_v4_question_to_a_v6_address_points_to_547(self):
        self.assertIn("547", moreask.ask_dhcp("::1", 0.2)["extra"])


if __name__ == "__main__":
    unittest.main()
