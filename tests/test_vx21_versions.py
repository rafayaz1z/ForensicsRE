"""vx-21 (gap G58): versions for the services named in vx-12 where a safe greeting gives one, otherwise "version not shown by the
service"; the port mapper's list over TCP in two fragments (RFC 5531 record marking), as Metasploitable 2 sent it. Oracle: nmap 7.98
-sV on Metasploitable 2 (docs/oracle/versions-vx21-2026-12-22.txt)."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.scan import services  # noqa: E402

ENTRIES = [(100000, 2, 6, 111), (100000, 2, 17, 111), (100024, 1, 6, 46252), (100005, 1, 6, 56700), (100005, 2, 6, 56700), (100005, 3, 6, 56700)]


def mapper_answer(split: int | None) -> bytes:
    body = struct.pack("!6I", 0x46524531, 1, 0, 0, 0, 0) + b"".join(struct.pack("!5I", 1, *e) for e in ENTRIES) + struct.pack("!I", 0)
    if split is None:
        return struct.pack("!I", 0x80000000 | len(body)) + body
    return struct.pack("!I", split) + body[:split] + struct.pack("!I", 0x80000000 | (len(body) - split)) + body[split:]


class PortMapper(unittest.TestCase):
    def test_two_fragments_read_as_one(self):
        for split in (None, 72, 100, 31):
            got = services._read_rpc(mapper_answer(split), 100000)
            self.assertEqual(got["programs"], [["rpcbind", 2, "tcp", 111], ["rpcbind", 2, "udp", 111], ["status", 1, "tcp", 46252],
                                               ["mountd", 1, "tcp", 56700], ["mountd", 2, "tcp", 56700], ["mountd", 3, "tcp", 56700]], split)
            self.assertEqual(got["extra"], "version 2")

    def test_names_from_the_list(self):
        rows = [{"address": "a", "port": 111, "protocol": "tcp", "state": "open", "service": "rpcbind", "programs": services._read_rpc(mapper_answer(72), 100000)["programs"]},
                {"address": "a", "port": 56700, "protocol": "tcp", "state": "open", "service": "", "extra": ""}]
        self.assertEqual(services.known_by_mapper(rows)[1]["extra"], "version 1, 2, 3")

    def test_udp_stand_in_mark_left_alone(self):
        body = mapper_answer(None)[4:]
        self.assertEqual(services._read_rpc(bytes(4) + body, 100000)["extra"], "version 2")


class Shown(unittest.TestCase):
    def test_named_without_version(self):
        self.assertEqual(vulncheck.program({"product": "Postfix smtpd", "version": "", "extra": ""}), "Postfix smtpd (version not shown by the service)")
        self.assertEqual(vulncheck.program({"product": "vsftpd", "version": "2.3.4", "extra": ""}), "vsftpd 2.3.4")
        self.assertEqual(vulncheck.program({"product": "UnrealIRCd", "version": "", "extra": "no version is said"}), "UnrealIRCd no version is said")
        self.assertEqual(vulncheck.program({"product": "", "version": "", "extra": ""}), "version not given")

    def test_distcc_reason(self):
        self.assertIn("compile job", services.NOT_ASKED[3632])


if __name__ == "__main__":
    unittest.main()
