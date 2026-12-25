"""reva-more-10 (G58): MongoDB asked safely, and DHCPv6 answers that came through a relay. The MongoDB answers were recorded from official
mongod 8.0.4, 4.0.28 and 3.4.24 in the lab (lab/oracle_mongodb.sh), each without logins and with --auth and one user."""
import json
import socket
import struct
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.engines.scan import cvedata, defaults, mongoask, moreask, services  # noqa: E402

ANSWERS = {k: {q: bytes.fromhex(v) for q, v in d.items()} for k, d in json.loads((ROOT / "tests" / "data" / "more10" / "mongodb_answers.json").read_text(encoding="utf-8")).items()}


class Fake:
    """A server on 127.0.0.1 that gives the recorded answers, with the number of each question put in."""

    def __init__(self, answers):
        self.answers, self.asked = answers, []
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                link, _ = self.server.accept()
            except OSError:
                return
            with link:
                while True:
                    head = link.recv(16, socket.MSG_WAITALL)
                    if len(head) < 16:
                        break
                    size, number = struct.unpack_from("<ii", head)
                    body = link.recv(size - 16, socket.MSG_WAITALL)
                    words = (head + body).split(b"\0")
                    name = next((q for q in ("isMaster", "buildInfo", "listDatabases") if q.encode() in head + body), None)
                    self.asked.append((name, struct.unpack_from("<i", head, 12)[0]))
                    if name is None:
                        break
                    raw = bytearray(self.answers[name])
                    struct.pack_into("<i", raw, 8, number)
                    link.sendall(bytes(raw))
                    del words

    def close(self):
        self.server.close()


class MongoDB(unittest.TestCase):
    def test_versions_as_nmap_named_them(self):
        for name, answers in ANSWERS.items():
            with self.subTest(name):
                fake = Fake(answers)
                try:
                    got = mongoask.version("127.0.0.1", fake.port, 3.0)
                finally:
                    fake.close()
                self.assertEqual(got["version"], name.split()[0])
                kinds = {k for _, k in fake.asked}
                self.assertEqual(kinds, {2004} if name.startswith("3.4") else {2004, 2013})    # 3.4 (wire 5) only understands OP_QUERY

    def test_login_needed_or_not(self):
        for name, answers in ANSWERS.items():
            with self.subTest(name):
                fake = Fake(answers)
                try:
                    self.assertEqual(mongoask.open_without_login("127.0.0.1", fake.port, 3.0), "--auth" not in name)
                    row = {"address": "127.0.0.1", "port": fake.port, "service": "mongodb"}
                    self.assertEqual(defaults.read(row, 3.0, 0.0)["accepted"], [] if "--auth" in name else ["no login needed"])
                finally:
                    fake.close()

    def test_a_refusal_or_an_empty_list_is_a_closed_door(self):
        for name in (n for n in ANSWERS if "--auth" in n):
            doc = mongoask.reply(ANSWERS[name]["listDatabases"])
            self.assertEqual((doc["ok"], doc["code"]), (0.0, 13))
        # before the first user exists MongoDB answers a caller on its own machine "ok" with nothing it may show (8.0.4, seen in the lab)
        empty = bytearray(mongoask.message({"ok": 1.0, "databases": []}, 0))
        struct.pack_into("<i", empty, 12, 2013)
        fake = Fake({**ANSWERS["8.0.4"], "listDatabases": bytes(empty)})
        try:
            self.assertFalse(mongoask.open_without_login("127.0.0.1", fake.port, 3.0))
        finally:
            fake.close()

    def test_the_port_look_names_it(self):
        fake = Fake(ANSWERS["4.0.28"])
        try:
            row = services.look("127.0.0.1", fake.port, 2.0, 2.0)
        finally:
            fake.close()
        self.assertEqual((row["service"], row["product"], row["version"]), ("mongodb", "MongoDB", "4.0.28"))
        self.assertIn("wire version 7", row["extra"])
        self.assertNotIn("listDatabases", str(fake.asked))                # without --default-logins the list is not asked
        self.assertEqual(cvedata.PRODUCTS["MongoDB"], ("mongodb", "mongodb"))

    def test_bson_both_ways_and_damage(self):
        doc = {"a": 1, "b": 2**40, "c": "text", "d": {"e": True}, "f": [1, "x"], "g": 1.5}
        back, end = mongoask.unbson(mongoask.bson(doc))
        self.assertEqual(back, doc)
        for name, answers in ANSWERS.items():
            for raw in answers.values():
                for cut in (3, 16, 20, 40, len(raw) - 1):
                    with self.assertRaises((ValueError, struct.error)):
                        mongoask.reply(raw[:cut] if cut < len(raw) else raw[:-1], None) if cut != len(raw) - 1 else mongoask.unbson(raw[:-1], 36 if raw[12] == 1 else 21)


def reply6(number: int, duid: bytes) -> bytes:
    return bytes((7,)) + number.to_bytes(3, "big") + struct.pack(">HH", 2, len(duid)) + duid + struct.pack(">HH", 1, len(moreask.DUID)) + moreask.DUID


class Relay(unittest.TestCase):
    def test_another_card_in_the_identifier_points_to_a_relay(self):
        server = bytes.fromhex("000100012f0000005254001a2b3c")                    # DUID-LLT of 52:54:00:1a:2b:3c
        got = moreask.read_dhcp6(reply6(5, server), 5)
        self.assertIsNone(moreask.relay_hint(got, "fe80::5054:ff:fe1a:2b3c%eth0"))  # the same card answered
        hint = moreask.relay_hint(got, "fe80::5054:ff:fe99:8877%eth0")
        self.assertIn("either a relay passed", hint)
        self.assertIn("52:54:00:1a:2b:3c", hint)
        self.assertIsNone(moreask.relay_hint(got, "fe80::1234:5678:9abc:def0%eth0"))    # not built from a card address: nothing said
        en = moreask.read_dhcp6(reply6(6, bytes.fromhex("0002000009bf0102030405")), 6)     # DUID-EN holds no card address
        self.assertIsNone(moreask.relay_hint(en, "fe80::5054:ff:fe99:8877%eth0"))
        ll = moreask.read_dhcp6(reply6(7, bytes.fromhex("000300015254001a2b3c")), 7)       # DUID-LL
        self.assertIn("either a relay passed", moreask.relay_hint(ll, "fe80::5054:ff:fe99:8877"))


if __name__ == "__main__":
    unittest.main()
