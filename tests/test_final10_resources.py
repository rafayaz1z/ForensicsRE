"""Menus, dialogs, text tables, shortcuts and message tables in resources (reva-final-10, gap G14). The program is our own (lab/resource_sample.rc, compiled by GNU windres)."""
import lzma
import random
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre.engines.binary import pe, resources, restext  # noqa: E402

DATA = lzma.decompress((ROOT / "tests" / "data" / "final10" / "resources.xz").read_bytes())


def message_table(*texts):
    body = b""
    for t in texts:
        raw = (t + "\r\n").encode("utf-16-le") + b"\0\0"
        raw += b"\0" * (-len(raw) % 4)
        body += struct.pack("<HH", 4 + len(raw), 1) + raw
    return struct.pack("<IIII", 1, 1, len(texts), 16) + body


class ProgramTests(unittest.TestCase):
    def test_every_kind_is_read(self):
        got = [(x["type"], x["name"], x["content"], x.get("texts"), x["notable"]) for x in resources.examine(DATA, pe.parse(DATA))["items"]]
        self.assertEqual(got, [("MENU", 1, "menu", ["&File", "&Open...", "&Recent", "one", "&Help"], False), ("MENU", 2, "menu", ["&Tools", "Search", "More", "Deep", "End"], False),
                               ("DIALOG", 3, "dialog", ["Old form", "Your name:", "OK"], False), ("DIALOG", 4, "dialog", ["New form \u00e4", "Start now"], False),
                               ("STRING", 1, "text-table", ["first text", "second text"], False), ("STRING", 2, "text-table", ["in the next table"], False), ("ACCELERATOR", 5, "shortcuts", [], False)])

    def test_message_table(self):
        self.assertEqual(restext.read(message_table("one", "two %1"), "MESSAGETABLE"), ("message-table", ["one\r\n", "two %1\r\n"]))


class DoubtTests(unittest.TestCase):
    def blobs(self):
        return [(x["type"], DATA[x["offset"]:x["offset"] + x["size"]]) for x in pe.parse(DATA)["resources"]] + [("MESSAGETABLE", message_table("one", "two"))]

    def test_the_label_alone_is_not_believed(self):
        for label, blob in self.blobs():
            with self.subTest(label):
                self.assertIsNone(restext.read(b"\x90\x90\xe8\x01\x02\x03\x04" * 30, label))
                self.assertIsNone(restext.read(blob[:len(blob) // 2], label))
                self.assertIsNone(restext.read(blob + b"MZ\x90\0" + bytes(60) + b"more", label))       # something hidden behind it
                self.assertIsNone(restext.read(blob, "RCDATA"))
                self.assertIsNone(restext.read(b"", label))

    def test_damaged_content_never_stops_the_tool(self):
        r = random.Random(14)
        for label, blob in self.blobs() * 40:
            bad = bytearray(blob)
            for _ in range(r.randint(1, 6)):
                bad[r.randrange(len(bad))] = r.randrange(256)
            got = restext.read(bytes(bad[:r.randint(1, len(bad))]), label)
            self.assertTrue(got is None or isinstance(got[1], list))


if __name__ == "__main__":
    unittest.main()
