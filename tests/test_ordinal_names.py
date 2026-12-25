"""Gap G2: functions imported by number (ordinal) from ws2_32, wsock32 and oleaut32 get their names from the format
pack packs/format_packs/ordinal-names, so the rules can see them and the import hash matches pefile's."""
import hashlib
import json
import unittest
from pathlib import Path
from unittest import mock

from forensicsre.core import packs
from forensicsre.engines.binary import capabilities, pe
from tests.builders import build_pe

ROOT = Path(__file__).resolve().parent.parent
PACK = ROOT / "packs" / "format_packs" / "ordinal-names"


def funcs(data, dll=0):
    return pe.parse(data)["imports"][dll]["functions"]


class TableTests(unittest.TestCase):
    def test_pack_is_valid(self):
        data = json.loads((PACK / "pack.json").read_text(encoding="utf-8"))
        self.assertEqual(packs.validate_manifest(data), [])
        self.assertEqual((data["id"], data["type"]), ("ordinal-names", "format"))

    def test_winsock_table_holds_only_the_classic_numbers(self):
        table = json.loads((PACK / "ordinals.json").read_text(encoding="utf-8"))["tables"]
        fixed = set(range(1, 24)) | set(range(51, 58)) | set(range(101, 117)) | {151, 500}
        self.assertEqual({int(n) for n in table["ws2_32.dll"]}, fixed)
        self.assertEqual(table["ws2_32.dll"]["23"], "socket")
        self.assertEqual(table["wsock32.dll"]["1"], "accept")
        self.assertEqual(table["oleaut32.dll"]["2"], "SysAllocString")


class ParserTests(unittest.TestCase):
    def test_winsock_numbers_get_names(self):
        f = funcs(build_pe(imports=[("WS2_32.dll", [23, 4, 3])]))
        self.assertEqual([x["name"] for x in f], ["socket", "connect", "closesocket"])
        self.assertEqual([x["ordinal"] for x in f], [23, 4, 3])
        self.assertTrue(all(x["name_from"] == "ordinal table" for x in f))

    def test_64_bit_program_too(self):
        f = funcs(build_pe(bits=64, imports=[("oleaut32.dll", [2, 6]), ("wsock32.dll", [1])]))
        self.assertEqual([x["name"] for x in f], ["SysAllocString", "SysFreeString"])

    def test_unknown_number_stays_a_number(self):
        f = funcs(build_pe(imports=[("ws2_32.dll", [300]), ("kernel32.dll", [5])]))
        self.assertEqual((f[0]["name"], f[0]["ordinal"]), (None, 300))
        self.assertNotIn("name_from", f[0])
        other = funcs(build_pe(imports=[("ws2_32.dll", [300]), ("kernel32.dll", [5])]), dll=1)
        self.assertEqual(other[0]["name"], None)

    def test_named_import_unchanged(self):
        f = funcs(build_pe(imports=[("ws2_32.dll", ["socket"])]))
        self.assertEqual(f[0]["name"], "socket")
        self.assertNotIn("name_from", f[0])

    def test_imphash_like_pefile(self):
        res = pe.parse(build_pe(imports=[("WS2_32.dll", [23, 4]), ("OLEAUT32.dll", [2])]))
        want = hashlib.md5(b"ws2_32.socket,ws2_32.connect,oleaut32.sysallocstring").hexdigest()
        self.assertEqual(res["imphash"], want)
        self.assertEqual(res["imphash_note"], "computed like pefile get_imphash")

    def test_imphash_note_when_a_number_is_not_in_the_table(self):
        res = pe.parse(build_pe(imports=[("ws2_32.dll", [300])]))
        self.assertIn("may differ from pefile", res["imphash_note"])

    def test_rules_see_the_name(self):
        facts = capabilities.build_features(pe.parse(build_pe(imports=[("ws2_32.dll", [23, 4])])))
        self.assertIn("socket", facts["import"])
        self.assertIn("connect", facts["import"])

    def test_missing_pack_fails_safely(self):
        with mock.patch.object(pe, "ORDINAL_PACK", ROOT / "no-such-folder" / "ordinals.json"):
            pe._ordinal_tables.cache_clear()
            try:
                res = pe.parse(build_pe(imports=[("ws2_32.dll", [23])]))
            finally:
                pe._ordinal_tables.cache_clear()
        self.assertEqual(res["imports"][0]["functions"][0]["name"], None)
        self.assertIn("may differ from pefile", res["imphash_note"])


if __name__ == "__main__":
    unittest.main()
