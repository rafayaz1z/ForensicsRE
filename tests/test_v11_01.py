"""1.1 step 1 (G70): Choose analyses pre-ticks Windows Activity for jump lists (automatic and custom) and Recycle Bin
records ($I files). The type is found by content, with the same checks the add-on's own readers use, never by name."""
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from document_builders import ole  # noqa: E402
from gui2test import V2Case, findings, run_cli  # noqa: E402
from hive_builder import filetime  # noqa: E402
from prefetch_builder import build_lnk, wide  # noqa: E402
from test_jumplists import T0, automatic, custom, group  # noqa: E402

from forensicsre.helper import rules  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def recycle_v2(path: str) -> bytes:
    return struct.pack("<QQQI", 2, 1234, filetime(T0), len(path) + 1) + wide(path) + b"\0\0"


def recycle_v1(path: str) -> bytes:
    return struct.pack("<QQQ", 1, 1234, filetime(T0)) + (wide(path) + b"\0\0").ljust(520, b"\0")


def samples() -> dict:
    """{name: (bytes, evidence type)}. Our own bytes only; nothing comes from a real computer."""
    return {
        "auto.bin": (automatic(), "jump_list"),
        "custom.bin": (custom(group("Tasks", build_lnk("C:\\a.txt"))), "jump_list"),
        "empty_custom.bin": (custom(), "jump_list"),                     # its first 8 bytes look like a $I version 2
        "record10.bin": (recycle_v2("C:\\Users\\lab\\plan.txt"), "recycle_bin"),
        "record7.bin": (recycle_v1("C:\\old.txt"), "recycle_bin"),
        "record_long.bin": (recycle_v2("C:\\" + "a" * 3000), "recycle_bin"),     # longer than the bytes read first
    }


class ByContent(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def kind(self, data, name):
        p = self.tmp / name
        p.write_bytes(data)
        return rules.content_type({"type": "unidentified", "path": str(p)})

    def test_each_type_whatever_the_name(self):
        for name, (data, want) in samples().items():
            for fname in (name, "renamed.doc"):
                with self.subTest(name=name, as_name=fname):
                    self.assertEqual(self.kind(data, fname), want)

    def test_names_alone_and_near_misses_are_not_enough(self):
        others = {
            "$IABC123.txt": b"just text\n",
            "9b9cdc69c1c24e2b.automaticDestinations-ms": ole({"WordDocument": b"x" * 600}),   # an OLE file, no DestList
            "1b4dd67f29cb1962.customDestinations-ms": b"\2\0\0\0" + bytes(200),
            "cut_record": recycle_v2("C:\\a.txt")[:30],
            "old_with_wrong_size": recycle_v1("C:\\a.txt") + b"x",
            "cut_custom": custom(group("Tasks", build_lnk("C:\\a.txt")))[:-4],
            "ole_header_only": bytes.fromhex("d0cf11e0a1b11ae1") + bytes(100),
        }
        for name, data in others.items():
            with self.subTest(name=name):
                self.assertEqual(self.kind(data, name), "unidentified")

    def test_the_manifest_suggests_windows_activity(self):
        addons = rules.load_addons(ROOT)
        for kind in ("jump_list", "recycle_bin"):
            self.assertEqual(rules.addons_for_type(kind, addons), ["windows_activity"])


class PreTicked(V2Case):
    def test_choose_analyses_and_the_add_on_reads_what_was_ticked(self):
        run_cli(self.root, "init", "--case-id", "JL-1", "--examiner", "T", "--title", "Types", "--authorized")
        types = samples()
        for name, (data, _) in types.items():
            (self.tmp / name).write_bytes(data)
            self.assertEqual(run_cli(self.root, "evidence", "add", str(self.tmp / name), "--case", "JL-1")[0], 0)
        plan = self.v2_json("c/JL-1/api/analyses")[1]["evidence"]
        self.assertEqual([e["ticked"] for e in plan], [["windows_activity"]] * len(types))
        for e, (_, kind) in zip(plan, types.values()):
            self.assertTrue(e["label"].startswith("Windows jump list" if kind == "jump_list" else "Recycle Bin record"), e["label"])
        page = self.v2("c/JL-1/analyses")[1]
        for n in range(1, len(types) + 1):
            self.assertIn(f'value="E{n:03d}:windows_activity" checked>', page)
            self.assertIn(f'value="E{n:03d}:programs_malware">', page)
        for eid in ("E001", "E004"):                      # the ticked add-on really reads these files
            code, out = run_cli(self.root, "analyze", "--case", "JL-1", "--evidence", eid, "--addon", "windows_activity")
            self.assertEqual(code, 0, out)
        said = " ".join(d["title"] + " " + d["detail"] for d in findings(self.root, "JL-1"))
        self.assertIn("plan.txt", said)
        self.assertNotIn("could not", said.lower())


if __name__ == "__main__":
    unittest.main()
