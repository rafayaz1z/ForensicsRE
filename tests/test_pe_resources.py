"""PE resources: every one hashed and typed by its content, saved only on request (branch pe-resources, gap G14)."""
import contextlib
import hashlib
import io
import json
import random
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from builders import build_pe  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.engines.binary import pe, resources  # noqa: E402

INNER = build_pe()
PNG = b"\x89PNG\r\n\x1a\n" + bytes(40)
DIB = struct.pack("<IiiHHIIiiII", 40, 16, 32, 1, 32, 0, 0, 0, 0, 0, 0) + b"\x10\x20" * 100
VERSION = struct.pack("<HHH", 92, 52, 0) + "VS_VERSION_INFO".encode("utf-16-le") + bytes(54)
GROUP = struct.pack("<HHH", 0, 1, 1) + bytes(14)
ITEMS = [(3, 1, 1033, DIB), (3, 2, 1033, PNG), (14, 1, 1033, GROUP), (16, 1, 1033, VERSION),
         (24, 1, 1033, b"\xef\xbb\xbf<?xml version='1.0'?><assembly/>"), (10, "PAYLOAD", 0, INNER),
         ("DATA", 7, 1031, b"PK\x03\x04" + bytes(30)), ("DATA", 8, 1031, b"hello resource"), ("DATA", 9, 0, b"")]


def examine(**kw):
    data = build_pe(resources=ITEMS, **kw)
    return data, resources.examine(data, pe.parse(data))


class ExamineTests(unittest.TestCase):
    def test_every_resource_is_hashed_and_typed_by_content(self):
        _, r = examine()
        self.assertEqual(r["not_examined"], 0)
        got = {(x["type"], x["name"]): x for x in r["items"]}
        self.assertEqual(len(got), 9)
        want = {("ICON", 1): "dib", ("ICON", 2): "png", ("GROUP_ICON", 1): "icon-group", ("VERSION", 1): "version-info",
                ("MANIFEST", 1): "xml", ("RCDATA", "PAYLOAD"): "pe", ("DATA", 7): "zip", ("DATA", 8): "text", ("DATA", 9): "empty"}
        self.assertEqual({k: x["content"] for k, x in got.items()}, want)
        for kind, name, lang, data in ITEMS:
            x = got[(pe.RESOURCE_TYPES.get(kind, kind), name)]
            self.assertEqual((x["sha256"], x["size"], x["lang"]), (hashlib.sha256(data).hexdigest(), len(data), lang))
        self.assertEqual([x["name"] for x in r["items"] if x["notable"]], [7, "PAYLOAD"])   # named types come first in the file

    def test_mz_alone_is_not_called_a_program(self):
        for blob, kind in ((b"MZ is how this text starts", "mz-start"), (b"\x1f\x8b\x00rest of it", "unknown"),
                           (b"BZhello", "unknown"), (bytes(50), "padding"), (b"\xff\xfeh\0i\0", "text"),
                           (b"RIFF\x10\0\0\0WAVEfmt ", "wave"), (b"MSFT\x02\0\x01\0", "typelib"),
                           (b"\0\0\x01\0\x02\0" + bytes(range(60)), "unknown"),
                           (struct.pack("<HHHBBBBHHII", 0, 1, 1, 16, 16, 0, 0, 1, 32, 9, 22) + b"123456789", "ico")):
            self.assertEqual(resources.content_kind(blob), kind, blob)

    def test_a_resource_outside_the_file_is_said(self):
        data = bytearray(build_pe(resources=[(10, 1, 0, b"A" * 600)]))
        at = data.find(b"A" * 600) - 16
        struct.pack_into("<I", data, at + 4, 90_000)
        x = resources.examine(bytes(data), pe.parse(bytes(data)))["items"][0]
        self.assertTrue(x["cut"])
        self.assertEqual(x["size"], 90_000)
        self.assertLess(x["stored"], 90_000)
        struct.pack_into("<I", data, at, 0x00FFFFFF)
        x = resources.examine(bytes(data), pe.parse(bytes(data)))["items"][0]
        self.assertEqual((x["sha256"], x["content"]), (None, "not readable"))

    def test_limits(self):
        data = build_pe(resources=[(10, i, 0, b"x" * 1000) for i in range(50)])
        with mock.patch.object(resources, "MAX_TOTAL", 10_000):
            r = resources.examine(data, pe.parse(data))
        self.assertEqual((len(r["items"]), r["not_examined"]), (10, 40))

    def test_no_resources_and_other_files(self):
        self.assertEqual(resources.examine(b"", {"ok": False})["items"], [])
        data = build_pe()
        self.assertEqual(resources.examine(data, pe.parse(data))["items"], [])

    def test_damaged_files_never_crash(self):
        data, r = build_pe(resources=ITEMS), random.Random(9)
        start = data.find(b"\x89PNG") - 900
        for _ in range(500):
            b = bytearray(data)
            for _ in range(r.randint(1, 10)):
                b[r.randrange(start, len(b))] = r.randrange(256)
            resources.examine(bytes(b), pe.parse(bytes(b)))


class FileNameTests(unittest.TestCase):
    """Item f (2026-12-19): a "-" in a resource name stays a "-" in the saved file name."""
    def name(self, text):
        return resources.file_name({"number": 7, "type": "RCDATA", "name": text, "lang": 1033})

    def test_hyphen_is_kept(self):
        self.assertEqual(self.name("PAY-LOAD_1"), "00007-RCDATA-PAY-LOAD_1-1033.bin")

    def test_names_from_the_file_still_cannot_leave_the_folder(self):
        self.assertEqual(self.name("..\\..\\a b/c:d"), "00007-RCDATA-_a_b_c_d-1033.bin")
        for bad in ("../x", "\u202ex", "a\x00b", "con", "-", "x" * 900):
            with self.subTest(name=bad[:8]):
                self.assertRegex(self.name(bad), r"\A00007-RCDATA-[A-Za-z0-9_-]{1,40}-1033\.bin\Z")


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.case = cases.new_case(self.base)

    def analyze(self, data, *args):
        ev = cases.add_evidence(self.case, f"p{len(self.case.evidence.all())}.bin", data)
        return self.run_module(ev["id"], *args), ev

    def run_module(self, evidence_id, *args):
        from forensicsre.core import addons
        module, manifest = addons.load_entry(cases.ROOT, "programs_malware")
        return module.run(self.case, evidence_id, root=cases.ROOT, manifest=manifest,
                          **({"extract_resources": True} if "--extract-resources" in args else {}))

    def report(self, result):
        return json.loads(Path(result["report_path"]).read_text(encoding="utf-8"))

    def test_saved_only_when_asked(self):
        result, ev = self.analyze(build_pe(resources=ITEMS))
        self.assertEqual([p for p in (self.case.dir / "work").iterdir() if p.is_dir()], [])
        self.assertEqual(len(self.report(result)["resources"]["items"]), 9)
        finding = next(f for f in self.case.findings.all() if "resources" in f.tags)
        self.assertEqual(finding.title, "Program resources hold other files: 1 program, 1 archive")
        self.assertFalse(any("not analyzed" in n for n in finding.not_checked))        # since re-08 they are (nested.py)
        self.assertEqual((finding.severity, finding.tags), ("info", ["resources", "embedded-file"]))
        for part in ("RCDATA PAYLOAD", hashlib.sha256(INNER).hexdigest(), "--extract-resources"):
            self.assertIn(part, finding.detail)
        self.assertTrue(finding.not_checked)

    def test_extract(self):
        data = build_pe(resources=ITEMS + [(10, "AGAIN", 0, INNER)])
        result, ev = self.analyze(data, "--extract-resources")
        folder = self.case.dir / "work" / f"{ev['id']}-programs_malware-001-resources"
        saved = {p.name: p.read_bytes() for p in folder.iterdir()}
        items = self.report(result)["resources"]["items"]
        self.assertEqual(len(items), 10)
        for x in items:
            if x["size"]:
                self.assertEqual(hashlib.sha256(saved[x["saved_as"]]).hexdigest(), x["sha256"])
            else:
                self.assertIsNone(x["saved_as"])
        self.assertEqual(len(saved), 8)                       # the same bytes are saved once, the empty one not at all
        self.assertTrue(all(n.endswith(".bin") for n in saved))
        self.assertIn("Resources: 10", result["summary_text"])
        done = [e["detail"] for e in self.case.custody.entries() if e["action"] == "analysis_finished"][-1]
        self.assertEqual(done["resources_saved"], 8)
        self.assertTrue(self.case.custody.verify()[0])
        self.assertEqual(hashlib.sha256(Path(ev["path"]).read_bytes()).hexdigest(), ev["sha256"])

    def test_names_from_the_file_cannot_leave_the_folder(self):
        result, ev = self.analyze(build_pe(resources=[("..\\..\\x", "/etc/CON:\u202e", 0, b"abc")]), "--extract-resources")
        folder = self.case.dir / "work" / f"{ev['id']}-programs_malware-001-resources"
        names = [p.name for p in folder.iterdir()]
        self.assertEqual(len(names), 1)
        self.assertRegex(names[0], r"^[A-Za-z0-9_-]+\.bin$")

    def test_ordinary_resources_make_no_finding(self):
        result, _ = self.analyze(build_pe(resources=ITEMS[:5]))
        self.assertFalse([f for f in self.case.findings.all() if "resources" in f.tags])

    def test_option_only_for_this_addon(self):
        ev, err = cases.add_evidence(self.case, "x.bin", INNER), io.StringIO()
        with contextlib.redirect_stdout(err), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.base), "analyze", "--case", "T3B", "--evidence", ev["id"],
                             "--addon", "disk", "--extract-resources"])
        self.assertEqual(code, 2)
        self.assertIn("only with --addon programs_malware", err.getvalue())


if __name__ == "__main__":
    unittest.main()
