"""Live response collector (branch win-01). It runs on the computer of the test, so nothing it finds is printed or kept: the
tests look only for things they made themselves (their own process, their own socket)."""
import contextlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import addons  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

WANTED = {"system", "processes", "connections", "services", "sessions", "volumes", "neighbours", "autostart"}


@unittest.skipUnless(sys.platform in ("win32", "linux"), "only Windows and Linux are built")
class LiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.case = cases.new_case(Path(cls.temp.name) / "base")
        shutil.copytree(cases.ROOT / "addons" / "live_response", Path(cls.temp.name) / "base" / "addons" / "live_response")
        cls.module, cls.manifest = addons.load_entry(cases.ROOT, "live_response")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            s.listen()
            cls.port = s.getsockname()[1]
            cls.result = cls.module.collect(cls.case, manifest=cls.manifest)
        cls.data = json.loads(Path(cls.result["report_path"]).read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_sections(self):
        self.assertEqual(set(self.data["sections"]), WANTED)
        for name, s in self.data["sections"].items():
            self.assertTrue(s["touched"] or s["problems"], name)
            self.assertLessEqual(s["started"], s["finished"])

    def test_own_process(self):
        rows = {p["pid"]: p for p in self.data["sections"]["processes"]["rows"]}
        me = rows[os.getpid()]
        self.assertTrue(me["name"].lower().startswith("py"), "the name of this process")
        self.assertEqual(me["parent"], os.getppid())
        self.assertTrue(me["program"] and me["command"] and me["started"])

    def test_own_socket(self):
        self.assertTrue(any(c["local"] == f"127.0.0.1:{self.port}" and c["state"] == "listening" and c["pid"] == os.getpid()
                            for c in self.data["sections"]["connections"]["rows"]))

    def test_records(self):
        started, done = self.case.custody.entries()[-2:]
        self.assertEqual((started["action"], done["action"]), ("live_collection_started", "live_collection_finished"))
        self.assertTrue(done["detail"]["touched"])
        self.assertIn("changes", started["detail"]["note"])
        self.assertTrue(self.case.custody.verify()[0])
        f = self.case.findings.all()[-1]
        self.assertEqual(verdict_words(f.title + f.detail + " ".join(f.not_checked)), [])
        text = " ".join(f.not_checked)
        for must in ("memory", "hide", "administrator"):
            self.assertIn(must, text)

    def test_starts_no_program_and_opens_no_connection(self):
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("a program was started")), \
                mock.patch.object(socket, "create_connection", side_effect=AssertionError("network")):
            self.module.collect(self.case, manifest=self.manifest)

    def test_a_failing_part_does_not_stop_the_others(self):
        from forensicsre.platform import live
        with mock.patch.dict(live.PARTS, {"services": mock.Mock(side_effect=OSError("denied"))}):
            r = self.module.collect(self.case, manifest=self.manifest)
        data = json.loads(Path(r["report_path"]).read_text(encoding="utf-8"))
        self.assertIn("denied", data["sections"]["services"]["problems"][0])
        self.assertTrue(data["sections"]["processes"]["rows"])

    def test_cli_asks_first(self):
        base = ["--root", str(self.case.root), "collect", "--case", self.case.case_id]
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), mock.patch("builtins.input", return_value="no"):
            self.assertEqual(cli.main(base), 2)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            self.assertEqual(cli.main(base + ["--yes"]), 0)
        self.assertIn("this computer", out.getvalue())


if __name__ == "__main__":
    unittest.main()
