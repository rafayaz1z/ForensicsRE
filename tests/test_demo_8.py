"""Demo scenario 8 (docs/DEMO_RUNBOOK_8.md): new evidence types; its steps, its files and its place in the runners."""
import contextlib
import hashlib
import io
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lab"))
import demo_gui  # noqa: E402
import demo_run as dr  # noqa: E402
from forensicsre import cli  # noqa: E402

BOOK = (ROOT / "docs" / "DEMO_RUNBOOK_8.md").read_text(encoding="utf-8")


class Scenario8Tests(unittest.TestCase):
    def setUp(self):
        self.rows = dr.file_steps(8, "DEMO8-X")

    def test_steps(self):
        first = [a[0] if a[0] != "evidence" else " ".join(a[:2]) for a, _ in self.rows]
        for must in ("init", "copy", "evidence add", "analyze", "search", "powershell", "evidence verify", "custody", "report"):
            self.assertIn(must, first)
        self.assertFalse([x for a, want in self.rows for x in a + want if "DEMO-P8" in x])
        self.assertTrue(all(want for _, want in self.rows))

    def test_files_are_ours_and_listed(self):
        listed = {k: v for k, v in dr.file_hashes().items() if k.startswith("lab/demo8/")}
        self.assertEqual(sorted(listed), ["lab/demo8/stick.E01", "lab/demo8/traffic.pcap"])
        for name, want in listed.items():
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), want)
        used = {x for a, _ in self.rows for x in a if x.startswith("lab/")}
        self.assertEqual(used, set(listed))

    def test_the_collector_never_runs_on_this_pc(self):
        for a, want in self.rows:
            self.assertNotEqual(a[0], "collect")
            if "collect" in " ".join(a):
                self.assertTrue(a[1].startswith("ssh forensicsre-vm "), a)
                self.assertIn("NAME-HIDDEN", a[1])                      # the name of the VM's owner is not shown
        self.assertEqual(sum("run.py collect" in " ".join(a) for a, _ in self.rows), 1)

    def test_every_run_py_command_is_one_the_tool_knows(self):
        parser = cli.build_parser()
        for a, _ in self.rows:
            if a[0] != "powershell":
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    try:
                        parser.parse_args(a)
                    except SystemExit:
                        self.fail(f"{a}: {err.getvalue()}")

    def test_one_plain_sentence_for_every_step(self):
        steps = re.findall(r"^\|\s*(\d+)\s*\|", BOOK, re.M)
        said = re.findall(r'^(\d+)\. "[^"]+"$', BOOK, re.M)
        self.assertEqual(said, steps)

    def test_copy_block_holds_the_same_commands(self):
        block = re.search(r"```\n(.*?)```", BOOK, re.S)[1].splitlines()
        rows = [r["command"] for r in dr.runbook(8)]
        self.assertEqual([re.sub(r"  # step \d+$", "", x).replace("DEMO-P8-LIVE", "DEMO-P8") for x in block], rows)

    def test_gui_run(self):
        self.assertEqual(demo_gui.SCENARIO["gui-8"], 8)
        self.assertTrue({"network", "search", "copy"} <= set(demo_gui.PAGES[8]))
        got = {a[0]: demo_gui.to_gui(a, "DEMO8-X") for a, _ in self.rows if a[0] in ("copy", "search")}
        self.assertEqual(got["copy"][1:], ("c/DEMO8-X/do/copy", {"source": str(ROOT / "lab" / "demo8" / "stick.E01"), "name": "stick-copy.E01"}))
        self.assertEqual(got["search"][1:], ("c/DEMO8-X/do/search", {"text": "LANTERN-7", "pattern": "[a-z]+@demo[.]invalid"}))


if __name__ == "__main__":
    unittest.main()
