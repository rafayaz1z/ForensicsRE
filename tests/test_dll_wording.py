"""The program summary of a DLL says nothing about a window (item c, 2026-12-19). A library runs inside the program that
loads it, so its subsystem field does not decide whether a window or a console opens."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from builders import build_pe  # noqa: E402
from forensicsre.engines.binary import capabilities, pe, summary  # noqa: E402


def lines(**kw):
    data = build_pe(**kw)
    data = data[0] if isinstance(data, tuple) else data
    parsed = pe.parse(data)
    return summary.summarize(parsed, None, capabilities.analyze(data, parsed))


class DllWordingTests(unittest.TestCase):
    def test_dll_names_no_window(self):
        for subsystem in (2, 3):
            with self.subTest(subsystem=subsystem):
                s = lines(dll=True, subsystem=subsystem)
                for text in (s["headline"], s["lines"][0]):
                    self.assertIn("library (DLL), for 32-bit Intel/AMD (x86)", text)
                    self.assertNotIn("window)", text)
                    self.assertNotIn("GUI", text)
                    self.assertNotIn("console", text)

    def test_programs_keep_it(self):
        self.assertIn("program (EXE), console (text window), for", lines(subsystem=3)["headline"])
        self.assertIn("program (EXE), with windows (GUI), for", lines(subsystem=2)["headline"])

    def test_other_dll_subsystems_keep_their_name(self):
        self.assertIn("library (DLL), native (driver or system component), for", lines(dll=True, subsystem=1)["headline"])


if __name__ == "__main__":
    unittest.main()
