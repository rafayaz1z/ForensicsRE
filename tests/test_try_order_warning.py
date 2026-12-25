"""final-fix warned above every function that holds try/finally ("the order of code around try/finally may differ from the original", G69).
reva-final-01: the shapes were repaired and 0 of 187,144 rebuilt random functions differ (docs/oracle/python-forms-final01-2026-12-23.txt),
so the warning is gone. The finding says how the rebuilding was checked, and that this was not done for the file itself."""
import importlib.util
import json
import marshal
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

PHRASE = "the order of code around try/finally may differ from the original"
FINALLY = "def f(a):\n    try:\n        a = g(a)\n    finally:\n        h(a)\n    return a\n"
ELSE_RETURNS = "def f(a):\n    try:\n        a = g(a)\n    except KeyError:\n        a = 0\n    else:\n        return a\n    return 1\n"
PLAIN = "def f(a):\n    try:\n        a = g(a)\n    except KeyError:\n        a = 0\n    return a\n"


class CodeViewerTests(unittest.TestCase):
    def analyze(self, source: str):
        data = importlib.util.MAGIC_NUMBER + bytes(12) + marshal.dumps(compile(source, "t.py", "exec"))
        with tempfile.TemporaryDirectory() as tmp:
            box = Path(tmp)
            (box / "t.pyc").write_bytes(data)
            case = cases.new_case(box / "cases")
            case.evidence.add(box / "t.pyc")
            res = cases.analyze(case, "E001", "code_viewer")
            report = json.loads(Path(res["report_path"]).read_text("utf-8"))
            text = (case.dir / "work" / report["rebuilt_source"]["file"]).read_text("utf-8")
            finding = case.findings.all()[-1]
            return (finding if isinstance(finding, dict) else vars(finding)), report, text

    def test_no_warning_any_more_and_the_check_is_named(self):
        for source in (FINALLY, ELSE_RETURNS, PLAIN):
            with self.subTest(source=source):
                finding, report, text = self.analyze(source)
                self.assertNotIn("# Warning:", text)
                self.assertNotIn(PHRASE, " ".join(finding["not_checked"]))
                self.assertTrue(any("random functions" in x and "not on this file" in x for x in finding["not_checked"]))
                self.assertTrue(any("earlier error" in x for x in finding["not_checked"]))
                self.assertIn(source.rstrip() if source is not ELSE_RETURNS else "        return 1\n    return a", text)


if __name__ == "__main__":
    unittest.main()
