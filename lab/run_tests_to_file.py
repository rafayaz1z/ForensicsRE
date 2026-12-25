"""LAB ONLY. Runs the whole test suite (same as "py -3.14 -m unittest discover -s tests") and writes the output to a file
in docs/oracle/ with open(), because tonight's rules allow no output redirects.

    py -3.14 lab/run_tests_to_file.py

The output name is set in OUTPUT_NAME below (edit it before each use). Reads and writes only inside the project.
The test suite itself makes and removes temporary folders, as it always does.
"""
import sys
import unittest
from io import StringIO
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT_NAME = "stage3f2-rule-id-tests-first-2026-12-12.txt"
HEADER = ("Tests first for the 3f2 follow-up (share rule renamed R9 -> R10, because rule 9 of docs/STAGE3_PLAN.md section 6 is the chat helper rule) and Stage 3 task 4 (Coverage Board, manifests, docs/REPORT_FORMAT.md), session 2026-12-12b, run on Windows 11 on the OLD code (commit d37d159 plus the edited tests/test_stage3f2_share.py and the new tests/test_stage3_board.py; no other file changed).\n"
          "Made with: py -3.14 lab/run_tests_to_file.py (unittest discovery of tests/, written by the script).\n\n")

if len(sys.argv) == 3:                      # session c: output name and description as arguments
    OUTPUT_NAME = sys.argv[1]
    HEADER = (sys.argv[2] + "\nMade with: py -3.14 lab/run_tests_to_file.py NAME DESCRIPTION (unittest discovery "
              "of tests/, written by the script).\n\n")
sys.path.insert(0, str(ROOT))
stream = StringIO()
suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT / "tests"))
result = unittest.TextTestRunner(stream=stream, verbosity=1).run(suite)
out = ROOT / "docs" / "oracle" / OUTPUT_NAME
with open(out, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(HEADER + f"Python {sys.version.split()[0]}\n\n" + stream.getvalue())
print(f"written {out.relative_to(ROOT)}: ran {result.testsRun}, failures {len(result.failures)}, "
      f"errors {len(result.errors)}, ok={result.wasSuccessful()}")
