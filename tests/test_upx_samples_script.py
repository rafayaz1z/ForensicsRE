"""lab/upx_samples.sh (lab only): no hidden errors, and it writes only below lab/out (item h, 2026-12-19).
The real script runs in bash with stub compilers and a stub upx; nothing is compiled, packed or run."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "lab" / "upx_samples.sh"
BASH = shutil.which("bash")
GCC = '#!/bin/bash\nwhile [ $# -gt 0 ]; do [ "$1" = "-o" ] && echo bin > "$2"; shift; done\n'
UPX = ('#!/bin/bash\ncase "$*" in *"${FRE_FAIL:-none}"*) echo "upx: CantPackException: stub"; exit 2 ;; esac\n'
       'while [ $# -gt 0 ]; do [ "$1" = "-o" ] && echo packed > "$2"; shift; done\nexit 0\n')


@unittest.skipUnless(BASH, "bash not found")
class ScriptTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        (self.base / "lab" / "out").mkdir(parents=True)
        shutil.copy(SCRIPT, self.base / "lab" / "upx_samples.sh")
        tools = self.base / "bin"
        tools.mkdir()
        for name, body in (("x86_64-w64-mingw32-gcc", GCC), ("i686-w64-mingw32-gcc", GCC), ("gcc", GCC), ("upx", UPX)):
            (tools / name).write_bytes(body.encode())
            (tools / name).chmod(0o755)

    def run_script(self, *args, cwd=None, fail="none"):
        env = {**os.environ, "FRE_FAIL": fail}
        prog = 'export PATH="$(cd "$0" && pwd):$PATH"; s=$1; shift; exec bash "$s" "$@"'
        r = subprocess.run([BASH, "-c", prog, (self.base / "bin").as_posix(),
                            (self.base / "lab" / "upx_samples.sh").as_posix(), *args], cwd=cwd or self.base,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=120)
        return r.returncode, r.stdout.decode("utf-8", "replace")

    def test_makes_seventeen_samples_below_lab_out(self):
        code, out = self.run_script("lab/out/upx-a")
        self.assertEqual(code, 0, out)
        self.assertEqual(len(list((self.base / "lab" / "out" / "upx-a").glob("upx-*"))), 17)

    def test_refuses_every_other_place(self):
        (self.base / "lab" / "out" / "old").mkdir()
        for target in ("elsewhere", "lab/x", "lab/out", "lab/out/../x", str(self.base.as_posix()) + "/y", "lab/out/old", ""):
            with self.subTest(target=target):
                before = sorted(str(p) for p in self.base.rglob("*"))
                code, out = self.run_script(target)
                self.assertNotEqual(code, 0)
                self.assertIn("REFUSED", out)
                self.assertEqual(sorted(str(p) for p in self.base.rglob("*")), before)
        self.assertNotEqual(self.run_script()[0], 0)

    def test_a_failed_command_is_printed_and_stops(self):
        for fail in ("--nrv2d", "--best", "-l"):
            with self.subTest(command=fail):
                code, out = self.run_script(f"lab/out/f{fail}", fail=fail)
                self.assertNotEqual(code, 0)
                self.assertIn("FAILED", out)
                self.assertIn("CantPackException: stub", out)
                self.assertIn(fail, out)

    def test_nothing_is_sent_to_dev_null(self):
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("/dev/null", text)
        self.assertNotIn("|| true", text)


if __name__ == "__main__":
    unittest.main()
