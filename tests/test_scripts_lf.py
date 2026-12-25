"""final-fix: shell scripts must reach Linux with LF line ends. Tour step 89 failed on main (b34bb3c) because the Windows checkout wrote
lab/vx17_snmpd.sh with CR LF (core.autocrlf) and bash stopped with "syntax error near unexpected token $'in\\r'"."""
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _stored_scripts() -> dict:
    """{path: bytes} of every tracked .sh file as git stores it; without git (the Ubuntu copy made by git archive) the files on disk are those bytes."""
    if (ROOT / ".git").exists() and shutil.which("git"):
        names = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "*.sh"], capture_output=True, check=True).stdout.split(b"\0")
        out = {}
        for name in filter(None, names):
            out[name.decode("utf-8")] = subprocess.run(["git", "-C", str(ROOT), "cat-file", "blob", f"HEAD:{name.decode('utf-8')}"],
                                                       capture_output=True, check=True).stdout
        return out
    # only the parts below ROOT count: a copy that itself lies in a folder named out (lab/out/...) must still find its scripts (rx-29)
    return {str(p.relative_to(ROOT)): p.read_bytes() for p in ROOT.rglob("*.sh")
            if not {"cases", "out"} & set(p.relative_to(ROOT).parts)}


class ScriptsHaveLfEndings(unittest.TestCase):
    def test_gitattributes_keeps_shell_scripts_lf(self):
        lines = (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
        self.assertIn("*.sh text eol=lf", [l.strip() for l in lines])

    def test_no_tracked_script_is_stored_with_cr(self):
        scripts = _stored_scripts()
        self.assertIn("vx17_snmpd.sh", {Path(p).name for p in scripts})
        self.assertEqual([p for p, data in scripts.items() if b"\r" in data], [])


if __name__ == "__main__":
    unittest.main()
