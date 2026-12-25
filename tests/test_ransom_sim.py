"""Lab ransomware simulator (lab/demo/ransom_sim.py, owner request 2026-12-14, demo scenario 2). LAB ONLY.

It stands in for ransomware on made-up evidence: it packs the dummy files of a lab folder into an archive
("exfiltration"), writes one log line about an upload, encrypts each file with AES-256-CBC (openssl enc, because
Python's standard library has no AES), renames it to NAME.locked, deletes the original and drops a ransom note.
Safety rules tested here:
  * it acts only inside folders that hold the lab marker file with the exact marker text, never elsewhere;
  * it refuses symbolic links, more than MAX_FILES files and files over MAX_FILE bytes;
  * it never opens a network connection (the "upload" is only a log line) and runs openssl with an argument list;
  * the passphrase is returned for the ground truth, so every file can be decrypted again.
"""
import hashlib
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("ransom_sim", ROOT / "lab" / "demo" / "ransom_sim.py")
sim = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sim)
HAVE_OPENSSL = shutil.which("openssl") is not None


def sha(b):
    return hashlib.sha256(b).hexdigest()


class SimTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.share = self.base / "share"
        self.stage = self.base / "stage"
        for d in (self.share / "docs" / "sub", self.stage):
            d.mkdir(parents=True)
        self.files = {"docs/a.docx": b"A" * 3000, "docs/sub/b.xlsx": bytes(range(256)) * 8, "c.txt": b"plain\n" * 200}
        for rel, data in self.files.items():
            (self.share / rel).write_bytes(data)

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def marked(self):
        sim.mark(self.share)
        sim.mark(self.stage)

    def run_sim(self, **kw):
        args = dict(target=self.share, exfil_dir=self.stage, log_path=self.share / "logs" / "transfer.log",
                    passphrase="lab-demo-passphrase")
        args.update(kw)
        return sim.simulate(**args)

    def snapshot(self):
        return {p.relative_to(self.base).as_posix(): p.read_bytes() for p in self.base.rglob("*") if p.is_file()}

    def test_refuses_unmarked_target(self):
        before = self.snapshot()
        with self.assertRaises(ValueError) as cm:
            self.run_sim()
        self.assertIn("marker", str(cm.exception))
        self.assertEqual(self.snapshot(), before)

    def test_refuses_wrong_marker_text_and_unmarked_exfil_and_outside_log(self):
        (self.share / sim.MARKER).write_text("something else", encoding="utf-8")
        sim.mark(self.stage)
        with self.assertRaises(ValueError):
            self.run_sim()
        sim.mark(self.share)
        other = self.base / "other"
        other.mkdir()
        with self.assertRaises(ValueError):
            self.run_sim(exfil_dir=other)
        with self.assertRaises(ValueError):
            self.run_sim(log_path=self.base / "outside.log")

    def test_refuses_too_many_and_too_big(self):
        self.marked()
        with self.assertRaises(ValueError):
            self.run_sim(max_files=2)
        with self.assertRaises(ValueError):
            self.run_sim(max_file=100)
        self.assertTrue((self.share / "c.txt").exists())

    @unittest.skipUnless(hasattr(os, "symlink"), "no symlinks")
    def test_refuses_symlink(self):
        self.marked()
        try:
            os.symlink(self.base / "outside.txt", self.share / "link.txt")
        except OSError:
            self.skipTest("symlinks not allowed here")
        with self.assertRaises(ValueError) as cm:
            self.run_sim()
        self.assertIn("link", str(cm.exception))

    @unittest.skipUnless(HAVE_OPENSSL, "openssl not installed")
    def test_full_run(self):
        self.marked()
        out = self.run_sim(delete_archive=False)
        self.assertEqual(len(out["encrypted"]), 3)
        for rec in out["encrypted"]:
            orig = self.share / rec["original"]
            locked = self.share / rec["locked"]
            self.assertFalse(orig.exists())
            self.assertEqual(rec["locked"], rec["original"] + ".locked")
            data = locked.read_bytes()
            self.assertTrue(data.startswith(b"Salted__"))
            self.assertEqual(sha(data), rec["locked_sha256"])
            back = sim.decrypt(locked, "lab-demo-passphrase")
            self.assertEqual(sha(back), rec["original_sha256"])
            self.assertEqual(rec["original_sha256"], sha(self.files[rec["original"]]))
        self.assertEqual(sorted(out["notes"]), ["README_RESTORE.txt", "docs/README_RESTORE.txt",
                                                 "docs/sub/README_RESTORE.txt"])
        self.assertIn("bitcoin", (self.share / "README_RESTORE.txt").read_text(encoding="utf-8"))
        with zipfile.ZipFile(self.stage / out["archive"]["name"]) as z:
            self.assertEqual(sorted(z.namelist()), sorted(self.files))
        self.assertEqual(out["archive"]["sha256"], sha((self.stage / out["archive"]["name"]).read_bytes()))
        log = (self.share / "logs" / "transfer.log").read_text(encoding="utf-8")
        self.assertEqual(log.strip(), out["log_line"])
        self.assertIn(out["archive"]["name"], log)
        self.assertIn("upload", log)
        self.assertTrue((self.share / sim.MARKER).exists())
        self.assertEqual(out["cipher"], "AES-256-CBC (openssl enc -pbkdf2 -salt)")

    @unittest.skipUnless(HAVE_OPENSSL, "openssl not installed")
    def test_archive_deleted_by_default(self):
        self.marked()
        out = self.run_sim()
        self.assertTrue(out["archive"]["deleted"])
        self.assertFalse((self.stage / out["archive"]["name"]).exists())

    def test_no_network_and_no_shell(self):
        code = (ROOT / "lab" / "demo" / "ransom_sim.py").read_text(encoding="utf-8")
        for word in ("socket", "urllib", "http.client", "requests", "shell=True", "os.system", "os.popen"):
            self.assertNotIn(word, code)


if __name__ == "__main__":
    unittest.main()
