"""vx-19 (gap G58): Debian's weak OpenSSL keys of 2008 in TLS keys, certificates and requests, and OpenVPN static keys. Data in
tests/data/vx19: keys of our own, made with openssl and openvpn (lab/make_weak_samples.sh); "bad" means: it stands in the small test list of
tests/weaklists.py, not that it is a real weak key. answers.txt: the answer of the lists' own way (openssl ... -modulus | sha1sum,
sed | md5sum, grep in the list). login-answer.txt: what the login script printed for a folder tree with some of these files in the VM.
The real lists do not come with the tool (release 1.0)."""
import base64
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import weaklists  # noqa: E402

from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.scan import remote, tlslook, weaktls  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "tests" / "data" / "vx19"
ANSWERS = {line.split()[0]: (line.split()[1].replace("-", " "), line.split()[2]) for line in (DATA / "answers.txt").read_text(encoding="utf-8").splitlines()
           if line and not line.startswith("answers")}


class Lists(unittest.TestCase):
    def setUp(self):
        here = weaklists.installed()
        here.__enter__()
        self.addCleanup(here.__exit__, None, None, None)

    def test_every_file_as_the_lists_own_way_says(self):
        for name, (state, fingerprint) in ANSWERS.items():
            if not (DATA / name).exists():
                continue
            rows, _ = weaktls.scan_text((DATA / name).read_bytes().decode("latin-1"))
            self.assertEqual([(r["state"], r["fingerprint"][-20:]) for r in rows], [(state, fingerprint)], name)

    def test_the_forms(self):
        got = {n: weaktls.scan_text((DATA / n).read_bytes().decode("latin-1"))[0][0]["what"] for n in ("bad_rsa.key", "bad_rsa_pkcs8.key", "bad_rsa_4096_public.pem", "bad_x509.pem", "bad_req.csr")}
        self.assertEqual(got, {"bad_rsa.key": "rsa private key", "bad_rsa_pkcs8.key": "private key", "bad_rsa_4096_public.pem": "public key", "bad_x509.pem": "certificate", "bad_req.csr": "certificate request"})

    def test_sizes_the_lists_do_not_hold(self):
        self.assertEqual(weaktls.judge_modulus((1 << 3071) | 1)["state"], "not covered")

    def test_a_locked_key_is_named_not_read(self):
        rows, notes = weaktls.scan_text("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n")
        self.assertEqual(rows, [])
        self.assertIn("locked with a password", notes[0])

    def test_damaged_blocks_do_not_stop_it(self):
        rows, notes = weaktls.scan_text("-----BEGIN CERTIFICATE-----\nMIIBAAAA\n-----END CERTIFICATE-----\n" + (DATA / "bad.key").read_text(encoding="utf-8"))
        self.assertEqual([r["state"] for r in rows], ["weak"])
        self.assertIn("could not be read", notes[0])


class Places(unittest.TestCase):
    def setUp(self):
        here = weaklists.installed()
        here.__enter__()
        self.addCleanup(here.__exit__, None, None, None)

    def test_settings_of_a_system_folder(self):
        with tempfile.TemporaryDirectory() as box:
            base = Path(box) / "sys"
            for rel, name in (("etc/ssl/private/server.key", "bad_rsa.key"), ("etc/openvpn/static.key", "bad.key"), ("etc/nginx/site.crt", "good_x509.pem"),
                              ("etc/ssl/certs/someone.pem", "bad_x509.pem")):              # the trust list is left out
                (base / rel).parent.mkdir(parents=True, exist_ok=True)
                (base / rel).write_bytes((DATA / name).read_bytes())
            (base / "etc/passwd").write_text("root:x:0:0::/root:/bin/sh\n", encoding="utf-8")
            case = cases.new_case(Path(box), "TLSKEYS")
            vulncheck.check_settings(case, ROOT, str(base))
            f = next(f for f in case.findings.all() if f.title.startswith("Weak Debian keys of 2008 in TLS"))
        self.assertEqual((f.title, f.severity), ("Weak Debian keys of 2008 in TLS and OpenVPN files: 2 of 3 keys found are in the list", "high"))
        self.assertNotIn("someone.pem", f.detail)

    def test_over_a_login(self):
        rows, notes = weaktls.from_login((DATA / "login-answer.txt").read_text(encoding="utf-8"))
        got = sorted((r["file"].rsplit("/", 1)[1], r["state"]) for r in rows)
        self.assertEqual(got, [("bad.key", "weak"), ("bad_rsa.key", "weak"), ("bad_rsa_pkcs8.key", "weak"), ("bad_x509.pem", "weak"), ("new_static_1.key", "not in the list")])
        script = remote.text_script(True)
        self.assertIn("openssl rsa -noout -modulus", script)
        self.assertNotIn("PRIVATE KEY|", weaktls.PUBLIC_BLOCKS + "|")                 # private blocks never leave the computer
        self.assertIsNone(re.search(r">(?!/dev/null)", weaktls.login_script()))

    def test_the_certificate_of_a_server(self):
        text = (DATA / "bad_selfmade.crt").read_text(encoding="utf-8")
        der = base64.b64decode("".join(text.split("-----")[2].split()))
        self.assertEqual(tlslook.describe([der], roots=[])["debian_weak"], "weak")
        text = (DATA / "new_2048-1.crt").read_text(encoding="utf-8")
        self.assertEqual(tlslook.describe([base64.b64decode("".join(text.split("-----")[2].split()))], roots=[])["debian_weak"], "not in the list")


class NoList(unittest.TestCase):
    def test_states(self):
        with weaklists.missing():
            self.assertEqual({weaktls.scan_text((DATA / n).read_bytes().decode("latin-1"))[0][0]["state"] for n in ("bad_rsa.key", "good_x509.pem", "bad.key")}, {"not checked"})
            self.assertEqual(weaktls.judge_modulus((1 << 3071) | 1)["state"], "not covered")
            text = (DATA / "bad_selfmade.crt").read_text(encoding="utf-8")
            facts = tlslook.describe([base64.b64decode("".join(text.split("-----")[2].split()))], roots=[])
        self.assertNotIn("debian_weak", facts)                                         # a missing fact: the check says "not checked"

    def test_settings(self):
        with tempfile.TemporaryDirectory() as box, weaklists.missing():
            base = Path(box) / "sys"
            (base / "etc/ssl/private").mkdir(parents=True)
            (base / "etc/ssl/private/server.key").write_bytes((DATA / "bad_rsa.key").read_bytes())
            case = cases.new_case(Path(box), "TLSNOLIST")
            result = vulncheck.check_settings(case, ROOT, str(base))
            f = next(f for f in case.findings.all() if f.title.startswith("Weak Debian keys of 2008 in TLS"))
        self.assertEqual((f.title, f.severity), ("Weak Debian keys of 2008 in TLS and OpenVPN files: not checked, 1 key found but the list is not installed", "info"))
        self.assertIn("docs/USER_GUIDE.md", f.detail)
        self.assertIn("  Weak Debian keys of 2008 in TLS and OpenVPN files: not checked (1 key found, the list is not installed).", result["lines"])


if __name__ == "__main__":
    unittest.main()
