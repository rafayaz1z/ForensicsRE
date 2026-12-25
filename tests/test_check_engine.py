"""va-15 (gap G58): the check engine and its pack."""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from forensicsre.core import packs  # noqa: E402
from forensicsre.engines.scan import checks  # noqa: E402

BASE = {"id": "a.b", "title": "T", "family": "a", "type": "safe", "scope": "service", "severity": "low", "confidence": "high", "requires": {}, "when": {"fact": "x", "equals": 1}, "source": "s", "fix": "f", "not_checked": "n", "pack": "p 1"}


def ask(when, facts):
    return checks.run([{**BASE, "when": when}], "service", facts)[0]["state"]


class Engine(unittest.TestCase):
    def test_every_question_has_three_answers(self):
        for when, yes, no, unknown in (
                ({"fact": "x", "equals": 1}, {"x": 1}, {"x": 2}, {}), ({"fact": "x", "in": [1, 2]}, {"x": 2}, {"x": 3}, {"y": 1}),
                ({"fact": "a.x", "matches": "^b"}, {"a": {"x": "bc"}}, {"a": {"x": "c"}}, {"a": {"x": 5}}), ({"fact": "x", "any_matches": "^b"}, {"x": ["a", "b"]}, {"x": []}, {"x": "b"}),
                ({"fact": "x", "below": 5}, {"x": 4}, {"x": 5}, {"x": "4"}), ({"fact": "x", "above": 5}, {"x": 6}, {"x": 5}, {"x": True}),
                ({"fact": "x", "version_below": "2.10"}, {"x": "2.9"}, {"x": "2.10"}, {"x": "unknown"}), ({"fact": "x", "true": True}, {"x": True}, {"x": False}, {"x": 1}),
                ({"fact": "x", "empty": True}, {"x": ""}, {"x": "a"}, {})):
            self.assertEqual([ask(when, f) for f in (yes, no, unknown)], ["seen", "not seen", "not checked"], when)
            self.assertEqual([ask({"not": when}, f) for f in (yes, no, unknown)], ["not seen", "seen", "not checked"], when)

    def test_groups(self):
        x, y = {"fact": "x", "true": True}, {"fact": "y", "true": True}
        self.assertEqual([ask({"all": [x, y]}, f) for f in ({"x": True, "y": True}, {"x": False}, {"x": True})], ["seen", "not seen", "not checked"])
        self.assertEqual([ask({"any": [x, y]}, f) for f in ({"x": True}, {"x": False, "y": False}, {"x": False})], ["seen", "not seen", "not checked"])

    def test_missing_facts_are_named(self):
        row = checks.run([BASE], "service", {})[0]
        self.assertEqual(row["why"], "nothing was read about: x")
        self.assertIn("not asked for", checks.run([BASE], "service", {"x": 1}, ("active",))[0]["why"])

    def test_requirements(self):
        for need, fits, other in (({"service": ["ssh"]}, {"service": "ssh"}, {"service": "http"}), ({"ports": [22]}, {"port": 22}, {"port": 23}),
                                  ({"packages": ["nginx"]}, {"packages": {"nginx": "1"}}, {}), ({"facts": ["tls"]}, {"tls": {}}, {"tls": None})):
            self.assertEqual([len(checks.run([{**BASE, "requires": need}], "service", f)) for f in (fits, other)], [1, 0], need)

    def test_broken_checks_are_refused(self):
        good = {k: v for k, v in BASE.items() if k != "pack"}
        checks.validate(copy.deepcopy(good))
        for change in ({"id": "x"}, {"type": "attack"}, {"severity": "bad"}, {"not_checked": ""}, {"more": 1}, {"title": "The server is vulnerable"}, {"fix": "This proves it"}, {"requires": {"host": []}},
                       {"when": {}}, {"when": {"fact": "x"}}, {"when": {"fact": "x", "run": "ls"}}, {"when": {"all": []}}, {"when": {"fact": "x", "matches": "(a+)+b"}}, {"when": {"fact": "x", "matches": "("}},
                       {"when": {"fact": "x", "below": "5"}}, {"when": {"fact": "x", "equals": 1, "in": [1]}}):
            with self.assertRaises(checks.CheckError, msg=change):
                checks.validate({**good, **change})

    def test_a_broken_pack_is_left_out_and_named(self):
        with tempfile.TemporaryDirectory() as box:
            for name, text in (("one", json.dumps({"format": checks.FORMAT, "checks": [{k: v for k, v in BASE.items() if k != "pack"}]})), ("two", "{"), ("three", json.dumps({"format": "x", "checks": []}))):
                folder = Path(box) / "packs" / "check_packs" / name
                folder.mkdir(parents=True)
                (folder / "pack.json").write_text(json.dumps({"id": name, "type": "check", "name": name, "version": "1.0.0", "description": "d"}))
                (folder / "c.json").write_text(text)
            rows, problems = checks.load(box)
            self.assertEqual((len(rows), len(problems)), (1, 2))


class Pack(unittest.TestCase):
    def setUp(self):
        self.checks, problems = checks.load(ROOT)
        self.assertEqual(problems, [])

    def test_is_a_pack_with_a_version(self):
        self.assertIn("network-checks", packs.snapshot(ROOT))
        self.assertEqual(packs.validate_manifest(json.loads((ROOT / "packs/check_packs/network-checks/pack.json").read_text(encoding="utf-8"))), [])

    def seen(self, facts, scope="service"):
        return {r["id"] for r in checks.run(self.checks, scope, facts) if r["state"] == "seen"}

    def test_ssh(self):
        lists = {"ciphers": ["chacha20-poly1305@openssh.com", "3des-cbc", "aes128-cbc", "arcfour", "none"], "macs": ["hmac-md5", "hmac-sha1"], "kexalgorithms": ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1"],
                 "hostkeyalgorithms": ["ssh-dss", "ssh-rsa"], "terrapin": True, "key_bits": 1024, "group_bits": 1024}
        got = self.seen({"service": "ssh", "ssh": lists, "greeting": "SSH-1.5-old", "version": ""})
        self.assertEqual(got, {c["id"] for c in self.checks if c["family"] == "ssh"})
        fine = {"ciphers": ["aes256-gcm@openssh.com"], "macs": ["hmac-sha2-256"], "kexalgorithms": ["curve25519-sha256"], "hostkeyalgorithms": ["ssh-ed25519", "rsa-sha2-512"], "terrapin": False, "key_bits": 3072, "group_bits": 2048}
        self.assertEqual(self.seen({"service": "ssh", "ssh": fine, "greeting": "SSH-2.0-OpenSSH_10.0", "version": ""}), set())

    def test_services(self):
        for name in ("telnet", "ftp", "pop3", "imap", "vnc"):
            self.assertEqual(self.seen({"service": name, "tls": "", "version": ""}), {f"plain.{name}"})
            self.assertEqual(self.seen({"service": name, "tls": "TLSv1.3", "version": ""}), set())
        self.assertEqual(self.seen({"service": "redis", "loopback": False, "version": ""}), {"open.redis"})
        self.assertEqual(self.seen({"service": "mysql", "loopback": True, "version": "8.0"}), {"banner.version"})


if __name__ == "__main__":
    unittest.main()
