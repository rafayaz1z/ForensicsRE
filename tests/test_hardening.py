"""va-21 (gap G58): firewall, services, journal, AppArmor; npm and Ruby packages."""
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402

from forensicsre import vulncheck  # noqa: E402
from forensicsre.engines.scan import checks, cvedata, hardening, morepackages, secondlists  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
NFT = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy %s;\n\t\t%s\n\t}\n}\n"


class Folder(unittest.TestCase):
    def setUp(self):
        box = tempfile.TemporaryDirectory()
        self.addCleanup(box.cleanup)
        self.base = Path(box.name)

    def put(self, name, text):
        path = self.base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


class Hardening(Folder):
    def seen(self, text):
        facts, _ = hardening.facts(text, self.base)
        return {r["id"]: r["state"] for r in checks.run(checks.load(ROOT)[0], "host", facts)}

    def test_firewall(self):
        for policy, body, state in (("drop", "", "not seen"), ("accept", "", "seen"), ("accept", "tcp dport 22 accept\n\t\tdrop", "not seen"), ("accept", "tcp dport 22 accept", "seen")):
            self.assertEqual(self.seen({"run nft list ruleset": NFT % (policy, body)})["host.firewall-none"], state, (policy, body))
        self.assertEqual(self.seen({"run nft list ruleset": ""})["host.firewall-none"], "seen")
        self.assertEqual(self.seen({})["host.firewall-none"], "not checked")

    def test_ufw_without_root(self):
        self.put("etc/ufw/ufw.conf", "# c\nENABLED=no\n")
        self.put("etc/default/ufw", 'DEFAULT_INPUT_POLICY="ACCEPT"\n')
        got = self.seen({})
        self.assertEqual((got["host.firewall-none"], got["host.firewall-ufw-off"], got["host.firewall-policy"]), ("not checked", "seen", "seen"))
        self.put("etc/ufw/ufw.conf", "ENABLED=yes\n")
        self.assertEqual(self.seen({})["host.firewall-ufw-off"], "not seen")

    def test_services_journal_apparmor(self):
        self.put("etc/systemd/journald.conf", "[Journal]\n#Storage=auto\nCompress=no\n")
        text = {"run services": "cups.service enabled enabled\nsnmpd.service enabled enabled\nssh.service enabled enabled\n", "run journal": "no\n", "run apparmor": "Y\n",
                "run cat /sys/kernel/security/apparmor/profiles": "a b (enforce)\nc (complain)\nd (unconfined)\n"}
        facts, _ = hardening.facts(text, self.base)
        self.assertEqual(facts["units"]["servers"], ["cups.service (CIS 2.1.11)", "snmpd.service (CIS 2.1.15)"])
        self.assertEqual(facts["apparmor"], {"on": True, "enforce": 1, "complain": ["c"], "unconfined": 1})
        got = self.seen(text)
        self.assertEqual([got[f"host.{n}"] for n in ("servers", "journal-lost", "journal-compress", "apparmor-complain", "apparmor-off")], ["seen", "seen", "seen", "seen", "not seen"])
        self.assertEqual(self.seen({**text, "run journal": "yes"})["host.journal-lost"], "not seen")
        self.put("etc/systemd/journald.conf.d/a.conf", "[Journal]\nStorage=volatile\n")
        self.assertEqual(self.seen({**text, "run journal": "yes"})["host.journal-lost"], "seen")


class Versions(unittest.TestCase):
    def test_order(self):
        for key, rows in ((secondlists.semver, "1.0.0-alpha 1.0.0-alpha.1 1.0.0-alpha.beta 1.0.0-beta 1.0.0-beta.2 1.0.0-beta.11 1.0.0-rc.1 1.0.0 1.0.1 1.10.0".split()),
                          (secondlists.gem, "0.9 1.0.a 1.0.b1 1.0.rc1 1.0 1.0.1 1.0.10 1.1".split())):
            keys = [key(x) for x in rows]
            self.assertEqual(keys, sorted(keys))
            self.assertEqual(len(set(keys)), len(keys))
        self.assertEqual(secondlists.gem("1.0"), secondlists.gem("1.0.0"))
        self.assertEqual((secondlists.semver("1.2"), secondlists.gem("x")), (None, None))


class Packages(Folder):
    def test_npm_and_gems(self):
        self.put("usr/share/nodejs/semver/package.json", '{"name": "semver", "version": "7.1.0"}')
        self.put("usr/share/nodejs/@scope/x/package.json", '{"name": "@scope/x", "version": "1.0.0"}')
        self.put("usr/share/nodejs/semver/lib/package.json", '{"type": "module"}')
        self.put("usr/lib/node_modules/a/node_modules/b/package.json", '{"name": "b", "version": "2.0.0"}')
        self.put("usr/lib/node_modules/bad/package.json", '{"name": ')
        self.put("var/lib/gems/3.3.0/specifications/rack-2.0.1.gemspec", "")
        self.put("var/lib/gems/3.3.0/specifications/default/json-2.9.1-java.gemspec", "")
        npm, notes = morepackages.npm(self.base)
        self.assertEqual(sorted((p["name"], p["version"]) for p in npm), [("@scope/x", "1.0.0"), ("b", "2.0.0"), ("semver", "7.1.0")])
        self.assertEqual(len(notes), 1)
        self.assertEqual(sorted((p["name"], p["version"]) for p in morepackages.gems(self.base)[0]), [("json", "2.9.1"), ("rack", "2.0.1")])
        with zipfile.ZipFile(self.base / "osv.zip", "w") as z:
            for name, eco, pack, kind in (("GHSA-1", "npm", "semver", "SEMVER"), ("GHSA-2", "RubyGems", "rack", "ECOSYSTEM"), ("GHSA-3", "PyPI", "semver", "ECOSYSTEM")):
                z.writestr(name + ".json", json.dumps({"id": name, "summary": name, "affected": [{"package": {"ecosystem": eco, "name": pack}, "ranges": [{"type": kind, "events": [{"introduced": "0"}, {"fixed": "9.0.0"}]}]}]}))
        cvedata.build([], self.base / "index", osv=self.base / "osv.zip")
        case = cases.new_case(self.base, "NPM")
        self.put("etc/os-release", "ID=ubuntu\n")
        vulncheck.check_more_packages(case, ROOT, str(self.base), str(self.base / "index"))
        got = {f.title: f.detail for f in case.findings.all()}
        npm_text = next(d for t, d in got.items() if t.startswith("npm packages: 1 of 3"))
        self.assertIn("GHSA-1", npm_text)
        self.assertNotIn("GHSA-3", npm_text)
        self.assertIn("repaired in 9.0.0", next(d for t, d in got.items() if t.startswith("Ruby packages: 1 of 2")))


if __name__ == "__main__":
    unittest.main()
