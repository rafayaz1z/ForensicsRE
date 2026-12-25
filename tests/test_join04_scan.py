"""join-04: the second question to a service that refused (join-03) and MongoDB and DHCPv6 relays (reva-more-10) changed the same
scanner on two branches. Both must hold in one scan, on both routes, and the add-on version must be above both."""
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402,F401
from test_busy_service import IRC, MANY, door  # noqa: E402
from test_more10_mongo_relay import ANSWERS, Fake  # noqa: E402

from forensicsre.engines.scan import discover, moreask, services  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class BothChanges(unittest.TestCase):
    def ask(self, route):
        name, answers = next(iter(ANSWERS.items()))
        mongo = Fake(answers)
        # the test server has a free port, not 27017: the question for MongoDB is told to try it there
        probes = [(w, {*p, mongo.port} if "MongoDB" in w else p, *rest) for w, p, *rest in services.PROBES]
        try:
            with door(MANY, IRC) as (irc, calls), mock.patch.object(services, "PROBES", probes), mock.patch.object(services.time, "sleep"):
                rows = {r["port"]: r for r in route([irc, mongo.port])}
                self.assertEqual((rows[irc]["product"], len(calls)), ("UnrealIRCd", 2), rows[irc])
                self.assertEqual((rows[mongo.port]["service"], rows[mongo.port]["version"]), ("mongodb", name.split()[0]), rows[mongo.port])
        finally:
            mongo.close()

    def test_vuln_services(self):
        self.ask(lambda ports: services.scan("127.0.0.1", ports, 0.3))

    def test_vuln_run(self):
        self.ask(lambda ports: discover.names(discover.Scope(["127.0.0.1"]), {"127.0.0.1": {"open": ports, "state": "answers"}}, mock.Mock(), 0.3))

    def test_relay_hint_is_there(self):
        self.assertIn("relay", Path(moreask.__file__).read_text(encoding="utf-8"))

    def test_version_above_both(self):
        addon = json.loads((ROOT / "addons" / "vulnerability_check" / "addon.json").read_text(encoding="utf-8"))
        self.assertGreater(tuple(map(int, addon["version"].split("."))), (0, 44, 0))
        for text in ("too many connections", "MongoDB version", "DHCPv6 through relays"):
            self.assertIn(text, addon["note"])
        self.assertEqual(addon["suggests_for"], ["nmap_xml"])


if __name__ == "__main__":
    unittest.main()
