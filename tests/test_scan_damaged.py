"""va-14 (gap G58): unfinished and damaged Nmap files are read as far as possible, and say so. A really stopped nmap: docs/oracle/scan-files-2026-12-19.txt."""
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_vuln_check as base  # noqa: E402

from forensicsre.engines.scan import nmap  # noqa: E402

SECOND = ('<host><status state="up"/><address addr="192.0.2.6" addrtype="ipv4"/><ports>' + base.port(8080) + base.port(8081) + "</ports></host>"
          '<host><status state="up"/><address addr="192.0.2.7" addrtype="ipv4"/><ports>' + base.port(25) + "</ports></host>")
WHOLE = base.scan(base.port(22, base.vulners(base.ROWS)) + base.port(80), extra=SECOND)


def facts(scan):
    """Everything that can be wrong: addresses, ports with their program, ids with score and kind."""
    out = set()
    for h in scan.hosts:
        for p in h.ports:
            out.add((h.address, p.number))
            out.update((h.address, p.number, kind, e.id) for kind in ("cves", "exploits", "others") for e in getattr(p, kind))
            out.update((h.address, p.number, e.id, e.score) for e in p.cves + p.exploits + p.others)
            if p.product:
                out.add((h.address, p.number, p.product, p.version))
    return out


class DamagedTests(unittest.TestCase):
    def test_every_cut(self):
        truth, start = facts(nmap.read(WHOLE)), WHOLE.index(b"<hosthint>")
        before = 0
        for size in range(start, len(WHOLE) - len(b"</nmaprun>")):
            scan = nmap.read(WHOLE[:size])
            found = facts(scan)
            self.assertLessEqual(found, truth, size)                        # less is allowed, nothing else is
            self.assertGreaterEqual(len(found), before, size)
            before = len(found)
            self.assertTrue(scan.damaged and "unfinished or damaged" in scan.notes[0] and "was not read" in scan.notes[0], size)
        self.assertEqual(found, truth)

    def test_reading_goes_on_at_the_next_host(self):
        place = WHOLE.index(b'portid="80"')
        scan = nmap.read(WHOLE[:place] + b"\0\1<<" + WHOLE[place:])
        self.assertEqual([(h.address, [p.number for p in h.ports]) for h in scan.hosts], [("192.0.2.5", [22]), ("192.0.2.6", [8080, 8081]), ("192.0.2.7", [25])])
        self.assertIn("host 192.0.2.5 may be incomplete", scan.notes[0])
        self.assertIn("up to the next host were left out", scan.notes[0])

    def test_whole_files_stay_as_they_were(self):
        scan = nmap.read(WHOLE)
        self.assertEqual((scan.damaged, scan.notes), (False, []))

    def test_still_refused(self):
        late = WHOLE.replace(b"<hosthint>", b"\0<hosthint>").replace(b'<host><status state="up"/><address addr="192.0.2.6"', b'<host><!DOCTYPE a [<!ENTITY x "y">]><status state="up"/><address addr="192.0.2.6"')
        self.assertNotIn("192.0.2.6", [h.address for h in nmap.read(late).hosts])
        for data in (b"", b"\0" * 50, WHOLE[:60], b"<html><host><p", b"<host><status/>", WHOLE.replace(b"<host>", b"<host>" + b"<a>" * 60)[:3000]):
            with self.subTest(data[:30]), self.assertRaises(nmap.NotReadable):
                nmap.read(data)

    def test_random_damage_never_fails_otherwise(self):
        rng = random.Random(14)
        for _ in range(1500):
            bad = bytearray(WHOLE)
            for _ in range(rng.randint(1, 4)):
                bad[rng.randrange(len(bad))] = rng.randrange(256)
            try:
                nmap.read(bytes(bad[:rng.randint(1, len(bad))]))
            except nmap.NotReadable:
                pass

    def test_finding_says_so(self):
        _case, result, found = base.AddonTests.analyze(self, WHOLE[:WHOLE.index(b"8081")])
        self.assertEqual(found[0].title, "Nmap scan read: 2 hosts, 3 open ports, file unfinished or damaged")
        self.assertIn("The file is unfinished or damaged at byte", found[0].detail)
        self.assertIn("incomplete", found[0].tags)
        self.assertTrue(all(any("was not read" in n for n in f.not_checked) for f in found))


if __name__ == "__main__":
    unittest.main()
