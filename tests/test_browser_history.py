"""Browser history of Chrome and Edge (branch browser-history): a small History file built here with sqlite3, no data of a
real person. The evidence file is read as bytes and opened in memory only."""
import json
import random
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from forensicsre.core import addons, coverage  # noqa: E402
from forensicsre.core.case import Case  # noqa: E402
from forensicsre.engines.web import chromium  # noqa: E402

T0 = 1_797_502_400                       # 2026-12-17 10:13:20 UTC
SCHEMA = """
CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0 NOT NULL,
  typed_count INTEGER DEFAULT 0 NOT NULL, last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER NOT NULL, from_visit INTEGER,
  transition INTEGER DEFAULT 0 NOT NULL, visit_duration INTEGER DEFAULT 0 NOT NULL, originator_cache_guid TEXT);
CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid VARCHAR NOT NULL, current_path LONGVARCHAR NOT NULL, target_path LONGVARCHAR NOT NULL,
  start_time INTEGER NOT NULL, received_bytes INTEGER NOT NULL, total_bytes INTEGER NOT NULL, state INTEGER NOT NULL,
  end_time INTEGER NOT NULL, opened INTEGER NOT NULL, tab_url VARCHAR NOT NULL, mime_type VARCHAR(255) NOT NULL);
CREATE TABLE downloads_url_chains(id INTEGER NOT NULL, chain_index INTEGER NOT NULL, url LONGVARCHAR NOT NULL, PRIMARY KEY(id, chain_index));
CREATE TABLE keyword_search_terms(keyword_id INTEGER NOT NULL, url_id INTEGER NOT NULL, term LONGVARCHAR NOT NULL, normalized_term LONGVARCHAR NOT NULL);
"""


def chrome(seconds):
    return int((seconds + 11644473600) * 1_000_000)


def history(extra="", wal=False, filled=True):
    con = sqlite3.connect(":memory:")
    con.executescript(SCHEMA)
    if filled:
        con.executemany("INSERT INTO urls VALUES(?,?,?,?,?,?,0)", [
            (1, "https://example.com/", "Example Domain", 2, 1, chrome(T0 + 60)),
            (2, "https://search.example/?q=lab+stick", "lab stick - Search", 1, 0, chrome(T0 + 120)),
            (3, "https://files.example/get", "Get a file \u0627", 1, 0, chrome(T0 + 180))])
        con.executemany("INSERT INTO visits VALUES(?,?,?,?,?,?,?)", [
            (1, 1, chrome(T0), 0, 0x30000001, 5_000_000, ""), (2, 1, chrome(T0 + 60), 1, 0x30000008, 0, ""),
            (3, 2, chrome(T0 + 120), 2, 0x30000005, 0, ""), (7, 3, chrome(T0 + 180), 3, 0x30000000, 0, "abcd")])
        con.execute("INSERT INTO downloads VALUES(1,'g',?,?,?,1234,1234,1,?,0,'https://files.example/get','text/plain')",
                    (r"C:\Users\lab\Downloads\a.txt", r"C:\Users\lab\Downloads\a.txt", chrome(T0 + 200), chrome(T0 + 201)))
        con.execute("INSERT INTO downloads VALUES(2,'h','','C:\\x.zip',?,10,500,2,0,0,'','')", (chrome(T0 + 300),))
        con.executemany("INSERT INTO downloads_url_chains VALUES(?,?,?)",
                        [(1, 0, "https://files.example/get"), (1, 1, "https://cdn.example/a.txt")])
        con.execute("INSERT INTO keyword_search_terms VALUES(2,2,'lab stick','lab stick')")
    con.commit()
    con.executescript(extra)
    con.commit()
    data = bytearray(con.serialize())
    con.close()
    if wal:
        data[18:20] = b"\2\2"
    return bytes(data)


class ReaderTests(unittest.TestCase):
    def test_visits(self):
        h = chromium.read(history())
        self.assertEqual(h.notes, [])
        self.assertEqual([(v.id, v.time, v.url, v.title, v.how) for v in h.visits], [
            (1, "2026-12-17T10:13:20+00:00", "https://example.com/", "Example Domain", "typed or chosen in the address bar"),
            (2, "2026-12-17T10:14:20+00:00", "https://example.com/", "Example Domain", "page loaded again"),
            (3, "2026-12-17T10:15:20+00:00", "https://search.example/?q=lab+stick", "lab stick - Search", "search in the address bar"),
            (7, "2026-12-17T10:16:20+00:00", "https://files.example/get", "Get a file \u0627", "link")])
        self.assertEqual([v.other_device for v in h.visits], [False, False, False, True])
        self.assertEqual((h.urls, h.missing_visits), (3, 3))

    def test_downloads_and_searches(self):
        h = chromium.read(history())
        a, b = h.downloads
        self.assertEqual((a.path, a.url, a.page, a.start, a.end, a.received, a.total, a.state),
                         (r"C:\Users\lab\Downloads\a.txt", "https://cdn.example/a.txt", "https://files.example/get",
                          "2026-12-17T10:16:40+00:00", "2026-12-17T10:16:41+00:00", 1234, 1234, "complete"))
        self.assertEqual((b.path, b.url, b.end, b.state), ("C:\\x.zip", "", None, "cancelled"))
        self.assertEqual([(s.term, s.time) for s in h.searches], [("lab stick", "2026-12-17T10:15:20+00:00")])

    def test_redirects_are_not_called_typed(self):
        # as in a real Edge file: one typed address, then two automatic redirects (signed numbers)
        h = chromium.read(history(f"""UPDATE visits SET transition={0x10000001} WHERE id=1;
            UPDATE visits SET transition={0x80000001 - 2**32} WHERE id=2; UPDATE visits SET transition={0x60000000} WHERE id=3;"""))
        self.assertEqual([v.how for v in h.visits], ["typed or chosen in the address bar", "automatic redirect", "automatic redirect", "link"])

    def test_other_device_from_the_older_table(self):
        old = "ALTER TABLE visits DROP COLUMN originator_cache_guid;"
        table = "CREATE TABLE visit_source(id INTEGER PRIMARY KEY, source INTEGER NOT NULL); INSERT INTO visit_source VALUES(2,0),(3,3);"
        h = chromium.read(history(old + table))
        self.assertEqual(([v.other_device for v in h.visits], h.notes), ([False, True, False, False], []))
        h = chromium.read(history(old))
        self.assertTrue(any("another device" in n for n in h.notes))

    def test_write_ahead_log_mode(self):
        h = chromium.read(history(wal=True))
        self.assertEqual(len(h.visits), 4)
        self.assertTrue(any("History-wal" in n for n in h.notes))

    def test_older_file_without_some_columns(self):
        h = chromium.read(history("DROP TABLE keyword_search_terms; DROP TABLE downloads_url_chains; ALTER TABLE visits DROP COLUMN originator_cache_guid;"))
        self.assertEqual((len(h.visits), len(h.downloads), h.searches), (4, 2, []))
        self.assertTrue(any("keyword_search_terms" in n for n in h.notes))

    def test_not_a_history_file(self):
        con = sqlite3.connect(":memory:")
        con.execute("CREATE TABLE cookies(a)")
        for data, word in ((b"", "SQLite"), (b"hello" * 200, "SQLite"), (bytes(con.serialize()), "urls"), (history()[:5000], "read")):
            with self.subTest(word), self.assertRaisesRegex(chromium.NotReadable, word):
                chromium.read(data)

    def test_views_in_place_of_tables_are_refused(self):
        with self.assertRaises(chromium.NotReadable):
            chromium.read(history("ALTER TABLE urls RENAME TO u2; CREATE VIEW urls AS SELECT * FROM u2;"))

    def test_limits(self):
        start = time.monotonic()
        data = history("WITH RECURSIVE n(i) AS (SELECT 100 UNION ALL SELECT i+1 FROM n WHERE i < 60000) "
                       "INSERT INTO visits SELECT i, 1, 13400000000000000+i, 0, 0, 0, '' FROM n;")
        with self.assertRaisesRegex(chromium.NotReadable, "time limit"):
            chromium.read(data, time_limit=0.0)
        h = chromium.read(data, max_rows=500)
        self.assertEqual(len(h.visits), 500)
        self.assertTrue(any("newest 500" in n for n in h.notes))
        self.assertLess(time.monotonic() - start, 30)

    def test_odd_values(self):
        h = chromium.read(history("UPDATE visits SET visit_time='abc' WHERE id=1; UPDATE visits SET visit_time=9000000000000000000 WHERE id=2;"
                                  "UPDATE urls SET title=x'ff00' WHERE id=3; UPDATE visits SET url=99 WHERE id=3; UPDATE downloads SET state=77 WHERE id=1;"))
        seen = {v.id: (v.time, v.url) for v in h.visits}
        self.assertEqual((seen[1][0], seen[2][0], seen[3][1]), (None, None, "address not stored"))
        self.assertEqual(h.downloads[0].state, "state 77")

    def test_damaged_files_never_crash_or_hang(self):
        good, rng, start = history(), random.Random(7), time.monotonic()
        for _ in range(600):
            bad = bytearray(good)
            for _ in range(rng.randint(1, 10)):
                bad[rng.randrange(len(bad))] = rng.randrange(256)
            try:
                chromium.read(bytes(bad))
            except chromium.NotReadable:
                pass
        self.assertLess(time.monotonic() - start, 120)


class AddonTests(unittest.TestCase):
    def analyze(self, data):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "History"
        path.write_bytes(data)
        case = Case.create(tmp.name, "WEB-1", examiner="t", title="t", authorized=True)
        case.evidence.add(path)
        module, manifest = addons.load_entry(ROOT, "web_activity")
        result = module.run(case, "E001", root=ROOT, manifest=manifest)
        self.assertEqual(path.read_bytes(), data)
        self.assertEqual([p.name for p in Path(tmp.name).glob("History*")], ["History"])      # no -journal, no -wal
        return case, result, case.findings.all()

    def test_findings(self):
        case, result, found = self.analyze(history())
        self.assertEqual([(f.severity, f.tags[0]) for f in found],
                         [("info", "browser-history"), ("low", "download"), ("low", "download"), ("info", "web-search")])
        self.assertEqual(found[0].title, "Browser history read: 4 visits to 3 addresses, 2026-12-17 10:13:20 UTC to 2026-12-17 10:16:20 UTC")
        for must in ("2026-12-17 10:13:20 UTC  https://example.com/  (Example Domain; typed or chosen in the address bar)",
                     "another device", "3 visit numbers are missing"):
            self.assertIn(must, found[0].detail)
        self.assertEqual(found[1].title, "File was downloaded in the browser: a.txt, 1234 bytes, 2026-12-17 10:16:40 UTC")
        self.assertEqual(found[1].event_time, "2026-12-17T10:16:40+00:00")
        for must in ("https://cdn.example/a.txt", r"C:\Users\lab\Downloads\a.txt", "complete"):
            self.assertIn(must, found[1].detail)
        self.assertEqual(found[2].title, "Download was started in the browser, cancelled: x.zip, 2026-12-17 10:18:20 UTC")
        self.assertIn("lab stick", found[3].detail)
        self.assertIn("4 visits", result["summary_text"])
        data = json.loads((case.dir / "work" / "E001-web_activity-001.json").read_text(encoding="utf-8"))
        self.assertEqual((len(data["history"]["visits"]), len(data["history"]["downloads"])), (4, 2))
        self.assertTrue(case.custody.verify()[0])

    def test_limits_are_said(self):
        for f in self.analyze(history())[2]:
            text = " | ".join(f.not_checked)
            for must in ("who", "clock", "private", "deleted", "90 days", "leaves no missing number"):
                self.assertIn(must, text)

    def test_title_that_only_repeats_the_address(self):
        found = self.analyze(history("UPDATE urls SET title=url WHERE id=1;"))[2]
        self.assertIn("https://example.com/  (typed or chosen in the address bar)", found[0].detail)

    def test_empty_history(self):
        found = self.analyze(history(filled=False))[2]
        self.assertEqual(len(found), 1)
        self.assertIn("does not mean that the browser was not used", found[0].detail)

    def test_other_file(self):
        found = self.analyze(b"hello")[2]
        self.assertEqual(len(found), 1)
        self.assertIn("not analyzed", found[0].title)

    def test_wording(self):
        for f in self.analyze(history())[2]:
            low = " ".join([f.title, f.detail, *f.not_checked]).lower()
            for word in ("safe", "clean", "malicious", "proof", "suspect"):
                self.assertNotIn(word, low)

    def test_board(self):
        row = {r["name"]: r for r in coverage.build_board(ROOT)}["Web Activity"]
        self.assertEqual(row["status"], "partial")
        for must in ("Chrome", "Edge", "downloads", "Not yet", "G59"):
            self.assertIn(must, row["note"])


if __name__ == "__main__":
    unittest.main()
