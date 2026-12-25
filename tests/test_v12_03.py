"""1.2 step 3 (G70): the workbench's search results have the classic GUI's filter by term and encoding, with the same
hits, and the page links keep the filter."""
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import V2Case, run_cli  # noqa: E402

ROW = re.compile(r"<mark>(.*?)</mark>")


class Filter(V2Case):
    def setUp(self):
        super().setUp()
        run_cli(self.root, "init", "--case-id", "S-1", "--examiner", "T", "--title", "t", "--authorized")
        p = self.tmp / "notes.bin"
        p.write_bytes(b"harbour " * 250 + b"omega 77\0" + "omega harbour".encode("utf-16-le") + bytes(8))
        self.assertEqual(run_cli(self.root, "evidence", "add", str(p), "--case", "S-1")[0], 0)
        code, out = run_cli(self.root, "search", "--case", "S-1", "--text=harbour", "--text=omega")
        self.assertEqual(code, 0, out)
        data = json.loads((self.root / "cases" / "S-1" / "work" / "search-001.json").read_text(encoding="utf-8"))
        self.hits = data["hits"]
        self.encodings = sorted({h["encoding"] for h in self.hits})
        self.assertEqual(len(self.encodings), 2, self.encodings)

    def page(self, query=""):
        status, text = self.v2("c/S-1/tools/search?w=search-001.json" + query)
        self.assertEqual(status, 200)
        self.assert_no_outside_links(text)
        return text

    def count(self, term=None, encoding=None):
        return sum(1 for h in self.hits if (term is None or h["term"] == term) and (encoding is None or h["encoding"] == encoding))

    def test_the_form_offers_the_terms_and_encodings_and_keeps_the_choice(self):
        text = self.page()
        self.assertIn('<select name="term">', text)
        for must in ('<option value="1">harbour</option>', '<option value="2">omega</option>',
                     *(f'<option value="{e}">{e}</option>' for e in self.encodings)):
            self.assertIn(must, text)
        chosen = self.page(f"&term=2&encoding={self.encodings[1]}")
        self.assertIn('<option value="2" selected>omega</option>', chosen)
        self.assertIn(f'<option value="{self.encodings[1]}" selected>', chosen)

    def test_each_filter_shows_the_same_hits_as_the_classic_page(self):
        for term, encoding in ((2, None), (None, self.encodings[1]), (2, self.encodings[1]), (1, self.encodings[0])):
            query = (f"&term={term}" if term else "") + (f"&encoding={encoding}" if encoding else "")
            with self.subTest(query=query):
                want = self.count(term, encoding)
                self.assertGreater(want, 0)
                mine = ROW.findall(self.page(query))
                status, classic = self.c.get("c/S-1/search?w=search-001.json" + query)
                self.assertEqual(status, 200)
                self.assertEqual(len(mine), min(want, 200))
                self.assertEqual(mine[:len(ROW.findall(classic))], ROW.findall(classic)[:len(mine)])
                self.assertIn(f"of {want} that match the filter ({len(self.hits)} in all)", self.page(query))

    def test_the_page_links_keep_the_filter(self):
        first = self.page("&term=1")
        link = re.search(r'href="([^"]*start=200[^"]*)">Next', first).group(1)
        self.assertIn("term=1", link)
        second = self.page("&term=1&start=200")
        self.assertEqual(len(ROW.findall(second)), self.count(1) - 200)
        self.assertEqual(set(ROW.findall(second)), {"harbour"})

    def test_a_value_that_is_in_no_hit_shows_none(self):
        text = self.page('&term=99&encoding="><b>x')
        self.assertEqual(ROW.findall(text), [])
        self.assertNotIn("<b>x", text)
        self.assertIn("of 0 that match the filter", text)


if __name__ == "__main__":
    unittest.main()
