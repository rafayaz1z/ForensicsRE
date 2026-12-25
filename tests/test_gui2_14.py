"""GUI v2 step 14 (branch gui2-14): polish. One list of keyboard shortcuts that covers every key a page binds
(data-key), Case home (h) and Workbench (w) keys in a case, zebra rows and sticky headers in every table, loading
states (aria-busy) while the table, the details and the assistant load, one h1 per page, and a status bar whose
buttons keep their names as tooltips when the assistant panel makes it narrow."""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui2test import V2Case, demo_image, run_cli  # noqa: E402


class Polish(V2Case):
    def setUp(self):
        super().setUp()
        img = self.tmp / "demo.img"
        img.write_bytes(demo_image())
        run_cli(self.root, "init", "--case-id", "PO-1", "--examiner", "T", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", "PO-1")
        run_cli(self.root, "analyze", "--case", "PO-1", "--evidence", "E001")

    PAGES = ("", "new", "jobs", "c/PO-1/", "c/PO-1/home", "c/PO-1/add", "c/PO-1/analyses", "c/PO-1/vuln")

    def test_every_bound_key_is_in_the_shortcuts_list(self):
        listed = None
        for p in self.PAGES:
            status, text = self.v2(p)
            self.assertEqual(status, 200, p)
            box = text[text.index('<dialog id="shortcuts"'):text.index("</dialog>")]
            keys = set(re.findall(r"<kbd>([^<]+)</kbd>", box))
            listed = keys if listed is None else listed
            self.assertEqual(keys, listed, p)                      # the same list on every page
            for k in set(re.findall(r'data-key="([^"]+)"', text)):
                self.assertTrue(k in keys or (k.isdigit() and "1 to 8" in keys), (p, k))
        for k in ("?", "/", "n", "o", "j", "a", "c", "h", "w", "s", "1 to 8", "Esc"):
            self.assertIn(k, listed)
        text = self.v2("c/PO-1/")[1]
        self.assertRegex(text, r'<a class="tb" data-key="h" href="[^"]*/v2/c/PO-1/home"')
        self.assertRegex(text, r'<a class="tb" data-key="w" href="[^"]*/v2/c/PO-1/"')
        self.assertIn("the Jobs page", text)

    def test_tables_headings_and_loading_states(self):
        css = self.v2("")[1]
        self.assertIn("table.grid tbody tr:nth-child(even)", css)
        self.assertRegex(css, r"table\.grid th \{ position: sticky; top: 0;")
        self.assertIn('[aria-busy="true"]', css)
        js = self.v2("static/app.js")[1]
        for want in ('pane.setAttribute("aria-busy", "true")', 'body.setAttribute("aria-busy", "true")',
                     'log.setAttribute("aria-busy", "true")'):
            self.assertIn(want, js)
        for p in self.PAGES:
            text = self.v2(p)[1]
            self.assertEqual(len(re.findall(r"<h1[ >]", text)), 1, p)

    def test_status_bar_keeps_names_as_tooltips(self):
        text = self.v2("c/PO-1/")[1]
        bar = text[text.index('<footer class="status">'):]
        bar = bar[:bar.index("</footer>")]
        for name in ("Add Data Source", "Choose analyses", "Vulnerability workspace", "Make timeline", "Make report"):
            self.assertIn(f'title="{name}"', bar)
            self.assertIn(f'<span class="lbl">{name}</span>', bar)
        self.assertIn("body.assist-open footer.status .lbl", text)


class CoverUpCategory(unittest.TestCase):
    """Seen on the gui2-14 screenshots: the timeline's own summary (tag "timestamps") was listed as a cover-up sign."""

    def test_only_time_anomalies_are_cover_up_signs(self):
        from forensicsre.web.v2.workbench import categories
        tl = {"source": "timeline", "tags": ["timeline", "timestamps"], "title": "Timeline: 5 times from 2 work files"}
        self.assertNotIn("coverup", categories(tl))
        for src, tag in (("disk", "fat_time_anomaly"), ("disk", "ntfs_si_fn_times"), ("disk", "ntfs_future_time"),
                         ("disk", "ext_future_time"), ("anti_cover_up", "changed-dates"), ("windows_activity", "event:1102")):
            self.assertIn("coverup", categories({"source": src, "tags": [tag, "timestamps"], "title": "x"}), tag)


if __name__ == "__main__":
    unittest.main()
