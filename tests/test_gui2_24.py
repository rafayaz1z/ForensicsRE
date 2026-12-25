"""Report round (branch gui2-24): the case report. run.py report writes report.html as a professional forensic report:
14 sections in order, every finding id and every number of the earlier report still in it, no outside addresses,
print CSS, HTML that html.parser reads with balanced tags, chart counts equal to the findings, one limitations list
without duplicates that names its findings, and the wording rules kept."""
import html as H
import json
import re
import sys
import unittest
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import shutil  # noqa: E402
import tempfile  # noqa: E402

from gui2test import V2Case, demo_image, findings, run_cli  # noqa: E402
from guitest import GuiCase, ROOT  # noqa: E402

from forensicsre.core.case import Case  # noqa: E402
from forensicsre.report import case_report  # noqa: E402
from forensicsre.report.html import render_html  # noqa: E402
from forensicsre.report.model import build_report_data  # noqa: E402

SECTION_IDS = ["cover", "toc", "summary", "scope", "evidence", "method", "key", "details", "files", "exports",
               "timeline", "limits", "custody", "appendix"]
VOID = {"meta", "br", "rect", "input", "img", "hr", "link", "col"}
SAME_LINES = "\n".join(f'  "/docs/item_{i:02d}.txt": modified 2026-01-0{1 + i % 9} 10:00:00 is before created '
                       f"2026-01-0{1 + i % 9} 10:00:02" for i in range(30))


class Tags(HTMLParser):
    """Balanced tags or a list of problems."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.problems, self.text = [], [], []

    def handle_starttag(self, tag, attrs):
        if tag not in VOID:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        pass

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        if not self.stack or self.stack[-1] != tag:
            self.problems.append(f"</{tag}> closes {self.stack[-1] if self.stack else 'nothing'}")
            if tag in self.stack:
                while self.stack and self.stack.pop() != tag:
                    pass
        else:
            self.stack.pop()

    def handle_data(self, data):
        self.text.append(data)


def text_of(page) -> str:
    body = page.split("<body", 1)[1]
    t = Tags()
    t.feed(body)
    return re.sub(r"\s+", " ", " ".join(t.text))


def tokens(text) -> set:
    return {m.rstrip(".,:;)") for m in re.findall(r"[\w$./:+-]*\d[\w$./:+-]*", text)}


class CaseReport(unittest.TestCase):
    """One case with a disk analysis (carving on), a recovery, a timeline, an export and two manual findings that list
    the same 30 items; its report is made once by run.py report."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.root = cls.tmp / "root"
        cls.root.mkdir()
        for name in GuiCase.COPY:
            if (ROOT / name).is_dir():
                shutil.copytree(ROOT / name, cls.root / name, ignore=shutil.ignore_patterns("__pycache__"))
        img = cls.tmp / "rep.img"
        img.write_bytes(demo_image())
        cid = cls.cid = "REP-1"
        run_cli(cls.root, "init", "--case-id", cid, "--examiner", "Examiner X", "--title", "Report test case",
                "--authorized")
        run_cli(cls.root, "evidence", "add", str(img), "--case", cid)
        assert run_cli(cls.root, "analyze", "--case", cid, "--evidence", "E001", "--carve")[0] == 0
        run_cli(cls.root, "recover", "--case", cid, "--evidence", "E001", "--all")
        run_cli(cls.root, "timeline", "--case", cid)
        run_cli(cls.root, "export", "--case", cid, "--all")
        for title in ("Manual list one", "Manual list two"):
            run_cli(cls.root, "finding", "add", "--case", cid, "--title", title, "--severity", "medium",
                    "--confidence", "low", "--evidence", "E001",
                    "--detail", "Times the examiner copied by hand.\n" + SAME_LINES,
                    "--not-checked", "the clock of the computer that wrote them", "whether the copy is complete")
        cls.old_time = "2026-12-23T09:00:00+00:00"          # the records just before run.py report, earlier layout
        cls.old_data = build_report_data(Case(cls.root, cid), cls.old_time, recheck_evidence=True, report_id="R0001")
        cls.old_html, _ = render_html(cls.old_data)
        code, out = run_cli(cls.root, "report", "--case", cid, "--format", "html")
        assert code == 0, out
        cls.folder = cls.root / "cases" / cid / "reports" / "R0001"
        cls.page = (cls.folder / "report.html").read_text(encoding="utf-8")
        cls.text = text_of(cls.page)
        cls.found = findings(cls.root, cid)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_sections_in_order_and_contents_links(self):
        got = re.findall(r'<section id="([a-z]+)"[^>]*data-section=', self.page)
        self.assertEqual(got, SECTION_IDS)
        for s in SECTION_IDS:
            self.assertIn(f'href="#{s}"', self.page)
        self.assertIn("Digital Forensic Examination Report", self.page)
        for word in ("Report R0001", "Examiner X", "Report test case", "Report time (UTC)", "Report time (local)",
                     "report_created", "not proof", "Examiner sign-off", "Signature", "Glossary"):
            self.assertIn(word, self.text, word)

    def test_every_finding_and_number_of_the_earlier_report(self):
        old_text = text_of(self.old_html)
        for f in self.found:
            self.assertIn(f'id="{f["id"]}"', self.page)
        missing = sorted(t for t in tokens(old_text) - {self.old_time} if t not in self.text)
        self.assertEqual(missing, [])
        self.assertIn(self.old_data["custody"]["final_fingerprint"], self.text)
        self.assertGreater(len(tokens(old_text)), 60)

    def test_no_outside_addresses_scripts_or_images(self):
        V2Case.assert_no_outside_links(self, self.page)
        for bad in ("<script", "<img", "<link", "<iframe", " src=", "url(", "@import", "javascript:"):
            self.assertNotIn(bad, self.page.lower(), bad)
        self.assertIn("Content-Security-Policy", self.page)
        self.assertIn("<svg", self.page)

    def test_print_css(self):
        for part in ("@media print", "@page", "size: A4", 'counter(page) " of " counter(pages)', "--head:",
                     "break-before: page", "display: table-header-group", "break-inside: avoid"):
            self.assertIn(part, self.page, part)
        self.assertIn(f'--head: "Case {self.cid} - Report R0001"', self.page)

    def test_html_parses_with_balanced_tags(self):
        t = Tags()
        t.feed(self.page)
        t.close()
        self.assertEqual(t.problems, [])
        self.assertEqual(t.stack, [])

    def test_chart_counts_equal_finding_counts(self):
        bars = dict(re.findall(r'data-severity="([a-z]+)" data-count="(\d+)"', self.page))
        want = {s: 0 for s in case_report.SEVS}
        for f in self.found:
            want[f["severity"]] += 1
        self.assertEqual({k: int(v) for k, v in bars.items()}, want)

    def test_limitations_once_each_with_finding_ids(self):
        sec = self.page.split('<section id="limits"', 1)[1].split("</section>", 1)[0]
        items = re.findall(r'<li id="limit-(\d+)" data-ids="([^"]*)">(.*?) <span class="muted small">', sec)
        self.assertGreater(len(items), 3)
        texts = [H.unescape(t) for _, _, t in items]
        self.assertEqual(len(texts), len(set(texts)))
        ids = {f["id"] for f in self.found}
        numbers = {}
        for n, fids, _ in items:
            self.assertTrue(fids.split(), n)
            self.assertLessEqual(set(fids.split()), ids)
            numbers[int(n)] = set(fids.split())
        self.assertEqual(sorted(numbers), list(range(1, len(items) + 1)))
        clock = [n for n, f, t in items if t == "the clock of the computer that wrote them"]
        self.assertEqual(len(clock), 1)
        for f in self.found:
            block = self.page.split(f'id="{f["id"]}" data-finding=', 1)[1].split('<div class="finding"', 1)[0]
            if f.get("not_checked"):
                m = re.search(r"Not checked: see Limitations, items (.*?)</p>", block)
                self.assertIsNotNone(m, f["id"])
                for n in re.findall(r'href="#limit-(\d+)"', m.group(1)):
                    self.assertIn(f["id"], numbers[int(n)])
        for topic in re.findall(r'data-topic="([a-z]+)"', sec):
            self.assertIn(topic, [k for k, _, _ in case_report.TOPICS])

    def test_same_items_point_to_each_other_and_long_lists_fold(self):
        a, b = [f["id"] for f in self.found if f["title"].startswith("Manual list")]
        for x, y in ((a, b), (b, a)):
            block = self.page.split(f'id="{x}" data-finding=', 1)[1].split('<div class="finding"', 1)[0]
            self.assertIn(f'This finding lists 30 of the same items as <a href="#{y}">{y}</a>', block)
            self.assertIn("5 more rows (the first 25 of 30 are shown)", block)
            self.assertEqual(block.count("<tr>"), 2 + 30)      # two header rows, 30 item rows
            self.assertIn("/docs/item_29.txt", block)

    def test_key_findings_and_summary_points(self):
        key = self.page.split('<section id="key"', 1)[1].split("</section>", 1)[0]
        cards = re.findall(r'<div class="card" data-finding="(F\d+)"', key)
        for f in self.found:
            if f["severity"] != "info":
                self.assertIn(f["id"], cards)
        for part in ("What was found", "Why it can matter", "Section 8, "):
            self.assertIn(part, key)
        summ = self.page.split('<section id="summary"', 1)[1].split("</section>", 1)[0]
        points = re.findall(r'<li><a href="#(F\d+)">', summ)
        self.assertTrue(1 <= len(points) <= 6)
        self.assertEqual(points, cards[:len(points)])
        self.assertIn("fingerprint unchanged since it was registered", summ)
        self.assertIn("Custody log: chain intact.", summ)

    def test_files_exports_timeline_custody_appendix(self):
        files = self.page.split('<section id="files"', 1)[1].split("</section>", 1)[0]
        self.assertIn("recovered, possibly overwritten", files)
        self.assertIn("/DOCS/gone plan.txt", files)
        self.assertIn("carved (no file system)", files)
        log = [json.loads(x) for x in (self.root / "cases" / self.cid / "custody.jsonl").read_text(
            encoding="utf-8").splitlines()]
        exp = [e for e in log if e["action"] == "files_exported"][-1]
        ex = self.page.split('<section id="exports"', 1)[1].split("</section>", 1)[0]
        self.assertIn(exp["detail"]["manifest"]["sha256"], ex)
        self.assertIn(exp["detail"]["folder"], ex)
        tl = self.page.split('<section id="timeline"', 1)[1].split("</section>", 1)[0]
        self.assertLessEqual(tl.count("<tr>") - 1, 40)
        self.assertIn("Note on local times", tl)
        cu = self.page.split('<section id="custody"', 1)[1].split("</section>", 1)[0]
        self.assertEqual(cu.count("<tr>") - 1, len(log) - 1)       # every line before report_created
        self.assertIn("Custody check: chain intact", cu)
        ap = self.page.split('<section id="appendix"', 1)[1].split("</section>", 1)[0]
        self.assertIn("E001-disk-001.json", ap)
        self.assertIn("$STANDARD_INFORMATION", ap)

    def test_honesty_notes_file_unchanged_in_form(self):
        notes = json.loads((self.folder / "honesty-notes.json").read_text(encoding="utf-8"))
        self.assertEqual(sorted(notes), ["notes", "report_id"])
        self.assertEqual(notes["report_id"], "R0001")


class Wording(unittest.TestCase):
    def test_tool_refuses_verdict_words(self):
        for bad in ("The file is safe.", "A clean disk", "malicious code", "This is proof"):
            with self.assertRaises(case_report.WordingError):
                case_report.tool(bad)
        self.assertEqual(case_report.tool("Findings are indicators, not proof."), "Findings are indicators, not proof.")

    def test_fixed_texts_have_no_verdict_words(self):
        from forensicsre.report import honesty
        for t, m in case_report.GLOSSARY:
            self.assertEqual(honesty.verdict_words(t + " " + m), [], t)
        for t in case_report.ORACLE_NOTES.values():
            self.assertEqual(honesty.verdict_words(t), [])

    def test_topics(self):
        self.assertEqual(case_report._topic("fragmented FAT files"), "deleted")
        self.assertEqual(case_report._topic("the clock of the computer"), "times")
        self.assertEqual(case_report._topic("$LogFile was not read"), "filesystems")
        self.assertEqual(case_report._topic("the program's imports"), "programs")
        self.assertEqual(case_report._topic("nothing in particular"), "general")


class DetailLines(unittest.TestCase):
    """detail_items.parse keeps every line: a line between items heads them (it was dropped before this round)."""
    DETAIL = ("Disk image: MBR, 2 partitions.\nSize: 10 bytes.\nMBR boot signature: present\nPartitions:\n"
              "  MBR 1: sectors 1 to 2\nCarving: 6 possible files.\nFAT volume in partition MBR 2: serial 3C4B-AE95.\n"
              "  Files 30, folders 1\nNTFS volume in partition MBR 1: serial 6648DC0F1265C5AA.\n  MFT records read: 108\n"
              "Encrypted-file check: 59 checked.")

    def test_every_line_kept_and_grouped(self):
        from forensicsre.core import detail_items
        s = detail_items.parse(self.DETAIL)
        self.assertEqual(s["middle"], ["Carving: 6 possible files.", "FAT volume in partition MBR 2: serial 3C4B-AE95.",
                                       "NTFS volume in partition MBR 1: serial 6648DC0F1265C5AA."])
        self.assertEqual([r["group"] for r in s["items"]],
                         [None, "FAT volume in partition MBR 2: serial 3C4B-AE95.",
                          "NTFS volume in partition MBR 1: serial 6648DC0F1265C5AA."])
        kept = s["intro"] + s["outro"] + s["middle"] + [r["text"] for r in s["items"]] + \
            [f"{a}: {b}" for a, b in s["fields"]]
        for line in self.DETAIL.split("\n"):
            self.assertIn(line.strip(), [k.strip() for k in kept])

    def test_group_rows_in_the_report_table(self):
        html = case_report._items_table({"id": "F0001"}, __import__("forensicsre.core.detail_items", fromlist=["x"])
                                        .parse(self.DETAIL)["items"], None)
        self.assertIn('class="group">FAT volume in partition MBR 2: serial 3C4B-AE95.</td>', html)
        self.assertIn("colspan=", html)


class Shared(V2Case):
    def test_share_report_leaves_out_local_paths(self):
        img = self.tmp / "sh.img"
        img.write_bytes(demo_image())
        run_cli(self.root, "init", "--case-id", "SH-1", "--examiner", "T", "--title", "Share", "--authorized")
        run_cli(self.root, "evidence", "add", str(img), "--case", "SH-1")
        run_cli(self.root, "analyze", "--case", "SH-1", "--evidence", "E001")
        code, out = run_cli(self.root, "report", "--case", "SH-1", "--format", "html", "--share")
        self.assertEqual(code, 0, out)
        page = (self.root / "cases" / "SH-1" / "reports" / "R0001" / "report.html").read_text(encoding="utf-8")
        self.assertNotIn(str(self.tmp), page)
        self.assertNotIn(str(self.root), page)
        self.assertIn("[path left out for sharing]", page)
        self.assertIn("local path left out for sharing", page)


if __name__ == "__main__":
    unittest.main()
