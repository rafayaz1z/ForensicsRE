"""Session 2026-12-13, task 1: picture fixes.

(a) The AI-image likelihood estimate counts only POSITIVE indicators. Missing camera metadata alone is "no indicators
    found" (it may be named as a note); "weak" needs one weak indicator (a generator name in the metadata, PNG text
    keys that generators write, an XMP DigitalSourceType for algorithmic or composite synthetic media); "moderate"
    needs two different weak indicators or one strong one (a C2PA / JUMBF block naming a generator or
    trainedAlgorithmicMedia, the XMP DigitalSourceType trainedAlgorithmicMedia). The plain sentences stay.
(b) The malware-triage guide never triggers on pictures: it needs a program type (pe, elf) or a program tag; guide
    pack starter-guides 0.3.1; every trigger still has a matching example.
(c) D-22: headings (h1, h2, h3) never hold a raw line break, for every origin, in the HTML report, the PDF report,
    the web pages and on the terminal; module text in paragraphs keeps its line breaks.
"""
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import image_builders as B  # noqa: E402
from forensicsre.engines import image  # noqa: E402
from forensicsre.engines.image import checks  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CAMERA = dict(B.EXIF_FULL)


def xmp_dst(value):
    return ('<x:xmpmeta><rdf:Description Iptc4xmpExt:DigitalSourceType="http://cv.iptc.org/newscodes/'
            f'digitalsourcetype/{value}"/></x:xmpmeta>')


def jumbf(text):
    return b"JP\x00\x01\x00\x00\x00\x01" + b"\x00\x00\x00\x40jumb\x00\x00\x00\x20jumdc2pa" + text.encode("latin-1")


def estimate(data, name="p.bin"):
    return checks.checks(image.parse(data, name), name)["ai"]


class AILevelTests(unittest.TestCase):
    def level(self, data, name="p.bin"):
        return estimate(data, name)["level"]

    def test_missing_camera_data_alone_is_no_indicators_found(self):
        for data in (B.png(), B.jpeg(), B.gif(), B.webp(), B.bmp(), B.jpeg(comment=None)):
            with self.subTest(data=data[:6]):
                ai = estimate(data)
                self.assertEqual(ai["level"], "no indicators found")
                notes = [i for i in ai["indicators"] if i["strength"] == "note"]
                self.assertTrue(any("camera" in i["text"] for i in notes), ai)
                self.assertFalse([i for i in ai["indicators"] if i["strength"] != "note"], ai)

    def test_camera_picture_is_no_indicators_found(self):
        self.assertEqual(self.level(B.jpeg(exif=B.tiff(**CAMERA))), "no indicators found")

    def test_one_weak_indicator_is_weak(self):
        for data in (B.png(texts=[("parameters", "a cat, steps: 20")]),
                     B.png(texts=[("Software", "ComfyUI")]),
                     B.jpeg(exif=B.tiff(ifd0=[(0x0131, 2, "Midjourney v6")])),
                     B.jpeg(xmp=xmp_dst("compositeWithTrainedAlgorithmicMedia")),
                     B.jpeg(xmp=xmp_dst("algorithmicMedia"))):
            with self.subTest(data=data[:40]):
                self.assertEqual(self.level(data), "weak")

    def test_two_weak_of_the_same_kind_stay_weak(self):
        data = B.png(texts=[("Software", "Midjourney"), ("Creator Tool", "Stable Diffusion")])
        self.assertEqual(self.level(data), "weak")

    def test_two_different_weak_indicators_are_moderate(self):
        for data in (B.png(texts=[("parameters", "a cat"), ("Software", "ComfyUI")]),
                     B.jpeg(exif=B.tiff(ifd0=[(0x0131, 2, "DALL-E 3")]),
                            xmp=xmp_dst("compositeWithTrainedAlgorithmicMedia"))):
            with self.subTest(data=data[:40]):
                self.assertEqual(self.level(data), "moderate")

    def test_one_strong_indicator_is_moderate(self):
        for data in (B.jpeg(xmp=xmp_dst("trainedAlgorithmicMedia")),
                     B.jpeg(jumbf=jumbf('{"action":"c2pa.created","softwareAgent":"Adobe Firefly"}')),
                     B.jpeg(jumbf=jumbf('{"digitalSourceType":"http://cv.iptc.org/newscodes/digitalsourcetype/'
                                        'trainedAlgorithmicMedia"}')),
                     B.png(extra=[(b"caBX", jumbf('{"softwareAgent":"DALL-E"}'))])):
            with self.subTest(data=data[:40]):
                ai = estimate(data)
                self.assertEqual(ai["level"], "moderate", ai)
                self.assertTrue(any(i["strength"] == "strong" for i in ai["indicators"]))

    def test_c2pa_without_a_generator_name_is_a_note(self):
        for data in (B.jpeg(jumbf=jumbf('{"action":"c2pa.edited","softwareAgent":"Camera firmware 1.2"}')),
                     B.png(extra=[(b"caBX", jumbf('{"action":"c2pa.opened"}'))])):
            with self.subTest(data=data[:6]):
                ai = estimate(data)
                self.assertEqual(ai["level"], "no indicators found", ai)
                self.assertTrue(any(i["strength"] == "note" and "C2PA" in i["text"] for i in ai["indicators"]))

    def test_other_digital_source_type_is_a_note(self):
        ai = estimate(B.jpeg(xmp=xmp_dst("digitalCapture")))
        self.assertEqual(ai["level"], "no indicators found")
        self.assertTrue(any(i["strength"] == "note" and "digitalcapture" in i["text"] for i in ai["indicators"]))


class AIFindingTests(unittest.TestCase):
    def setUp(self):
        from forensicsre.core import addons
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base)
        self.module, self.manifest = addons.load_entry(ROOT, "pictures")

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def run_on(self, name, data):
        ev = cases.add_evidence(self.case, name, data)["id"]
        with cases.frozen_time():
            self.module.run(self.case, ev, root=self.base, manifest=self.manifest)
        return [f for f in self.case.findings.read()[0] if "ai-likelihood" in f.tags and f.evidence_id == ev][0]

    def test_no_camera_is_named_as_a_note_and_sentences_stay(self):
        f = self.run_on("plain.png", B.png())
        self.assertIn("estimate: no indicators found", f.title)
        self.assertIn("ai-likelihood:no-indicators-found", f.tags)
        self.assertIn("none of the indicators this module looks for", f.detail)
        self.assertIn("Notes (these do not count towards the level):", f.detail)
        self.assertIn("no camera make or model", f.detail)
        for s in ("not proof", "A missing indicator does not mean", "copied, edited or removed",
                  "Missing camera metadata never raises the level"):
            self.assertIn(s, f.detail)

    def test_moderate_keeps_the_image_generated_tag(self):
        f = self.run_on("gen.jpg", B.jpeg(xmp=xmp_dst("trainedAlgorithmicMedia")))
        self.assertIn("estimate: moderate", f.title)
        self.assertIn("image_generated", f.tags)
        self.assertIn("  - strong: ", f.detail)


class MalwareTriageTriggerTests(unittest.TestCase):
    """(b) Guide pack 0.3.1: malware-triage needs a program tag (pe or elf) as well as an attention tag."""

    def setUp(self):
        from forensicsre.helper import guides
        self.guides = guides
        self.pack = guides.load_pack(ROOT)                 # raises GuideError when any guide is broken
        self.triage = [g for g in self.pack["guides"] if g["id"] == "malware-triage"][0]

    def test_pack_version_and_trigger(self):
        self.assertEqual(self.pack["version"], "0.3.1")
        self.assertEqual(self.triage["trigger"]["requires_tags"], ["pe", "elf"])

    def test_pictures_never_open_it(self):
        trig = self.triage["trigger"]
        for tags in (["summary", "picture", "jpeg", "attention:high"], ["summary", "picture", "png", "attention:medium"],
                     ["appended:executable", "attention:high"], ["attention:high"]):
            with self.subTest(tags=tags):
                self.assertIsNone(self.guides.finding_matches(trig, {"tags": tags, "title": "Picture summary"}))

    def test_programs_still_open_it(self):
        trig = self.triage["trigger"]
        for tags in (["summary", "pe", "attention:high"], ["summary", "elf", "attention:medium"]):
            with self.subTest(tags=tags):
                self.assertEqual(self.guides.finding_matches(trig, {"tags": tags, "title": "Program summary"}),
                                 ("finding tag", tags[2]))
        self.assertIsNone(self.guides.finding_matches(trig, {"tags": ["summary", "pe", "attention:none"],
                                                             "title": "Program summary"}))

    def test_every_trigger_still_has_a_matching_example(self):
        for g in self.pack["guides"]:
            with self.subTest(guide=g["id"]):
                ex = g["example"]
                if "finding" in ex:
                    self.assertIsNotNone(self.guides.finding_matches(g["trigger"], ex["finding"]))
                else:
                    self.assertIsNotNone(self.guides.evidence_matches(g["trigger"], ex["evidence_type"]))

    def test_checker_refuses_an_example_without_the_required_tag(self):
        data = json.loads((ROOT / "packs/guide_packs/starter-guides/guides.json").read_text(encoding="utf-8"))
        g = [x for x in data["guides"] if x["id"] == "malware-triage"][0]
        g["example"]["finding"]["tags"] = ["summary", "picture", "attention:high"]
        problems = self.guides.check_guides(data)
        self.assertTrue(any("malware-triage" in p and "does not match" in p for p in problems), problems)

    def test_checker_refuses_requires_tags_alone(self):
        data = json.loads((ROOT / "packs/guide_packs/starter-guides/guides.json").read_text(encoding="utf-8"))
        g = [x for x in data["guides"] if x["id"] == "malware-triage"][0]
        g["trigger"] = {"requires_tags": ["pe"]}
        problems = self.guides.check_guides(data)
        self.assertTrue(any("besides requires_tags" in p for p in problems), problems)

    def test_picture_case_does_not_suggest_malware_triage(self):
        from forensicsre.core import addons
        from forensicsre.helper import chat
        base = Path(tempfile.mkdtemp())
        try:
            shutil.copytree(ROOT / "addons", base / "addons")
            case = cases.new_case(base)
            ev = cases.add_evidence(case, "x.jpg", B.jpeg(exif=B.tiff(**CAMERA), appended=b"PK\x03\x04" + bytes(40)))
            module, manifest = addons.load_entry(ROOT, "pictures")
            with cases.frozen_time():
                module.run(case, ev["id"], root=base, manifest=manifest)
            self.assertTrue(any("attention:high" in f.tags or "attention:medium" in f.tags
                                for f in case.findings.read()[0]))
            answer = chat.build_answer(case, "What should I do next?", ROOT)
            text = "\n".join("".join(t for _, t in line) for line in answer["lines"])
            self.assertNotIn("malware-triage", text)
            self.assertNotIn("First look at a program with warning signs", text)
        finally:
            shutil.rmtree(base, ignore_errors=True)


HEAD_RE = __import__("re").compile(r"<(h[123])>(.*?)</\1>", __import__("re").S)
BROKEN_TITLE = "Program summary\nAttention: none found\r\nsecond"


def headings(html_text):
    return [m.group(2) for m in HEAD_RE.finditer(html_text)]


class OneLineHeadingTests(unittest.TestCase):
    """(c) D-22: headings never hold a raw line break, for every origin; paragraphs of module text keep theirs."""

    def data(self):
        import copy
        from test_stage3d_html import synthetic_data
        d = copy.deepcopy(synthetic_data())
        for f in d["findings"]:
            if f["id"] == "F0001":
                f["title"] = BROKEN_TITLE                      # module origin (programs_malware)
            if f["id"] == "F0003":
                f["title"] = "Examiner\nnote"                  # examiner origin (manual)
        d["case"]["title"] = "Case\ntitle"
        return d

    def test_html_report_headings_are_one_line(self):
        from forensicsre.report.html import render_html
        out, _ = render_html(self.data())
        heads = headings(out)
        self.assertTrue(heads)
        for h in heads:
            with self.subTest(h=h[:60]):
                self.assertNotIn("\n", h)
                self.assertNotIn("\r", h)
        joined = "\n".join(heads)
        self.assertIn("Program summary[U+000A]Attention: none found[U+000D][U+000A]second", joined)
        self.assertIn("Examiner[U+000A]note", joined)
        self.assertIn("<p>Line one.\nLine two.</p>", out)       # module paragraph keeps its line break

    def test_pdf_report_headings_are_one_line(self):
        from forensicsre.report.pdf import render_pdf
        from test_stage3e_pdf import pages_text
        pdf, _, _ = render_pdf(self.data())
        lines = [ln for page in pages_text(pdf) for ln in page]
        self.assertFalse([ln for ln in lines if ln.startswith("Attention: none found")], lines)
        self.assertTrue(any("Program summary[U+000A]Attention: none found" in ln for ln in lines), lines)
        self.assertIn("Line two.", lines)                         # the module paragraph keeps its break

    def test_web_pages_and_served_report_headings_are_one_line(self):
        import threading
        from forensicsre.report.save import save_report
        from forensicsre.web import server
        from test_stage3i_serve import raw
        base = Path(tempfile.mkdtemp())
        try:
            shutil.copytree(ROOT / "addons", base / "addons")
            case = cases.new_case(base, title="Web\ncase")
            f = cases.add_finding(case, title=BROKEN_TITLE, severity="low", source="programs_malware",
                                  detail="one\ntwo", confidence="medium", not_checked=["x"])
            self.assertEqual(save_report(case, formats=("html",))["status"], "saved")
            httpd, token = server.make_server(case, port=0, root=base)
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                port = httpd.server_address[1]
                for rest in ("", "findings", f"findings/{f.id}", "reports", "reports/R0001/report.html"):
                    status, _, body = raw(port, "GET", f"/{token}/{rest}")
                    with self.subTest(page=rest):
                        self.assertEqual(status, 200)
                        text = body.decode("utf-8")
                        for h in headings(text):
                            self.assertNotIn("\n", h)
                            self.assertNotIn("\r", h)
                        self.assertNotIn("\nAttention: none found", text)
            finally:
                httpd.shutdown()
                httpd.server_close()
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_terminal_titles_are_one_line(self):
        import contextlib
        import io
        from forensicsre import cli
        base = Path(tempfile.mkdtemp())
        try:
            case = cases.new_case(base)
            f = cases.add_finding(case, title=BROKEN_TITLE, severity="low", source="programs_malware",
                                  detail="one\ntwo", confidence="medium", not_checked=["x"])
            for argv in (["finding", "list", "--case", "T3B"], ["finding", "show", "--case", "T3B", f.id]):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    cli.main(["--root", str(base)] + argv)
                with self.subTest(argv=argv[1]):
                    lines = out.getvalue().splitlines()
                    self.assertFalse([ln for ln in lines if ln.startswith("Attention: none found")], lines)
                    self.assertTrue(any("Program summary[U+000A]Attention" in ln for ln in lines), lines)
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_golden_report_is_unchanged(self):
        from forensicsre.report.html import render_html
        from test_stage3d_html import synthetic_data
        golden = (ROOT / "tests/data/golden_report_3d.html").read_text(encoding="utf-8")
        self.assertEqual(render_html(synthetic_data())[0], golden)


if __name__ == "__main__":
    unittest.main()
