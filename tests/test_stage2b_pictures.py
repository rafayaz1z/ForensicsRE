"""Stage 2b: the Pictures add-on (addons/pictures/analyze.py) and `run.py analyze --addon pictures`.

Evidence in, findings out, like Programs and Malware: read once, fingerprint checked, full metadata dump and
indicators saved as work files, findings with confidence, "not checked" and tags (summary with attention:<level>),
custody entries analysis_started / analysis_finished. Indicators are signs in the metadata and structure with an
honest severity; the AI-image likelihood estimate is one finding and never a verdict. The module's own wording never
uses fake, forged, authentic, genuine, tampered, real, safe, clean, malicious, proof (only "not proof").
The chat helper suggests the add-on for picture evidence and its guides react to tags, never title words; a case
with a hostile picture gives a normal report that passes the honesty checks.
"""
import contextlib
import io
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
import image_builders as B  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import addons  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
EXTRA_WORDS = ("fake", "forged", "authentic", "genuine", "tampered", "real", "safe", "clean", "malicious", "proof")
CAMERA = dict(B.EXIF_FULL)


def module_words(text):
    """Forbidden words in the module's own wording ("not proof" is the one approved phrase)."""
    cleaned = re.sub(r"not proof", " ", text, flags=re.IGNORECASE)
    found = set(verdict_words(cleaned))
    found |= {w for w in EXTRA_WORDS if re.search(rf"\b{w}\b", cleaned, re.IGNORECASE)}
    return sorted(found)


class PictureCase(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")
        self.case = cases.new_case(self.base)

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def add(self, name, data):
        return cases.add_evidence(self.case, name, data)["id"]

    def run_pictures(self, ev):
        module, manifest = addons.load_entry(ROOT, "pictures")
        with cases.frozen_time():
            return module.run(self.case, ev, root=self.base, manifest=manifest)

    def findings(self):
        return self.case.findings.read()[0]

    def by_tag(self, tag):
        return [f for f in self.findings() if tag in f.tags]


class ModuleTests(PictureCase):
    def test_full_run(self):
        thumb = B.jpeg(width=16, height=12, comment=None)
        ev = self.add("photo.jpg", B.jpeg(exif=B.tiff(**CAMERA, thumbnail=thumb)))
        before = self.case.evidence.all()[0]["sha256"]
        r = self.run_pictures(ev)
        self.assertEqual(r["file_type"], "jpeg")
        summary = self.by_tag("summary")
        self.assertEqual(len(summary), 1)
        s = summary[0]
        self.assertIn("picture", s.tags)
        self.assertIn("jpeg", s.tags)
        self.assertTrue(any(t.startswith("attention:") for t in s.tags))
        self.assertEqual(s.source, "pictures")
        for f in self.findings():
            with self.subTest(finding=f.title[:40]):
                self.assertIn(f.confidence, ("low", "medium", "high"))
                self.assertTrue(f.not_checked)
                self.assertEqual(f.evidence_id, ev)
        self.assertTrue(self.by_tag("camera"))
        self.assertTrue(self.by_tag("gps"))
        self.assertEqual(self.by_tag("gps")[0].severity, "info")
        self.assertTrue(self.by_tag("jpeg-quality"))
        self.assertIn("standard table at quality 50", self.by_tag("jpeg-quality")[0].title)
        work = sorted(p.name for p in (self.case.dir / "work").iterdir())
        self.assertIn(f"{ev}-pictures-001.json", work)
        self.assertIn(f"{ev}-pictures-001-indicators.json", work)
        dump = json.loads((self.case.dir / "work" / f"{ev}-pictures-001.json").read_text(encoding="utf-8"))
        self.assertEqual(dump["parsed"]["exif"][0]["tags"]["IFD0.Make"], "TestMake")
        actions = [e["action"] for e in self.case.custody.entries()]
        self.assertIn("analysis_started", actions)
        self.assertEqual(actions[-1], "analysis_finished")
        self.assertEqual(self.case.evidence.all()[0]["sha256"], before)
        self.assertTrue(self.case.custody.verify()[0])

    def test_editing_software_is_low_and_not_proof(self):
        exif = B.tiff(ifd0=[(0x010F, 2, "TestMake"), (0x0131, 2, "Adobe Photoshop 25.0 (Windows)")])
        ev = self.add("e.jpg", B.jpeg(exif=exif))
        self.run_pictures(ev)
        f = self.by_tag("editing-software")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].severity, "low")
        self.assertIn("image_edited", f[0].tags)
        self.assertIn("Editing software named in the metadata", f[0].title)
        self.assertIn("not proof", f[0].detail)

    def test_dates(self):
        exif = B.tiff(ifd0=[(0x010F, 2, "M"), (0x0132, 2, "2026:12:05 10:00:00")],
                      exif=[(0x9003, 2, "2026:12:01 10:00:00"), (0x9004, 2, "2026:12:01 10:00:00")])
        ev = self.add("d.jpg", B.jpeg(exif=exif))
        self.run_pictures(ev)
        self.assertEqual([f.severity for f in self.by_tag("dates_modified_later")], ["low"])
        exif = B.tiff(ifd0=[(0x010F, 2, "M"), (0x0132, 2, "2026:12:01 10:00:00")],
                      exif=[(0x9003, 2, "2026:12:05 10:00:00")])
        ev2 = self.add("d2.jpg", B.jpeg(exif=exif))
        self.run_pictures(ev2)
        self.assertEqual([f.severity for f in self.by_tag("dates_order")], ["medium"])

    def test_thumbnail_shape(self):
        thumb = B.jpeg(width=16, height=16, comment=None)
        ev = self.add("t.jpg", B.jpeg(width=64, height=32, exif=B.tiff(**CAMERA, thumbnail=thumb)))
        self.run_pictures(ev)
        self.assertEqual([f.severity for f in self.by_tag("thumbnail_mismatch")], ["medium"])

    def test_appended_data_severity(self):
        expect = {b"MZ\x90\x00" + bytes(64): "high", b"PK\x03\x04" + bytes(30): "high", b"#!/bin/sh\nx": "high",
                  bytes(range(200, 256)) * 2: "medium", bytes(40): "info"}
        for blob, sev in expect.items():
            with self.subTest(sev=sev, start=blob[:4]):
                ev = self.add(f"a{len(self.findings())}.jpg", B.jpeg(exif=B.tiff(), appended=blob))
                self.run_pictures(ev)
                got = [f for f in self.by_tag("appended-data") if f.evidence_id == ev]
                self.assertEqual([f.severity for f in got], [sev])
        high = [f for f in self.by_tag("summary") if "attention:high" in f.tags]
        self.assertEqual(len(high), 3)

    def test_name_mismatch(self):
        ev = self.add("photo.jpg", B.png())
        self.run_pictures(ev)
        f = self.by_tag("name-mismatch")
        self.assertEqual([x.severity for x in f], ["medium"])

    def test_several_exif_with_conflicts(self):
        ev = self.add("x.jpg", B.jpeg(exif=B.tiff(ifd0=[(0x010F, 2, "One")]),
                                      second_exif=B.tiff(ifd0=[(0x010F, 2, "Two")])))
        self.run_pictures(ev)
        f = self.by_tag("several-exif")
        self.assertEqual([x.severity for x in f], ["low"])
        self.assertIn("different values", f[0].title)

    def test_nonstandard_quantization(self):
        ev = self.add("q.jpg", B.jpeg(exif=B.tiff(), dqt=[3] * 64))
        self.run_pictures(ev)
        self.assertIn("non-standard", self.by_tag("jpeg-quality")[0].title)

    def test_text_indicators_saved_not_looked_up(self):
        data = B.png(texts=[("Comment", "see http://example.test/a and mail me@example.test from 10.1.2.3")],
                     exif=B.tiff())
        ev = self.add("i.png", data)
        self.run_pictures(ev)
        ind = json.loads((self.case.dir / "work" / f"{ev}-pictures-001-indicators.json").read_text(encoding="utf-8"))
        values = {(i["type"], i["value"]) for i in ind}
        self.assertIn(("url", "http://example.test/a"), values)
        self.assertIn(("email", "me@example.test"), values)
        self.assertIn(("ip", "10.1.2.3"), values)
        f = self.by_tag("indicators")
        self.assertEqual(len(f), 1)
        self.assertIn("Nothing was looked up", f[0].detail)

    def test_no_metadata(self):
        ev = self.add("n.png", B.png())
        self.run_pictures(ev)
        f = self.by_tag("metadata-stripped")
        self.assertEqual([x.severity for x in f], ["info"])
        self.assertIn("not a sign of anything by itself", f[0].detail)

    def test_not_a_picture_and_damaged(self):
        ev = self.add("x.jpg", b"MZ\x90\x00" + bytes(300))
        r = self.run_pictures(ev)
        self.assertTrue(self.by_tag("could-not-parse"))
        self.assertTrue(self.by_tag("name-mismatch"))
        ev2 = self.add("half.jpg", B.jpeg(exif=B.tiff(**CAMERA))[:250])
        self.run_pictures(ev2)
        s = [f for f in self.by_tag("summary") if f.evidence_id == ev2][0]
        self.assertIn("not finished", " ".join(s.not_checked))
        self.assertIsNotNone(r)

    def test_only_work_files_findings_and_custody_are_written(self):
        ev = self.add("w.jpg", B.jpeg(exif=B.tiff(**CAMERA)))
        snap = cases.snapshot_tree(self.base)
        self.run_pictures(ev)
        after = cases.snapshot_tree(self.base)
        changed = {k for k in set(snap) | set(after) if snap.get(k) != after.get(k)}
        allowed = re.compile(r"cases[\\/]T3B[\\/](custody\.jsonl|custody\.lock|findings\.jsonl|work[\\/]E001-pictures-"
                             r"001(-indicators)?\.json|work)$")
        for k in changed:
            with self.subTest(path=str(k)):
                self.assertRegex(str(k), allowed)


class TitleTests(PictureCase):
    def test_titles_are_one_line(self):
        # Final review (session d): a line break in a metadata value must not start a new line in a finding title
        # (module text keeps line breaks in the PDF and on the screen); the detail keeps the value.
        exif = B.tiff(ifd0=[(0x010F, 2, "Make\r\nReport line"), (0x0110, 2, "M\nX"),
                            (0x0131, 2, "GIMP\r\nInjected")])
        ev = self.add("t.jpg", B.jpeg(exif=exif))
        self.run_pictures(ev)
        for f in self.findings():
            with self.subTest(title=f.title[:40]):
                self.assertNotIn("\n", f.title)
                self.assertNotIn("\r", f.title)
        self.assertTrue(any("Injected" in f.title for f in self.by_tag("editing-software")))


class AIEstimateTests(PictureCase):
    SENTENCES = ("not proof", "a missing indicator does not mean", "copied, edited or removed")

    def estimate(self, data, name="p.png"):
        ev = self.add(name, data)
        self.run_pictures(ev)
        f = [x for x in self.by_tag("ai-likelihood") if x.evidence_id == ev]
        self.assertEqual(len(f), 1)
        for s in self.SENTENCES:
            self.assertIn(s, f[0].detail.lower())
        return f[0]

    def test_levels(self):
        self.assertIn("no indicators found", self.estimate(B.jpeg(exif=B.tiff(**CAMERA)), "c.jpg").title)
        # Session 2026-12-13 (owner's rule): missing camera data alone is "no indicators found"; one weak indicator
        # (generator text keys, a generator name) is "weak"; a strong one or two different weak ones is "moderate".
        self.assertIn("no indicators found", self.estimate(B.png(), "w.png").title)
        for data in (B.png(texts=[("parameters", "a cat, steps: 20")]),
                     B.jpeg(exif=B.tiff(ifd0=[(0x0131, 2, "Midjourney v6")]))):
            with self.subTest(data=data[:12]):
                f = self.estimate(data, f"w{len(self.findings())}.png")
                self.assertIn("estimate: weak", f.title)
                self.assertNotIn("image_generated", f.tags)
        for data in (B.png(texts=[("parameters", "a cat, steps: 20"), ("Software", "ComfyUI")]),
                     B.png(itexts=[("XML:com.adobe.xmp", '<x:xmpmeta><rdf:Description Iptc4xmpExt:DigitalSourceType='
                                    '"http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"/>'
                                    '</x:xmpmeta>')])):
            with self.subTest(data=data[:12]):
                f = self.estimate(data, f"m{len(self.findings())}.png")
                self.assertIn("moderate", f.title)
                self.assertIn("image_generated", f.tags)

    def test_no_c2pa_claim_without_a_c2pa_block(self):
        # Task 3c (screenshot review): the not-checked line must not say a C2PA block was found when there is none.
        f = self.estimate(B.png(), "noc2pa.png")
        self.assertFalse(any("were found" in n for n in f.not_checked), f.not_checked)

    def test_never_a_verdict(self):
        f = self.estimate(B.png(texts=[("prompt", "x")]))
        self.assertNotIn("generated by", f.title.lower())
        self.assertEqual(module_words(f.title + " " + f.detail), [])


class WordingTests(PictureCase):
    def test_module_wording_has_no_verdict_words(self):
        thumb = B.jpeg(width=16, height=16, comment=None)
        samples = [B.jpeg(exif=B.tiff(**CAMERA, thumbnail=thumb), appended=b"MZ" + bytes(60)),
                   B.jpeg(exif=B.tiff(ifd0=[(0x0131, 2, "GIMP 2.10"), (0x0132, 2, "2026:12:05 10:00:00")],
                                      exif=[(0x9003, 2, "2026:12:09 10:00:00")]), dqt=[3] * 64,
                          second_exif=B.tiff(ifd0=[(0x010F, 2, "Two")])),
                   B.png(texts=[("parameters", "x")], bad_crc=True, plte_after_idat=True, appended=bytes(range(99))),
                   B.png(), b"MZ" + bytes(100), B.gif(appended=b"#!x"), B.webp(), B.bmp()]
        for i, data in enumerate(samples):
            ev = self.add(f"s{i}.jpg", data)
            self.run_pictures(ev)
        for f in self.findings():
            text = f"{f.title}\n{f.detail}\n" + "\n".join(f.not_checked)
            with self.subTest(finding=f.title[:50]):
                self.assertEqual(module_words(text), [], text)


class GuideAndChatTests(PictureCase):
    def ask(self, question="What should I do next?"):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["--root", str(self.base), "ask", "--case", "T3B", question])
        self.assertEqual(code, 0)
        return out.getvalue()

    def test_guides_are_valid_and_have_a_picture_guide(self):
        from forensicsre.helper import guides
        loaded = guides.load_pack(ROOT)                  # raises GuideError if any guide is broken
        ids = {g["id"] for g in loaded["guides"]}
        self.assertIn("image-tampering", ids)
        self.assertIn("picture-hidden-data", ids)
        self.assertEqual(loaded["version"], "0.3.1")

    def test_picture_evidence_suggests_the_pictures_addon_before_analysis(self):
        self.add("photo.jpg", B.jpeg(exif=B.tiff(**CAMERA)))
        out = self.ask()
        self.assertIn("(add-on pictures)", out)
        self.assertIn("evidence type", out)

    def test_after_analysis_guides_cite_picture_findings_by_tag(self):
        ev = self.add("e.jpg", B.jpeg(exif=B.tiff(ifd0=[(0x0131, 2, "Adobe Photoshop 25.0")]),
                                      appended=b"MZ\x90\x00" + bytes(60)))
        self.run_pictures(ev)
        out = self.ask()
        edit = self.by_tag("editing-software")[0].id
        appended = self.by_tag("appended-data")[0].id
        self.assertIn("Guide image-tampering", out)
        self.assertIn("Guide picture-hidden-data", out)
        self.assertIn(edit, out)
        self.assertIn(appended, out)
        self.assertIn("(add-on programs_malware)", out)
        self.assertNotIn("Suggestion: \"Pictures\"", out)
        self.assertIn("finding tag", out)


class ReportTests(PictureCase):
    def test_hostile_picture_gives_an_honest_report(self):
        from forensicsre.report.save import save_report
        hostile = "\x1b[2J\x1b]0;owned\x07<script>alert(1)</script> ‮GIMP fdp.exe the file is safe"
        exif = B.tiff(ifd0=[(0x010F, 2, "<b>Make</b>"), (0x0131, 2, hostile)])
        # About 1 MB of comment: one JPEG segment holds at most 65,533 bytes, so 17 comment segments of 64,000.
        data = B.jpeg(exif=exif, comment=hostile.encode("utf-8"),
                      extra_segments=[(0xFE, b"C" * 64000)] * 17)
        self.assertGreater(len(data), 1024 * 1024)
        ev = self.add("hostile.jpg", data)
        self.run_pictures(ev)
        r = save_report(self.case, formats=("html", "pdf"))
        self.assertEqual(r["status"], "saved", r.get("reason"))
        html = (r["folder"] / "report.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>alert", html)
        self.assertNotIn("\x1b", html)
        self.assertNotIn("‮", html)
        self.assertIn("[U+202E]", html)
        self.assertIn("[U+001B]", html)
        self.assertTrue(self.case.custody.verify()[0])


if __name__ == "__main__":
    unittest.main()
