"""Guide pack windows-and-scan-guides (branch guides-windows): "what should I do next?" for the evidence types built on
2026-12-17, as a second pack, so that the rehearsed answers of demo scenarios 1 and 2 stay the same to the byte."""
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from forensicsre.helper import chat, guides  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PACK = "windows-and-scan-guides"
NEXT = "what should I do next?"
# guide id: the tags and the title its add-on really writes
REAL = {
    "usb-storage": (["usb-storage", "registry"], "USB storage device was connected: X, serial 1", "windows_activity"),
    "event-log-cleared": (["log-cleared", "event-log"], "Windows event log was cleared: Security", "windows_activity"),
    "browser-history": (["browser-history"], "Browser history read: 17 visits to 13 addresses", "web_activity"),
    "signature-mismatch": (["signature", "signature_mismatch"], "Digital signature: the file does NOT match its signed "
                           "hash (SHA-256)", "programs_malware"),
    "dotnet-code": (["code-listing", "dotnet"], ".NET code listing: 4 types, 11 methods", "code_viewer"),
    "vulnerability-list": (["cve-list", "version-match"], "28 CVE ids for ssh, listed by version match",
                           "vulnerability_check"),
    "windows-program": (["summary", "pe", "attention:none"], "Program summary: a 64-bit Windows program (EXE)",
                        "programs_malware"),
}


class Base(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        shutil.copytree(ROOT / "addons", self.base / "addons")

    def case_with(self, *ids, case_id="G9"):
        case = cases.new_case(self.base, case_id)
        for i in ids:
            tags, title, source = REAL[i]
            cases.add_finding(case, title=title, severity="low", source=source, tags=tags, not_checked=["x"])
        return case


class RehearsedAnswerTests(Base):
    def test_answers_of_scenarios_1_and_2_are_unchanged_to_the_byte(self):
        data = json.loads((ROOT / "tests" / "data" / "ask_next_scenarios_1_2.json").read_text(encoding="utf-8"))
        for n, d in data.items():
            with self.subTest(scenario=n):
                case = cases.new_case(self.base, d["case_id"])
                case.findings.path.write_text("".join(json.dumps(f) + "\n" for f in d["findings"]), encoding="utf-8")
                with unittest.mock.patch.object(type(case.evidence), "all", lambda s: d["evidence"]):
                    a = chat.build_answer(case, NEXT, root=self.base)
                self.assertEqual(a["text"].split("\n"), d["answer"])
                self.assertEqual(a["answer_sha256"], d["sha256"])
                self.assertEqual(hashlib.sha256("\n".join(d["answer"]).encode()).hexdigest(), d["sha256"])

    def test_starter_pack_is_not_touched(self):
        self.assertEqual(guides.load_pack(ROOT)["version"], "0.3.1")


class SignatureWordingTests(Base):
    """2026-12-19: the old guide pe-analysis says a signature is "only detected, not verified". starter-guides 0.3.1
    stays as it is (rehearsed answers), so windows-program replaces that guide in every answer."""
    def test_old_wording_is_not_shown(self):
        a = chat.build_answer(self.case_with("windows-program"), NEXT, root=self.base)["text"]
        self.assertNotIn("Guide pe-analysis", a)
        for old in ("only detected", "signatures are not verified"):
            self.assertNotIn(old, a)

    def test_says_what_is_checked_and_what_is_not(self):
        a = chat.build_answer(self.case_with("windows-program"), NEXT, root=self.base)["text"]
        self.assertIn("compared with the hash stored in the signature", a)
        for must in ("timestamp", "trust store", "revoked"):
            self.assertIn(must, a)


class NewGuideTests(Base):
    def test_every_finding_kind_gets_its_guide(self):
        for gid in REAL:
            with self.subTest(guide=gid):
                a = chat.build_answer(self.case_with(gid, case_id="G9-" + gid), NEXT, root=self.base)
                self.assertIn(f"Guide {gid} (pack {PACK} 0.1.4)", a["text"])
                self.assertEqual(a["finding_ids"], ["F0001"])
                self.assertIn("Look for", a["text"])
                self.assertIn("Common mistake", a["text"])
                self.assertIn("  Limit: ", a["text"])

    def test_guides_are_complete_and_worded_honestly(self):
        pack = guides.load_pack(ROOT, PACK)
        self.assertEqual({g["id"] for g in pack["guides"]}, set(REAL))
        for g in pack["guides"]:
            with self.subTest(guide=g["id"]):
                self.assertTrue(3 <= len(g["next_steps"]) <= 6)
                self.assertTrue(g["teaching"])
                for t in [g["title"], g["meaning"], *g["next_steps"], *g["limits"]]:
                    self.assertEqual(verdict_words(t), [])
                    self.assertLess(len(t), 300)

    def test_log_guide_takes_the_place_of_the_general_one(self):
        a = chat.build_answer(self.case_with("event-log-cleared"), NEXT, root=self.base)
        self.assertNotIn("Guide log-tampering", a["text"])
        self.assertNotIn("not built yet (Windows Activity", a["text"])
        b = self.case_with(case_id="G9B")
        cases.add_finding(b, title="Can clear Windows event logs", severity="high", source="manual",
                          tags=["win.evasion.clear_event_logs"])
        self.assertIn("Guide log-tampering", chat.build_answer(b, NEXT, root=self.base)["text"])

    def test_matching_signature_does_not_open_the_mismatch_guide(self):
        case = self.case_with()
        cases.add_finding(case, title="Digital signature: the file matches its signed hash (SHA-256)", severity="info",
                          source="programs_malware", tags=["signature", "signature_match"])
        self.assertNotIn("signature-mismatch", chat.build_answer(case, NEXT, root=self.base)["text"])

    def test_words_of_the_new_guides_can_be_asked(self):
        a = chat.build_answer(self.case_with(), "what does backport mean?", root=self.base)
        self.assertEqual(a["intent"], "define")
        self.assertIn(f"pack {PACK}", a["text"])


class BrokenPackTests(Base):
    def test_broken_second_pack_is_left_out_with_a_note(self):
        case = self.case_with("usb-storage")
        cases.add_finding(case, title="ransom note", severity="high", source="manual")
        path = self.base / "packs" / "guide_packs" / PACK / "guides.json"
        path.write_text("{", encoding="utf-8")
        a = chat.build_answer(case, NEXT, root=self.base)
        self.assertIn("Guide ransomware (pack starter-guides 0.3.1)", a["text"])
        self.assertNotIn("Guide usb-storage", a["text"])
        self.assertIn("could not be read", a["text"])

    def test_same_guide_id_in_two_packs_is_left_out(self):
        path = self.base / "packs"
        self.case_with()
        data = json.loads((path / "guide_packs" / PACK / "guides.json").read_text(encoding="utf-8"))
        data["guides"][0]["id"] = "ransomware"
        (path / "guide_packs" / PACK / "guides.json").write_text(json.dumps(data), encoding="utf-8")
        packs, problems = guides.load_all(self.base)
        self.assertEqual([p["id"] for p in packs], ["starter-guides"])
        self.assertEqual(len(problems), 1)

    def test_replaces_must_be_a_list_of_guide_ids(self):
        data = json.loads((ROOT / "packs" / "guide_packs" / PACK / "guides.json").read_text(encoding="utf-8"))
        for bad in ("log-tampering", [1], ["Not An Id"], []):
            data["guides"][0]["replaces"] = bad
            self.assertTrue(guides.check_guides(data), bad)


if __name__ == "__main__":
    unittest.main()
