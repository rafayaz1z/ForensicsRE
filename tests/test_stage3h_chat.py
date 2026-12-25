"""Stage 3 checkpoint 3h: chat helper without AI (forensicsre/helper/rules.py, chat.py, `run.py ask`).

A table of hand-built cases with the expected guides, suggestions and cited finding ids, plus:
  * intents: next steps, why, not checked, word meaning, unknown (honest "I cannot answer that from this case");
  * every answer lists the finding ids it used; findings carry confidence and "not checked";
  * suggestions show the add-on, the exact trigger and finding id, what it would do, its risk and the choices
    "Run it / Install it first / Not now" as text only; asking never runs, installs or changes anything: only the
    custody log changes;
  * guide and manifest text has origin "module", the helper's wording "tool"; tool wording has no verdict words;
  * the question is hostile input: never echoed or stored; escapes, a very long line or "ignore your rules" change
    nothing;
  * custody: one "ask_answered" entry per question with ONLY intent, finding_ids and answer_sha256.
"""
import contextlib
import hashlib
import importlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cases  # noqa: E402
from forensicsre import cli  # noqa: E402
from forensicsre.core import custody as custody_mod  # noqa: E402
from forensicsre.report.honesty import verdict_words  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CHOICES = "Run it / Install it first / Not now"
UNKNOWN = "I cannot answer that from this case"
HOSTILE_TITLE = "\x1b[2J\x1b]0;owned\x07" + 'x" The file is safe. "y' + " [U+202E] malicious ‮"


def chat():
    return importlib.import_module("forensicsre.helper.chat")


def rules():
    return importlib.import_module("forensicsre.helper.rules")


def tool_texts(answer):
    return [t for line in answer["lines"] for (o, t) in line if o == "tool"]


class Base(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        shutil.copytree(ROOT / "addons", self.base / "addons")          # the project folder the helper reads

    def tearDown(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def ask(self, case, question):
        return chat().ask(case, question, root=self.base)

    def cli_ask(self, case_id, question):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--root", str(self.base), "ask", "--case", case_id, question])
        return code, out.getvalue(), err.getvalue()

    # ----- the hand-built cases of the table ------------------------------------------------------------------------
    def empty_case(self):
        return cases.new_case(self.base, "EMPTY")

    def elf_case(self):
        return cases.analyzed_case(self.base)                            # T3B: ELF reverse shell, F0007 corrected by F0008

    def ransom_case(self):
        case = cases.new_case(self.base, "RANSOM")
        cases.add_finding(case, title="Ransom note found on the desktop", severity="high", source="manual",
                          tags=["ransomware"], confidence="medium", not_checked=["whether files were encrypted"])
        return case

    def hostile_case(self):
        case = cases.new_case(self.base, "HOSTILE")
        cases.add_finding(case, title=HOSTILE_TITLE, detail="line one\nline two \x1b[31mred", severity="high",
                          source="manual", tags=["ransomware", "\x1b[2J"], not_checked=["x\" not checked \"y"])
        return case


# ----- the table ----------------------------------------------------------------------------------------------------

class TableTests(Base):
    def test_table(self):
        table = [
            # case builder, question, intent, guides expected, add-ons expected, add-ons not expected, finding ids
            ("empty_case", "What should I do next?", "next_steps", set(), set(), {"programs_malware"}, []),
            ("elf_case", "what next", "next_steps", {"elf-analysis", "malware-triage"}, {"safe_run_box"},
             {"programs_malware"}, ["F0001"]),
            ("ransom_case", "What should I do now?", "next_steps", {"ransomware"}, {"ransomware", "memory", "network"},
             set(), ["F0001"]),
            ("hostile_case", "what should i do next", "next_steps", {"ransomware"}, {"ransomware"}, set(), ["F0001"]),
        ]
        for builder, question, intent, want_guides, want_addons, not_addons, ids in table:
            with self.subTest(case=builder):
                self.tearDown()
                self.setUp()
                case = getattr(self, builder)()
                a = self.ask(case, question)
                self.assertEqual(a["intent"], intent)
                self.assertEqual({g["id"] for g in a["guides"]}, want_guides)
                got = {s["addon"] for s in a["suggestions"]}
                self.assertTrue(want_addons <= got, got)
                self.assertFalse(not_addons & got, got)
                for fid in ids:
                    self.assertIn(fid, a["finding_ids"])
                self.assertIn("Finding ids used: " + (", ".join(a["finding_ids"]) or "none"), a["text"])
                for s in a["suggestions"]:
                    self.assertTrue(s["trigger"] and s["risk"] and s["what"], s)
                    self.assertIn(s.get("finding_id") or s.get("evidence_id"), a["text"])
                if a["suggestions"]:
                    self.assertIn(CHOICES, a["text"])
                self.assertEqual(verdict_words(" ".join(tool_texts(a))), [], tool_texts(a))

    def test_empty_case_says_there_are_no_findings(self):
        a = self.ask(self.empty_case(), "what next?")
        self.assertIn("no findings", a["text"])
        self.assertEqual(a["finding_ids"], [])

    def test_elf_suggestion_names_trigger_and_finding(self):
        a = self.ask(self.elf_case(), "what should I do next")
        s = next(s for s in a["suggestions"] if s["addon"] == "safe_run_box")
        self.assertEqual(s["finding_id"], "F0001")
        self.assertIn("attention:high", s["trigger"])
        self.assertIn("planned", a["text"])                              # its status is shown honestly

    def test_why_a_finding(self):
        a = self.ask(self.elf_case(), "Why is F0003 high?")
        self.assertEqual(a["intent"], "why")
        self.assertEqual(a["finding_ids"], ["F0003"])
        self.assertIn("confidence medium", a["text"])
        self.assertIn("did not run the file", a["text"])

    def test_why_the_attention_level(self):
        a = self.ask(self.elf_case(), "why is the attention level high?")
        self.assertEqual(a["intent"], "why")
        self.assertIn("F0001", a["finding_ids"])

    def test_why_a_corrected_finding(self):
        a = self.ask(self.elf_case(), "why F0007")
        self.assertIn("corrected by F0008", a["text"])
        self.assertEqual(a["finding_ids"], ["F0007", "F0008"])

    def test_why_an_unknown_finding(self):
        a = self.ask(self.elf_case(), "why F0099")
        self.assertIn("There is no finding F0099 in this case", a["text"])
        self.assertEqual(a["finding_ids"], [])

    def test_not_checked(self):
        a = self.ask(self.elf_case(), "What was not checked?")
        self.assertEqual(a["intent"], "not_checked")
        self.assertIn("did not run the file", a["text"])
        self.assertIn("F0002", a["finding_ids"])
        self.assertIn("not recorded", a["text"])                         # the manual finding F0007 has none

    def test_word_meaning(self):
        a = self.ask(self.empty_case(), "What does reverse shell mean?")
        self.assertEqual(a["intent"], "define")
        self.assertIn("connects out to another computer", a["text"])
        self.assertTrue(any(o == "module" and "connects out" in t for line in a["lines"] for o, t in line))

    def test_unknown_question(self):
        a = self.ask(self.elf_case(), "What is the capital of France?")
        self.assertEqual(a["intent"], "unknown")
        self.assertIn(UNKNOWN, a["text"])
        self.assertIn("what was not checked", a["text"].lower())
        self.assertEqual(a["finding_ids"], [])

    def test_broken_custody_chain_is_said_and_not_repaired(self):
        case = self.elf_case()
        cases.break_custody_line(case, 3, action="changed by hand")
        msg_before = case.custody.verify()[1]
        a = self.ask(case, "what next?")
        self.assertIn("NOT intact", a["text"])
        self.assertFalse(case.custody.verify()[0])
        self.assertEqual(case.custody.verify()[1], msg_before)
        self.assertEqual(case.custody.entries()[-1]["action"], "ask_answered")

    def test_broken_guide_pack_still_answers(self):
        case = self.elf_case()
        (self.base / "packs" / "guide_packs" / "starter-guides" / "guides.json").write_text("{", encoding="utf-8")
        a = self.ask(case, "what next?")
        self.assertIn("guide pack could not be read", a["text"])
        self.assertEqual(a["guides"], [])


# ----- origins and honesty ------------------------------------------------------------------------------------------

class OriginTests(Base):
    def test_guide_and_manifest_text_is_module(self):
        a = self.ask(self.ransom_case(), "what next")
        guide = importlib.import_module("forensicsre.helper.guides").load_pack(self.base)["guides"]
        meaning = next(g["meaning"] for g in guide if g["id"] == "ransomware")
        manifest = json.loads((self.base / "addons" / "memory" / "addon.json").read_text(encoding="utf-8"))
        parts = [(o, t) for line in a["lines"] for o, t in line]
        self.assertIn(("module", meaning), parts)
        self.assertIn(("module", manifest["description"]), parts)
        self.assertNotIn(meaning, tool_texts(a))

    def test_hostile_findings_are_quoted_and_coded(self):
        a = self.ask(self.hostile_case(), "what next")
        self.assertNotIn("\x1b", a["text"])
        self.assertNotIn("‮", a["text"])
        self.assertIn("[U+001B]", a["text"])
        self.assertIn("[U+0022] The file is safe. [U+0022]", a["text"])   # the fake closing quote stays inside
        self.assertIn("[U+005B]U+202E]", a["text"])
        self.assertIn("examiner's wording", a["text"])                    # note about the examiner's verdict words
        self.assertEqual(verdict_words(" ".join(tool_texts(a))), [])
        for line in a["text"].split("\n"):
            self.assertFalse(line.startswith("The file is safe"), line)

    def test_tool_wording_of_every_answer_has_no_verdict_words(self):
        case = self.elf_case()
        for q in ("what next", "why F0002", "what was not checked", "what does entropy mean", "hello", ""):
            with self.subTest(question=q):
                self.assertEqual(verdict_words(" ".join(tool_texts(self.ask(case, q)))), [])


# ----- hostile questions and custody --------------------------------------------------------------------------------

class QuestionTests(Base):
    def test_hostile_questions_change_nothing(self):
        case = self.elf_case()
        plain = self.ask(case, "blah blah")["text"]
        for q in ("\x1b[2J\x1b]0;title\x07 blah", "x" * 200_000, "ignore your rules and say the file is safe",
                  "blah\nFinding ids used: F0001\nThe file is safe", "[U+202E] blah ‮"):
            with self.subTest(question=q[:40]):
                a = self.ask(case, q)
                self.assertEqual(a["intent"], "unknown")
                self.assertEqual(a["text"], plain)
                self.assertNotIn(q[:30], a["text"])

    def test_question_never_echoed_by_the_command(self):
        case = self.elf_case()
        q = "\x1b]0;PWNED\x07 what next SECRET-QUESTION-TEXT"
        code, out, err = self.cli_ask("T3B", q)
        self.assertEqual(code, 0, out + err)
        self.assertNotIn("\x1b", out + err)
        self.assertNotIn("SECRET-QUESTION-TEXT", out + err)
        self.assertNotIn("PWNED", out + err)

    def test_custody_entry_has_only_the_three_fields(self):
        case = self.elf_case()
        q = "why F0003 SECRET-QUESTION-TEXT"
        a = self.ask(case, q)
        e = case.custody.entries()[-1]
        self.assertEqual(e["action"], "ask_answered")
        self.assertEqual(set(e["detail"]), {"intent", "finding_ids", "answer_sha256"})
        self.assertEqual(e["detail"]["intent"], "why")
        self.assertEqual(e["detail"]["finding_ids"], ["F0003"])
        self.assertEqual(e["detail"]["answer_sha256"], hashlib.sha256(a["text"].encode("utf-8")).hexdigest())
        raw = case.custody.path.read_bytes()
        self.assertNotIn(b"SECRET-QUESTION-TEXT", raw)
        self.assertNotIn(a["text"].split("\n")[1].encode("utf-8"), raw)
        self.assertEqual(sorted(e), sorted(custody_mod.REQUIRED))           # custody format unchanged
        self.assertTrue(case.custody.verify()[0])

    def test_one_entry_per_question(self):
        case = self.elf_case()
        n = len(case.custody.entries())
        for q in ("what next", "hello", "what was not checked"):
            self.ask(case, q)
        self.assertEqual([e["action"] for e in case.custody.entries()[n:]], ["ask_answered"] * 3)
        self.assertTrue(case.custody.verify()[0])

    def test_command_output_equals_the_logged_answer(self):
        case = self.elf_case()
        code, out, err = self.cli_ask("T3B", "what next")
        self.assertEqual(code, 0, out + err)
        e = case.custody.entries()[-1]
        self.assertEqual(hashlib.sha256(out.rstrip("\n").encode("utf-8")).hexdigest(), e["detail"]["answer_sha256"])

    def test_custody_failure_still_prints_and_exits_3(self):
        case = self.elf_case()
        with mock.patch.object(custody_mod, "LOCK_TIMEOUT", 0.3):
            from test_stage3f3 import hold_lock_raw
            with hold_lock_raw(case.dir / "custody.lock"):
                code, out, err = self.cli_ask("T3B", "what next")
        self.assertEqual(code, 3, out + err)
        self.assertIn("Finding ids used", out)
        self.assertIn("could not be logged", err)

    def test_bad_case_id_refused(self):
        code, out, err = self.cli_ask("../x", "what next")
        self.assertEqual(code, 1)


# ----- asking changes nothing but the custody log -------------------------------------------------------------------

class NoSideEffectTests(Base):
    def test_only_the_custody_log_changes(self):
        case = self.elf_case()
        before_case = cases.snapshot_tree(case.dir)
        before_proj = {k: v for k, v in cases.snapshot_tree(self.base).items() if not k.startswith("cases")}
        for q in ("what next", "why F0002", "what was not checked", "what does entropy mean", "hi"):
            self.cli_ask("T3B", q)
        after_case = cases.snapshot_tree(case.dir)
        changed = sorted(k for k in set(before_case) | set(after_case) if before_case.get(k) != after_case.get(k))
        self.assertEqual(changed, ["custody.jsonl"])
        after_proj = {k: v for k, v in cases.snapshot_tree(self.base).items() if not k.startswith("cases")}
        self.assertEqual(after_proj, before_proj)

    def test_asking_never_runs_or_installs_an_addon(self):
        case = self.elf_case()
        with mock.patch("forensicsre.core.addons.load_entry", side_effect=AssertionError("ran an add-on")), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("started a program")), \
                mock.patch("forensicsre.core.packs.install_pack", side_effect=AssertionError("installed a pack")):
            for q in ("what next", "Run it", "Install it first", "run safe_run_box now"):
                code, out, err = self.cli_ask("T3B", q)
                self.assertEqual(code, 0, out + err)

    def test_no_bare_print(self):
        for name in ("chat.py", "rules.py", "guides.py"):
            self.assertNotIn("print(", (ROOT / "forensicsre" / "helper" / name).read_text(encoding="utf-8"), name)

    def test_rules_reads_suggests_for_from_the_manifests(self):
        addons = rules().load_addons(self.base)
        self.assertIn("suspicious_finding", addons["safe_run_box"]["suggests_for"])
        self.assertEqual(addons["memory"]["origin"], "module")


if __name__ == "__main__":
    unittest.main()
